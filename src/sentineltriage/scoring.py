"""Scoring: how urgently should an analyst look at this incident? 0 (not at all) to 100.

The score is a sum of named factors, and every factor is shown to the analyst with the points
it added, so the ranking can always be explained and argued with.

    severity        the worst single alert in the incident
    kill_chain      how many attack stages it covers (recon, credential access, ...)
    progression     the stages happen in attack order (scan, then login, then data out)
    compromise      signs the attack succeeded (login after brute force, malware beacon, ...)
    multi_source    independent sensors saw it (network IDS *and* the Windows log)
    asset           an important machine is involved
    threat_intel    an IP is on a known-bad list
    volume          many alerts
    noisy_rules     every alert comes from a rule that fires all the time everywhere   (minus)
    no_attack_stage only policy/info alerts                                              (minus)
    feedback        an analyst marked the same rules as false positive / true positive before
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .config import Scoring
from .entities import AssetIndex
from .models import STAGE, STAGE_NAMES, Factor, Group, Incident, Severity

SEVERITY_POINTS = {Severity.LOW: 5, Severity.MEDIUM: 15, Severity.HIGH: 25, Severity.CRITICAL: 35}
CRITICALITY_POINTS = {"high": 15, "medium": 5, "low": 0}


@dataclass
class Context:
    """Facts about the whole data set that individual incidents are scored against."""

    noisy_rules: set[str] = field(default_factory=set)
    intel: list = field(default_factory=list)  # ip_network objects
    feedback: dict[str, Counter] = field(default_factory=dict)  # rule key -> Counter(tp=, fp=)


def find_noisy_rules(groups: list[Group], settings: Scoring) -> set[str]:
    """Rules that produce a large share of all groups, from many different sources.

    Both conditions are needed: one attacker hammering one rule is not "noise", and a rule that
    fires rarely is not noise however many sources it sees.
    """
    if not groups:
        return set()
    per_rule = Counter(g.rule_key for g in groups)
    sources: dict[str, set[str]] = defaultdict(set)
    for g in groups:
        for e in g.entities:
            if e.role == "src":
                sources[g.rule_key].add(e.value)
    total = len(groups)
    return {
        rule for rule, n in per_rule.items()
        if n / total >= settings.noisy_rule_share and len(sources[rule]) >= settings.noisy_min_sources
    }


def load_intel(paths: list[Path]) -> list:
    """Threat intelligence files: one IP or CIDR per line, '#' starts a comment."""
    networks = []
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            entry = line.split("#")[0].strip()
            if entry:
                try:
                    networks.append(ipaddress.ip_network(entry, strict=False))
                except ValueError:
                    continue
    return networks


def _in_intel(ip: str, intel: list) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == net.version and address in net for net in intel)


def score(incident: Incident, ctx: Context, assets: AssetIndex, settings: Scoring) -> None:
    factors: list[Factor] = []

    worst = incident.max_severity
    factors.append(Factor("severity", SEVERITY_POINTS[worst], f"Most severe alert: {worst.name.lower()}"))

    stages = incident.stages
    if len(stages) >= 2:
        chain = " → ".join(STAGE_NAMES[s] for s in stages)
        factors.append(Factor("kill_chain", min(30, 10 * (len(stages) - 1)), f"{len(stages)} attack stages: {chain}"))
        first_seen = {}
        for group in sorted(incident.groups, key=lambda g: g.start):
            stage = STAGE[group.category]
            if stage and stage not in first_seen:
                first_seen[stage] = group.start
        order = [s for s, _ in sorted(first_seen.items(), key=lambda kv: kv[1])]
        if order == sorted(order):
            factors.append(Factor("progression", 10, "The stages happened in attack order"))

    signs = sorted({g.first.name for g in incident.groups if g.compromise})
    if signs:
        factors.append(Factor("compromise", 25, "Signs the attack succeeded: " + "; ".join(signs)))

    sources = incident.sources
    if len(sources) >= 2:
        factors.append(Factor("multi_source", 15 if len(sources) >= 3 else 10,
                              f"Seen by {len(sources)} independent sources: {', '.join(sources)}"))

    involved = {e.value for e in incident.entities if e.kind == "asset"}
    if involved:
        best = max(involved, key=lambda name: CRITICALITY_POINTS[assets.criticality.get(name, "low")])
        level = assets.criticality.get(best, "low")
        if CRITICALITY_POINTS[level]:
            factors.append(Factor("asset", CRITICALITY_POINTS[level], f"Involves {best} ({level} criticality)"))

    if ctx.intel:
        hits = sorted({e.value for e in incident.entities if e.kind == "ip" and _in_intel(e.value, ctx.intel)})
        if hits:
            factors.append(Factor("threat_intel", 20, "On a threat intelligence list: " + ", ".join(hits)))

    if incident.alert_count >= 4:
        factors.append(Factor("volume", min(10, int(2 * math.log2(incident.alert_count))),
                              f"{incident.alert_count} alerts"))

    rule_keys = {g.rule_key for g in incident.groups}
    if ctx.noisy_rules and rule_keys <= ctx.noisy_rules:
        factors.append(Factor("noisy_rules", -15,
                              "Every alert comes from a rule that fires constantly across the network"))

    if not stages:
        factors.append(Factor("no_attack_stage", -20, "Only policy or informational alerts"))

    if ctx.feedback:
        marked = [ctx.feedback[k] for k in rule_keys if k in ctx.feedback]
        confirmed = [k for k in rule_keys if ctx.feedback.get(k, Counter())["tp"] > 0]
        if confirmed:
            factors.append(Factor("feedback", 10,
                                  "Rules confirmed as real attacks before: " + ", ".join(sorted(confirmed))))
        elif marked and len(marked) == len(rule_keys) and all(c["fp"] > c["tp"] for c in marked):
            factors.append(Factor("feedback", -20, "An analyst marked these rules as false positives before"))

    incident.factors = factors
    incident.score = max(0, min(100, sum(f.points for f in factors)))
    incident.priority = (
        "P1" if incident.score >= settings.p1
        else "P2" if incident.score >= settings.p2
        else "P3" if incident.score >= settings.p3
        else "P4"
    )


def title(incident: Incident, assets: AssetIndex) -> str:
    """A one-line summary such as "Reconnaissance → Credential access · 203.0.113.50 → web-01"."""
    stages = incident.stages
    if stages:
        names = [STAGE_NAMES[s] for s in stages]
        what = " → ".join(names if len(names) <= 3 else [names[0], "…", names[-1]])
    else:
        what = incident.groups[0].first.name
    actors = Counter()
    targets = Counter()
    for group in incident.groups:
        for e in group.entities:
            if e.kind == "user":
                actors[e.value] += group.count
            elif e.role == "src" and not assets.is_internal(e):
                actors[e.value] += group.count
            elif assets.is_internal(e):
                targets[e.value] += group.count
    actor = actors.most_common(1)[0][0] if actors else None
    target = targets.most_common(1)[0][0] if targets else None
    if len(actors) > 1 and actor:
        actor += f" +{len(actors) - 1}"
    who = " → ".join(x for x in (actor, target) if x)
    return f"{what} · {who}" if who else what
