"""The whole processing chain, from raw alerts to ranked incidents.

    load → suppress → entities → deduplicate → correlate → score → rank

Every step is a plain function over plain data (no database, no web), so each can be tested
on its own and the whole chain runs the same in the CLI, the web app and the tests.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from . import suppress
from .adapters import load_all
from .config import Config
from .correlate import correlate
from .dedup import deduplicate
from .entities import AssetIndex, entities_of, mark_compromise
from .models import Alert, Group, Incident
from .scoring import Context, find_noisy_rules, load_intel, score, title


@dataclass
class Result:
    alerts_in: int  # alerts read (counting merged repeats)
    suppressed: Counter  # suppression rule name -> alerts hidden
    groups: list[Group]
    incidents: list[Incident]  # highest score first
    hubs: set[str] = field(default_factory=set)
    noisy_rules: set[str] = field(default_factory=set)

    @property
    def alerts_kept(self) -> int:
        return sum(g.count for g in self.groups)

    @property
    def reduction(self) -> float:
        """Share of the alert volume the analyst no longer has to open one by one."""
        return 1 - len(self.incidents) / self.alerts_in if self.alerts_in else 0.0

    def by_priority(self) -> Counter:
        return Counter(i.priority for i in self.incidents)


def process(alerts: list[Alert], config: Config, feedback: dict[str, Counter] | None = None) -> Result:
    alerts = sorted(alerts, key=lambda a: (a.ts, a.id))
    alerts_in = sum(a.count for a in alerts)

    kept, hidden = suppress.apply(alerts, config.suppress)

    assets = AssetIndex(config)
    for alert in kept:
        mark_compromise(alert, assets)
    entities = {a.id: entities_of(a, assets) for a in kept}

    groups = deduplicate(kept, entities, config.correlation.dedup_window_minutes)
    clusters, hubs = correlate(groups, config.correlation, assets)

    ctx = Context(
        noisy_rules=find_noisy_rules(groups, config.scoring),
        intel=load_intel(config.threat_intel),
        feedback=feedback or {},
    )
    incidents = []
    for cluster in clusters:
        incident = Incident(id=0, groups=cluster)
        score(incident, ctx, assets, config.scoring)
        incident.title = title(incident, assets)
        incidents.append(incident)

    incidents.sort(key=lambda i: (-i.score, -i.max_severity, -i.alert_count, i.start))
    for rank, incident in enumerate(incidents, start=1):
        incident.id = rank
    return Result(alerts_in, hidden, groups, incidents, hubs, ctx.noisy_rules)


def run(config: Config, feedback: dict[str, Counter] | None = None) -> Result:
    return process(load_all(config), config, feedback)
