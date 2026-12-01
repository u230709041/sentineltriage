"""Evaluation: how well does the triage find known attacks, compared with a plain alert queue?

Input: the pipeline result and a ground-truth file that labels input records with a campaign id
(see simulate.py). For every campaign it answers:

    rank             where the analyst finds it in SentinelTriage's incident list
    severity_rank    where it would be if incidents were ordered by worst severity only
    queue_position   where its first alert is in a raw alert queue sorted by severity
                     (what an analyst without correlation works through)
    fragments        into how many incidents it was split (1 is ideal)
    coverage         share of its alerts inside its main incident
    purity           share of the main incident's alerts that really belong to it

and over all campaigns: recall@5 and @10 (share found in the top 5 / 10), mean reciprocal rank,
and how many incidents replace how many alerts.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .models import Alert, Incident
from .pipeline import Result


@dataclass
class CampaignResult:
    campaign: str
    description: str
    alerts: int
    rank: int | None
    severity_rank: int | None
    queue_position: int | None
    fragments: int
    coverage: float
    purity: float
    priority: str | None
    incident_title: str | None


@dataclass
class Evaluation:
    alerts_in: int
    alerts_after_suppression: int
    incidents: int
    reduction: float
    campaigns: list[CampaignResult] = field(default_factory=list)

    def recall_at(self, k: int, attr: str = "rank") -> float:
        if not self.campaigns:
            return 0.0
        return sum(1 for c in self.campaigns if (getattr(c, attr) or 10**9) <= k) / len(self.campaigns)

    def mrr(self, attr: str = "rank") -> float:
        if not self.campaigns:
            return 0.0
        return sum(1 / getattr(c, attr) for c in self.campaigns if getattr(c, attr)) / len(self.campaigns)

    def summary(self) -> dict:
        return {
            "alerts_in": self.alerts_in,
            "alerts_after_suppression": self.alerts_after_suppression,
            "incidents": self.incidents,
            "reduction": round(self.reduction, 4),
            "triage": {"recall@5": self.recall_at(5), "recall@10": self.recall_at(10), "mrr": round(self.mrr(), 3)},
            "severity_only": {
                "recall@5": self.recall_at(5, "severity_rank"),
                "recall@10": self.recall_at(10, "severity_rank"),
                "mrr": round(self.mrr("severity_rank"), 3),
            },
            "alert_queue": {
                "recall@5": self.recall_at(5, "queue_position"),
                "recall@10": self.recall_at(10, "queue_position"),
                "mrr": round(self.mrr("queue_position"), 3),
            },
        }

    def to_dict(self) -> dict:
        return {"summary": self.summary(), "campaigns": [asdict(c) for c in self.campaigns]}


def load_truth(path: str | Path) -> tuple[dict[str, str], dict[str, str]]:
    """Returns (origin id -> campaign, campaign -> description)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data.get("labels", {}), data.get("campaigns", {})


def label_of(alert: Alert, labels: dict[str, str]) -> str | None:
    """An alert belongs to the campaign most of its input records belong to."""
    votes = Counter(labels[o] for o in alert.origin_ids if o in labels)
    return votes.most_common(1)[0][0] if votes else None


def _severity_order(incidents: list[Incident]) -> list[Incident]:
    """The baseline: worst severity first, then most alerts. No correlation-based scoring."""
    return sorted(incidents, key=lambda i: (-i.max_severity, -i.alert_count, i.start))


def evaluate(
    result: Result, labels: dict[str, str], descriptions: dict[str, str], all_alerts: list[Alert]
) -> Evaluation:
    """`all_alerts` are the alerts before suppression (for the raw-queue baseline)."""
    severity_rank = {inc.id: n for n, inc in enumerate(_severity_order(result.incidents), start=1)}

    # Raw queue: one line per alert, worst severity first, oldest first within a severity.
    queue = sorted(all_alerts, key=lambda a: (-a.severity, a.ts, a.id))
    first_in_queue: dict[str, int] = {}
    for position, alert in enumerate(queue, start=1):
        label = label_of(alert, labels)
        if label and label not in first_in_queue:
            first_in_queue[label] = position

    per_incident: dict[int, Counter] = {}
    totals: Counter = Counter()
    for incident in result.incidents:
        counts = Counter()
        for alert in incident.alerts:
            label = label_of(alert, labels)
            counts[label] += alert.count
            if label:
                totals[label] += alert.count
        per_incident[incident.id] = counts

    by_campaign: dict[str, list[tuple[Incident, int]]] = defaultdict(list)
    for incident in result.incidents:
        for label, n in per_incident[incident.id].items():
            if label:
                by_campaign[label].append((incident, n))

    evaluation = Evaluation(
        alerts_in=result.alerts_in,
        alerts_after_suppression=result.alerts_kept,
        incidents=len(result.incidents),
        reduction=result.reduction,
    )
    for campaign in sorted(set(descriptions) | set(by_campaign)):
        found = by_campaign.get(campaign, [])
        if not found:
            evaluation.campaigns.append(CampaignResult(
                campaign, descriptions.get(campaign, ""), 0, None, None, first_in_queue.get(campaign), 0, 0.0, 0.0,
                None, None))
            continue
        main, n = max(found, key=lambda item: (item[1], -item[0].id))
        incident_total = sum(per_incident[main.id].values())
        evaluation.campaigns.append(CampaignResult(
            campaign=campaign,
            description=descriptions.get(campaign, ""),
            alerts=totals[campaign],
            rank=main.id,
            severity_rank=severity_rank[main.id],
            queue_position=first_in_queue.get(campaign),
            fragments=len(found),
            coverage=round(n / totals[campaign], 3),
            purity=round(n / incident_total, 3) if incident_total else 0.0,
            priority=main.priority,
            incident_title=main.title,
        ))
    return evaluation


def format_text(evaluation: Evaluation) -> str:
    s = evaluation.summary()
    lines = [
        f"Alerts in:               {s['alerts_in']}",
        f"After suppression:       {s['alerts_after_suppression']}",
        f"Incidents:               {s['incidents']}  (reduction {s['reduction']:.1%})",
        "",
        f"{'Campaign':<9}{'Rank':>6}{'Sev.only':>10}{'Queue':>8}{'Frag.':>7}{'Cover':>7}{'Purity':>8}  Priority",
    ]
    for c in evaluation.campaigns:
        def show(v):
            return "-" if v is None else str(v)
        lines.append(
            f"{c.campaign:<9}{show(c.rank):>6}{show(c.severity_rank):>10}{show(c.queue_position):>8}"
            f"{c.fragments:>7}{c.coverage:>7.0%}{c.purity:>8.0%}  {c.priority or '-'}"
        )
    lines += [
        "",
        f"{'':<16}{'recall@5':>10}{'recall@10':>11}{'MRR':>7}",
    ]
    for name, key in (("SentinelTriage", "triage"), ("Severity only", "severity_only"), ("Alert queue", "alert_queue")):
        m = s[key]
        lines.append(f"{name:<16}{m['recall@5']:>10.0%}{m['recall@10']:>11.0%}{m['mrr']:>7.2f}")
    return "\n".join(lines)
