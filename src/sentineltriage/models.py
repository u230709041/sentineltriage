"""The data every part of the pipeline works on.

Every input (Suricata, Windows, SentinelAuth, ...) is turned into the same `Alert` shape first,
so the rest of the pipeline never needs to know where an alert came from.

    Alert      one alert from one sensor
    Group      repeats of the same alert from the same place, merged (deduplication)
    Incident   groups that belong together (correlation), with a score and a priority
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime


class Severity(enum.IntEnum):
    """Normalised severity. Every adapter maps its own scale onto this one."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Category(str, enum.Enum):
    """What kind of activity an alert describes. Loosely follows MITRE ATT&CK tactics."""

    RECON = "recon"
    CREDENTIAL_ACCESS = "credential_access"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DEFENSE_EVASION = "defense_evasion"
    LATERAL_MOVEMENT = "lateral_movement"
    COMMAND_AND_CONTROL = "command_and_control"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"
    POLICY = "policy"  # allowed but noteworthy (a policy rule matched)
    INFO = "info"  # informational only


# Order of the attack stages ("kill chain"). An incident that moves forward through several
# stages is much more likely to be a real attack than one that stays in a single stage.
# 0 means "not an attack stage" (policy and informational alerts).
STAGE = {
    Category.RECON: 1,
    Category.CREDENTIAL_ACCESS: 2,
    Category.INITIAL_ACCESS: 3,
    Category.EXECUTION: 4,
    Category.PERSISTENCE: 4,
    Category.PRIVILEGE_ESCALATION: 4,
    Category.DEFENSE_EVASION: 4,
    Category.LATERAL_MOVEMENT: 5,
    Category.COMMAND_AND_CONTROL: 6,
    Category.EXFILTRATION: 7,
    Category.IMPACT: 7,
    Category.POLICY: 0,
    Category.INFO: 0,
}

STAGE_NAMES = {
    1: "Reconnaissance",
    2: "Credential access",
    3: "Initial access",
    4: "Foothold",
    5: "Lateral movement",
    6: "Command and control",
    7: "Exfiltration / impact",
}


@dataclass
class Alert:
    """One normalised alert.

    `count` is above 1 when the source already merged repeats itself (SentinelAuth does).
    `origin_ids` points back to the input records the alert was built from; the evaluation
    uses it to look up ground-truth labels.
    `compromise` marks alerts that indicate an attack *succeeded* (a login after brute force,
    a cleared audit log...). Activity coming from that host afterwards is linked to the incident.
    """

    id: str
    ts: datetime
    source: str
    rule_id: str
    name: str
    category: Category
    severity: Severity
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    host: str | None = None
    user: str | None = None
    count: int = 1
    compromise: bool = False
    # Extra source IPs when one alert covers several attackers (SentinelAuth's password spraying).
    related_ips: list[str] = field(default_factory=list)
    origin_ids: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @property
    def rule_key(self) -> str:
        return f"{self.source}:{self.rule_id}"


@dataclass(frozen=True)
class Entity:
    """Something an alert is about: an IP, an asset, a user or a host name.

    `role` says how the alert relates to it: "src" (it acted), "dst" (it was targeted),
    "host" (the event happened on it) or "user".
    """

    kind: str  # "ip", "asset", "host" or "user"
    value: str
    role: str

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.value}"


@dataclass
class Group:
    """Repeats of one rule between the same entities, close together in time."""

    id: int
    alerts: list[Alert]
    entities: frozenset[Entity] = frozenset()

    @property
    def first(self) -> Alert:
        return self.alerts[0]

    @property
    def start(self) -> datetime:
        return self.alerts[0].ts

    @property
    def end(self) -> datetime:
        return self.alerts[-1].ts

    @property
    def count(self) -> int:
        return sum(a.count for a in self.alerts)

    @property
    def severity(self) -> Severity:
        return max(a.severity for a in self.alerts)

    @property
    def category(self) -> Category:
        return self.first.category

    @property
    def compromise(self) -> bool:
        return any(a.compromise for a in self.alerts)

    @property
    def rule_key(self) -> str:
        return self.first.rule_key


@dataclass
class Factor:
    """One reason an incident got points (or lost them). Shown to the analyst as-is."""

    code: str
    points: int
    detail: str


@dataclass
class Incident:
    id: int
    groups: list[Group]
    score: int = 0
    priority: str = "P4"
    factors: list[Factor] = field(default_factory=list)
    title: str = ""

    @property
    def start(self) -> datetime:
        return min(g.start for g in self.groups)

    @property
    def end(self) -> datetime:
        return max(g.end for g in self.groups)

    @property
    def alert_count(self) -> int:
        return sum(g.count for g in self.groups)

    @property
    def alerts(self) -> list[Alert]:
        return [a for g in self.groups for a in g.alerts]

    @property
    def sources(self) -> list[str]:
        return sorted({g.first.source for g in self.groups})

    @property
    def stages(self) -> list[int]:
        return sorted({STAGE[g.category] for g in self.groups if STAGE[g.category] > 0})

    @property
    def max_severity(self) -> Severity:
        return max(g.severity for g in self.groups)

    @property
    def entities(self) -> set[Entity]:
        return {e for g in self.groups for e in g.entities}

    @property
    def rule_keys(self) -> list[str]:
        return sorted({g.rule_key for g in self.groups})
