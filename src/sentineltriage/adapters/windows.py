"""Windows Security event log, exported with scripts/export-windows-security.ps1.

Each line is one event: {"TimeCreated": ..., "EventID": 4625, "Computer": "WEB-01",
"EventData": {"TargetUserName": ..., "IpAddress": ..., ...}}.

Single Windows events are mostly not alerts (one failed logon is a typo), so this adapter runs a
few detection rules over the events and emits alerts only for patterns:

    4625 x N        WIN-BRUTE-FORCE          many failed logons from one IP / for one account
    4624 after it   WIN-LOGON-AFTER-BRUTE-FORCE   the brute force worked (compromise)
    4740            WIN-ACCOUNT-LOCKOUT      an account was locked
    4720            WIN-USER-CREATED         a new user account
    4728/4732/4756  WIN-PRIV-GROUP-ADD       someone was added to a privileged group
                    WIN-GROUP-ADD            ...or to another security group
    1102            WIN-AUDIT-LOG-CLEARED    the security log was cleared (compromise)
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

from ..config import Config
from ..models import Alert, Category, Severity
from . import parse_ts, read_json_lines

NETWORK_LOGON_TYPES = {"3", "8", "10"}  # network, network cleartext, remote desktop
_NO_IP = {"", "-", "::1", "127.0.0.1"}


def _user(value: str | None, config: Config) -> str | None:
    if not value:
        return None
    name = value.split("\\")[-1].split("@")[0].strip().lower()
    if not name or name in config.ignored_users or name.endswith("$"):  # "$": computer accounts
        return None
    return name


def _ip(value: str | None) -> str | None:
    if not value or value in _NO_IP:
        return None
    return value.removeprefix("::ffff:")


def _host(value: str | None) -> str | None:
    return value.split(".")[0].lower() if value else None


class _Detector:
    def __init__(self, config: Config, origin_prefix: str):
        self.config = config
        self.rules = config.windows
        self.prefix = origin_prefix
        self.window = timedelta(minutes=self.rules.brute_force_window_minutes)
        self.failures: dict[tuple, deque] = defaultdict(deque)  # key -> (ts, origin id)
        self.reported: dict[tuple, int] = defaultdict(int)  # failures already covered by an alert
        self.brute_forced: dict[tuple, datetime] = {}  # key -> time of the last brute-force alert
        self.alerts: list[Alert] = []

    def emit(self, ts, rule_id, name, category, severity, origins, **fields) -> None:
        self.alerts.append(Alert(
            id=f"{self.prefix}:{rule_id}:{len(self.alerts)}",
            ts=ts, source="windows", rule_id=rule_id, name=name, category=category, severity=severity,
            origin_ids=list(origins), **fields,
        ))

    def failed_logon(self, ts, origin, host, user, ip, data) -> None:
        # Count failures per source IP; logons without an IP (local, console) per account on the host.
        key = ("ip", ip) if ip else ("account", host, user)
        if not ip and not user:
            return
        window = self.failures[key]
        window.append((ts, origin))
        while window and ts - window[0][0] > self.window:
            window.popleft()
            self.reported[key] = max(0, self.reported[key] - 1)
        # One alert per `threshold` new failures inside the window, so a long attack keeps reporting.
        threshold = self.rules.brute_force_threshold
        if len(window) - self.reported[key] >= threshold:
            new = [o for _, o in window][self.reported[key]:]
            self.emit(
                ts, "WIN-BRUTE-FORCE", "Multiple failed logons (brute force)",
                Category.CREDENTIAL_ACCESS,
                Severity.HIGH if len(window) >= 3 * threshold else Severity.MEDIUM,
                new, src_ip=ip, host=host, user=None if ip else user,
                raw={"failures_in_window": len(window), "target_user": user, "logon_type": data.get("LogonType")},
            )
            self.reported[key] = len(window)
            self.brute_forced[key] = ts
            if user:
                self.brute_forced[("account", host, user)] = ts

    def successful_logon(self, ts, origin, host, user, ip, data) -> None:
        if str(data.get("LogonType")) not in NETWORK_LOGON_TYPES:
            return
        limit = timedelta(minutes=self.rules.success_after_failure_minutes)
        for key in ([("ip", ip)] if ip else []) + ([("account", host, user)] if user else []):
            last = self.brute_forced.get(key)
            if last and timedelta(0) <= ts - last <= limit:
                self.emit(
                    ts, "WIN-LOGON-AFTER-BRUTE-FORCE", "Successful logon right after a brute force",
                    Category.INITIAL_ACCESS, Severity.CRITICAL, [origin],
                    src_ip=ip, host=host, user=user, compromise=True,
                    raw={"logon_type": data.get("LogonType"), "minutes_after": round((ts - last).total_seconds() / 60)},
                )
                return

    def event(self, ts: datetime, origin: str, record: dict) -> None:
        event_id = int(record.get("EventID", 0))
        data = record.get("EventData") or {}
        host = _host(record.get("Computer"))
        actor = _user(data.get("SubjectUserName"), self.config)
        target = _user(data.get("TargetUserName"), self.config)
        ip = _ip(data.get("IpAddress"))

        if event_id == 4625:
            self.failed_logon(ts, origin, host, target, ip, data)
        elif event_id == 4624:
            self.successful_logon(ts, origin, host, target, ip, data)
        elif event_id == 4740:
            self.emit(ts, "WIN-ACCOUNT-LOCKOUT", "Account locked out", Category.CREDENTIAL_ACCESS,
                      Severity.MEDIUM, [origin], host=host, user=target)
        elif event_id == 4720:
            self.emit(ts, "WIN-USER-CREATED", "User account created", Category.PERSISTENCE,
                      Severity.MEDIUM, [origin], host=host, user=actor, raw={"new_account": data.get("TargetUserName")})
        elif event_id in (4728, 4732, 4756):
            group = data.get("TargetUserName") or ""
            member = data.get("MemberName") or data.get("MemberSid")
            privileged = group.lower() in {g.lower() for g in self.rules.privileged_groups}
            self.emit(
                ts,
                "WIN-PRIV-GROUP-ADD" if privileged else "WIN-GROUP-ADD",
                f"Member added to {'privileged ' if privileged else ''}group",
                Category.PRIVILEGE_ESCALATION if privileged else Category.PERSISTENCE,
                Severity.HIGH if privileged else Severity.LOW,
                [origin], host=host, user=actor, raw={"group": group, "member": member},
            )
        elif event_id == 1102:
            self.emit(ts, "WIN-AUDIT-LOG-CLEARED", "Security audit log cleared", Category.DEFENSE_EVASION,
                      Severity.HIGH, [origin], host=host, user=actor, compromise=True)


def load(path: Path, config: Config) -> list[Alert]:
    events = []
    for number, record in read_json_lines(path):
        try:
            events.append((parse_ts(record["TimeCreated"]), f"{path.name}:{number}", record))
        except (KeyError, ValueError, AttributeError):
            continue
    events.sort(key=lambda e: e[0])  # detection rules need time order
    detector = _Detector(config, path.name)
    for ts, origin, record in events:
        detector.event(ts, origin, record)
    return detector.alerts
