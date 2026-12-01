"""Generic JSON lines in SentinelTriage's own format, so any tool can feed alerts in.

Required: ts, rule_id, name, category, severity. Optional: source, src_ip, dst_ip, dst_port,
host, user, count, compromise, id. Example:

{"ts": "2026-11-13T12:00:00Z", "source": "firewall", "rule_id": "FW-DENY-BURST",
 "name": "Many denied connections", "category": "recon", "severity": "low", "src_ip": "203.0.113.9"}
"""

from __future__ import annotations

from pathlib import Path

from ..models import Alert, Category
from ..taxonomy import parse_severity
from . import parse_ts, read_json_lines


def parse_record(record: dict, origin: str) -> Alert | None:
    try:
        port = record.get("dst_port")
        return Alert(
            id=str(record.get("id") or origin),
            ts=parse_ts(record["ts"]),
            source=str(record.get("source") or "generic"),
            rule_id=str(record["rule_id"]),
            name=str(record["name"]),
            category=Category(record["category"]),
            severity=parse_severity(record["severity"]),
            src_ip=record.get("src_ip"),
            dst_ip=record.get("dst_ip"),
            dst_port=int(port) if port not in (None, "") else None,
            host=(record.get("host") or "").lower() or None,
            user=(record.get("user") or "").lower() or None,
            count=max(1, int(record.get("count") or 1)),
            compromise=bool(record.get("compromise", False)),
            origin_ids=[str(record.get("id") or origin)],
            raw=record.get("raw") or {},
        )
    except (KeyError, ValueError, TypeError):
        return None


def load(path: Path) -> list[Alert]:
    alerts = []
    for number, record in read_json_lines(path):
        alert = parse_record(record, f"{path.name}:{number}")
        if alert:
            alerts.append(alert)
    return alerts
