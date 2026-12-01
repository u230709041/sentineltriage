"""SentinelAuth attack alerts: the JSON returned by GET /api/admin/alerts.

Save it with `triage fetch-sentinelauth` (or curl) and point an input of type "sentinelauth" at
the file. SentinelAuth already merges repeats into one alert with a `count`; that count is kept.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Alert
from ..taxonomy import SENTINELAUTH_KINDS, SENTINELAUTH_SKIPPED, parse_severity
from . import InputError, parse_ts

# For these kinds SentinelAuth's "target" is a username; for the others it is a tool or pattern name.
_USER_TARGET = {"distributed_attack", "brute_force"}


def parse_record(record: dict, origin: str, asset: str | None = None) -> Alert | None:
    kind = record.get("kind")
    if kind in SENTINELAUTH_SKIPPED or kind not in SENTINELAUTH_KINDS:
        return None
    category, name = SENTINELAUTH_KINDS[kind]
    try:
        ts = parse_ts(record.get("last_seen") or record["first_seen"])
        severity = parse_severity(record.get("severity", "medium"))
    except (KeyError, ValueError):
        return None
    target = record.get("target")
    details = record.get("details") if isinstance(record.get("details"), dict) else {}
    # Findings without a single source list a sample of the IPs involved.
    sample = details.get("sample_ips") if kind == "password_spraying" else (
        details.get("sample") if kind == "distributed_attack" else None)
    related = [ip for ip in (sample or []) if isinstance(ip, str)]
    return Alert(
        id=origin,
        ts=ts,
        source="sentinelauth",
        rule_id=kind,
        name=name,
        category=category,
        severity=severity,
        src_ip=record.get("source_ip"),
        host=asset,
        user=target.lower() if kind in _USER_TARGET and target else None,
        count=max(1, int(record.get("count") or 1)),
        related_ips=related,
        origin_ids=[origin],
        raw={"summary": record.get("summary"), "target": target, "details": details},
    )


def load(path: Path, asset: str | None = None) -> list[Alert]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError as exc:
        raise InputError(f"{path}: not valid JSON ({exc})") from exc
    records = data.get("alerts", []) if isinstance(data, dict) else data
    if not isinstance(records, list):
        raise InputError(f"{path}: expected a list of SentinelAuth alerts")
    alerts = []
    for record in records:
        if isinstance(record, dict):
            alert = parse_record(record, f"{path.name}:{record.get('id')}", asset)
            if alert:
                alerts.append(alert)
    return alerts
