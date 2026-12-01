"""Suricata eve.json: one JSON object per line; only event_type "alert" is used."""

from __future__ import annotations

from pathlib import Path

from ..models import Alert
from ..taxonomy import SURICATA_SUCCESS_CLASSTYPES, suricata_category, suricata_severity
from . import parse_ts, read_json_lines

HTTP_FIELDS = ("hostname", "url", "http_user_agent", "http_method", "status")


def parse_record(record: dict, origin: str) -> Alert | None:
    if record.get("event_type") != "alert" or not isinstance(record.get("alert"), dict):
        return None
    alert = record["alert"]
    signature = str(alert.get("signature") or f"Suricata rule {alert.get('signature_id')}")
    classtype = alert.get("category")
    try:
        ts = parse_ts(record["timestamp"])
    except (KeyError, ValueError):
        return None
    port = record.get("dest_port")
    http = record.get("http") if isinstance(record.get("http"), dict) else {}
    return Alert(
        id=origin,
        ts=ts,
        source="suricata",
        rule_id=str(alert.get("signature_id", signature)),
        name=signature,
        category=suricata_category(signature, classtype),
        severity=suricata_severity(alert.get("severity")),
        src_ip=record.get("src_ip"),
        dst_ip=record.get("dest_ip"),
        dst_port=port if isinstance(port, int) else None,
        compromise=(classtype or "").lower() in SURICATA_SUCCESS_CLASSTYPES,
        origin_ids=[origin],
        raw={
            "classtype": classtype,
            "proto": record.get("proto"),
            "src_port": record.get("src_port"),
            "http": {k: http[k] for k in HTTP_FIELDS if http.get(k)},
        },
    )


def load(path: Path) -> list[Alert]:
    alerts = []
    for number, record in read_json_lines(path):
        alert = parse_record(record, f"{path.name}:{number}")
        if alert:
            alerts.append(alert)
    return alerts
