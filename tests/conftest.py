from datetime import datetime, timedelta, timezone
from itertools import count

import pytest

from sentineltriage.config import Asset, Config
from sentineltriage.models import Alert, Category, Severity

T0 = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
_ids = count(1)


def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def make_alert(minutes: float = 0, *, source="suricata", rule_id="1", name="Test rule",
               category=Category.RECON, severity=Severity.MEDIUM, **fields) -> Alert:
    n = next(_ids)
    return Alert(id=f"a{n}", ts=at(minutes), source=source, rule_id=rule_id, name=name, category=category,
                 severity=severity, origin_ids=[f"o{n}"], **fields)


@pytest.fixture
def config() -> Config:
    return Config(assets=[
        Asset(name="web-01", ips=["10.0.0.10"], hostnames=["WEB-01"], criticality="high"),
        Asset(name="ws-01", ips=["10.0.0.101"], hostnames=["WS-01"], criticality="low"),
        Asset(name="file-01", ips=["10.0.0.20"], hostnames=["FILE-01"], criticality="medium"),
    ])
