import json
from datetime import datetime, timezone

import pytest

from sentineltriage.adapters import generic, parse_ts, sentinelauth, suricata, windows
from sentineltriage.models import Category, Severity


@pytest.mark.parametrize("text", [
    "2026-11-20T12:00:00.123456+0000",   # Suricata
    "2026-11-20T12:00:00.1234560Z",      # PowerShell 'o' format, 7 digits
    "2026-11-20T15:00:00.123456+03:00",  # Python isoformat, Istanbul time
    "2026-11-20T12:00:00.123456",        # no zone: taken as UTC
])
def test_timestamps_in_every_format_become_utc(text):
    ts = parse_ts(text)
    assert ts.tzinfo == timezone.utc
    assert ts.replace(microsecond=0) == datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)


# --- Suricata ------------------------------------------------------------------

EVE_ALERT = {
    "timestamp": "2026-11-20T12:00:00.000000+0000", "event_type": "alert",
    "src_ip": "203.0.113.5", "src_port": 51515, "dest_ip": "10.0.0.10", "dest_port": 443, "proto": "TCP",
    "alert": {"signature_id": 2006446, "signature": "ET WEB_SERVER Possible SQL Injection Attempt UNION SELECT",
              "category": "Web Application Attack", "severity": 1},
    "http": {"url": "/?id=1+UNION+SELECT", "http_user_agent": "sqlmap"},
}


def write_lines(path, records):
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def test_suricata_alert_is_normalised(tmp_path):
    eve = tmp_path / "eve.json"
    write_lines(eve, [EVE_ALERT, {"event_type": "flow", "src_ip": "1.1.1.1"}, {"event_type": "dns"}])
    eve.write_text(eve.read_text() + "not json\n\n")
    alerts = suricata.load(eve)
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.source, a.rule_id, a.src_ip, a.dst_ip, a.dst_port) == (
        "suricata", "2006446", "203.0.113.5", "10.0.0.10", 443)
    assert a.severity == Severity.HIGH and a.category == Category.INITIAL_ACCESS
    assert a.raw["http"]["http_user_agent"] == "sqlmap"
    assert a.origin_ids == ["eve.json:1"]


def test_suricata_success_classtype_marks_compromise(tmp_path):
    record = json.loads(json.dumps(EVE_ALERT))
    record["alert"].update(signature="GPL ATTACK_RESPONSE id check returned root",
                           category="Successful Administrator Privilege Gain")
    write_lines(tmp_path / "eve.json", [record])
    (alert,) = suricata.load(tmp_path / "eve.json")
    assert alert.compromise and alert.category == Category.PRIVILEGE_ESCALATION


# --- Windows -------------------------------------------------------------------

def win_event(minute, event_id, computer="WEB-01.corp.example", **data):
    return {"TimeCreated": f"2026-11-20T12:{minute:02d}:00.0000000Z", "EventID": event_id,
            "Computer": computer, "EventData": data}


def failures(n, ip="203.0.113.50", start=0, user="admin"):
    return [win_event(start + k, 4625, TargetUserName=user, IpAddress=ip, LogonType="10") for k in range(n)]


def test_brute_force_needs_the_threshold(tmp_path, config):
    write_lines(tmp_path / "w.jsonl", failures(4))
    assert windows.load(tmp_path / "w.jsonl", config) == []

    write_lines(tmp_path / "w.jsonl", failures(5))
    (alert,) = windows.load(tmp_path / "w.jsonl", config)
    assert alert.rule_id == "WIN-BRUTE-FORCE" and alert.src_ip == "203.0.113.50"
    assert alert.category == Category.CREDENTIAL_ACCESS
    assert len(alert.origin_ids) == 5  # the five failed logons it was built from


def test_failures_spread_out_in_time_are_not_a_brute_force(tmp_path, config):
    spread = failures(10)
    for k, event in enumerate(spread):  # one failure every 3 minutes: never 5 inside 10 minutes
        event["TimeCreated"] = f"2026-11-20T{12 + (3 * k) // 60:02d}:{(3 * k) % 60:02d}:00Z"
    write_lines(tmp_path / "w.jsonl", spread)
    assert windows.load(tmp_path / "w.jsonl", config) == []


def test_long_attack_keeps_reporting_and_escalates(tmp_path, config):
    write_lines(tmp_path / "w.jsonl", failures(10, start=0) + [
        win_event(10 + k // 10, 4625, TargetUserName="admin", IpAddress="203.0.113.50", LogonType="10")
        for k in range(6)])
    alerts = windows.load(tmp_path / "w.jsonl", config)
    assert len(alerts) == 3
    assert alerts[-1].severity == Severity.HIGH  # 15 or more failures inside the window


def test_successful_logon_after_brute_force_is_a_compromise(tmp_path, config):
    write_lines(tmp_path / "w.jsonl", failures(5) + [
        win_event(8, 4624, TargetUserName="CORP\\Admin", IpAddress="203.0.113.50", LogonType="10"),
        win_event(9, 4624, TargetUserName="other", IpAddress="198.51.100.1", LogonType="10"),  # unrelated
    ])
    alerts = windows.load(tmp_path / "w.jsonl", config)
    success = [a for a in alerts if a.rule_id == "WIN-LOGON-AFTER-BRUTE-FORCE"]
    assert len(success) == 1
    assert success[0].compromise and success[0].severity == Severity.CRITICAL
    assert success[0].user == "admin" and success[0].host == "web-01"


def test_interactive_logon_after_failures_is_not_flagged(tmp_path, config):
    write_lines(tmp_path / "w.jsonl", failures(5) + [
        win_event(8, 4624, TargetUserName="admin", IpAddress="203.0.113.50", LogonType="2")])
    assert [a.rule_id for a in windows.load(tmp_path / "w.jsonl", config)] == ["WIN-BRUTE-FORCE"]


def test_group_changes_and_log_clearing(tmp_path, config):
    write_lines(tmp_path / "w.jsonl", [
        win_event(0, 4720, "DC-01", SubjectUserName="CORP\\it-temp", TargetUserName="helpdesk2"),
        win_event(1, 4732, "DC-01", SubjectUserName="it-temp", TargetUserName="Administrators", MemberName="CN=x"),
        win_event(2, 4732, "DC-01", SubjectUserName="it-temp", TargetUserName="VPN Users", MemberName="CN=y"),
        win_event(3, 1102, "DC-01", SubjectUserName="it-temp"),
        win_event(4, 4740, "DC-01", TargetUserName="b.kaya"),
    ])
    alerts = {a.rule_id: a for a in windows.load(tmp_path / "w.jsonl", config)}
    assert alerts["WIN-USER-CREATED"].user == "it-temp"
    assert alerts["WIN-PRIV-GROUP-ADD"].severity == Severity.HIGH
    assert alerts["WIN-GROUP-ADD"].severity == Severity.LOW
    assert alerts["WIN-AUDIT-LOG-CLEARED"].compromise
    assert alerts["WIN-ACCOUNT-LOCKOUT"].user == "b.kaya"


def test_windows_file_with_byte_order_mark(tmp_path, config):
    """Windows PowerShell 5.1 writes UTF-8 with a BOM."""
    path = tmp_path / "w.jsonl"
    path.write_bytes(b"\xef\xbb\xbf" + "".join(json.dumps(e) + "\n" for e in failures(5)).encode())
    assert len(windows.load(path, config)) == 1


def test_machine_and_system_accounts_are_ignored(tmp_path, config):
    write_lines(tmp_path / "w.jsonl", [win_event(0, 4720, SubjectUserName="WEB-01$", TargetUserName="x"),
                                       win_event(1, 4720, SubjectUserName="SYSTEM", TargetUserName="y")])
    assert all(a.user is None for a in windows.load(tmp_path / "w.jsonl", config))


# --- SentinelAuth --------------------------------------------------------------------

def auth_alert(**fields):
    base = {"id": 1, "kind": "credential_stuffing", "severity": "high", "source": "app",
            "source_ip": "203.0.113.50", "target": None, "summary": "", "details": {}, "count": 12,
            "first_seen": "2026-11-20T12:00:00+00:00", "last_seen": "2026-11-20T12:05:00+00:00"}
    return {**base, **fields}


def test_sentinelauth_alerts(tmp_path):
    path = tmp_path / "a.json"
    path.write_text(json.dumps([
        auth_alert(),
        auth_alert(id=2, kind="correlated_activity"),  # SentinelTriage correlates itself
        auth_alert(id=3, kind="ids_alert"),  # read from Suricata directly instead
        auth_alert(id=4, kind="distributed_attack", source_ip=None, target="Admin",
                   details={"sample": ["203.0.113.61", "203.0.113.62"]}),
        auth_alert(id=5, kind="password_spraying", source_ip=None, details={"sample_ips": ["203.0.113.63"]}),
        auth_alert(id=6, kind="something_new"),
    ]))
    alerts = {a.rule_id: a for a in sentinelauth.load(path, asset="web-01")}
    assert set(alerts) == {"credential_stuffing", "distributed_attack", "password_spraying"}
    stuffing = alerts["credential_stuffing"]
    assert stuffing.count == 12 and stuffing.host == "web-01" and stuffing.severity == Severity.HIGH
    assert stuffing.ts.minute == 5  # last_seen
    assert alerts["distributed_attack"].user == "admin"
    assert alerts["distributed_attack"].related_ips == ["203.0.113.61", "203.0.113.62"]
    assert alerts["password_spraying"].related_ips == ["203.0.113.63"]


def test_generic_alerts(tmp_path):
    write_lines(tmp_path / "g.jsonl", [
        {"ts": "2026-11-20T12:00:00Z", "source": "firewall", "rule_id": "FW-1", "name": "Denied burst",
         "category": "recon", "severity": "low", "src_ip": "203.0.113.9", "count": 40},
        {"ts": "2026-11-20T12:00:00Z", "rule_id": "X", "name": "bad category", "category": "nope", "severity": 2},
    ])
    (alert,) = generic.load(tmp_path / "g.jsonl")
    assert alert.source == "firewall" and alert.count == 40 and alert.severity == Severity.LOW
