from collections import Counter

import pytest

from sentineltriage import suppress
from sentineltriage.config import Correlation, Scoring, SuppressRule
from sentineltriage.correlate import correlate, find_hubs
from sentineltriage.dedup import deduplicate
from sentineltriage.entities import AssetIndex, entities_of, mark_compromise
from sentineltriage.models import Category, Incident, Severity
from sentineltriage.pipeline import process
from sentineltriage.scoring import Context, find_noisy_rules, score, title
from sentineltriage.taxonomy import suricata_category

from .conftest import make_alert

ATTACKER = "203.0.113.50"


# --- taxonomy --------------------------------------------------------------------

@pytest.mark.parametrize("signature, classtype, expected", [
    ("ET SCAN Potential SSH Scan", "Attempted Information Leak", Category.RECON),
    ("ET SCAN Potential SSH Brute Force", "Attempted Information Leak", Category.CREDENTIAL_ACCESS),
    ("ET WEB_SERVER SQL Injection Select Sleep Time Delay", "Web Application Attack", Category.INITIAL_ACCESS),
    ("ET MALWARE Generic CnC Beacon", "A Network Trojan was detected", Category.COMMAND_AND_CONTROL),
    ("ET POLICY curl User-Agent Outbound", "Attempted Information Leak", Category.POLICY),
    ("ET INFO Executable Download from dotted-quad Host", "Executable code was detected", Category.EXECUTION),
    ("ET INFO Large outbound transfer (possible exfiltration)", "Potentially Bad Traffic", Category.EXFILTRATION),
    ("SentinelAuth: login request flood", "attempted-user", Category.CREDENTIAL_ACCESS),
    ("Some vendor rule", "Detection of a Network Scan", Category.RECON),
    ("Some vendor rule", None, Category.INFO),
])
def test_suricata_categories(signature, classtype, expected):
    assert suricata_category(signature, classtype) == expected


# --- suppression ------------------------------------------------------------------

def test_suppression_matches_every_given_field():
    rules = [SuppressRule(name="scanner", src_ip="10.0.0.250/32"),
             SuppressRule(name="dropbox", source="suricata", signature="dropbox")]
    alerts = [
        make_alert(src_ip="10.0.0.250", count=3),
        make_alert(name="ET POLICY Dropbox.com Offsite File Backup in Use", src_ip="10.0.0.101"),
        make_alert(name="ET POLICY Dropbox.com Offsite File Backup in Use", source="other"),
        make_alert(src_ip="10.0.0.251"),
    ]
    kept, hidden = suppress.apply(alerts, rules)
    assert len(kept) == 2
    assert hidden == Counter({"scanner": 3, "dropbox": 1})


# --- helpers -----------------------------------------------------------------------

def build(alerts, config):
    assets = AssetIndex(config)
    for a in alerts:
        mark_compromise(a, assets)
    ents = {a.id: entities_of(a, assets) for a in alerts}
    groups = deduplicate(sorted(alerts, key=lambda a: a.ts), ents, config.correlation.dedup_window_minutes)
    clusters, hubs = correlate(groups, config.correlation, assets)
    return assets, groups, clusters, hubs


def cluster_of(clusters, alert):
    return next(c for c in clusters if any(alert in g.alerts for g in c))


# --- deduplication ----------------------------------------------------------------------

def test_repeats_close_together_merge(config):
    alerts = [make_alert(m, src_ip=ATTACKER, dst_ip="10.0.0.10") for m in (0, 5, 14, 40)]
    _, groups, _, _ = build(alerts, config)
    assert [len(g.alerts) for g in groups] == [3, 1]  # 26-minute pause > 15-minute window


def test_different_entities_do_not_merge(config):
    alerts = [make_alert(0, src_ip=ATTACKER, dst_ip="10.0.0.10"),
              make_alert(1, src_ip="203.0.113.51", dst_ip="10.0.0.10")]
    _, groups, _, _ = build(alerts, config)
    assert len(groups) == 2


# --- correlation -------------------------------------------------------------------------

def test_shared_attacker_links_different_sources(config):
    scan = make_alert(0, src_ip=ATTACKER, dst_ip="10.0.0.10")
    stuffing = make_alert(20, source="sentinelauth", rule_id="credential_stuffing", src_ip=ATTACKER, host="web-01",
                          category=Category.CREDENTIAL_ACCESS)
    unrelated = make_alert(10, src_ip="198.51.100.9", dst_ip="10.0.0.20")
    _, _, clusters, _ = build([scan, stuffing, unrelated], config)
    assert len(clusters) == 2
    assert stuffing in [a for g in cluster_of(clusters, scan) for a in g.alerts]


def test_link_window_limits_how_far_apart(config):
    early, late = make_alert(0, src_ip=ATTACKER, dst_ip="10.0.0.10"), make_alert(200, rule_id="2", src_ip=ATTACKER)
    _, _, clusters, _ = build([early, late], config)
    assert len(clusters) == 2


def test_assets_link_suricata_ip_and_windows_hostname(config):
    net = make_alert(0, src_ip="10.0.0.101", dst_ip="198.51.100.200")
    win = make_alert(5, source="windows", rule_id="WIN-USER-CREATED", host="WS-01.corp.example",
                     category=Category.PERSISTENCE)
    _, _, clusters, _ = build([net, win], config)
    assert len(clusters) == 1


def test_hub_entities_do_not_link(config):
    """30 unrelated scanners hitting the web server must stay 30 small incidents."""
    alerts = [make_alert(i, src_ip=f"198.18.0.{i}", dst_ip="10.0.0.10") for i in range(30)]
    _, groups, clusters, hubs = build(alerts, config)
    assert "asset:web-01" in hubs
    assert len(clusters) == 30


def test_find_hubs_counts_distinct_partners(config):
    alerts = [make_alert(i, src_ip=f"198.18.0.{i % 3}", dst_ip="10.0.0.10") for i in range(30)]
    _, groups, _, _ = build(alerts, config)
    assert find_hubs(groups, hub_degree=2) == {"asset:web-01"}


def busy_web_server(config):
    """Background: 30 scanners make web-01 a hub."""
    return [make_alert(i, src_ip=f"198.18.0.{i}", dst_ip="10.0.0.10", rule_id="scan") for i in range(30)]


def test_pivot_attaches_activity_from_a_compromised_host(config):
    background = busy_web_server(config)
    login = make_alert(60, source="windows", rule_id="WIN-LOGON-AFTER-BRUTE-FORCE", src_ip=ATTACKER, host="WEB-01",
                       user="backup", category=Category.INITIAL_ACCESS, severity=Severity.CRITICAL, compromise=True)
    exfil = make_alert(150, rule_id="exfil", src_ip="10.0.0.10", dst_ip="198.51.100.77",
                       category=Category.EXFILTRATION)
    bot_after = make_alert(90, rule_id="scan", src_ip="198.18.1.1", dst_ip="10.0.0.10")  # targets web-01: not attached
    policy_after = make_alert(95, rule_id="curl", src_ip="10.0.0.10", dst_ip="198.51.100.80", category=Category.POLICY)
    _, _, clusters, hubs = build(background + [login, exfil, bot_after, policy_after], config)
    assert "asset:web-01" in hubs
    incident = [a for g in cluster_of(clusters, login) for a in g.alerts]
    assert exfil in incident
    assert bot_after not in incident and policy_after not in incident


def test_pivot_window(config):
    background = busy_web_server(config)
    login = make_alert(60, source="windows", rule_id="L", src_ip=ATTACKER, host="WEB-01", compromise=True,
                       category=Category.INITIAL_ACCESS)
    too_late = make_alert(60 + 3 * 60, rule_id="exfil", src_ip="10.0.0.10", dst_ip="198.51.100.77",
                          category=Category.EXFILTRATION)
    _, _, clusters, _ = build(background + [login, too_late], config)
    assert too_late not in [a for g in cluster_of(clusters, login) for a in g.alerts]


def test_command_and_control_from_inside_is_a_compromise(config):
    beacon = make_alert(0, src_ip="10.0.0.101", dst_ip="198.51.100.99", category=Category.COMMAND_AND_CONTROL)
    inbound = make_alert(0, src_ip="198.51.100.99", dst_ip="10.0.0.101", category=Category.COMMAND_AND_CONTROL)
    assets = AssetIndex(config)
    mark_compromise(beacon, assets)
    mark_compromise(inbound, assets)
    assert beacon.compromise and not inbound.compromise


def test_lateral_movement_target_is_followed(config):
    """ws-01 moves to file-01 (a hub); what file-01 does next belongs to the same attack."""
    background = [make_alert(i, src_ip=f"198.18.0.{i}", dst_ip="10.0.0.20", rule_id="scan") for i in range(30)]
    lateral = make_alert(60, rule_id="psexec", src_ip="10.0.0.101", dst_ip="10.0.0.20",
                         category=Category.LATERAL_MOVEMENT)
    recon = make_alert(70, rule_id="ldap", src_ip="10.0.0.20", dst_ip="10.0.0.5", category=Category.RECON)
    _, _, clusters, _ = build(background + [lateral, recon], config)
    assert recon in [a for g in cluster_of(clusters, lateral) for a in g.alerts]


# --- scoring --------------------------------------------------------------------------------

def scored(alerts, config, ctx=None):
    assets, groups, clusters, _ = build(alerts, config)
    cluster = max(clusters, key=len)
    incident = Incident(id=1, groups=cluster)
    score(incident, ctx or Context(), assets, config.scoring)
    incident.title = title(incident, assets)
    return incident, {f.code: f.points for f in incident.factors}


def full_attack():
    return [
        make_alert(0, src_ip=ATTACKER, dst_ip="10.0.0.10", rule_id="scan", category=Category.RECON),
        make_alert(10, source="sentinelauth", rule_id="stuffing", src_ip=ATTACKER, host="web-01",
                   category=Category.CREDENTIAL_ACCESS, severity=Severity.HIGH),
        make_alert(20, source="windows", rule_id="login", src_ip=ATTACKER, host="WEB-01", user="backup",
                   category=Category.INITIAL_ACCESS, severity=Severity.CRITICAL, compromise=True),
        make_alert(40, rule_id="exfil", src_ip="10.0.0.10", dst_ip="198.51.100.77", category=Category.EXFILTRATION),
    ]


def test_full_attack_scores_p1_with_every_reason(config):
    incident, factors = scored(full_attack(), config)
    assert factors["severity"] == 35
    assert factors["kill_chain"] == 30  # 4 stages
    assert factors["progression"] == 10
    assert factors["compromise"] == 25
    assert factors["multi_source"] == 15  # three sources
    assert factors["asset"] == 15  # web-01 is high criticality
    assert incident.score == 100 and incident.priority == "P1"
    assert incident.title.startswith("Reconnaissance → … → Exfiltration")
    assert ATTACKER in incident.title and "web-01" in incident.title


def test_stages_out_of_order_get_no_progression_bonus(config):
    alerts = [make_alert(0, src_ip=ATTACKER, rule_id="exfil", category=Category.EXFILTRATION),
              make_alert(10, src_ip=ATTACKER, rule_id="scan", category=Category.RECON)]
    _, factors = scored(alerts, config)
    assert "kill_chain" in factors and "progression" not in factors


def test_policy_only_incident_is_pushed_down(config):
    incident, factors = scored([make_alert(0, src_ip="10.0.0.101", category=Category.POLICY, severity=Severity.HIGH)],
                               config)
    assert factors["no_attack_stage"] == -20
    assert incident.priority == "P4"


def test_threat_intel_and_noisy_rules(config, tmp_path):
    import ipaddress

    alerts = [make_alert(0, src_ip="198.51.100.99", dst_ip="10.0.0.101", rule_id="noisy")]
    ctx = Context(noisy_rules={"suricata:noisy"}, intel=[ipaddress.ip_network("198.51.100.0/24")])
    _, factors = scored(alerts, config, ctx)
    assert factors["threat_intel"] == 20
    assert factors["noisy_rules"] == -15


def test_find_noisy_rules_needs_share_and_many_sources(config):
    loud = [make_alert(i, src_ip=f"198.18.0.{i}", dst_ip="10.0.0.20", rule_id="loud") for i in range(20)]
    one_attacker = [make_alert(i * 20, src_ip=ATTACKER, dst_ip="10.0.0.20", rule_id="focused") for i in range(20)]
    _, groups, _, _ = build(loud + one_attacker, config)
    assert find_noisy_rules(groups, Scoring()) == {"suricata:loud"}


def test_feedback_changes_the_score(config):
    alerts = [make_alert(0, src_ip="198.51.100.5", dst_ip="10.0.0.101", rule_id="r1")]
    _, base = scored(alerts, config)
    _, fp = scored(alerts, config, Context(feedback={"suricata:r1": Counter(fp=2)}))
    _, tp = scored(alerts, config, Context(feedback={"suricata:r1": Counter(fp=2, tp=1)}))
    assert "feedback" not in base
    assert fp["feedback"] == -20
    assert tp["feedback"] == 10


# --- the whole chain ------------------------------------------------------------------------

def test_process_ranks_the_attack_first(config):
    config.suppress = [SuppressRule(name="internal scanner", src_ip="10.0.0.250")]
    noise = [make_alert(i, src_ip=f"198.18.0.{i}", dst_ip="10.0.0.10", rule_id="scan") for i in range(40)]
    scanner = [make_alert(i, src_ip="10.0.0.250", dst_ip="10.0.0.10", count=5) for i in range(10)]
    result = process(noise + scanner + full_attack(), config)
    assert result.alerts_in == 40 + 50 + 4
    assert result.suppressed == Counter({"internal scanner": 50})
    assert result.incidents[0].priority == "P1"
    assert ATTACKER in result.incidents[0].title
    assert [i.id for i in result.incidents] == list(range(1, len(result.incidents) + 1))


def test_empty_input(config):
    result = process([], config)
    assert result.incidents == [] and result.reduction == 0.0


def test_correlation_settings_are_respected(config):
    config.correlation = Correlation(link_window_minutes=5)
    alerts = [make_alert(0, src_ip=ATTACKER, rule_id="a"), make_alert(20, src_ip=ATTACKER, rule_id="b")]
    assert len(process(alerts, config).incidents) == 2
