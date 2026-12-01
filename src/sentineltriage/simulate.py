"""A synthetic but realistic day of alerts, with known attacks hidden inside.

To measure a triage method you need data where you *know* which alerts belong to real attacks.
This module writes one day of input files in the exact formats the adapters read:

    suricata/eve.json            network IDS alerts
    windows-security.jsonl       Windows Security events (as exported by the PowerShell script)
    sentinelauth-alerts.json     SentinelAuth attack alerts
    ground-truth.json            which input records belong to which attack campaign
    config.yaml, threat-intel.txt

Background noise (unlabelled): internet-wide scanners, ping sweeps, workstations triggering
policy rules (curl, Dropbox, DNS), the company's own vulnerability scanner at night, bots
brute-forcing RDP and probing the web app, a few legitimate admin actions.

Five labelled campaigns:

    C1  scan → credential stuffing → RDP brute force → successful logon → new account → data out
    C2  web app scan → SQL injection → code execution → malware download → command-and-control
    C3  insider on the domain controller: new account → added to Administrators → log cleared
    C4  slow password spraying from three IPs (stays under per-IP and per-account limits)
    C5  a workstation beacons out, moves to the file server, maps the domain, sends data out;
        every alert only medium or low severity

All IPs are from reserved ranges (RFC 5737 documentation, RFC 2544 benchmarking, RFC 1918 private).
The same seed always produces the same files.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

START = datetime(2026, 11, 20, tzinfo=timezone.utc)

ASSETS = {
    "web-01": ("10.0.0.10", "WEB-01", "high"),
    "dc-01": ("10.0.0.5", "DC-01", "high"),
    "file-01": ("10.0.0.20", "FILE-01", "medium"),
    "vuln-scanner": ("10.0.0.250", "VULN-SCANNER", "low"),
}
WORKSTATIONS = {f"ws-{n:02d}": (f"10.0.0.{100 + n}", f"WS-{n:02d}") for n in range(1, 21)}
USERS = ["a.yilmaz", "b.kaya", "c.demir", "d.sahin", "e.celik", "f.yildiz", "g.aydin", "h.ozturk",
         "i.arslan", "j.dogan", "backup", "it-admin", "it-temp", "svc-web", "admin"]

# (sid, signature, classtype, priority)
SCAN_SIGS = [
    (2010935, "ET SCAN Suspicious inbound to MSSQL port 1433", "Potentially Bad Traffic", 2),
    (2010937, "ET SCAN Suspicious inbound to mySQL port 3306", "Potentially Bad Traffic", 2),
    (2001219, "ET SCAN Potential SSH Scan", "Attempted Information Leak", 2),
    (2100366, "GPL ICMP_INFO PING *NIX", "Misc activity", 3),
]
POLICY_SIGS = [
    (2013028, "ET POLICY curl User-Agent Outbound", "Attempted Information Leak", 2),
    (2027865, "ET INFO Observed DNS Query to .cloud TLD", "Potentially Bad Traffic", 2),
]
DROPBOX = (2012647, "ET POLICY Dropbox.com Offsite File Backup in Use", "Potential Corporate Privacy Violation", 1)
SQLI = (2006446, "ET WEB_SERVER Possible SQL Injection Attempt UNION SELECT", "Web Application Attack", 1)
NMAP = (2009358, "ET SCAN Nmap Scripting Engine User-Agent Detected (Nmap Scripting Engine)",
        "Web Application Attack", 1)
SQLI_SLEEP = (2053470, "ET WEB_SERVER SQL Injection Select Sleep Time Delay", "Web Application Attack", 1)
RCE = (2034647, "ET EXPLOIT Possible Remote Code Execution Attempt (command injection)",
       "Attempted Administrator Privilege Gain", 1)
EXE_DOWNLOAD = (2016538, "ET INFO Executable Download from dotted-quad Host", "Executable code was detected", 2)
CNC = (2025431, "ET MALWARE Generic CnC Beacon", "A Network Trojan was detected", 1)
TLS_BEACON = (2049999, "ET INFO Periodic beacon-like TLS connections to rare host", "Potentially Bad Traffic", 2)
PSEXEC = (2029001, "ET POLICY PsExec service created on remote host", "Potential Corporate Privacy Violation", 2)
LDAP_RECON = (2034801, "ET SCAN Internal LDAP enumeration (many queries)", "Detection of a Network Scan", 3)
EXFIL = (2049998, "ET INFO Large outbound transfer (possible exfiltration)", "Potentially Bad Traffic", 2)


class _Writer:
    def __init__(self, out: Path, rng: random.Random):
        self.out = out
        self.rng = rng
        self.eve: list[dict] = []
        self.win: list[dict] = []
        self.auth: list[dict] = []
        self.truth: dict[str, str] = {}

    def suricata(self, ts, src, dst, dport, sig, label=None, http=None):
        sid, signature, classtype, prio = sig
        record = {
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000",
            "flow_id": self.rng.getrandbits(48), "event_type": "alert",
            "src_ip": src, "src_port": self.rng.randint(1024, 65535), "dest_ip": dst, "dest_port": dport,
            "proto": "ICMP" if "ICMP" in signature else "TCP",
            "alert": {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1, "signature": signature,
                      "category": classtype, "severity": prio},
        }
        if http:
            record["http"] = http
        self.eve.append(record)
        if label:
            self.truth[f"eve.json:{len(self.eve)}"] = label

    def windows(self, ts, event_id, computer, label=None, **data):
        self.win.append({"TimeCreated": ts.strftime("%Y-%m-%dT%H:%M:%S.%f0Z"), "EventID": event_id,
                         "Computer": f"{computer}.corp.example", "EventData": data})
        if label:
            self.truth[f"windows-security.jsonl:{len(self.win)}"] = label

    def sentinelauth(self, kind, severity, first, last, count, source_ip=None, target=None, summary="",
                     details=None, label=None):
        alert_id = len(self.auth) + 1
        self.auth.append({
            "id": alert_id, "kind": kind, "severity": severity, "source": "app", "source_ip": source_ip,
            "target": target, "summary": summary, "details": details or {}, "count": count,
            "first_seen": first.isoformat(), "last_seen": last.isoformat(), "acknowledged": False,
            "acknowledged_by": None,
        })
        if label:
            self.truth[f"sentinelauth-alerts.json:{alert_id}"] = label


def _external(rng: random.Random) -> str:
    """Background internet IPs from the 198.18.0.0/15 benchmarking range."""
    return f"198.{rng.randint(18, 19)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _at(hours: float, rng: random.Random | None = None, jitter_minutes: float = 0) -> datetime:
    ts = START + timedelta(hours=hours)
    if rng and jitter_minutes:
        ts += timedelta(minutes=rng.uniform(0, jitter_minutes))
    return ts


def _background(w: _Writer, rng: random.Random) -> None:
    web, file_srv = ASSETS["web-01"][0], ASSETS["file-01"][0]

    # Internet background radiation: hundreds of scanners, a few alerts each, all day.
    for _ in range(700):
        ip, t0 = _external(rng), rng.uniform(0, 23.5)
        for k in range(rng.randint(1, 8)):
            sig = rng.choice(SCAN_SIGS)
            port = {2010935: 1433, 2010937: 3306, 2001219: 22}.get(sig[0], 0)
            w.suricata(_at(t0 + k * 0.01), ip, rng.choice([web, web, web, file_srv]), port, sig)

    # Workstations: routine policy hits; three people use Dropbox (priority 1 rule!).
    for name, (ip, _) in WORKSTATIONS.items():
        for _ in range(rng.randint(15, 60)):
            w.suricata(_at(rng.uniform(7, 19)), ip, _external(rng), 443, rng.choice(POLICY_SIGS))
        if name in ("ws-02", "ws-11", "ws-17"):
            for _ in range(rng.randint(10, 25)):
                w.suricata(_at(rng.uniform(8, 18)), ip, _external(rng), 443, DROPBOX)

    # The company's own vulnerability scanner, every night at 02:00 (suppressed in config.yaml).
    scanner = ASSETS["vuln-scanner"][0]
    targets = [a[0] for a in ASSETS.values() if a[0] != scanner] + [ip for ip, _ in WORKSTATIONS.values()]
    for _ in range(1500):
        w.suricata(_at(2, rng, 60), scanner, rng.choice(targets), rng.choice([22, 80, 443, 445, 3389]),
                   rng.choice(SCAN_SIGS + [NMAP]))

    # Bots trying SQL injection on the web server, once or twice each.
    for _ in range(25):
        ip, t0 = _external(rng), rng.uniform(0, 23.5)
        for k in range(rng.randint(1, 2)):
            w.suricata(_at(t0 + k * 0.005), ip, web, 443, SQLI, http={"url": "/?id=1+UNION+SELECT+1,2"})

    # Normal Windows logons and the odd typo.
    for _ in range(600):
        user, (ws_ip, _) = rng.choice(USERS[:10]), rng.choice(list(WORKSTATIONS.values()))
        w.windows(_at(rng.uniform(7, 19)), 4624, rng.choice(["DC-01", "FILE-01"]),
                  TargetUserName=user, IpAddress=ws_ip, LogonType="3")
    for _ in range(60):
        user, (ws_ip, _) = rng.choice(USERS[:10]), rng.choice(list(WORKSTATIONS.values()))
        for _ in range(rng.randint(1, 2)):
            w.windows(_at(rng.uniform(7, 19)), 4625, "DC-01", TargetUserName=user, IpAddress=ws_ip, LogonType="3")

    # Internet bots brute-forcing RDP on the web server. They never get in.
    for _ in range(15):
        ip, t0 = _external(rng), rng.uniform(0, 23)
        for k in range(rng.randint(5, 14)):
            w.windows(_at(t0 + k * 0.004), 4625, "WEB-01",
                      TargetUserName=rng.choice(["administrator", "admin", "user"]), IpAddress=ip, LogonType="10")

    # Legitimate admin work on the domain controller.
    w.windows(_at(11.0), 4720, "DC-01", SubjectUserName="it-admin", TargetUserName="new.hire")
    w.windows(_at(11.02), 4732, "DC-01", SubjectUserName="it-admin", TargetUserName="VPN Users",
              MemberName="CN=new.hire,OU=Staff,DC=corp,DC=example")
    w.windows(_at(16.5), 4732, "DC-01", SubjectUserName="it-admin", TargetUserName="Administrators",
              MemberName="CN=svc-backup,OU=Service,DC=corp,DC=example")

    # SentinelAuth: bots poking the web app.
    for _ in range(40):
        ip, t = _external(rng), _at(rng.uniform(0, 23.5))
        kind = rng.choice(["injection_probe", "scanner_tool", "injection_probe", "path_scan"])
        w.sentinelauth(kind, "medium", t, t + timedelta(seconds=rng.randint(1, 120)), rng.randint(1, 6),
                       source_ip=ip, target={"injection_probe": "sqli", "scanner_tool": "nikto"}.get(kind),
                       summary=f"Background {kind}")


def _campaigns(w: _Writer, rng: random.Random) -> None:
    web, dc, file_srv = ASSETS["web-01"][0], ASSETS["dc-01"][0], ASSETS["file-01"][0]

    # C1: 203.0.113.50 scans, stuffs credentials, brute-forces RDP, gets in, persists, sends data out.
    a = "203.0.113.50"
    for k in range(30):
        w.suricata(_at(9 + k * 0.003), a, web, 22, rng.choice([SCAN_SIGS[2], NMAP]), label="C1")
    w.sentinelauth("credential_stuffing", "high", _at(9.15), _at(9.25), 25, source_ip=a,
                   summary="Failed logins on 14 different accounts from one IP",
                   details={"accounts": 14, "attempts": 25}, label="C1")
    for k in range(40):
        w.windows(_at(9.33 + k * 0.004), 4625, "WEB-01",
                  TargetUserName=rng.choice(["backup", "administrator", "admin"]), IpAddress=a, LogonType="10",
                  label="C1")
    w.windows(_at(9.52), 4624, "WEB-01", TargetUserName="backup", IpAddress=a, LogonType="10", label="C1")
    w.windows(_at(9.75), 4720, "WEB-01", SubjectUserName="backup", TargetUserName="svc-update", label="C1")
    for k in range(6):
        w.suricata(_at(10.5 + k * 0.05), web, "198.51.100.77", 443, EXFIL, label="C1")

    # C2: 198.51.100.23 attacks the web app, gets code execution, the server calls a C2 server.
    b, c2 = "198.51.100.23", "203.0.113.99"
    w.sentinelauth("path_scan", "medium", _at(13.0), _at(13.05), 30, source_ip=b,
                   summary="30 requests for URLs that do not exist from one IP", label="C2")
    w.sentinelauth("scanner_tool", "medium", _at(13.0), _at(13.04), 5, source_ip=b, target="nikto",
                   summary="Request from the attack tool 'nikto'", label="C2")
    w.sentinelauth("injection_probe", "medium", _at(13.06), _at(13.1), 8, source_ip=b, target="sqli",
                   summary="Request containing a SQL injection pattern", label="C2")
    for k in range(12):
        w.suricata(_at(13.08 + k * 0.003), b, web, 443, SQLI_SLEEP, label="C2",
                   http={"url": "/products?id=1+AND+SLEEP(5)"})
    for k in range(3):
        w.suricata(_at(13.2 + k * 0.01), b, web, 443, RCE, label="C2")
    w.suricata(_at(13.25), web, b, 80, EXE_DOWNLOAD, label="C2", http={"url": "/x.elf"})
    for k in range(24):  # every 5 minutes for two hours
        w.suricata(_at(13.33 + k / 12), web, c2, 443, CNC, label="C2")

    # C3: insider it-temp on the domain controller.
    w.windows(_at(15.03), 4720, "DC-01", SubjectUserName="it-temp", TargetUserName="helpdesk2", label="C3")
    w.windows(_at(15.05), 4732, "DC-01", SubjectUserName="it-temp", TargetUserName="Administrators",
              MemberName="CN=helpdesk2,OU=Staff,DC=corp,DC=example", label="C3")
    w.windows(_at(15.17), 1102, "DC-01", SubjectUserName="it-temp", label="C3")

    # C4: slow password spraying from three IPs: two tries per account, a few minutes apart.
    sprayers = ["203.0.113.61", "203.0.113.62", "203.0.113.63"]
    accounts = [f"user{n:02d}" for n in range(30)] + ["admin"]
    for n, account in enumerate(accounts):
        for k in range(2):
            ip = sprayers[(n + k) % 3]
            w.windows(_at(18 + n * 0.06 + k * 0.02), 4625, "WEB-01", TargetUserName=account, IpAddress=ip,
                      LogonType="3", label="C4")
    w.sentinelauth("username_enumeration", "medium", _at(18.0), _at(18.5), 9, source_ip=sprayers[0],
                   summary="9 usernames that do not exist were tried from one IP", label="C4")
    w.sentinelauth("password_spraying", "high", _at(18.4), _at(19.8), 18,
                   summary="18 accounts with only a few failed logins each, from 3 IPs",
                   details={"accounts": 18, "ips": 3, "sample_ips": sprayers}, label="C4")
    w.sentinelauth("distributed_attack", "medium", _at(18.3), _at(19.5), 5, target="admin",
                   summary="Account 'admin' failed from 3 different IPs",
                   details={"ips": 3, "attempts": 5, "sample": sprayers}, label="C4")

    # C5: ws-03 is already infected. Everything is medium or low severity.
    ws3, beacon = WORKSTATIONS["ws-03"][0], "203.0.113.120"
    for k in range(12):
        w.suricata(_at(21 + k * 0.08), ws3, beacon, 443, TLS_BEACON, label="C5")
    w.suricata(_at(21.4), ws3, file_srv, 445, PSEXEC, label="C5")
    for k in range(4):
        w.suricata(_at(21.5 + k * 0.02), file_srv, dc, 389, LDAP_RECON, label="C5")
    for k in range(3):
        w.suricata(_at(22.1 + k * 0.05), file_srv, beacon, 443, EXFIL, label="C5")


CAMPAIGNS = {
    "C1": "Scan → credential stuffing → RDP brute force → logon → persistence → exfiltration",
    "C2": "Web app attack → code execution → malware download → command and control",
    "C3": "Insider: new account → Administrators → audit log cleared",
    "C4": "Slow password spraying from three IPs",
    "C5": "Infected workstation → lateral movement → domain recon → exfiltration (medium/low only)",
}


def _config_yaml() -> str:
    lines = ["# Generated by `triage simulate`. Paths are relative to this file.", "inputs:",
             "  - {type: suricata, path: suricata/eve.json}",
             "  - {type: windows, path: windows-security.jsonl}",
             "  - {type: sentinelauth, path: sentinelauth-alerts.json, asset: web-01}",
             "", "assets:"]
    for name, (ip, host, crit) in ASSETS.items():
        lines.append(f"  - {{name: {name}, ips: [{ip}], hostnames: [{host}], criticality: {crit}}}")
    for name, (ip, host) in WORKSTATIONS.items():
        lines.append(f"  - {{name: {name}, ips: [{ip}], hostnames: [{host}], criticality: low}}")
    lines += [
        "", "threat_intel:", "  - threat-intel.txt",
        "", "suppress:",
        "  - name: Our own vulnerability scanner",
        "    src_ip: 10.0.0.250",
        "", "database: triage.db", "",
    ]
    return "\n".join(lines)


def generate(out: str | Path, seed: int = 42) -> dict:
    out = Path(out)
    (out / "suricata").mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    w = _Writer(out, rng)
    _background(w, rng)
    _campaigns(w, rng)

    # Real logs are in time order; the writers above are not. Sort, and move the labels along.
    truth_before = dict(w.truth)
    eve_order = sorted(range(len(w.eve)), key=lambda i: w.eve[i]["timestamp"])
    win_order = sorted(range(len(w.win)), key=lambda i: w.win[i]["TimeCreated"])
    w.truth = {}
    for name, order in (("eve.json", eve_order), ("windows-security.jsonl", win_order)):
        for new, old in enumerate(order):
            label = truth_before.get(f"{name}:{old + 1}")
            if label:
                w.truth[f"{name}:{new + 1}"] = label
    w.truth.update({k: v for k, v in truth_before.items() if k.startswith("sentinelauth-alerts.json:")})
    w.eve = [w.eve[i] for i in eve_order]
    w.win = [w.win[i] for i in win_order]

    (out / "suricata" / "eve.json").write_text("".join(json.dumps(r) + "\n" for r in w.eve), encoding="utf-8")
    (out / "windows-security.jsonl").write_text("".join(json.dumps(r) + "\n" for r in w.win), encoding="utf-8")
    (out / "sentinelauth-alerts.json").write_text(json.dumps(w.auth, indent=1), encoding="utf-8")
    (out / "ground-truth.json").write_text(
        json.dumps({"campaigns": CAMPAIGNS, "labels": w.truth}, indent=1, sort_keys=True), encoding="utf-8")
    (out / "threat-intel.txt").write_text(
        "# Known-bad addresses (demo). One IP or CIDR per line.\n203.0.113.99  # C2 server\n", encoding="utf-8")
    (out / "config.yaml").write_text(_config_yaml(), encoding="utf-8")
    return {"suricata": len(w.eve), "windows_events": len(w.win), "sentinelauth": len(w.auth),
            "labelled": len(w.truth)}
