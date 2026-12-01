# SentinelTriage

**Alert fatigue triage: turns thousands of security alerts into a short, ranked list of incidents, and explains every ranking.**

Security teams drown in alerts. An intrusion detection system flags every internet scanner, every workstation that uses Dropbox, every bot that tries a password. Real attacks are in there too, but spread over many alerts from different tools, each of which looks unremarkable on its own. SentinelTriage reads alerts from several sources, merges repeats, links the ones that belong to the same attack, and ranks the resulting incidents with a score whose every point is explained.

![Incident list](docs/screenshots/incidents.png)

On the built-in simulated day (one day of realistic background noise with five attacks hidden in it):

| | Items to look at | Attacks in the first 5 items |
|---|---:|---:|
| Raw alert queue, worst severity first | 5,943 alerts | 1 of 5 |
| SentinelTriage | 1,616 incidents, 5 of them P1–P2 | **5 of 5** |

The most telling case is campaign C5: an infected workstation that moves to the file server and sends data out, where every single alert is only *medium* or *low*. In the raw queue its first alert is at position 4,361. Ranked by severity alone it is incident 91. SentinelTriage puts it at 3, because it covers four attack stages and shows a sign of compromise. Details in [Evaluation](#evaluation). The data is synthetic: it demonstrates the method, not accuracy on real networks.

## How it works

```
Suricata eve.json ─┐
Windows Security  ─┼─► normalise ─► suppress ─► deduplicate ─► correlate ─► score ─► ranked incidents
SentinelAuth      ─┤    (one Alert    (known       (repeats →     (shared       (explained
any JSON lines    ─┘     format)       harmless)    one group)     entities)     factors)
```

1. **Normalise** ([`adapters/`](src/sentineltriage/adapters)). Every source is converted to one `Alert` shape with a category (reconnaissance, credential access, initial access, ..., exfiltration) and a severity. For Windows, single events are not alerts (one failed logon is a typo), so the adapter runs detection rules: a brute force (5 failed logons in 10 minutes), a *successful* network logon right after one, new accounts, additions to privileged groups, a cleared audit log.
2. **Suppress** ([`suppress.py`](src/sentineltriage/suppress.py)). Known harmless activity, such as your own vulnerability scanner, is dropped by configurable rules and counted.
3. **Deduplicate** ([`dedup.py`](src/sentineltriage/dedup.py)). The same rule between the same parties, again and again with short pauses, becomes one group with a count.
4. **Correlate** ([`correlate.py`](src/sentineltriage/correlate.py)). Groups that share an entity (attacker IP, user, host) within an hour are linked into one incident. A machine's IP and its Windows host name are recognised as the same asset. Two refinements make this work on real traffic:
   - **Hubs:** a web server that the whole internet scans would glue every scanner into one giant incident. Entities seen with too many different partners are not used for linking.
   - **Pivot:** after a sign of compromise on a machine (a logon after a brute force, malware beaconing out, a cleared log) or after lateral movement to it, attack activity *coming from* that machine is attached to the incident, even though the machine is a hub.
5. **Score** ([`scoring.py`](src/sentineltriage/scoring.py)). A sum of named factors, each shown to the analyst:

| Factor | Points | When |
|---|---:|---|
| severity | 5 / 15 / 25 / 35 | worst alert: low / medium / high / critical |
| kill_chain | +10 per extra stage, max 30 | several attack stages |
| progression | +10 | stages happened in attack order |
| compromise | +25 | signs the attack succeeded |
| multi_source | +10 / +15 | 2 / 3+ independent sources |
| asset | +5 / +15 | a medium / high criticality machine is involved |
| threat_intel | +20 | an IP is on a known-bad list |
| volume | up to +10 | many alerts |
| noisy_rules | −15 | every alert comes from rules that fire constantly everywhere |
| no_attack_stage | −20 | only policy / informational alerts |
| feedback | +10 / −20 | an analyst confirmed / dismissed the same rules before |

Score ≥ 70 is P1, ≥ 45 P2, ≥ 20 P3, the rest P4 (configurable).

6. **Learn from the analyst.** Marking an incident as true or false positive in the dashboard is stored per rule and changes the score of similar incidents in the next run.

![Incident detail](docs/screenshots/incident.png)

## Quick start

Python 3.10 or newer. On Windows, use WSL.

```bash
git clone https://github.com/u230709041/SentinelTriage.git
cd SentinelTriage
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

.venv/bin/triage demo
```

`triage demo` writes a simulated day of alerts to `triage-demo/`, processes it, prints the top incidents and the evaluation, and opens the dashboard at **http://localhost:8100**. Ctrl+C stops it.

## Using your own data

```bash
cp config.example.yaml config.yaml      # list your inputs and assets
.venv/bin/triage run -c config.yaml     # process and store a run
.venv/bin/triage serve -c config.yaml   # dashboard
.venv/bin/triage report --db triage.db --format markdown   # or text / json
```

**Suricata:** point an input at its `eve.json`. To try it without a network, run Suricata on a capture file: `suricata -r capture.pcap -l out/` writes `out/eve.json`.

**Windows:** in an administrator PowerShell on the machine you want to examine:

```powershell
.\scripts\export-windows-security.ps1 -Hours 24 -Out windows-security.jsonl
```

The script reads only the event IDs listed at its top from the local Security log.

**SentinelAuth:** with SentinelAuth running and an admin token (from `POST /api/auth/login`):

```bash
.venv/bin/triage fetch-sentinelauth --url http://localhost:8000 --token <token> --out sentinelauth-alerts.json
```

SentinelAuth's `correlated_activity` and `ids_alert` alerts are skipped: SentinelTriage does its own correlation and reads Suricata directly. If SentinelAuth runs with its Suricata profile, the same `eve.json` can be read here too.

**Anything else:** write one JSON object per line in SentinelTriage's own format and use type `generic`:

```json
{"ts": "2026-11-20T12:00:00Z", "source": "firewall", "rule_id": "FW-DENY-BURST", "name": "Many denied connections", "category": "recon", "severity": "low", "src_ip": "203.0.113.9"}
```

Categories: `recon`, `credential_access`, `initial_access`, `execution`, `persistence`, `privilege_escalation`, `defense_evasion`, `lateral_movement`, `command_and_control`, `exfiltration`, `impact`, `policy`, `info`.

## Evaluation

To measure triage you need data where you know which alerts are real attacks. `triage simulate` writes one day in the exact formats of the three sources, plus a `ground-truth.json` that labels the attack records:

- **Background:** 700 internet scanners, ping sweeps, workstations triggering policy rules (one of which, Dropbox use, has Suricata's highest priority), the company's own vulnerability scanner at night (1,500 alerts), bots brute-forcing RDP and probing the web app, legitimate admin work.
- **C1** scan → credential stuffing → RDP brute force → successful logon → new account → data out
- **C2** web app scan → SQL injection → code execution → malware download → command and control
- **C3** insider on the domain controller: new account → added to Administrators → audit log cleared
- **C4** slow password spraying from three IPs, staying under per-IP and per-account limits
- **C5** infected workstation → lateral movement → domain reconnaissance → exfiltration, medium/low severity only

`triage run -c triage-demo/config.yaml --truth triage-demo/ground-truth.json` (or `triage demo`) compares three ways of working through the data:

| Campaign | SentinelTriage | Same incidents, by severity only | Raw alert queue | Split into | Purity |
|---|---:|---:|---:|---:|---:|
| C1 | 1 | 1 | 1 | 1 incident | 100% |
| C2 | 2 | 2 | 372 | 1 | 100% |
| C3 | 5 | 4 | 424 | 1 | 75% |
| C4 | 4 | 3 | 455 | 1 | 100% |
| C5 | 3 | 91 | 4,361 | 1 | 100% |
| **recall@5** | **100%** | 80% | 20% | | |

C3's purity is 75% because a legitimate admin action on the same domain controller, 80 minutes after the audit log was cleared, was attached by the pivot rule. Given that the log had just been cleared, that is arguably the right call, but it shows the trade-off the pivot window makes.

**Honest limits of this evaluation:** the scenario was written together with the method, so it cannot prove the method generalises. It is a reproducible test bed for comparing variants (try changing the windows or the weights in the config and rerun). A real evaluation would use labelled public data, for example Suricata run over the packet captures of an intrusion-detection dataset, with the attack time windows turned into a ground-truth file.

## Dashboard and API

The dashboard is for the analyst's own machine: it listens on 127.0.0.1 and has no login. It refuses requests addressed to any host name other than localhost (against DNS rebinding), accepts changes only as JSON with an `X-Requested-With` header (against cross-site request forgery), and sends a strict Content-Security-Policy. `triage serve --host 0.0.0.0` prints a warning, because then anyone who can reach the port can read the incidents.

JSON API: `GET /api/runs`, `GET /api/incidents?priority=&status=&q=&limit=&offset=`, `GET /api/incidents/{id}`, `POST /api/incidents/{id}` with `{"status": "acknowledged|resolved", "verdict": "tp|fp", "note": "..."}`.

## Limitations

- **Batch, not streaming.** Each `triage run` processes the input files as a whole. A live deployment would process new alerts continuously and update open incidents.
- **Entity-based correlation only.** Attacks that change IP and user at every step and never touch the same machine twice are not linked. Botnets spread over thousands of addresses look like noise to per-IP rules.
- **Hand-tuned weights.** The score is explainable by design, but the weights are a starting point, not learned from data.
- **The pivot rule can over-attach.** Two separate attacks on the same compromised server within the pivot window become one incident.
- **No authentication** on the dashboard; keep it on localhost.

## Project layout

```
src/sentineltriage/
  models.py        Alert, Group, Incident; categories and attack stages
  taxonomy.py      maps Suricata classtypes/signatures and SentinelAuth kinds to categories
  adapters/        suricata, windows (with detection rules), sentinelauth, generic
  suppress.py      drop known-harmless alerts
  entities.py      IPs, assets, hosts and users of each alert
  dedup.py         repeats → groups
  correlate.py     groups → incidents (hubs, pivot)
  scoring.py       explainable score, titles
  pipeline.py      the whole chain
  evaluate.py      metrics against ground truth and two baselines
  simulate.py      the synthetic day with five attack campaigns
  store.py         SQLite: runs, incidents, feedback
  web/             FastAPI + Jinja2 dashboard
  cli.py           the `triage` command
scripts/export-windows-security.ps1
tests/             pytest: adapters, every pipeline step, scoring, evaluation, CLI, web
docs/nasil-calisir.md  Turkish walkthrough of the design
```

Run the tests with `.venv/bin/pytest`. CI runs them on Python 3.10 and 3.12.

## Responsible use

Only collect and analyse logs from systems you own or are authorised to monitor. Logs contain personal data (user names, IP addresses); under KVKK and the GDPR keep them only as long as needed and only where they are protected. The simulator uses only reserved, non-routable address ranges.

## Türkçe özet

SentinelTriage, güvenlik ekiplerinin en büyük sorunlarından biri olan **uyarı yorgunluğuna** (alert fatigue) yönelik bir araç. Suricata IDS, Windows güvenlik kayıtları ve SentinelAuth gibi kaynaklardan gelen binlerce uyarıyı okur; tekrarları birleştirir, aynı saldırıya ait olanları ortak IP, kullanıcı ve makine üzerinden ilişkilendirip **olaylar** (incident) hâline getirir ve her olaya gerekçeleri tek tek gösterilen bir öncelik puanı verir. İnternetin her yerinden taranan bir web sunucusunun bütün tarayıcıları tek bir olayda birleştirmemesi için "hub" tespiti, saldırganın ele geçirdiği makineden devam eden adımları yakalamak için "pivot" kuralı vardır. Analistin doğru/yanlış alarm işaretlemeleri sonraki çalıştırmalarda puanı etkiler.

Yöntemin ölçülebilmesi için içinde bilinen beş saldırının gizlendiği gerçekçi bir sentetik gün üretilir. Bu veride beş saldırının beşi de ilk beş olay arasında çıkar. Ham uyarı kuyruğunda ise sadece biri ilk beşte. Ayrıntılı Türkçe anlatım: [docs/nasil-calisir.md](docs/nasil-calisir.md).

## License

MIT, see [LICENSE](LICENSE).
