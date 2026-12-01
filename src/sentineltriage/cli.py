"""Command line: `triage <command>`. Run `triage --help` for the list."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__
from .adapters import InputError, load_all
from .config import ConfigError, load_config
from .evaluate import evaluate, format_text, load_truth
from .pipeline import Result, process
from .store import Store


def _print_summary(result: Result, top: int) -> None:
    p = result.by_priority()
    print(f"Alerts in:          {result.alerts_in:,}")
    for name, n in result.suppressed.items():
        print(f"  suppressed:       {n:,}  ({name})")
    print(f"Groups:             {len(result.groups):,}")
    print(f"Incidents:          {len(result.incidents):,}   "
          f"P1 {p.get('P1', 0)} · P2 {p.get('P2', 0)} · P3 {p.get('P3', 0)} · P4 {p.get('P4', 0)}")
    if top and result.incidents:
        print()
        print(f"{'#':>4}  {'Pri':<3} {'Score':>5} {'Alerts':>7}  Incident")
        for incident in result.incidents[:top]:
            print(f"{incident.id:>4}  {incident.priority:<3} {incident.score:>5} {incident.alert_count:>7}  "
                  f"{incident.title[:100]}")


def _run(config_path: str, db: str | None, truth: str | None, label: str, top: int, quiet: bool = False) -> int:
    config = load_config(config_path)
    store = Store(db or config.database)
    alerts = load_all(config)
    result = process(list(alerts), config, store.feedback())
    evaluation = None
    if truth:
        labels, descriptions = load_truth(truth)
        evaluation = evaluate(result, labels, descriptions, alerts)
    run_id = store.save_run(result, label=label, evaluation=evaluation.to_dict() if evaluation else None)
    if not quiet:
        _print_summary(result, top)
        if evaluation:
            print()
            print(format_text(evaluation))
        print(f"\nSaved as run #{run_id} in {store.path}")
    return run_id


def cmd_run(args) -> None:
    _run(args.config, args.db, args.truth, args.label or "", args.top)


def cmd_simulate(args) -> None:
    from .simulate import generate

    counts = generate(args.out, seed=args.seed)
    print(f"Wrote a simulated day to {args.out}: {counts['suricata']:,} Suricata alerts, "
          f"{counts['windows_events']:,} Windows events, {counts['sentinelauth']} SentinelAuth alerts.")
    print(f"Next: triage run -c {Path(args.out) / 'config.yaml'} --truth {Path(args.out) / 'ground-truth.json'}")


def cmd_evaluate(args) -> None:
    config = load_config(args.config)
    alerts = load_all(config)
    result = process(list(alerts), config)
    labels, descriptions = load_truth(args.truth)
    evaluation = evaluate(result, labels, descriptions, alerts)
    print(json.dumps(evaluation.to_dict(), indent=2) if args.json else format_text(evaluation))


def cmd_report(args) -> None:
    store = Store(args.db)
    run = store.run(args.run) if args.run else store.latest_run()
    if run is None:
        sys.exit("No runs in this database yet. Use `triage run` first.")
    rows, _ = store.incidents(run.id, priority=args.priority, limit=args.top)
    if args.format == "json":
        from .web.app import incident_json

        print(json.dumps([incident_json(store.incident(r.id), with_groups=True) for r in rows], indent=2, default=str))
        return
    if args.format == "markdown":
        print(f"# SentinelTriage report, run #{run.id}\n")
        print(f"{run.alerts_in:,} alerts → {run.incident_count:,} incidents\n")
        print("| # | Priority | Score | Alerts | Incident | Sources |")
        print("|---:|:---:|---:|---:|---|---|")
        for r in rows:
            print(f"| {r.rank} | {r.priority} | {r.score} | {r.alert_count} | {r.title.replace('|', '/')} | "
                  f"{', '.join(r.sources)} |")
        return
    print(f"Run #{run.id}: {run.alerts_in:,} alerts → {run.incident_count:,} incidents\n")
    for r in rows:
        print(f"#{r.rank:<4} {r.priority} {r.score:>3}  {r.title}")
        for f in r.factors:
            print(f"        {f['points']:+4}  {f['detail']}")
        print()


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _serve(db: str | Path, host: str, port: int) -> None:
    import uvicorn

    from .web.app import create_app

    if not _is_loopback(host):
        print(f"Warning: listening on {host}. The dashboard has no login; anyone who can reach this "
              "address can read the incidents.", file=sys.stderr)
    print(f"SentinelTriage dashboard: http://{'localhost' if _is_loopback(host) else host}:{port}  (Ctrl+C stops)")
    uvicorn.run(create_app(db, extra_hosts=[] if _is_loopback(host) else [host]), host=host, port=port,
                log_level="warning")


def cmd_serve(args) -> None:
    db = args.db or (load_config(args.config).database if args.config else "triage.db")
    _serve(db, args.host, args.port)


def cmd_demo(args) -> None:
    from .simulate import generate

    out = Path(args.dir)
    generate(out, seed=args.seed)
    config = out / "config.yaml"
    db = out / "triage.db"
    if db.exists():
        db.unlink()  # a fresh demo every time
    print(f"Simulated one day of alerts in {out}/\n")
    _run(str(config), str(db), str(out / "ground-truth.json"), "demo", top=10)
    if not args.no_serve:
        print()
        _serve(db, args.host, args.port)


def cmd_fetch_sentinelauth(args) -> None:
    token = args.token or os.environ.get("SENTINELAUTH_TOKEN")
    if not token:
        sys.exit("Give an admin access token with --token or the SENTINELAUTH_TOKEN environment variable.")
    if not args.url.startswith(("http://", "https://")):
        sys.exit("--url must start with http:// or https://")
    url = args.url.rstrip("/") + "/api/admin/alerts?limit=500&include_acknowledged=true"
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 (scheme checked above)
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        sys.exit(f"SentinelAuth answered {exc.code}: {exc.read().decode('utf-8', 'replace')[:200]}")
    except (urllib.error.URLError, ValueError) as exc:
        sys.exit(f"Could not read alerts from {url}: {exc}")
    Path(args.out).write_text(json.dumps(data, indent=1), encoding="utf-8")
    print(f"Saved {len(data)} SentinelAuth alerts to {args.out}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="triage", description="Group security alerts into incidents and rank them.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("demo", help="simulate a day with known attacks, process it and open the dashboard")
    p.add_argument("--dir", default="triage-demo", help="where to write the demo files (default: triage-demo)")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8100)
    p.add_argument("--no-serve", action="store_true", help="only print the results")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("run", help="process the inputs in a config file and store the result")
    p.add_argument("-c", "--config", required=True)
    p.add_argument("--db", help="database file (default: from the config)")
    p.add_argument("--truth", help="ground-truth file: also evaluate the result")
    p.add_argument("--label", help="a name for this run")
    p.add_argument("--top", type=int, default=10, help="incidents to print (default 10)")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("serve", help="open the dashboard for a database")
    p.add_argument("-c", "--config", help="take the database path from this config")
    p.add_argument("--db", help="database file")
    p.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1, this computer only)")
    p.add_argument("--port", type=int, default=8100)
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("report", help="print the incidents of a stored run")
    p.add_argument("--db", default="triage.db")
    p.add_argument("--run", type=int, help="run number (default: latest)")
    p.add_argument("--priority", choices=["P1", "P2", "P3", "P4"])
    p.add_argument("--top", type=int, default=20)
    p.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("simulate", help="write a simulated day of alerts with ground truth")
    p.add_argument("--out", default="triage-demo")
    p.add_argument("--seed", type=int, default=42)
    p.set_defaults(func=cmd_simulate)

    p = sub.add_parser("evaluate", help="measure the triage against a ground-truth file (nothing is stored)")
    p.add_argument("-c", "--config", required=True)
    p.add_argument("--truth", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_evaluate)

    p = sub.add_parser("fetch-sentinelauth", help="save SentinelAuth's attack alerts to a file")
    p.add_argument("--url", default="http://localhost:8000", help="SentinelAuth backend (default http://localhost:8000)")
    p.add_argument("--token", help="admin access token (or set SENTINELAUTH_TOKEN)")
    p.add_argument("--out", default="sentinelauth-alerts.json")
    p.set_defaults(func=cmd_fetch_sentinelauth)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except (ConfigError, InputError) as exc:
        sys.exit(f"Error: {exc}")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
