"""The simulator, the evaluation, the CLI, the store and the web app, end to end."""

import json

import pytest
from fastapi.testclient import TestClient

from sentineltriage.adapters import InputError, load_all
from sentineltriage.cli import main
from sentineltriage.config import ConfigError, config_from_dict, load_config
from sentineltriage.evaluate import evaluate, load_truth
from sentineltriage.pipeline import process
from sentineltriage.simulate import generate
from sentineltriage.store import Store
from sentineltriage.web.app import create_app


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo")
    generate(out, seed=42)
    config = load_config(out / "config.yaml")
    alerts = load_all(config)
    result = process(list(alerts), config)
    labels, descriptions = load_truth(out / "ground-truth.json")
    return out, config, alerts, result, evaluate(result, labels, descriptions, alerts)


def test_simulation_is_deterministic(tmp_path):
    generate(tmp_path / "a", seed=7)
    generate(tmp_path / "b", seed=7)
    for name in ("suricata/eve.json", "windows-security.jsonl", "sentinelauth-alerts.json", "ground-truth.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()


def test_simulated_logs_are_in_time_order(demo):
    out = demo[0]
    times = [json.loads(line)["timestamp"] for line in (out / "suricata" / "eve.json").read_text().splitlines()]
    assert times == sorted(times)


def test_every_campaign_is_found_whole_and_near_the_top(demo):
    *_, evaluation = demo
    assert [c.campaign for c in evaluation.campaigns] == ["C1", "C2", "C3", "C4", "C5"]
    for c in evaluation.campaigns:
        assert c.rank is not None and c.rank <= 5, c
        assert c.fragments == 1, c
        assert c.coverage == 1.0, c
        assert c.priority in ("P1", "P2"), c
    assert evaluation.recall_at(5) == 1.0


def test_triage_beats_both_baselines(demo):
    *_, evaluation = demo
    s = evaluation.summary()
    assert s["triage"]["mrr"] > s["severity_only"]["mrr"] > s["alert_queue"]["mrr"]
    # The low-severity campaign is where correlation matters most.
    c5 = next(c for c in evaluation.campaigns if c.campaign == "C5")
    assert c5.rank < 10 < c5.severity_rank < c5.queue_position


def test_suppression_hides_the_internal_scanner(demo):
    _, _, _, result, _ = demo
    assert result.suppressed["Our own vulnerability scanner"] == 1500


def test_config_errors(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.yaml")
    with pytest.raises(ConfigError):
        config_from_dict({"inputs": [{"type": "splunk", "path": "x"}]})
    with pytest.raises(ConfigError):
        config_from_dict({"correlation": {"link_windw_minutes": 5}})  # typo is reported, not ignored
    with pytest.raises(ConfigError):
        config_from_dict({"internal_networks": ["10.0.0.0/33"]})
    config = config_from_dict({"inputs": [{"type": "suricata", "path": "nope.json"}]}, tmp_path)
    with pytest.raises(InputError):
        load_all(config)


# --- CLI ------------------------------------------------------------------------------------------

def test_cli_demo_run_report(tmp_path, capsys):
    main(["demo", "--dir", str(tmp_path / "d"), "--no-serve"])
    out = capsys.readouterr().out
    assert "Saved as run #1" in out and "recall@5" in out

    db = str(tmp_path / "d" / "triage.db")
    main(["report", "--db", db, "--top", "3", "--format", "markdown"])
    md = capsys.readouterr().out
    assert md.startswith("# SentinelTriage report") and md.count("| P1 |") == 3

    main(["report", "--db", db, "--top", "1", "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data[0]["priority"] == "P1" and data[0]["groups"]


def test_cli_reports_config_errors(tmp_path):
    with pytest.raises(SystemExit) as exc:
        main(["run", "-c", str(tmp_path / "nope.yaml")])
    assert "Config file not found" in str(exc.value)


# --- store and web ------------------------------------------------------------------------------

@pytest.fixture
def app_and_store(demo, tmp_path):
    _, config, alerts, result, evaluation = demo
    db = tmp_path / "t.db"
    store = Store(db)
    store.save_run(result, label="test", evaluation=evaluation.to_dict())
    client = TestClient(create_app(db), base_url="http://localhost")
    return client, store, config, alerts


def test_pages_render(app_and_store):
    client, *_ = app_and_store
    for url in ["/", "/?priority=P1", "/?q=203.0.113.50", "/?page=2", "/incidents/1", "/evaluation", "/runs"]:
        response = client.get(url)
        assert response.status_code == 200, url
        assert "Content-Security-Policy" in response.headers
    assert client.get("/incidents/999999").status_code == 404


def test_api_lists_and_details(app_and_store):
    client, *_ = app_and_store
    listing = client.get("/api/incidents", params={"priority": "P1"}).json()
    assert listing["total"] == 4 and all(i["priority"] == "P1" for i in listing["incidents"])
    detail = client.get("/api/incidents/1").json()
    assert detail["groups"] and detail["factors"]


def test_updates_need_the_csrf_header(app_and_store):
    client, *_ = app_and_store
    assert client.post("/api/incidents/1", json={"status": "resolved"}).status_code == 403
    assert client.post("/api/incidents/1", json={"status": "deleted"},
                       headers={"X-Requested-With": "fetch"}).status_code == 422
    ok = client.post("/api/incidents/1", json={"status": "resolved", "note": "checked"},
                     headers={"X-Requested-With": "fetch"})
    assert ok.status_code == 200 and ok.json()["status"] == "resolved" and ok.json()["note"] == "checked"


def test_other_host_names_are_refused(app_and_store, demo, tmp_path):
    client, store, *_ = app_and_store
    rebinding = TestClient(create_app(store.path), base_url="http://attacker.example")
    assert rebinding.get("/").status_code == 400


def test_false_positive_feedback_lowers_the_next_run(app_and_store):
    client, store, config, alerts = app_and_store
    rows, _ = store.incidents(store.latest_run().id, priority="P3", limit=1)
    target = rows[0]
    response = client.post(f"/api/incidents/{target.id}", json={"verdict": "fp"}, headers={"X-Requested-With": "fetch"})
    assert response.status_code == 200
    assert set(store.feedback()) == set(target.rule_keys)

    rerun = process(list(alerts), config, store.feedback())
    same = next(i for i in rerun.incidents if i.title == target.title)
    assert same.score == target.score - 20
    assert any(f.code == "feedback" for f in same.factors)
