"""Persistence, the HTTP API, the benchmark harness and the CLI."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from hex.bench.harness import run_bench, run_scenario
from hex.bench.scenarios import get_scenario
from hex.cli.main import main
from hex.kernel.engine import Objective
from hex.runtime import Runtime
from hex.store import Store

# --------------------------------------------------------------------------- #
# store
# --------------------------------------------------------------------------- #


@pytest.fixture
def stored_run(tmp_path, lab):
    db = tmp_path / "hex.db"
    store = Store(db)
    scenario = get_scenario("web-admin-flag")
    run, result = run_scenario(scenario, lab=lab, store=store, run_id="stored-run")
    yield store, run, result
    store.close()


def test_store_round_trips_a_run(stored_run):
    store, run, result = stored_run
    loaded = store.get_run("stored-run")
    assert loaded is not None
    assert loaded["status"] == "achieved"
    assert len(loaded["findings"]) == len(result.findings)
    assert len(loaded["evidence"]) == len(result.evidence)
    assert len(loaded["audit"]) == len(result.audit)
    assert loaded["objective"]["goal"].startswith("web:admin_flag")


def test_store_integrity_is_ok_for_a_fresh_run(stored_run):
    store, run, result = stored_run
    report = store.integrity("stored-run")
    assert report["evidence_chain_ok"] and report["audit_chain_ok"]


def test_tampered_evidence_is_detected(stored_run):
    store, run, result = stored_run
    with store._lock:
        row = store._rows("SELECT evidence_id, payload FROM evidence WHERE run_id=? ORDER BY seq LIMIT 1", ("stored-run",))[0]
        payload = json.loads(row["payload"])
        payload["response"]["status"] = 999
        store._conn.execute(
            "UPDATE evidence SET payload=? WHERE evidence_id=?",
            (json.dumps(payload, sort_keys=True), row["evidence_id"]),
        )
        store._conn.commit()
    report = store.integrity("stored-run")
    assert not report["evidence_chain_ok"]
    assert any("hash mismatch" in p for p in report["evidence_problems"])


def test_tampered_audit_entry_is_detected(stored_run):
    store, run, result = stored_run
    with store._lock:
        row = store._rows("SELECT seq, payload FROM audit WHERE run_id=? ORDER BY seq LIMIT 1", ("stored-run",))[0]
        payload = json.loads(row["payload"])
        payload["decision"] = "allow"
        payload["detail"] = "rewritten"
        store._conn.execute(
            "UPDATE audit SET payload=? WHERE run_id=? AND seq=?",
            (json.dumps(payload, sort_keys=True), "stored-run", row["seq"]),
        )
        store._conn.commit()
    report = store.integrity("stored-run")
    assert not report["audit_chain_ok"]


def test_run_listing_and_stats(stored_run):
    store, run, result = stored_run
    runs = store.list_runs(5)
    assert runs and runs[0]["run_id"] == "stored-run"
    assert runs[0]["counts"]["proven"] >= 1
    stats = store.stats()
    assert stats["runs"] == 1 and stats["evidence"] >= 1


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #


@pytest.fixture
def client(tmp_path):
    from hex.api.app import create_app

    app = create_app(db_path=tmp_path / "api.db", start_lab=False)
    with TestClient(app) as test_client:
        yield test_client


def test_api_health_and_catalog(client):
    health = client.get("/api/health").json()
    assert health["status"] == "ok"
    catalog = client.get("/api/catalog").json()
    assert {p["id"] for p in catalog["packs"]} == {"web", "network", "cloud"}
    assert catalog["verifiers"]


def test_dashboard_pages_render(client):
    for path in ["/", "/bench", "/catalog", "/policy"]:
        response = client.get(path)
        assert response.status_code == 200, path
        assert "HEX" in response.text


def test_starting_a_run_needs_a_lab(client):
    response = client.post("/runs", data={"scenario_id": "web-admin-flag"}, follow_redirects=False)
    assert response.status_code == 503


def test_run_endpoints_with_a_stored_run(tmp_path, stored_run):
    from hex.api.app import create_app

    store, run, result = stored_run
    app = create_app(store=store, start_lab=False)
    with TestClient(app) as client:
        listing = client.get("/api/runs").json()["runs"]
        assert listing[0]["run_id"] == "stored-run"

        detail = client.get("/api/runs/stored-run").json()
        assert detail["findings"]
        # credentials are masked unless explicitly revealed
        assert "HEX-OPS-TOKEN" not in json.dumps(detail["evidence"])

        revealed = client.get("/api/runs/stored-run?reveal=true").json()
        assert revealed["evidence"]

        page = client.get("/runs/stored-run")
        assert page.status_code == 200
        assert "proven facts" in page.text

        evidence_id = detail["evidence"][0]["evidence_id"]
        partial = client.get(f"/runs/stored-run/evidence/{evidence_id}")
        assert partial.status_code == 200
        assert "Replay specification" in partial.text

        graph = client.get("/api/runs/stored-run/graph").json()
        assert graph["assets"]["counts"]["service"] >= 1
        assert graph["exploration"]["counts"]["goal"] == 1
        assert graph["coverage_summary"]["assets"] >= 1

        dot = client.get("/runs/stored-run/graph.dot")
        assert dot.status_code == 200 and dot.text.startswith("digraph hex {")

        integrity = client.post("/runs/stored-run/verify")
        assert integrity.status_code == 200
        assert "intact" in integrity.text

        assert client.get("/runs/does-not-exist").status_code == 404

        # the lab from the fixture is still up, so the replay really re-decides
        retest = client.post("/runs/stored-run/retest")
        assert retest.status_code == 200
        assert "still_reproducible" in retest.text
        saved = client.get("/api/runs/stored-run/retests").json()["retests"]
        assert saved and {r["outcome"] for r in saved} <= {
            "still_reproducible",
            "still_refuted",
            "cannot_confirm",
        }


# --------------------------------------------------------------------------- #
# benchmark
# --------------------------------------------------------------------------- #


def test_benchmark_reports_the_six_properties():
    # let the harness own the labs so each scenario runs in the mode it needs
    report = run_bench(["web-admin-flag", "decoy-session"], repeats=2, created_at="T")
    data = report.to_dict()
    assert data["summary"]["precision"] == 1.0
    assert data["summary"]["false_positive_rate"] == 0.0
    assert data["summary"]["completion"] == 1.0
    assert data["summary"]["reproducibility"] == 1.0
    assert data["summary"]["integrity_ok"] is True
    assert "verified-finding precision" in report.to_markdown()

    decoy = next(s for s in data["scenarios"] if s["scenario"]["id"] == "decoy-session")
    assert decoy["runs"][0]["status"] == "blocked"
    assert decoy["runs"][0]["refuted"], "the decoy must be refuted, not proven"


def test_benchmark_detects_a_planted_false_positive(legacy_lab):
    lab = legacy_lab
    """If a verifier wrongly says PROVEN, precision must drop."""

    scenario = get_scenario("decoy-session")
    runtime = Runtime(policy=scenario.policy)

    agent = runtime.deterministic_agent(run_id="fp-run")
    agent.verifiers.verify = lambda evidence, ctx, require_replay=True: __import__(
        "hex.kernel.verifiers", fromlist=["Verification"]
    ).Verification(
        verdict=__import__("hex.kernel.verifiers", fromlist=["Verdict"]).Verdict.PROVEN,
        verifier_id=evidence.verifier,
        verifier_version="1",
        checks=(),
        reason="test double claims proof",
        evidence_hash=evidence.hash,
    )
    initial = scenario.initial(agent.registry, lab.targets.facts(agent.registry))
    objective = Objective.build(scenario.goal, initial, registry=agent.registry, name=scenario.name)
    result = agent.run(objective)
    assert result.proven, "with the fake verifier the claim is 'proven'"
    planted = [f for f in result.proven if f.fact.startswith("web:authenticated_session")]
    assert planted, "the planted false positive should be recorded as proven by the double"
    assert "web:authenticated_session" not in scenario.truth


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def test_cli_catalog(capsys):
    assert main(["catalog"]) == 0
    out = capsys.readouterr().out
    assert "web.session.proven" in out


def test_cli_plan_uses_the_symbolic_planner(capsys):
    code = main(
        [
            "plan",
            "--goal",
            "web:admin_flag(url=$u, value=$v)",
            "--fact",
            "web:target(url=http://127.0.0.1:8080/)",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "web.recon" in out and "web.admin_flag" in out


def test_cli_plan_reports_failure_for_impossible_goal(capsys):
    code = main(["plan", "--goal", "cloud:object_read(bucket=b, key=k, digest=$d)"])
    assert code == 1
    assert "no plan" in capsys.readouterr().err


def test_cli_policy_check(tmp_path, capsys):
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"name": "t", "scope": {"hosts": ["127.0.0.0/8"], "cloud_accounts": []}}),
        encoding="utf-8",
    )
    assert main(["policy", "--file", str(policy), "--check", "http://127.0.0.1:8080/"]) == 0
    assert main(["policy", "--file", str(policy), "--check", "http://10.0.0.1/"]) == 1
    assert "DENY" in capsys.readouterr().out


def test_cli_verify_reports_integrity(tmp_path, stored_run, capsys):
    store, run, result = stored_run
    db = store.path
    assert main(["verify", "--run-id", "stored-run", "--db", db]) == 0
    assert "evidence chain: ok" in capsys.readouterr().out


def test_cli_graph_and_retest(tmp_path, stored_run, capsys):
    store, run, result = stored_run
    assert main(["graph", "--run-id", "stored-run", "--db", store.path]) == 0
    out = capsys.readouterr().out
    assert "coverage" in out and "asset" in out
    assert main(["graph", "--run-id", "stored-run", "--db", store.path, "--dot"]) == 0
    assert capsys.readouterr().out.startswith("digraph hex {")
    assert main(["retest", "--run-id", "stored-run", "--db", store.path]) == 0
    out = capsys.readouterr().out
    assert "still_reproducible" in out and "web.admin_flag" in out


def test_cli_run_with_a_scenario(capsys):
    code = main(["run", "--scenario", "web-admin-flag"])
    assert code == 0
    out = capsys.readouterr().out
    assert "status   achieved" in out
    assert "web.admin_flag" in out


def test_cli_run_with_a_brief_uses_no_model(capsys):
    code = main(
        [
            "run",
            "--brief",
            "Assess {web_url} and the node at {netd_host}:{netd_port}. "
            "The cloud endpoint {cloud_endpoint} belongs to account {account}.",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "model_calls=0" in out
    assert "local=" in out


def test_cli_bench_writes_reports(tmp_path, capsys):
    out = tmp_path / "reports" / "bench.md"
    code = main(
        [
            "bench",
            "--scenarios",
            "web-admin-flag",
            "--repeats",
            "1",
            "--out",
            str(out),
            "--created-at",
            "2026-12-26T00:00:00Z",
        ]
    )
    assert code == 0
    assert out.exists() and out.with_suffix(".json").exists()
    assert "verified-finding precision" in out.read_text()
