"""The dual graph: assets derived by the program, lineage derived from verdicts."""

from __future__ import annotations

import json

from hex.bench.harness import run_scenario
from hex.bench.scenarios import get_scenario
from hex.kernel.graph import (
    AssetGraph,
    ExplorationGraph,
    asset_key,
    build_run_graph,
    infer_kinds,
    render_dot,
)


class _Fact:
    """Minimal stand-in for a fact (args + domain/predicate only)."""

    def __init__(self, domain, predicate, *args):
        self.domain = domain
        self.predicate = predicate
        self.args = args


def test_a_url_becomes_ip_service_app_and_endpoint():
    graph = AssetGraph()
    keys = graph.ingest_fact(_Fact("web", "target", "http://10.1.2.3:8080/admin"), ("url",))

    assert keys == ("endpoint:http://10.1.2.3:8080/admin",)
    kinds = {a.kind for a in graph.assets}
    assert kinds == {"ip", "service", "app", "endpoint"}
    # parents are computed by the program: ip -> service -> app -> endpoint
    endpoint = graph.get(asset_key("endpoint", "http://10.1.2.3:8080/admin"))
    app = graph.get(endpoint.parent)
    service = graph.get(app.parent)
    assert service.kind == "service" and service.value == "10.1.2.3:8080"
    assert graph.get(service.parent).kind == "ip"
    assert {(e["source"], e["target"]) for e in graph.edges} >= {
        ("ip:10.1.2.3", "service:10.1.2.3:8080"),
        ("service:10.1.2.3:8080", "app:http://10.1.2.3:8080"),
    }


def test_a_host_and_port_in_one_fact_describe_one_service():
    graph = AssetGraph()
    graph.ingest_fact(_Fact("network", "service", "10.0.0.5", "2222", "banner"), ("host", "port", "text"))
    assert [a.kind for a in graph.assets] == ["ip", "service"]
    assert graph.get(asset_key("service", "10.0.0.5:2222")).value == "10.0.0.5:2222"


def test_subdomains_hang_off_a_root_domain():
    graph = AssetGraph()
    graph.ingest_fact(_Fact("web", "target", "https://api.shop.example.com/"), ("url",))
    assert graph.get(asset_key("root_domain", "example.com")) is not None
    sub = graph.get(asset_key("subdomain", "api.shop.example.com"))
    assert sub.parent == asset_key("root_domain", "example.com")


def test_buckets_accounts_and_principals_are_assets():
    graph = AssetGraph()
    graph.ingest_fact(_Fact("cloud", "access_key", "acme-prod", "ops", "AKIA1"), ("account", "principal", "text"))
    graph.ingest_fact(_Fact("cloud", "object_read", "private", "flag.txt", "abc"), ("bucket", "key", "text"))
    kinds = {a.kind for a in graph.assets}
    assert {"account", "identity", "bucket"} <= kinds
    assert graph.get(asset_key("identity", "ops")) is not None


def test_assets_are_deduplicated_and_attributes_merge():
    graph = AssetGraph()
    for _ in range(3):
        graph.ingest_fact(_Fact("web", "target", "http://127.0.0.1:8080/"), ("url",))
    assert len(graph.of_kind("endpoint")) == 1
    assert len(graph.of_kind("service")) == 1
    # and a second fact can add an attribute to the same node
    graph.add("endpoint", "http://127.0.0.1:8080/", path="/")
    assert dict(graph.of_kind("endpoint")[0].attributes)["path"] == "/"


def test_infer_kinds_is_a_fallback_not_a_guess():
    assert infer_kinds("web", "target", ["http://x/"]) == ("url",)
    assert infer_kinds("network", "service", ["10.0.0.1", "22", "x"]) == ("host", "port", "text")
    # unknown predicates fall back to shape-based inference
    assert infer_kinds("mystery", "thing", ["http://x/", "10.0.0.1", "22", "text"]) == (
        "url",
        "host",
        "port",
        "text",
    )


def test_exploration_graph_links_intent_to_fact_to_goal():
    graph = ExplorationGraph()
    graph.add_node("goal", "goal", "cloud:object_read(...)", status="achieved")
    graph.add_node("i1", "intent", "cloud.read_object", status="proven")
    graph.add_node("f1", "fact", "cloud:object_read(bucket=private, key=flag.txt)", status="proven")
    graph.add_node("c1", "finding", "private object read", status="critical")
    graph.relate("goal", "i1", "spawns")
    graph.relate("i1", "f1", "yields")
    graph.relate("f1", "i1", "derived_from")
    graph.relate("f1", "c1", "yields")
    graph.relate("c1", "goal", "proves")
    graph.anchor("f1", ["bucket:private"])
    assert {e["relation"] for e in graph.edges} == {"spawns", "yields", "derived_from", "proves"}
    assert graph.anchors == {"f1": ["bucket:private"]}


def test_run_graph_from_a_real_run(chain_agent, lab):
    agent, objective = chain_agent
    result = agent.run(objective)
    graph = build_run_graph(result, kinds_of=agent._fact_kinds)

    data = graph.to_dict()
    assert data["status"] == "achieved"
    assert data["assets"]["counts"]["service"] >= 2
    assert data["assets"]["counts"]["identity"] >= 1
    # every step is an intent, every proven claim proves the goal
    assert data["exploration"]["counts"]["intent"] == len(result.steps)
    proves = [e for e in data["exploration"]["edges"] if e["relation"] == "proves"]
    assert len(proves) == len(result.proven)
    assert all(edge["target"] == "goal" for edge in proves)
    # the refuted decoy leaves a hint, never a finding
    hints = graph.exploration.of_kind("hint")
    assert hints and "session_guess" in hints[0].label
    assert data["coverage_summary"]["tested"] > 0
    assert data["coverage_summary"]["tested"] <= data["coverage_summary"]["assets"]


def test_run_graph_is_deterministic(chain_agent):
    agent, objective = chain_agent
    result = agent.run(objective)
    first = json.dumps(build_run_graph(result, kinds_of=agent._fact_kinds).to_dict(), sort_keys=True)
    second = json.dumps(build_run_graph(result, kinds_of=agent._fact_kinds).to_dict(), sort_keys=True)
    assert first == second


def test_graph_dot_renderers_agree(chain_agent):
    agent, objective = chain_agent
    result = agent.run(objective)
    graph = build_run_graph(result)
    dot = graph.to_dot()
    stored = json.loads(json.dumps(graph.to_dict()))
    assert dot.startswith("digraph hex {")
    assert "cluster_assets" in dot
    assert "spawns" in dot
    rerendered = render_dot(stored, label="run x")
    assert rerendered.startswith("digraph hex {")
    assert "spawns" in rerendered
    assert "arrowhead=none" in rerendered  # anchors


def test_graph_is_persisted_with_the_run(tmp_path, lab):
    from hex.store import Store

    store = Store(tmp_path / "g.db")
    scenario = get_scenario("chain-cross-domain")
    run_scenario(scenario, lab=lab, store=store, run_id="graph-run")
    stored = store.get_run("graph-run")
    assert stored["result"]["graph"]["assets"]["counts"]["service"] >= 1
    assert stored["result"]["graph"]["exploration"]["counts"]["goal"] == 1
