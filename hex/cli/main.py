"""HEX command line interface.

    hex catalog                      # facts, actions, verifiers, packs
    hex plan --goal ... --fact ...   # symbolic plan only, nothing executed
    hex run --scenario chain-cross-domain
    hex run --brief "Assess http://127.0.0.1:8080/ ..."     # open-ended
    hex graph --run-id RUN --dot                          # assets + lineage
    hex retest --run-id RUN                               # replay and re-decide
    hex bench --repeats 2            # the six measured properties
    hex verify --run-id RUN          # re-check evidence + audit chains
    hex policy --file policy.json --check-url http://127.0.0.1:8080/
    hex serve                        # dashboard on http://127.0.0.1:8000
    hex lab                          # the disposable lab services, standalone
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Sequence

from ..bench.harness import BenchReport, run_bench
from ..bench.scenarios import SCENARIOS, get_scenario, scenario_ids
from ..kernel.engine import Objective, RunResult
from ..kernel.graph import render_dot
from ..kernel.policy import Policy, policy_for_targets
from ..kernel.retest import retest_run, verdicts_from_run
from ..lab.harness import Lab
from ..report import pentest_report
from ..runtime import Runtime
from ..store import Store

__all__ = ["main"]


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def _print_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> None:
    widths = [len(h) for h in headers]
    cells = [[str(c) for c in row] for row in rows]
    for row in cells:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    print("  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)))
    print("  ".join("-" * w for w in widths))
    for row in cells:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))


def _policy_from_args(args: argparse.Namespace) -> Policy:
    if getattr(args, "policy", None):
        return Policy.from_file(args.policy)
    hosts = list(args.allow_host or [])
    accounts = list(args.allow_account or [])
    if not hosts and not accounts:
        hosts = ["127.0.0.0/8"]
    return Policy(
        name="cli",
        scope={"hosts": hosts, "cloud_accounts": accounts, "ports": list(args.allow_port or [])},
    )


def _run_result_json(result: RunResult, registry) -> dict:
    return result.to_dict(reveal=True, registry=registry)


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #


def cmd_catalog(args: argparse.Namespace) -> int:
    catalog = Runtime().catalog()
    if args.json:
        print(json.dumps(catalog, indent=2))
        return 0
    print("Capability packs")
    for pack in catalog["packs"]:
        print(f"  {pack['id']:<9} v{pack['version']}  domains={','.join(pack['domains'])}")
        print(f"            {pack['description']}")
    print("\nActions")
    _print_table(
        ["action", "domain", "risk", "cost", "verifier"],
        [[a["id"], a["domain"], a["risk"], a["cost"], a["verifier"]] for a in catalog["actions"]],
    )
    print("\nVerifiers")
    _print_table(["verifier", "version", "kinds"], [[v["id"], v["version"], ",".join(v["kinds"])] for v in catalog["verifiers"]])
    print(f"\n{len(catalog['facts'])} registered facts")
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    policy = _policy_from_args(args)
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy)
    initial = [agent.registry.parse(f) for f in (args.fact or [])]
    objective = Objective.build(args.goal, initial, registry=agent.registry, name="cli-plan")
    plan = agent.planner.plan(
        objective.goal,
        objective.initial,
        max_depth=args.depth,
        avoid=frozenset(),
    )
    if args.json:
        print(json.dumps(plan.to_dict(agent.registry), indent=2))
        return 0 if plan else 1
    if not plan:
        print(f"no plan: {plan.reason}", file=sys.stderr)
        return 1
    print(f"goal: {objective.goal.render(agent.registry)}")
    print(f"cost: {plan.cost}  steps: {len(plan.steps)}  domains: {' -> '.join(plan.domains)}")
    _print_table(
        ["#", "action", "domain", "risk", "bindings", "effects", "deps"],
        [
            [
                step.index,
                step.action_id,
                step.domain,
                step.risk.value,
                ", ".join(f"{k}={v}" for k, v in step.bindings.items()),
                " | ".join(e.render(agent.registry) for e in step.effects),
                ",".join(step.deps) or "-",
            ]
            for step in plan.steps
        ],
    )
    if args.dot:
        print()
        print(plan.to_dot(agent.registry))
    return 0


def cmd_scenarios(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps([SCENARIOS[s].to_dict() for s in scenario_ids()], indent=2))
        return 0
    for scenario_id in scenario_ids():
        scenario = SCENARIOS[scenario_id]
        print(f"{scenario.id}\n  {scenario.name}\n  goal: {scenario.goal}")
        print(f"  expects: {scenario.expect_status}   lab mode: {scenario.lab_mode}\n")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    store = Store(args.db) if args.db else None
    lab = Lab().start()
    result = None
    objective = None
    brief = ""
    try:
        if args.scenario:
            scenario = get_scenario(args.scenario)
            policy = scenario.policy
            agent = Runtime(
                policy=policy, store=store, llm_mode=args.llm_mode
            ).agent(policy=policy, deterministic=False)
            initial = scenario.initial(agent.registry, lab.targets.facts(agent.registry))
            objective = Objective.build(
                scenario.goal, initial, registry=agent.registry, name=scenario.name
            )
        elif args.brief:
            policy = _policy_from_args(args)
            agent = Runtime(
                policy=policy, store=store, llm_mode=args.llm_mode
            ).agent(policy=policy, deterministic=False)
            brief = (
                args.brief.replace("{web_url}", str(lab.targets.web_url))
                .replace("{netd_host}", str(lab.targets.netd_host))
                .replace("{netd_port}", str(lab.targets.netd_port))
                .replace("{cloud_endpoint}", str(lab.targets.cloud_endpoint))
                .replace("{account}", str(lab.targets.account))
            )
        else:
            if not args.goal:
                print("need --scenario, --goal or --brief", file=sys.stderr)
                return 2
            policy = _policy_from_args(args)
            agent = Runtime(
                policy=policy, store=store, llm_mode=args.llm_mode
            ).agent(policy=policy, deterministic=False)
            facts = list(lab.targets.facts(agent.registry))
            for text in args.fact or []:
                facts.append(agent.registry.parse(text))
            objective = Objective.build(
                args.goal, facts, registry=agent.registry, name="cli"
            )
        workers = max(1, int(getattr(args, "workers", 1) or 1))
        result = (
            agent.run_open_ended(brief, workers=workers)
            if brief
            else agent.run(objective, workers=workers)
        )
    finally:
        lab.stop()

    if args.json:
        print(json.dumps(_run_result_json(result, agent.registry), indent=2))
    else:
        print(f"run      {result.run_id}")
        print(f"status   {result.status}  ({result.reason})")
        if result.workers:
            domains = sorted({s.domain for s in result.steps})
            print(f"frontier {len(result.steps)} intent(s) over {len(domains)} domain(s), "
                  f"domains {' -> '.join(domains)}")
        else:
            print(f"plan     {len(result.plan.steps) if result.plan else 0} steps, domains "
                  f"{' -> '.join(result.plan.domains) if result.plan else '-'}")
        print(f"budget   {result.budget['steps']} steps, {result.budget['requests']} requests, "
              f"{result.budget['cost']:.2f} cost units")
        if result.workers:
            print(
                f"workers  {result.workers['workers']} · {result.workers['waves']} wave(s) · "
                f"{result.workers['claimed']} intent(s) · "
                f"{result.workers['throughput']} intents/s · "
                f"busy {result.workers['busy_by_worker']}"
            )
        usage = result.llm or {}
        print(
            f"llm      mode={usage.get('mode', '-')} model_calls={usage.get('model_calls', 0)} "
            f"local={usage.get('local_resolutions', 0)} tokens={usage.get('tokens', 0)}"
        )
        print()
        _print_table(
            ["#", "action", "status", "verdict", "note"],
            [
                [s.index, s.action_id, s.status, s.verdict or "-", s.reason[:70]]
                for s in result.steps
            ],
        )
        print("\nfindings")
        for finding in result.findings:
            mark = {"proven": "+", "refuted": "-", "inconclusive": "?"}.get(finding.verdict, " ")
            print(f"  [{mark}] {finding.verdict:<12} {finding.fact}")
            if finding.verdict != "proven":
                print(f"        {finding.reason}")
        integrity = result.integrity()
        print(
            f"\nevidence chain {'ok' if integrity['evidence_chain_ok'] else 'BROKEN'} · "
            f"audit chain {'ok' if integrity['audit_chain_ok'] else 'BROKEN'} · "
            f"fingerprint {result.fingerprint[:16]}"
        )
        if store is not None:
            print(f"stored in {args.db} (dashboard: hex serve --db {args.db})")
    return 0 if result.status in {"achieved", "blocked", "refused", "budget_exhausted"} else 1


def cmd_bench(args: argparse.Namespace) -> int:
    store = Store(args.db) if args.db else None
    scenarios = args.scenarios.split(",") if args.scenarios else None
    report: BenchReport = run_bench(
        scenarios,
        repeats=args.repeats,
        store=store,
        deterministic=not args.live,
        created_at=args.created_at or "",
    )
    markdown = report.to_markdown()
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown, encoding="utf-8")
        json_path = out.with_suffix(".json")
        json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(markdown)
        if args.out:
            print(f"\nwritten to {args.out} and {Path(args.out).with_suffix('.json')}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    store = Store(args.db)
    report = store.integrity(args.run_id)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"run {args.run_id}")
        print(f"  evidence chain: {'ok' if report['evidence_chain_ok'] else 'BROKEN'} "
              f"({report['evidence_count']} objects)")
        print(f"  audit chain:    {'ok' if report['audit_chain_ok'] else 'BROKEN'} "
              f"({report['audit_count']} entries)")
        for problem in report["evidence_problems"] + report["audit_problems"]:
            print(f"  ! {problem}")
    return 0 if report["evidence_chain_ok"] and report["audit_chain_ok"] else 1


def cmd_policy(args: argparse.Namespace) -> int:
    policy = Policy.from_file(args.file) if args.file else _policy_from_args(args)
    if args.json or not args.check:
        print(policy.to_json())
        return 0
    runtime = Runtime(policy=policy)
    engine = runtime.agent(policy=policy).policy_engine
    decision = engine.check_targets([{"kind": "url", "value": args.check}], action="cli-policy")
    print(f"{'ALLOW' if decision.allowed else 'DENY '} {args.check}  ({decision.rule_id}: {decision.reason})")
    return 0 if decision.allowed else 1


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from ..api.app import create_app

    app = create_app(db_path=args.db)
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
    return 0


def cmd_lab(args: argparse.Namespace) -> int:
    import asyncio

    import uvicorn

    from ..lab.cloudmock import create_app as cloud_app
    from ..lab.netd import serve as netd_serve
    from ..lab.webapp import create_app as web_app

    print(f"web   http://127.0.0.1:{args.web_port}/")
    print(f"cloud http://127.0.0.1:{args.cloud_port}/v1")
    print(f"netd  tcp://127.0.0.1:{args.tcp_port}")
    if args.only == "web":
        uvicorn.run(web_app(args.mode), host=args.host, port=args.web_port, log_level="info")
        return 0
    if args.only == "cloud":
        uvicorn.run(cloud_app(), host=args.host, port=args.cloud_port, log_level="info")
        return 0
    if args.only == "netd":
        asyncio.run(netd_serve(args.host, args.tcp_port))
        return 0
    print("use --only web|cloud|netd (docker-compose runs each in its own container)")
    return 2


def cmd_graph(args: argparse.Namespace) -> int:
    store = Store(args.db)
    run = store.get_run(args.run_id)
    if run is None:
        print(f"no such run: {args.run_id}", file=sys.stderr)
        return 1
    graph = run["result"].get("graph") or {}
    if not graph:
        print("this run has no graph (re-run it with this version of HEX)", file=sys.stderr)
        return 1
    if args.dot:
        print(render_dot(graph, label=f"run {args.run_id}"))
        return 0
    if args.json:
        print(json.dumps(graph, indent=2))
        return 0
    counts = graph["assets"]["counts"]
    summary = graph["coverage_summary"]
    print(f"run      {args.run_id}  ({graph.get('status', '-')})")
    print("assets   " + ", ".join(f"{k}={v}" for k, v in counts.items() if v))
    print(f"coverage {summary['tested']} / {summary['assets']} assets touched")
    nodes = graph["exploration"]["counts"]
    print("lineage  " + ", ".join(f"{k}={v}" for k, v in nodes.items()))
    print()
    _print_table(
        ["asset", "kind", "tested"],
        [[c["value"], c["kind"], "yes" if c["tested"] else "-"] for c in graph["coverage"]],
    )
    if args.show_nodes:
        print()
        _print_table(
            ["#", "kind", "label", "status", "assets"],
            [
                [i, n["kind"], n["label"][:60], n["status"], len(n["assets"])]
                for i, n in enumerate(graph["exploration"]["nodes"])
            ],
        )
    return 0


def cmd_retest(args: argparse.Namespace) -> int:
    from ..kernel.policy import Policy

    store = Store(args.db)
    run = store.get_run(args.run_id)
    if run is None:
        print(f"no such run: {args.run_id}", file=sys.stderr)
        return 1
    try:
        policy = Policy.model_validate(run["policy_doc"])
    except Exception:
        policy = _policy_from_args(args)
    evidence = store.evidence(args.run_id)
    if not evidence:
        print("this run recorded no evidence", file=sys.stderr)
        return 1
    verdicts = {f.get("evidence_id", ""): f.get("verdict", "") for f in run["findings"]}
    agent = Runtime(policy=policy).agent(policy=policy, run_id=f"retest-{args.run_id}")
    outcomes = retest_run(
        evidence,
        agent=agent,
        evidence_ids=args.evidence or None,
        verdicts=verdicts,
        checked_at=_now_iso(),
    )
    store.save_retests(args.run_id, outcomes)
    if args.json:
        print(json.dumps([o.to_dict() for o in outcomes], indent=2))
        return 0
    _print_table(
        ["evidence", "action", "outcome", "detail"],
        [[o.evidence_id[:16], o.action_id, o.outcome, o.detail[:60]] for o in outcomes],
    )
    counts: dict[str, int] = {}
    for outcome in outcomes:
        counts[outcome.outcome] = counts.get(outcome.outcome, 0) + 1
    print("\n" + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    return 0


def cmd_pentest(args: argparse.Namespace) -> int:
    """Point HEX at real targets and produce a report you can defend."""
    if not args.target and not args.policy and not args.fact:
        print(
            "need --target (repeatable), --fact, and/or --policy",
            file=sys.stderr,
        )
        return 2
    if args.policy:
        policy = Policy.from_file(args.policy)
    else:
        # scope covers the targets named *and* any target-shaped values in the
        # facts handed over: the operator should not have to say it twice
        named = list(args.target or ()) + _targets_from_facts(args.fact or ())
        policy = policy_for_targets(
            named,
            accounts=args.account or (),
            allow_invalid_tls=not args.verify_tls,
        )
    if policy.allow_invalid_tls and not args.verify_tls:
        print(
            "note: TLS certificate verification is disabled for this scan "
            "(an invalid certificate is a finding, not a refusal); "
            "pass --verify-tls to require valid certificates",
            file=sys.stderr,
        )
    store = Store(args.db) if args.db else None
    runtime = Runtime(policy=policy, store=store, llm_mode=args.llm_mode)
    agent = runtime.agent(policy=policy, run_id=args.run_id, deterministic=args.deterministic)
    facts = list(_facts_from_targets(agent.registry, args.target or []))
    for text in args.fact or []:
        facts.append(agent.registry.parse(text))
    if not facts:
        print("no initial facts: pass --target URL | HOST:PORT [--cloud-endpoint ...]", file=sys.stderr)
        return 2

    started = time.monotonic()
    result = agent.explore(
        facts,
        name=args.name,
        workers=max(1, int(args.workers)),
    )
    elapsed = time.monotonic() - started

    retests: list[dict] = []
    if args.retest and store is not None:
        evidence = store.evidence(result.run_id)
        outcomes = retest_run(evidence, agent=agent, verdicts=verdicts_from_run(result))
        store.save_retests(result.run_id, outcomes)
        retests = [o.to_dict() for o in outcomes]

    report = pentest_report(
        result,
        scope={
            **policy.scope.model_dump(mode="json"),
            "default_effect": policy.default_effect,
            "allow_invalid_tls": policy.allow_invalid_tls,
        },
        retests=retests,
        workers=max(1, int(args.workers)),
        reveal=bool(args.reveal),
        command="hex " + " ".join(sys.argv[1:]) if sys.argv[1:] else "",
    )
    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(report + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(_run_result_json(result, agent.registry), indent=2))
    else:
        print(report)
        if args.out:
            print(f"\nreport written to {args.out}", file=sys.stderr)
    print(
        f"\n{len(result.proven)} proven · {len(result.refuted)} refuted · "
        f"{len(result.evidence)} evidence objects · {elapsed:.2f}s · "
        f"{result.workers.get('throughput', 0)} intents/s across "
        f"{result.workers.get('workers', 1)} worker(s)",
        file=sys.stderr,
    )
    return 0 if result.status in {"achieved", "blocked", "budget_exhausted", "explored"} else 1


def _targets_from_facts(texts: Sequence[str]) -> list[str]:
    """Pull host/url/port-shaped arguments out of ``domain:predicate(k=v, …)``."""
    out: list[str] = []
    for text in texts:
        body = str(text).strip()
        if "(" not in body or not body.endswith(")"):
            continue
        inner = body[body.index("(") + 1 : -1]
        values: dict[str, str] = {}
        for part in inner.split(","):
            key, _, value = part.partition("=")
            values[key.strip()] = value.strip()
        host = values.get("host", "")
        port = values.get("port", "")
        url = values.get("url", "")
        if url:
            out.append(url)
        elif host and port:
            out.append(f"{host}:{port}")
        elif host:
            out.append(host)
        elif values.get("account"):
            out.append(values["account"])
    return out


def _facts_from_targets(registry, targets: Sequence[str]) -> list:
    """Turn operator targets into typed facts (the same shapes the packs expect)."""

    facts = []
    for raw in targets:
        text = str(raw).strip()
        if not text:
            continue
        if "://" in text:
            facts.append(registry.make("web", "target", text))
            continue
        host, _, port = text.partition(":")
        if port.isdigit() and registry.has("network", "target"):
            facts.append(registry.make("network", "target", host, port))
        elif registry.has("web", "target"):
            facts.append(registry.make("web", "target", f"http://{text}/"))
    return facts


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hex", description="proof-first autonomous pentesting agent")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("catalog", help="list packs, actions, verifiers and facts")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_catalog)

    p = sub.add_parser("scenarios", help="list benchmark scenarios")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scenarios)

    p = sub.add_parser("plan", help="produce a symbolic plan without executing it")
    p.add_argument("--goal", required=True, help="goal fact pattern, e.g. 'web:admin_flag(url=$u, value=$v)'")
    p.add_argument("--fact", action="append", help="known fact (repeatable), e.g. 'web:target(url=http://127.0.0.1:8080/)'")
    p.add_argument("--policy", help="policy JSON/TOML file")
    p.add_argument("--allow-host", action="append")
    p.add_argument("--allow-account", action="append")
    p.add_argument("--allow-port", action="append", type=int)
    p.add_argument("--depth", type=int, default=12)
    p.add_argument("--dot", action="store_true", help="also print Graphviz source")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("run", help="run the agent against the disposable lab")
    p.add_argument("--scenario", choices=scenario_ids())
    p.add_argument("--goal")
    p.add_argument("--brief", help="free-text operator brief (open-ended mode)")
    p.add_argument("--llm-mode", choices=["local", "local-first", "model"], default="local-first")
    p.add_argument("--fact", action="append")
    p.add_argument("--policy")
    p.add_argument("--allow-host", action="append")
    p.add_argument("--allow-account", action="append")
    p.add_argument("--allow-port", type=int, action="append")
    p.add_argument("--db", help="sqlite path to store the run")
    p.add_argument("--workers", type=int, default=1,
                   help="parallel workers (1 = deterministic sequential drive)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("bench", help="run the benchmark and print the report")
    p.add_argument("--scenarios", help="comma separated scenario ids")
    p.add_argument("--repeats", type=int, default=2)
    p.add_argument("--db", help="sqlite path to store results")
    p.add_argument("--out", help="write markdown (and .json) report here")
    p.add_argument("--created-at", help="timestamp to record in the report")
    p.add_argument("--live", action="store_true", help="use the wall clock instead of the frozen clock")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_bench)

    p = sub.add_parser("verify", help="re-check a stored run's evidence and audit chains")
    p.add_argument("--run-id", required=True)
    p.add_argument("--db", default=".hex/hex.db")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("policy", help="show the policy, or check one target against it")
    p.add_argument("--file")
    p.add_argument("--allow-host", action="append")
    p.add_argument("--allow-account", action="append")
    p.add_argument("--allow-port", type=int, action="append")
    p.add_argument("--check", help="URL to check against the policy")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_policy)

    p = sub.add_parser("serve", help="serve the dashboard")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--db", default=".hex/hex.db")
    p.add_argument("--log-level", default="info")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("pentest", help="run a parallel, proof-first pentest against targets")
    p.add_argument("--target", action="append", help="URL or HOST:PORT (repeatable); defines scope")
    p.add_argument("--account", action="append", help="cloud account in scope (repeatable)")
    p.add_argument("--fact", action="append", help="extra initial fact (repeatable)")
    p.add_argument("--policy", help="policy file (default: scope derived from --target)")
    p.add_argument("--workers", type=int, default=4, help="parallel workers (default 4)")
    p.add_argument("--name", default="pentest", help="name for the run")
    p.add_argument("--db", default=".hex/hex.db")
    p.add_argument("--out", help="write the markdown report here")
    p.add_argument("--retest", action="store_true", help="retest every claim right away")
    p.add_argument("--reveal", action="store_true", help="do not mask credentials in the report")
    p.add_argument("--verify-tls", action="store_true",
                   help="refuse to talk to endpoints whose certificate does not validate")
    p.add_argument("--run-id", help="run id to record (default: generated)")
    p.add_argument("--deterministic", action="store_true", help="frozen clock + deterministic nonces")
    p.add_argument("--llm-mode", choices=["local", "local-first", "model"], default="local-first")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_pentest)

    p = sub.add_parser("graph", help="show a stored run's asset and lineage graphs")
    p.add_argument("--run-id", required=True)
    p.add_argument("--db", default=".hex/hex.db")
    p.add_argument("--dot", action="store_true", help="print Graphviz source")
    p.add_argument("--nodes", dest="show_nodes", action="store_true", help="list lineage nodes")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_graph)

    p = sub.add_parser("retest", help="replay a stored run's evidence and re-decide")
    p.add_argument("--run-id", required=True)
    p.add_argument("--evidence", action="append", help="only this evidence id (repeatable)")
    p.add_argument("--db", default=".hex/hex.db")
    p.add_argument("--policy", help="override the stored policy when retesting")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_retest)

    p = sub.add_parser("lab", help="run lab services standalone (used by docker-compose)")
    p.add_argument("--only", choices=["web", "cloud", "netd"])
    p.add_argument("--mode", default="modern")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--web-port", type=int, default=8080)
    p.add_argument("--cloud-port", type=int, default=8081)
    p.add_argument("--tcp-port", type=int, default=2222)
    p.set_defaults(func=cmd_lab)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
