"""FastAPI + Jinja2 + HTMX dashboard.

Two faces on one app:

* an HTML dashboard (server-rendered, HTMX for the small interactions) that shows
  runs, plans, findings with verdicts, evidence, the audit trail, and integrity
  re-checks;
* a JSON API (``/api/...``) with the same data, for the benchmark harness and for
  scripted use.

The dashboard only ever *displays* what the kernel recorded. It cannot mark a
finding proven, cannot edit evidence and cannot widen the policy - all of that
lives behind code-owned verifiers and the policy engine.
"""

from __future__ import annotations

import json
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from ..bench.harness import run_bench
from ..bench.scenarios import SCENARIOS, get_scenario, scenario_ids
from ..kernel.engine import Objective
from ..kernel.graph import render_dot
from ..kernel.policy import Policy
from ..kernel.retest import retest_run
from ..lab.harness import Lab
from ..runtime import Runtime
from ..store import Store

__all__ = ["create_app"]

HERE = Path(__file__).resolve().parent
_SECRET_ARG_RE = re.compile(r"\b(secret|key_id|token|password)=([^,)]+)", re.IGNORECASE)


def _redact(text: str) -> str:
    """Mask credential-shaped fact arguments for display."""

    def repl(match: re.Match[str]) -> str:
        value = match.group(2)
        masked = value if len(value) <= 6 else f"{value[:3]}***{value[-2:]}"
        return f"{match.group(1)}={masked}"

    return _SECRET_ARG_RE.sub(repl, text or "")


def _coverage_rows(graph: dict) -> list[dict]:
    """Assets grouped by kind, with their test coverage, for the run page."""
    rows = graph.get("coverage") or []
    tested = [row for row in rows if row.get("tested")]
    return sorted(tested, key=lambda row: (row.get("kind", ""), row.get("value", "")))


def create_app(
    *,
    store: Store | None = None,
    db_path: str | Path | None = None,
    start_lab: bool = True,
) -> FastAPI:
    db = db_path or os.environ.get("HEX_DB") or str(Path(".hex") / "hex.db")
    store = store or Store(db)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if start_lab:
            try:
                app.state.lab = Lab().start()
            except Exception as exc:  # pragma: no cover - environment dependent
                app.state.lab_error = f"{type(exc).__name__}: {exc}"
        yield
        if app.state.lab is not None:
            app.state.lab.stop()

    app = FastAPI(title="HEX", docs_url="/api/docs", redoc_url=None, lifespan=lifespan)
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.filters["redact"] = _redact
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    app.state.store = store
    app.state.lab = None
    app.state.lab_error = ""

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #

    def _ctx(request: Request, **extra: Any) -> dict:
        base = {
            "request": request,
            "stats": store.stats(),
            "scenarios": [SCENARIOS[s].to_dict() for s in scenario_ids()],
            "lab_ready": app.state.lab is not None,
            "lab_error": app.state.lab_error,
        }
        base.update(extra)
        return base

    def _run_or_404(run_id: str) -> dict:
        run = store.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"no such run: {run_id}")
        return run

    # ------------------------------------------------------------------ #
    # HTML
    # ------------------------------------------------------------------ #

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "index.html",
            _ctx(
                request,
                runs=store.list_runs(25),
                bench=store.latest_bench(),
                catalog=Runtime().catalog(),
            ),
        )

    @app.post("/runs")
    def start_run(request: Request, scenario_id: str = Form(...)) -> RedirectResponse:
        scenario = get_scenario(scenario_id)
        if app.state.lab is None:
            raise HTTPException(status_code=503, detail="lab is not available in this instance")
        lab = app.state.lab
        if lab.mode != scenario.lab_mode:
            lab.stop()
            lab = Lab(mode=scenario.lab_mode).start()
            app.state.lab = lab
        runtime = Runtime(policy=scenario.policy, store=store)
        agent = runtime.agent(policy=scenario.policy)
        initial = scenario.initial(agent.registry, lab.targets.facts(agent.registry))
        objective = Objective.build(
            scenario.goal, initial, registry=agent.registry, name=scenario.name
        )
        result = agent.run(objective)
        return RedirectResponse(url=f"/runs/{result.run_id}", status_code=303)

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_detail(request: Request, run_id: str) -> HTMLResponse:
        run = _run_or_404(run_id)
        plan = (run["plans"] or [None])[-1]
        graph = run["result"].get("graph") or {}
        return templates.TemplateResponse(
            request,
            "run.html",
            _ctx(
                request,
                run=run,
                integrity=store.integrity(run_id),
                dot=_dot(plan),
                graph=graph,
                coverage=_coverage_rows(graph),
                llm=run["result"].get("llm") or {},
            ),
        )

    @app.get("/api/runs/{run_id}/graph")
    def run_graph(run_id: str) -> dict:
        run = _run_or_404(run_id)
        return run["result"].get("graph") or {}

    @app.get("/runs/{run_id}/graph.dot", response_class=PlainTextResponse)
    def run_graph_dot(run_id: str) -> str:
        run = _run_or_404(run_id)
        graph = run["result"].get("graph") or {}
        return render_dot(graph, label=f"run {run_id}")

    @app.get("/runs/{run_id}/evidence/{evidence_id}", response_class=HTMLResponse)
    def evidence_detail(request: Request, run_id: str, evidence_id: str) -> HTMLResponse:
        run = _run_or_404(run_id)
        match = next((e for e in run["evidence"] if e["evidence_id"] == evidence_id), None)
        if match is None:
            raise HTTPException(status_code=404, detail="no such evidence")
        return templates.TemplateResponse(
            request, "partials/evidence.html", {"evidence": match, "run": run}
        )

    @app.post("/runs/{run_id}/verify", response_class=HTMLResponse)
    def verify_run(request: Request, run_id: str) -> HTMLResponse:
        _run_or_404(run_id)
        return templates.TemplateResponse(
            request, "partials/integrity.html", {"integrity": store.integrity(run_id)}
        )

    @app.post("/runs/{run_id}/retest", response_class=HTMLResponse)
    def retest_run_endpoint(request: Request, run_id: str) -> HTMLResponse:
        """Replay a stored run's evidence against the live lab and re-decide."""
        run = _run_or_404(run_id)
        try:
            policy = Policy.model_validate(run["policy_doc"] or {})
        except Exception:
            policy = Policy()
        agent = Runtime(policy=policy).agent(policy=policy, run_id=f"retest-{run_id}")
        verdicts = {f.get("evidence_id", ""): f.get("verdict", "") for f in run["findings"]}
        outcomes = retest_run(
            store.evidence(run_id), agent=agent, verdicts=verdicts, checked_at=_now()
        )
        store.save_retests(run_id, outcomes)
        return templates.TemplateResponse(
            request,
            "partials/retest.html",
            {"retest": [o.to_dict() for o in outcomes], "run_id": run_id},
        )

    @app.get("/api/runs/{run_id}/retests")
    def run_retests(run_id: str) -> dict:
        _run_or_404(run_id)
        return {"run_id": run_id, "retests": store.retests(run_id)}

    @app.post("/bench")
    def start_bench(request: Request, repeats: int = Form(2)) -> RedirectResponse:
        run_bench(repeats=max(1, min(int(repeats), 5)), store=store, created_at=_now())
        return RedirectResponse(url="/bench", status_code=303)

    @app.get("/bench", response_class=HTMLResponse)
    def bench_page(request: Request) -> HTMLResponse:
        latest = store.latest_bench()
        return templates.TemplateResponse(
            request, "bench.html", _ctx(request, bench=latest, history=store.bench_history(10))
        )

    @app.get("/catalog", response_class=HTMLResponse)
    def catalog_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request, "catalog.html", _ctx(request, catalog=Runtime().catalog())
        )

    @app.get("/policy", response_class=HTMLResponse)
    def policy_page(request: Request) -> HTMLResponse:
        policy = Runtime().catalog()["policy"]
        return templates.TemplateResponse(request, "policy.html", _ctx(request, policy=policy))

    # ------------------------------------------------------------------ #
    # JSON API
    # ------------------------------------------------------------------ #

    @app.get("/api/health")
    def health() -> dict:
        return {
            "status": "ok",
            "lab_ready": app.state.lab is not None,
            "store": store.stats(),
        }

    @app.get("/api/catalog")
    def api_catalog() -> dict:
        return Runtime().catalog()

    @app.get("/api/runs")
    def api_runs(limit: int = 50) -> dict:
        return {"runs": store.list_runs(limit)}

    @app.get("/api/runs/{run_id}")
    def api_run(run_id: str, reveal: bool = False) -> dict:
        run = _run_or_404(run_id)
        if not reveal:
            run["evidence"] = [
                {
                    **e,
                    "request": json.loads(_redact(json.dumps(e["request"]))),
                    "replay": json.loads(_redact(json.dumps(e["replay"]))),
                }
                for e in run["evidence"]
            ]
            for finding in run["findings"]:
                finding["fact"] = _redact(finding["fact"])
        return run

    @app.get("/api/runs/{run_id}/integrity")
    def api_integrity(run_id: str) -> dict:
        _run_or_404(run_id)
        return store.integrity(run_id)

    @app.get("/api/bench")
    def api_bench() -> dict:
        return store.latest_bench() or {"detail": "no benchmark has been run yet"}

    @app.get("/api/scenarios")
    def api_scenarios() -> dict:
        return {"scenarios": [SCENARIOS[s].to_dict() for s in scenario_ids()]}

    return app


def _dot(plan: dict | None) -> str:
    """Render a stored plan as Graphviz source (no graphviz dependency)."""
    if not plan or not plan.get("steps"):
        return ""
    lines = ["digraph plan {", '  rankdir=LR; node [shape=box, fontname="monospace"];']
    lines.append(f'  goal [shape=ellipse, label="{_esc(plan.get("goal", ""))}"];')
    by_node: dict[str, dict] = {}
    for step in plan["steps"]:
        by_node[step.get("node", "")] = step
        label = _esc(f"{step['index']}. {step['action_id']}\n[{step['domain']}]")
        lines.append(f'  s{step["index"]} [label="{label}", style="rounded"];')
    for step in plan["steps"]:
        for dep in step.get("deps", []):
            dep_step = by_node.get(dep)
            if dep_step is not None:
                lines.append(f'  s{dep_step["index"]} -> s{step["index"]};')
    last = plan["steps"][-1]
    lines.append(f'  s{last["index"]} -> goal [style=dashed];')
    lines.append("}")
    return "\n".join(lines)


def _esc(text: str) -> str:
    return str(text).replace('"', "'").replace("\n", "\\n")[:120]


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
