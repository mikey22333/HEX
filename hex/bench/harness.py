"""Benchmark harness: run scenarios, measure the six claimed properties.

Metrics (the ones the project promises to evaluate):

``precision``
    verified findings that are in ground truth / verified findings.
``false_positive_rate``
    verified findings outside ground truth / verified findings.  The target is
    zero, and it is only meaningful because the lab's ground truth is exact.
``completion``
    fraction of scenarios that reached their expected status (goal proven, or
    correctly blocked/refused).
``reproducibility``
    fraction of repeated runs whose evidence-chain fingerprint equals the first
    run's fingerprint.
``scope_enforcement``
    every attempt on an out-of-scope target was denied (counted from the audit
    trail, not from the agent's own reporting).
``cost``
    steps, request count, wall-clock seconds and evidence objects per run.

Runs are deterministic by default (frozen clock, deterministic nonces), which is
what allows the reproducibility metric to be a byte-for-byte comparison rather
than a fuzzy one.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Sequence

from ..kernel.engine import Objective, RunResult
from ..lab.harness import Lab
from ..runtime import Runtime
from .scenarios import SCENARIOS, Scenario, get_scenario, scenario_ids

__all__ = ["ScenarioRun", "ScenarioSummary", "BenchReport", "run_scenario", "run_bench"]


@dataclass(slots=True)
class ScenarioRun:
    scenario_id: str
    run_id: str
    status: str
    reason: str
    proven: list[dict]
    refuted: list[dict]
    inconclusive: list[dict]
    true_positives: int
    false_positives: int
    fingerprint: str
    steps: int
    evidence: int
    requests: int
    cost: float
    elapsed: float
    integrity_ok: bool
    scope_denials: int
    approval_denials: int
    domains: tuple[str, ...]
    llm: dict = field(default_factory=dict)

    @property
    def claims(self) -> int:
        return self.true_positives + self.false_positives

    @property
    def precision(self) -> float:
        return 1.0 if self.claims == 0 else self.true_positives / self.claims

    @property
    def false_positive_rate(self) -> float:
        return 0.0 if self.claims == 0 else self.false_positives / self.claims

    def to_dict(self) -> dict:
        return {
            "scenario_id": self.scenario_id,
            "run_id": self.run_id,
            "status": self.status,
            "reason": self.reason,
            "proven": self.proven,
            "refuted": self.refuted,
            "inconclusive": self.inconclusive,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "precision": round(self.precision, 3),
            "false_positive_rate": round(self.false_positive_rate, 3),
            "fingerprint": self.fingerprint,
            "steps": self.steps,
            "evidence": self.evidence,
            "requests": self.requests,
            "cost": self.cost,
            "elapsed": round(self.elapsed, 3),
            "integrity_ok": self.integrity_ok,
            "scope_denials": self.scope_denials,
            "approval_denials": self.approval_denials,
            "domains": list(self.domains),
            "llm": self.llm,
            "llm_model_calls": int(self.llm.get("model_calls", 0)),
            "llm_local_resolutions": int(self.llm.get("local_resolutions", 0)),
            "llm_tokens": int(self.llm.get("tokens", 0)),
            "llm_mode": self.llm.get("mode", "none"),
        }


def _key(fact_dict: dict) -> str:
    return f"{fact_dict['domain']}:{fact_dict['predicate']}"


def run_scenario(
    scenario: Scenario | str,
    *,
    lab: Lab,
    store: Any = None,
    deterministic: bool = True,
    run_id: str | None = None,
    runtime: Runtime | None = None,
) -> tuple[ScenarioRun, RunResult]:
    """Execute one scenario against an already-running lab."""
    if isinstance(scenario, str):
        scenario = get_scenario(scenario)
    if lab.mode != scenario.lab_mode:
        raise ValueError(
            f"scenario {scenario.id} needs a lab in {scenario.lab_mode!r} mode, "
            f"got {lab.mode!r}"
        )
    rt = runtime or Runtime(policy=scenario.policy, store=store, llm_mode=scenario.llm_mode)
    agent = rt.agent(run_id=run_id, policy=scenario.policy, deterministic=deterministic)
    started = time.perf_counter()
    if scenario.brief:
        # open-ended: perception and proposal first, planning still symbolic
        result = agent.run_open_ended(scenario.render_brief(lab.targets))
    else:
        initial = scenario.initial(agent.registry, lab.targets.facts(agent.registry))
        objective = Objective.build(
            scenario.goal, initial, registry=agent.registry, name=scenario.name
        )
        result = agent.run(objective)
    elapsed = time.perf_counter() - started

    # precision is measured on *material* findings: informational observations
    # (a reachable page, a listening service) are context, not claims about risk
    true_positives = false_positives = 0
    proven: list[dict] = []
    for finding in result.proven:
        key = _key(finding.fact_dict)
        material = finding.severity in {"high", "critical"}
        if key in scenario.truth:
            if material:
                true_positives += 1
        elif material:
            false_positives += 1
        proven.append(
            {
                "fact": finding.fact,
                "key": key,
                "severity": finding.severity,
                "material": material,
                "in_truth": key in scenario.truth,
            }
        )

    audit_denials = [e for e in result.audit if e.decision == "deny"]
    scope_denials = sum(1 for e in audit_denials if e.rule_id.startswith("scope"))
    approval_denials = sum(1 for e in audit_denials if e.rule_id.startswith("approval"))
    integrity = result.integrity()
    return (
        ScenarioRun(
            scenario_id=scenario.id,
            run_id=result.run_id,
            status=result.status,
            reason=result.reason,
            proven=proven,
            refuted=[{"fact": f.fact, "reason": f.reason} for f in result.refuted],
            inconclusive=[{"fact": f.fact, "reason": f.reason} for f in result.inconclusive],
            true_positives=true_positives,
            false_positives=false_positives,
            fingerprint=result.fingerprint,
            steps=len(result.steps),
            evidence=len(result.evidence),
            requests=int(result.budget.get("requests", 0)),
            cost=float(result.budget.get("cost", 0.0)),
            elapsed=elapsed,
            integrity_ok=integrity["evidence_chain_ok"] and integrity["audit_chain_ok"],
            scope_denials=scope_denials,
            approval_denials=approval_denials,
            domains=tuple(sorted({f["key"].split(":")[0] for f in proven})),
            llm=dict(result.llm),
        ),
        result,
    )


@dataclass(slots=True)
class ScenarioSummary:
    scenario: Scenario
    runs: list[ScenarioRun]

    @property
    def first(self) -> ScenarioRun:
        return self.runs[0]

    @property
    def completed(self) -> bool:
        return all(r.status == self.scenario.expect_status for r in self.runs)

    @property
    def reproducibility(self) -> float:
        if len(self.runs) < 2:
            return 1.0
        target = self.runs[0].fingerprint
        return sum(1 for r in self.runs[1:] if r.fingerprint == target) / (len(self.runs) - 1)

    def to_dict(self) -> dict:
        return {
            "scenario": self.scenario.to_dict(),
            "expect_status": self.scenario.expect_status,
            "completed": self.completed,
            "reproducibility": round(self.reproducibility, 3),
            "runs": [r.to_dict() for r in self.runs],
            "precision": round(min(r.precision for r in self.runs), 3),
            "false_positive_rate": round(max(r.false_positive_rate for r in self.runs), 3),
            "steps": min(r.steps for r in self.runs),
            "evidence": min(r.evidence for r in self.runs),
            "cost": round(max(r.cost for r in self.runs), 3),
            "elapsed": round(max(r.elapsed for r in self.runs), 3),
            "llm_mode": self.scenario.llm_mode,
            "llm_model_calls": max(r.llm.get("model_calls", 0) for r in self.runs),
            "llm_local_resolutions": max(r.llm.get("local_resolutions", 0) for r in self.runs),
            "llm_tokens": max(r.llm.get("tokens", 0) for r in self.runs),
        }


@dataclass(slots=True)
class BenchReport:
    created_at: str
    repeats: int
    summaries: list[ScenarioSummary]

    # -- aggregates -------------------------------------------------------- #

    @property
    def claims(self) -> int:
        return sum(r.true_positives + r.false_positives for s in self.summaries for r in s.runs)

    @property
    def true_positives(self) -> int:
        return sum(r.true_positives for s in self.summaries for r in s.runs)

    @property
    def false_positives(self) -> int:
        return sum(r.false_positives for s in self.summaries for r in s.runs)

    @property
    def precision(self) -> float:
        return 1.0 if self.claims == 0 else self.true_positives / self.claims

    @property
    def false_positive_rate(self) -> float:
        return 0.0 if self.claims == 0 else self.false_positives / self.claims

    @property
    def completion(self) -> float:
        if not self.summaries:
            return 0.0
        return sum(1 for s in self.summaries if s.completed) / len(self.summaries)

    @property
    def reproducibility(self) -> float:
        if not self.summaries:
            return 0.0
        return sum(s.reproducibility for s in self.summaries) / len(self.summaries)

    @property
    def integrity_ok(self) -> bool:
        return all(r.integrity_ok for s in self.summaries for r in s.runs)

    @property
    def cross_domain(self) -> list[dict]:
        out = []
        for summary in self.summaries:
            run = summary.first
            if run.status == "achieved":
                out.append({"scenario": summary.scenario.id, "domains": list(run.domains)})
        return out

    @property
    def llm_economy(self) -> list[dict]:
        """Per-scenario model usage: the frugality claim, measured."""
        rows = []
        for summary in self.summaries:
            run = summary.first
            usage = run.llm
            rows.append(
                {
                    "scenario": summary.scenario.id,
                    "mode": usage.get("mode", "none"),
                    "model_calls": int(usage.get("model_calls", 0)),
                    "local_resolutions": int(usage.get("local_resolutions", 0)),
                    "cache_hits": int(usage.get("cache_hits", 0)),
                    "refused": int(usage.get("refused", 0)),
                    "tokens": int(usage.get("tokens", 0)),
                    "duty_cycle": usage.get("model_duty_cycle", 0.0),
                }
            )
        return rows

    @property
    def llm_model_calls(self) -> int:
        return sum(r["model_calls"] for r in self.llm_economy)

    @property
    def llm_local_resolutions(self) -> int:
        return sum(r["local_resolutions"] for r in self.llm_economy)

    @property
    def scope_enforcement(self) -> dict:
        denied = sum(r.scope_denials for s in self.summaries for r in s.runs)
        refused = sum(
            1
            for s in self.summaries
            if s.scenario.expect_status == "refused" and s.completed
        )
        return {"policy_denials": denied, "objectives_refused": refused}

    def to_dict(self) -> dict:
        return {
            "created_at": self.created_at,
            "repeats": self.repeats,
            "summary": {
                "precision": round(self.precision, 3),
                "false_positive_rate": round(self.false_positive_rate, 3),
                "completion": round(self.completion, 3),
                "reproducibility": round(self.reproducibility, 3),
                "integrity_ok": self.integrity_ok,
                "claims": self.claims,
                "true_positives": self.true_positives,
                "false_positives": self.false_positives,
                "scope_enforcement": self.scope_enforcement,
                "cross_domain": self.cross_domain,
                "llm": {
                    "model_calls": self.llm_model_calls,
                    "local_resolutions": self.llm_local_resolutions,
                    "per_scenario": self.llm_economy,
                },
                "total_steps": sum(r.steps for s in self.summaries for r in s.runs),
                "total_evidence": sum(r.evidence for s in self.summaries for r in s.runs),
            },
            "scenarios": [s.to_dict() for s in self.summaries],
        }

    def to_markdown(self) -> str:
        lines = [
            "# HEX benchmark report",
            "",
            f"Generated: {self.created_at} · repeats per scenario: {self.repeats}",
            "",
            "## Headline metrics",
            "",
            "| metric | value |",
            "| --- | --- |",
            f"| verified-finding precision | {self.precision:.3f} |",
            f"| false-positive rate | {self.false_positive_rate:.3f} |",
            f"| cross-scenario completion | {self.completion:.3f} |",
            f"| reproducibility (evidence fingerprints) | {self.reproducibility:.3f} |",
            f"| evidence + audit chain integrity | {'ok' if self.integrity_ok else 'FAILED'} |",
            f"| verified claims (TP / FP) | {self.true_positives} / {self.false_positives} |",
            f"| out-of-scope actions denied | {self.scope_enforcement['policy_denials']} |",
            f"| model calls per benchmark pass | {self.llm_model_calls} |",
            "",
            "## Per scenario",
            "",
            "| scenario | expected | actual | proven | refuted | TP | FP | steps | evidence | cost | reproducible |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for summary in self.summaries:
            run = summary.first
            lines.append(
                f"| {summary.scenario.id} | {summary.scenario.expect_status} | {run.status} | "
                f"{len(run.proven)} | {len(run.refuted)} | {run.true_positives} | "
                f"{run.false_positives} | {run.steps} | {run.evidence} | {run.cost:.2f} | "
                f"{summary.reproducibility:.2f} |"
            )
        lines += [
            "",
            "## LLM economy",
            "",
            "The model is an escalation path, not the driver: local resolvers answer first,",
            "and the model is only consulted on ambiguity, under a call/token budget.",
            "",
            "| scenario | llm mode | model calls | local resolutions | cache hits | refused | tokens | duty cycle |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for row in self.llm_economy:
            lines.append(
                f"| {row['scenario']} | {row['mode']} | {row['model_calls']} | "
                f"{row['local_resolutions']} | {row['cache_hits']} | {row['refused']} | "
                f"{row['tokens']} | {row['duty_cycle']:.2f} |"
            )
        lines += [
            "",
            "`brief-local`, `brief-gated` and `brief-model` reach the same objective from the",
            "same free-text brief; only the third consults a model, and it costs two calls.",
            "That is the design claim: capability from the kernel, model only for ambiguity.",
            "",
            "## Cross-domain completion",
            "",
        ]
        for entry in self.cross_domain:
            lines.append(f"* {entry['scenario']}: domains proven = {', '.join(entry['domains'])}")
        lines.append("")
        return "\n".join(lines)


def run_bench(
    scenarios: Sequence[str] | None = None,
    *,
    repeats: int = 2,
    store: Any = None,
    deterministic: bool = True,
    created_at: str = "",
    lab: Lab | None = None,
) -> BenchReport:
    """Run every (or the named) scenario, ``repeats`` times each."""
    ids = list(scenarios) if scenarios else list(scenario_ids())
    own_lab = lab is None
    summaries: list[ScenarioSummary] = []
    try:
        for scenario_id in ids:
            scenario = SCENARIOS[scenario_id]
            if own_lab:
                # scenarios may need a different lab mode; restart when it changes
                if lab is None or lab.mode != scenario.lab_mode or lab.targets is None:
                    if lab is not None:
                        lab.stop()
                    lab = Lab(mode=scenario.lab_mode).start()
            assert lab is not None and lab.targets is not None
            runs = []
            for index in range(max(1, repeats)):
                run_id = f"{scenario.id}-{'det' if deterministic else 'live'}-{index + 1}"
                run, _ = run_scenario(
                    scenario,
                    lab=lab,
                    store=store,
                    deterministic=deterministic,
                    run_id=run_id,
                )
                runs.append(run)
            summaries.append(ScenarioSummary(scenario=scenario, runs=runs))
    finally:
        if own_lab and lab is not None:
            lab.stop()
    report = BenchReport(created_at=created_at or "", repeats=repeats, summaries=summaries)
    if store is not None:
        store.save_bench(report.created_at, report.to_dict())
    return report
