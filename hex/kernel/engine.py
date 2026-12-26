"""The agent loop: plan symbolically, execute through policy, verify, record.

The loop is deliberately boring, because that is the point:

1. take the current world state (typed facts that have been *proven*);
2. ask the symbolic planner for a plan to the goal (a valid path by construction);
3. walk the plan; for each step resolve parameters from previously observed
   values, ask the policy engine for permission, execute through the pack
   adapter, capture evidence;
4. ask the code-owned verifier registry for a verdict;
5. only a PROVEN verdict adds facts to the world state - refuted and
   inconclusive outcomes are recorded but never mutate beliefs;
6. if the plan is blocked or the goal is not reached, replan from what is known.

A language model, if attached, is used for *perception* (turning a brief into
target facts) and *proposal* (suggesting goals to try).  It never plans, never
executes and never decides a verdict.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from ..packs.base import PackRegistry
from .actions import Action, ActionLibrary, Plan, PlanStep
from .audit import AuditLog
from .clock import Clock, FrozenClock, SystemClock
from .errors import BudgetExhausted, HexError
from .evidence import Evidence, chain_fingerprint, digest, verify_chain
from .facts import (
    Fact,
    FactPattern,
    FactRegistry,
    FactTypeError,
    apply_subst,
    encode_fact,
    is_var,
    unify_fact,
    walk,
)
from .graph import build_run_graph
from .planner import Planner, target_key
from .policy import PolicyEngine
from .verifiers import ReplayContext, Verdict, Verification, VerifierRegistry

__all__ = ["Objective", "Finding", "StepRecord", "RunResult", "Agent", "STATUS"]


STATUS = (
    "achieved",
    "no_plan",
    "blocked",
    "budget_exhausted",
    "refused",
    "error",
    "running",
)


@dataclass(frozen=True, slots=True)
class Objective:
    """What to achieve and what is known before the run starts."""

    goal: FactPattern
    initial: tuple[Fact, ...] = ()
    name: str = "objective"
    brief: str = ""

    @staticmethod
    def build(
        goal: str | FactPattern,
        initial: Iterable[str | Fact] = (),
        *,
        registry: FactRegistry,
        name: str = "objective",
        brief: str = "",
    ) -> "Objective":
        goal_pattern = registry.parse_pattern(goal) if isinstance(goal, str) else registry.normalise(goal)
        registry.validate_pattern(goal_pattern)
        facts = tuple(
            registry.parse(item) if isinstance(item, str) else registry.validate(item)
            for item in initial
        )
        return Objective(goal=goal_pattern, initial=facts, name=name, brief=brief)

    def to_dict(self, registry: FactRegistry | None = None) -> dict:
        return {
            "name": self.name,
            "brief": self.brief,
            "goal": self.goal.render(registry),
            "initial": [f.render(registry) for f in self.initial],
        }


@dataclass(slots=True)
class Finding:
    """A verdict about one fact, tied to the evidence that produced it."""

    finding_id: str
    run_id: str
    fact: str
    fact_dict: dict
    verdict: str
    severity: str
    domain: str
    action_id: str
    verifier_id: str
    verifier_version: str
    evidence_id: str
    evidence_hash: str
    step_index: int
    reason: str
    checks: list[dict] = field(default_factory=list)
    title: str = ""

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "run_id": self.run_id,
            "fact": self.fact,
            "fact_dict": self.fact_dict,
            "verdict": self.verdict,
            "severity": self.severity,
            "domain": self.domain,
            "action_id": self.action_id,
            "verifier_id": self.verifier_id,
            "verifier_version": self.verifier_version,
            "evidence_id": self.evidence_id,
            "evidence_hash": self.evidence_hash,
            "step_index": self.step_index,
            "reason": self.reason,
            "checks": self.checks,
            "title": self.title,
        }


@dataclass(slots=True)
class StepRecord:
    index: int
    node: str
    action_id: str
    domain: str
    pack: str
    status: str
    reason: str = ""
    bindings: dict = field(default_factory=dict)
    evidence_id: str = ""
    verdict: str = ""
    verifier: str = ""
    risk: str = "low"
    cost: float = 0.0

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "node": self.node,
            "action_id": self.action_id,
            "domain": self.domain,
            "pack": self.pack,
            "status": self.status,
            "reason": self.reason,
            "bindings": dict(self.bindings),
            "evidence_id": self.evidence_id,
            "verdict": self.verdict,
            "verifier": self.verifier,
            "risk": self.risk,
            "cost": self.cost,
        }


@dataclass(slots=True)
class RunResult:
    run_id: str
    objective: Objective
    status: str
    reason: str
    started_at: str
    finished_at: str
    plan: Plan | None
    findings: list[Finding]
    steps: list[StepRecord]
    evidence: list[Evidence]
    audit: AuditLog
    budget: dict
    policy_summary: dict
    packs: list[dict]
    world: dict[str, dict]
    fingerprint: str = ""
    policy: dict = field(default_factory=dict)
    llm: dict = field(default_factory=dict)
    graph: dict = field(default_factory=dict)

    # -- views ------------------------------------------------------------- #

    @property
    def proven(self) -> list[Finding]:
        return [f for f in self.findings if f.verdict == Verdict.PROVEN.value]

    @property
    def refuted(self) -> list[Finding]:
        return [f for f in self.findings if f.verdict == Verdict.REFUTED.value]

    @property
    def inconclusive(self) -> list[Finding]:
        return [f for f in self.findings if f.verdict == Verdict.INCONCLUSIVE.value]

    @property
    def achieved(self) -> bool:
        return self.status == "achieved"

    def integrity(self) -> dict:
        chain = verify_chain(self.evidence)
        audit = self.audit.verify()
        return {
            "evidence_chain_ok": not chain,
            "evidence_problems": chain,
            "audit_chain_ok": not audit,
            "audit_problems": audit,
        }

    def to_dict(self, *, reveal: bool = False, registry: FactRegistry | None = None) -> dict:
        return {
            "run_id": self.run_id,
            "objective": self.objective.to_dict(registry),
            "status": self.status,
            "reason": self.reason,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "goal_achieved": self.achieved,
            "plan": self.plan.to_dict(registry) if self.plan else None,
            "findings": [f.to_dict() for f in self.findings],
            "steps": [s.to_dict() for s in self.steps],
            "evidence": [e.to_dict(reveal=reveal) for e in self.evidence],
            "budget": self.budget,
            "policy": self.policy,
            "policy_summary": self.policy_summary,
            "packs": self.packs,
            "world": self.world,
            "integrity": self.integrity(),
            "fingerprint": self.fingerprint,
            "llm": self.llm,
            "graph": self.graph,
            "counts": {
                "proven": len(self.proven),
                "refuted": len(self.refuted),
                "inconclusive": len(self.inconclusive),
                "steps": len(self.steps),
                "evidence": len(self.evidence),
                "llm_model_calls": self.llm.get("model_calls", 0),
            },
        }


# --------------------------------------------------------------------------- #
# agent
# --------------------------------------------------------------------------- #


class Agent:
    """One configured HEX kernel instance, able to execute many runs."""

    def __init__(
        self,
        *,
        packs: PackRegistry,
        policy_engine: PolicyEngine,
        llm: Any = None,
        clock: Clock | None = None,
        store: Any = None,
        run_id: str | None = None,
        seed: str = "hex",
        deterministic: bool | None = None,
        max_iterations: int = 8,
        max_depth: int = 12,
    ) -> None:
        self.packs = packs
        self.verifiers: VerifierRegistry = packs.verifiers
        self.library: ActionLibrary = packs.library
        self.registry: FactRegistry = packs.facts
        self.policy_engine = policy_engine
        self.llm = llm
        self.clock = clock or SystemClock()
        self.store = store
        self.seed = seed
        self.deterministic = (
            isinstance(self.clock, FrozenClock) if deterministic is None else deterministic
        )
        self.run_id = run_id or self._new_run_id()
        self.max_iterations = max_iterations
        # the planner may look further ahead than the execution budget allows:
        # the budget governs what is *done*, not what can be *considered*
        self.planner = Planner(
            self.library,
            self.registry,
            max_depth=max_depth,
            max_steps=max(policy_engine.policy.budgets.max_steps, 16),
        )
        self._seq = 0
        self._prev_hash: str | None = None
        self._facts: dict[Fact, dict] = {}
        self._audit = AuditLog(self.run_id, clock=self.clock, sink=self._audit_sink)
        if self.llm is not None and hasattr(self.llm, "audit") and hasattr(self.llm, "usage"):
            # share the run's audit log so every llm decision is in the trail
            self.llm.audit = self._audit
        self._policy_engine = policy_engine
        self._findings: list[Finding] = []
        self._steps: list[StepRecord] = []
        self._evidence: list[Evidence] = []
        self._produced: dict[str, tuple[Fact, ...]] = {}
        self._executed: dict[str, int] = {}  # plan node -> step record index
        self._last_plan: Plan | None = None
        self._avoid: set[tuple] = set()

    # -- setup ------------------------------------------------------------- #

    def _new_run_id(self) -> str:
        if self.deterministic:
            return f"run_det_{uuid.uuid5(uuid.NAMESPACE_URL, self.seed).hex[:10]}"
        return f"run_{int(self.clock.now())}_{secrets.token_hex(3)}"

    def _audit_sink(self, entry) -> None:
        if self.store is not None:
            self.store.save_audit(self.run_id, entry)

    @property
    def audit(self) -> AuditLog:
        return self._audit

    @property
    def facts(self) -> tuple[Fact, ...]:
        return tuple(sorted(self._facts))

    # -- public API -------------------------------------------------------- #

    def run(self, objective: Objective) -> RunResult:
        started = self.clock.iso()
        self._audit.record(
            kind="run",
            subject=objective.name,
            decision="allow",
            rule_id="run.start",
            detail=f"goal {objective.goal.render(self.registry)}",
        )
        if self.store is not None:
            self.store.start_run(
                run_id=self.run_id,
                objective=objective.to_dict(self.registry),
                policy=self.policy_engine.policy.model_dump(mode="json"),
                packs=[m["id"] for m in self.packs.manifests()],
                started_at=started,
            )

        status, reason = self._drive(objective)
        finished = self.clock.iso()
        result = RunResult(
            run_id=self.run_id,
            objective=objective,
            status=status,
            reason=reason,
            started_at=started,
            finished_at=finished,
            plan=self._last_plan,
            findings=self._findings,
            steps=self._steps,
            evidence=self._evidence,
            audit=self._audit,
            budget=self.policy_engine.budgets.snapshot(),
            policy_summary=self.policy_engine.summary(),
            packs=self.packs.manifests(),
            world={
                f.render(self.registry): {"fact": f.to_dict(self.registry), **meta}
                for f, meta in sorted(self._facts.items(), key=lambda kv: kv[0].render())
            },
            fingerprint=chain_fingerprint(self._evidence),
            policy=self.policy_engine.policy.model_dump(mode="json"),
            llm=self._llm_usage(),
        )
        self._audit.record(
            kind="run",
            subject=objective.name,
            decision="allow",
            rule_id=f"run.{status}",
            detail=reason,
        )
        # the two graphs are derived, never reported: assets come from typed
        # facts, lineage from verdicts (see hex/kernel/graph.py)
        result.graph = build_run_graph(result, kinds_of=self._fact_kinds).to_dict()
        if self.store is not None:
            self.store.finish_run(self.run_id, result)
        return result

    def run_open_ended(self, brief: str, *, max_goals: int = 3) -> RunResult:
        """Perception + proposal by the LLM, planning still symbolic."""
        if self.llm is None:
            raise HexError("run_open_ended needs an LLM port (perception/proposal only)")
        initial = self.llm.perceive(brief, registry=self.registry)
        proposals = self.llm.propose_goals(
            observed=initial, library=self.library, registry=self.registry, limit=max_goals
        )
        self._audit.record(
            kind="llm",
            subject="perceive",
            decision="allow",
            rule_id="llm.perception",
            detail=f"{len(initial)} fact(s) perceived from brief",
        )
        for proposal in proposals:
            self._audit.record(
                kind="llm",
                subject="propose",
                decision="allow",
                rule_id="llm.proposal",
                detail=f"{proposal.goal.render(self.registry)} ({proposal.rationale})",
            )
        goal = proposals[0].goal if proposals else None
        if goal is None:
            raise HexError("LLM proposed no goal")
        objective = Objective(goal=goal, initial=tuple(initial), name="open-ended", brief=brief)
        return self.run(objective)

    # -- internals --------------------------------------------------------- #

    def _fact_kinds(self, domain: str, predicate: str) -> tuple[str, ...]:
        fact_type = self.registry.get(domain, predicate)
        return tuple(spec.kind for spec in fact_type.args)

    def _llm_usage(self) -> dict:
        usage = getattr(self.llm, "usage", None)
        if callable(usage):
            return usage()
        return {"mode": "none", "model_calls": 0, "local_resolutions": 0, "tokens": 0}

    def _drive(self, objective: Objective) -> tuple[str, str]:
        # 0. pre-flight: the objective's own facts must be in scope
        if not self._preflight(objective):
            return "refused", "objective targets are outside the policy scope"

        for fact in objective.initial:
            self._facts[fact] = {"source": "objective", "verdict": "assumed", "evidence_id": ""}

        for iteration in range(self.max_iterations):
            if self._goal_met(objective.goal):
                return "achieved", self._achieved_reason(objective.goal)
            plan = self.planner.plan(
                objective.goal, self._facts, avoid=frozenset(self._avoid)
            )
            self._last_plan = plan
            if not plan:
                if iteration == 0:
                    return "no_plan", plan.reason
                return "blocked", plan.reason or "no plan from the facts proven so far"
            self._audit.record(
                kind="plan",
                subject=objective.name,
                decision="allow",
                rule_id="plan.found",
                detail=f"{len(plan.steps)} step(s), cost {plan.cost}, domains {list(plan.domains)}",
            )
            if self.store is not None:
                self.store.save_plan(self.run_id, plan, iteration, self.registry)

            progress = self._execute_plan(plan, iteration)
            if self._goal_met(objective.goal):
                return "achieved", self._achieved_reason(objective.goal)
            if not progress:
                return "blocked", "the plan produced no new proven facts; nothing left to try"
            if progress == "budget":
                return "budget_exhausted", "run budget exhausted"
        return "blocked", f"iteration limit ({self.max_iterations}) reached without reaching the goal"

    def _preflight(self, objective: Objective) -> bool:
        targets: list[dict] = []
        for fact in objective.initial:
            ft = self.registry.type_of(fact)
            for spec, value in zip(ft.args, fact.args):
                if spec.kind in {"host", "url", "port", "account"}:
                    kind = "cloud_account" if spec.kind == "account" else spec.kind
                    targets.append({"kind": kind, "value": value})
        if not targets:
            self._audit.record(
                kind="run",
                subject=objective.name,
                decision="allow",
                rule_id="scope.no_targets",
                detail="objective declares no network targets",
                actor="operator",
            )
            return True
        decision = self.policy_engine.check_targets(targets, action="objective", actor="operator")
        if not decision.allowed:
            self._audit.record(
                kind="run",
                subject=objective.name,
                decision="deny",
                rule_id=decision.rule_id,
                detail=f"objective refused: {decision.reason}",
                actor="operator",
            )
            return False
        return True

    def _goal_met(self, goal: FactPattern) -> bool:
        return any(unify_fact(goal, fact) is not None for fact in self._facts)

    def _achieved_reason(self, goal: FactPattern) -> str:
        for fact in self._facts:
            if unify_fact(goal, fact) is not None:
                return f"proved {fact.render(self.registry)}"
        return "goal already true"

    def _execute_plan(self, plan: Plan, iteration: int) -> bool | str:
        """Execute a plan.

        Returns True when the run learned something (a fact was proven or a claim
        was refuted), False when it learned nothing, or ``'budget'``.
        """
        progressed = False
        avoided_before = len(self._avoid)
        by_node = {s.node: s for s in plan.steps}
        for step in plan.steps:
            if step.node in self._executed:
                continue
            action = self.library.get(step.action_id)
            bindings = self._resolve_bindings(step, by_node)
            record = StepRecord(
                index=step.index,
                node=step.node,
                action_id=step.action_id,
                domain=step.domain,
                pack=step.pack,
                status="pending",
                bindings=self._safe_bindings(action, bindings),
                verifier=step.verifier,
                risk=action.risk.value,
                cost=action.cost,
            )

            unbounded = [
                name for name in step.required_names if is_var(str(bindings.get(name, "$" + name)))
            ]
            decision = self.policy_engine.check_step(
                step, action, bindings, unbounded=unbounded
            )
            if not decision.allowed:
                record.status = "denied"
                record.reason = decision.reason
                self._steps.append(record)
                self._persist_step(record, iteration, plan)
                self._audit.record(
                    kind="step",
                    subject=f"{action.id}#{step.index}",
                    decision="deny",
                    rule_id=decision.rule_id,
                    detail=decision.reason,
                )
                continue

            try:
                self.policy_engine.consume(action)
            except BudgetExhausted as exc:
                record.status = "denied"
                record.reason = str(exc)
                self._steps.append(record)
                self._persist_step(record, iteration, plan)
                return "budget"

            try:
                produced = self._execute_step(step, action, bindings, record)
            except HexError as exc:
                record.status = "failed"
                record.reason = str(exc)
                self._steps.append(record)
                self._persist_step(record, iteration, plan)
                self._audit.record(
                    kind="execute",
                    subject=f"{action.id}#{step.index}",
                    decision="deny",
                    rule_id="execute.error",
                    detail=str(exc),
                )
                continue
            self._steps.append(record)
            self._persist_step(record, iteration, plan)
            if produced:
                progressed = True
            elif record.verdict == Verdict.REFUTED.value:
                # the rest of the plan rested on a claim we just disproved:
                # stop here and replan from what is actually known
                break
        if len(self._avoid) > avoided_before:
            progressed = True
        return progressed

    # -- parameter binding -------------------------------------------------- #

    def _resolve_bindings(self, step: PlanStep, by_node: Mapping[str, PlanStep]) -> dict[str, str]:
        env: dict[str, str] = {}
        # values that come from facts produced by dependency steps
        for node in step.deps:
            dep = by_node.get(node)
            if dep is None:
                continue
            facts = self._produced.get(node, ())
            for pattern in dep.effects:
                for fact in facts:
                    sub = unify_fact(pattern, fact)
                    if sub:
                        env.update(sub)
        # values that come from the objective / initial facts
        for support in step.initial_support:
            try:
                fact = self.registry.parse(support)
            except FactTypeError:
                continue
            for pattern in step.preconditions:
                sub = unify_fact(pattern, fact)
                if sub:
                    env.update(sub)
        out: dict[str, str] = {}
        for name, value in step.bindings.items():
            out[name] = walk(env, value) if is_var(value) else value
        # precondition variables, renamed back to the names the action declared,
        # so adapters can read e.g. bindings["secret"] of a leaked credential
        for canonical, original in step.var_names:
            out.setdefault(original, walk(env, canonical))
        return out

    # -- one step ----------------------------------------------------------- #

    def _execute_step(
        self,
        step: PlanStep,
        action: Action,
        bindings: Mapping[str, str],
        record: StepRecord,
    ) -> bool:
        adapter = self.packs.adapter_for(action.pack)
        self._audit.record(
            kind="execute",
            subject=f"{action.id}#{step.index}",
            decision="allow",
            rule_id="execute.start",
            detail=f"bindings {self._safe_bindings(action, bindings)}",
        )
        result = adapter.execute(action.id, bindings)
        effects, effect_problem = self._instantiate_effects(action, bindings, result.outputs)

        evidence = Evidence(
            run_id=self.run_id,
            seq=self._seq,
            step_index=step.index,
            plan_node=step.node,
            pack=action.pack,
            domain=action.domain,
            action_id=action.id,
            verifier=action.verifier,
            kind=result.kind,
            request=dict(result.request),
            response=dict(result.response),
            replay=dict(result.replay),
            observed_facts=tuple(encode_fact(f) for f in effects),
            captured_at=self.clock.iso(),
            nonce=self._nonce(),
            predecessor=self._prev_hash,
            extra={"detail": result.detail} if result.detail else {},
        )
        self._seq += 1
        self._prev_hash = evidence.hash
        self._evidence.append(evidence)
        self._produced[step.node] = effects
        record.evidence_id = evidence.evidence_id

        ctx = ReplayContext(evidence, adapter, self.policy_engine, self._audit)
        verification = self.verifiers.verify(
            evidence, ctx, require_replay=self.policy_engine.policy.require_replay
        )
        if effect_problem:
            verification = Verification(
                verdict=Verdict.INCONCLUSIVE,
                verifier_id=verification.verifier_id,
                verifier_version=verification.verifier_version,
                checks=verification.checks,
                reason=effect_problem,
                evidence_hash=evidence.hash,
                replayed=verification.replayed,
            )

        record.verdict = verification.verdict.value
        record.status = "executed"
        record.reason = verification.reason
        self._audit.record(
            kind="verify",
            subject=evidence.evidence_id,
            decision="allow" if verification.verdict is Verdict.PROVEN else "deny",
            rule_id=f"verify.{verification.verdict.value}",
            detail=f"{verification.verifier_id}@{verification.verifier_version}: {verification.reason}",
            actor="verifier",
        )

        if self.store is not None:
            self.store.save_evidence(evidence, verification)

        if verification.verdict is Verdict.PROVEN:
            for fact in effects:
                self._facts[fact] = {
                    "source": action.id,
                    "verdict": "proven",
                    "evidence_id": evidence.evidence_id,
                    "step_index": step.index,
                }
            self._record_findings(evidence, verification, effects, step, action)
            self._executed[step.node] = len(self._steps)
            return True

        self._record_findings(evidence, verification, effects[:1], step, action)
        if verification.verdict is Verdict.REFUTED:
            # remember the refuted instance so the planner stops proposing it
            self._avoid.add(target_key(action, dict(bindings)))
        return False

    def _instantiate_effects(
        self, action: Action, bindings: Mapping[str, str], outputs: Mapping[str, str]
    ) -> tuple[tuple[Fact, ...], str]:
        declared = action.effect_vars
        unknown = {k for k in outputs if f"${k}" not in declared}
        if unknown:
            return (), f"adapter returned outputs for undeclared variables: {sorted(unknown)}"
        # every declared name - parameters and observed preconditions - plus the
        # values the adapter reported as outputs
        subst: dict[str, str] = {
            f"${name}": value
            for name, value in bindings.items()
            if value and not is_var(str(value))
        }
        subst.update({f"${k}": v for k, v in outputs.items() if not is_var(str(v))})
        facts: list[Fact] = []
        for pattern in action.effects:
            inst = apply_subst(subst, pattern)
            if not inst.is_ground:
                missing = sorted(inst.vars())
                return (), f"effect {pattern.render(self.registry)} not fully bound: {missing}"
            try:
                facts.append(self.registry.validate(inst.to_fact()))
            except FactTypeError as exc:
                return (), f"effect failed type check: {exc}"
        return tuple(facts), ""

    def _record_findings(
        self,
        evidence: Evidence,
        verification: Verification,
        facts: Sequence[Fact],
        step: PlanStep,
        action: Action,
    ) -> None:
        for fact in facts:
            ft = self.registry.type_of(fact)
            finding = Finding(
                finding_id=f"fnd_{digest({'ev': evidence.hash, 'fact': fact.render()})[:16]}",
                run_id=self.run_id,
                fact=fact.render(self.registry),
                fact_dict=fact.to_dict(self.registry),
                verdict=verification.verdict.value,
                severity=ft.severity,
                domain=fact.domain,
                action_id=action.id,
                verifier_id=verification.verifier_id,
                verifier_version=verification.verifier_version,
                evidence_id=evidence.evidence_id,
                evidence_hash=evidence.hash,
                step_index=step.index,
                reason=verification.reason,
                checks=[c.to_dict() for c in verification.checks],
                title=f"{ft.predicate.replace('_', ' ').title()} ({fact.domain})",
            )
            self._findings.append(finding)
            if self.store is not None:
                self.store.save_finding(finding)

    # -- plumbing ----------------------------------------------------------- #

    def _nonce(self) -> str:
        if self.deterministic:
            return digest({"seed": self.seed, "seq": self._seq})[:16]
        return secrets.token_hex(8)

    def _safe_bindings(self, action: Action, bindings: Mapping[str, str]) -> dict:
        out: dict[str, str] = {}
        for spec in action.params:
            value = bindings.get(spec.name, "")
            out[spec.name] = "***" if spec.kind == "secret" and value else value
        return out

    def _persist_step(self, record: StepRecord, iteration: int, plan: Plan) -> None:
        if self.store is not None:
            self.store.save_step(self.run_id, record, iteration, plan.goal.render(self.registry))
