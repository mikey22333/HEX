"""Parallel workers: more throughput, same guarantees.

The interesting properties are not "it used four threads".  They are:

* a run with ``workers=1`` is byte-for-byte reproducible (same intents, same
  verdicts, same facts) - parallelism is a dial, not a different algorithm;
* with any number of workers the evidence chain and the audit chain still verify,
  because sequence numbers, predecessor hashes and fact publication are the only
  things that are serialised;
* nothing can be proven that the verifier did not prove, and nothing can leave
  scope because an action happened to be claimed by worker 3;
* the frontier never claims the same ground instance twice, and it grounds each
  wave only from facts that were already PROVEN;
* the model is not part of any of this: a full exploration costs zero model calls.
"""

from __future__ import annotations

import pytest

from hex.kernel.engine import Agent, Objective
from hex.kernel.policy import Policy, policy_for_targets
from hex.kernel.pool import ground_intents
from hex.report import pentest_report
from hex.runtime import Runtime


def _explore(lab, policy: Policy, workers: int, run_id: str):
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id=run_id)
    return agent.explore(lab.targets.facts(agent.registry), workers=workers)


def _sequence(result) -> list[tuple[str, str]]:
    return [(step.action_id, step.verdict) for step in result.steps]


@pytest.fixture(scope="module")
def wide_lab():
    """A lab scoped exactly like a real engagement: only the targets it exposes."""
    from hex.lab import Lab

    with Lab() as running:
        targets = running.targets
        policy = policy_for_targets(
            [targets.web_url, f"{targets.netd_host}:{targets.netd_port}", targets.cloud_endpoint],
            accounts=[targets.account],
        )
        yield running, policy


@pytest.fixture(scope="module")
def sequential(wide_lab):
    return _explore(wide_lab[0], wide_lab[1], workers=1, run_id="run_seq")


@pytest.fixture(scope="module")
def parallel(wide_lab):
    return _explore(wide_lab[0], wide_lab[1], workers=8, run_id="run_par")


# --------------------------------------------------------------------------- #
# determinism
# --------------------------------------------------------------------------- #


def test_workers_one_is_reproducible(wide_lab):
    lab, policy = wide_lab
    first = _explore(lab, policy, workers=1, run_id="run_det_a")
    second = _explore(lab, policy, workers=1, run_id="run_det_b")
    assert _sequence(first) == _sequence(second)
    assert [f.fact for f in first.findings] == [f.fact for f in second.findings]
    assert sorted(first.world) == sorted(second.world)
    assert {(f.fact, f.verdict) for f in first.findings} == {
        (f.fact, f.verdict) for f in second.findings
    }


def test_workers_one_has_no_frontier(sequential):
    assert sequential.workers == {} or sequential.workers.get("workers", 1) == 1
    assert sequential.status != "refused"


# --------------------------------------------------------------------------- #
# the same guarantees under concurrency
# --------------------------------------------------------------------------- #


def test_parallel_run_keeps_both_chains(parallel):
    integrity = parallel.integrity()
    assert integrity["evidence_chain_ok"], integrity["evidence_problems"]
    assert integrity["audit_chain_ok"], integrity["audit_problems"]
    # sequence numbers are dense and monotonic: the lock did its job
    assert [e.seq for e in parallel.evidence] == list(range(len(parallel.evidence)))
    for previous, current in zip(parallel.evidence, parallel.evidence[1:]):
        assert current.predecessor == previous.hash


def test_parallel_proves_everything_sequential_proved(parallel, sequential):
    """Fewer workers must never find more than more workers on the same estate."""
    sequential_facts = {(f.fact, f.verdict) for f in sequential.findings if f.verdict == "proven"}
    parallel_facts = {(f.fact, f.verdict) for f in parallel.findings if f.verdict == "proven"}
    missing = sequential_facts - parallel_facts
    assert not missing, f"parallel run lost findings: {sorted(missing)}"
    assert len(parallel.proven) >= len(sequential.proven)


def test_every_proven_fact_has_a_verifier_and_evidence(parallel):
    for finding in parallel.findings:
        if finding.verdict != "proven":
            continue
        assert finding.evidence_id, finding.fact
        assert finding.verifier_id and finding.verifier_version, finding.fact
        assert finding.checks, f"{finding.fact} was proven without any check"


def test_facts_in_state_are_all_proven(parallel, wide_lab):
    """No fact may enter the world state without a PROVEN verdict behind it."""
    _lab, _policy = wide_lab
    proven = {f.fact for f in parallel.findings if f.verdict == "proven"}
    for fact, meta in parallel.world.items():
        if meta.get("verdict") == "assumed":
            continue
        assert meta["verdict"] == "proven", (fact, meta)
        assert fact in proven, f"{fact} is in state but was never reported as proven"


def test_parallel_never_duplicates_an_intent(parallel):
    keys = [
        entry.subject
        for entry in parallel.audit
        if entry.rule_id == "intent.claim"
    ]
    assert len(keys) == len(set(keys)), "the frontier claimed the same intent twice"


def test_workers_actually_overlap(parallel):
    stats = parallel.workers
    assert stats["workers"] == 8
    assert stats["waves"] >= 1
    assert stats["claimed"] == len(parallel.steps)
    assert stats["proven"] <= len(parallel.proven)
    # busy time is attributed per worker, and at least one wave carried several
    # intents - otherwise this test would silently stop testing parallelism
    assert stats["frontier_sizes"], stats
    assert max(stats["frontier_sizes"]) > 1


# --------------------------------------------------------------------------- #
# scope and denial under concurrency
# --------------------------------------------------------------------------- #


def test_out_of_scope_targets_are_denied_per_intent(lab):
    """A worker cannot widen scope by claiming an intent on an unnamed host."""
    targets = lab.targets
    policy = policy_for_targets([targets.web_url])  # netd and cloud deliberately absent
    result = _explore(lab, policy, workers=4, run_id="run_scope")
    touched_netd = [
        v for v in result.audit if v.decision == "deny" and "scope" in str(v.rule_id)
    ]
    assert touched_netd, "an out-of-scope port should have produced a scope denial"
    for record in result.steps:
        if record.status == "denied":
            assert record.reason
    # nothing from the out-of-scope TCP service may be proven
    assert not [f for f in result.findings if f.domain == "network" and f.verdict == "proven"]


def test_denials_are_counted_in_the_report(lab):
    targets = lab.targets
    policy = policy_for_targets([targets.web_url])
    result = _explore(lab, policy, workers=2, run_id="run_scope_report")
    text = pentest_report(result, scope=policy.scope.model_dump(mode="json"), workers=2)
    assert "## Scope enforced" in text
    assert "denied decisions" in text


# --------------------------------------------------------------------------- #
# the frontier itself
# --------------------------------------------------------------------------- #


def test_ground_intents_is_sorted_and_deduped(lab, policy):
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id="run_pool")
    facts = lab.targets.facts(agent.registry)
    intents = ground_intents(agent.library, agent.registry, facts)
    assert intents
    keys = [i.key for i in intents]
    assert len(keys) == len(set(keys)), "duplicate intents"
    costs = [(i.cost, i.action_id) for i in intents]
    assert costs == sorted(costs)


def test_ground_intents_respects_avoid(lab, policy):
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id="run_pool_avoid")
    facts = {f: {} for f in lab.targets.facts(agent.registry)}
    intents = ground_intents(agent.library, agent.registry, facts)
    first = intents[0]
    scores = ground_intents(agent.library, agent.registry, facts)
    assert first.target in {i.target for i in scores}
    avoided = ground_intents(agent.library, agent.registry, facts, avoid=frozenset({first.target}))
    assert first.target not in {i.target for i in avoided}


# --------------------------------------------------------------------------- #
# model economy
# --------------------------------------------------------------------------- #


def test_exploration_costs_no_model_calls(parallel):
    usage = parallel.llm
    assert usage.get("model_calls", 0) == 0, usage
    assert parallel.workers.get("model_calls", 0) == 0


# --------------------------------------------------------------------------- #
# the report
# --------------------------------------------------------------------------- #


def test_report_states_only_what_was_proven(parallel, wide_lab):
    _lab, policy = wide_lab
    text = pentest_report(
        parallel, scope=policy.scope.model_dump(mode="json"), workers=8, command="hex pentest"
    )
    assert "## Findings" in text
    assert "## Coverage" in text
    assert "## Evidence" in text
    assert "hex verify --run-id" in text
    for finding in parallel.proven:
        assert finding.verifier_id in text
    refuted = [f.fact for f in parallel.findings if f.verdict == "refuted"]
    for fact in refuted:
        assert fact in text, f"the report hid the refuted claim {fact}"


def test_report_masks_credentials(wide_lab):
    lab, policy = wide_lab
    result = _explore(lab, policy, workers=4, run_id="run_report")
    secrets = [
        arg
        for finding in result.findings
        for arg in (finding.fact_dict.get("args") or [])
        if isinstance(arg, str) and arg.startswith("wJalr")
    ]
    text = pentest_report(result, scope=policy.scope.model_dump(mode="json"), workers=4)
    for secret in secrets:
        assert secret not in text
    revealed = pentest_report(
        result, scope=policy.scope.model_dump(mode="json"), workers=4, reveal=True
    )
    assert len(revealed) >= len(text)


def test_report_is_reproducible_from_the_run(parallel, wide_lab):
    _lab, policy = wide_lab
    scope = policy.scope.model_dump(mode="json")
    assert pentest_report(parallel, scope=scope, workers=8) == pentest_report(
        parallel, scope=scope, workers=8
    )


# --------------------------------------------------------------------------- #
# policy derivation
# --------------------------------------------------------------------------- #


def test_policy_for_targets_scopes_exactly_what_was_named():
    policy = policy_for_targets(
        ["https://app.example.test:8443/login", "10.0.0.5:2222"], accounts=["acme"]
    )
    assert policy.scope.hosts == ["10.0.0.5", "app.example.test"]
    assert policy.scope.ports == [2222, 8443]
    assert policy.scope.cloud_accounts == ["acme"]
    assert policy.budgets.max_steps > 0
    # and a host nobody named stays out
    from hex.kernel.policy import PolicyEngine

    engine = PolicyEngine(policy)
    decision = engine.check_targets(
        [{"kind": "host", "value": "evil.example.test"}], action="pentest"
    )
    assert not decision.allowed and decision.rule_id == "scope.deny"


def test_pentest_objective_is_built_without_a_planner_hint(wide_lab):
    lab, policy = wide_lab
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id="run_objective")
    facts = lab.targets.facts(agent.registry)
    from hex.llm import local_proposals

    proposals = local_proposals(observed=facts, library=agent.library, registry=agent.registry, limit=3)
    assert proposals
    assert all(p.goal for p in proposals)


def test_sequential_path_is_still_the_default(lab, policy):
    """`run()` without workers must behave exactly as before parallelism existed."""
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id="run_default")
    initial = lab.targets.facts(agent.registry)
    objective = Objective.build(
        "web:authenticated_session(url=$url, principal=$principal)",
        initial,
        registry=agent.registry,
        name="session",
    )
    result = agent.run(objective)
    assert result.status in {"achieved", "blocked"}
    assert result.workers == {}
    assert result.integrity()["evidence_chain_ok"]


def test_agent_is_reusable_after_a_parallel_run(wide_lab):
    lab, policy = wide_lab
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id="run_reuse")
    facts = lab.targets.facts(agent.registry)
    first = agent.explore(facts, workers=3)
    second = agent.explore(facts, workers=1)
    for result in (first, second):
        assert result.integrity()["evidence_chain_ok"], result.integrity()
        assert result.integrity()["audit_chain_ok"]
    assert isinstance(agent, Agent)


def test_retest_does_not_relabel_a_refutation_as_a_fix(wide_lab):
    """A refuted claim that is still refuted is `still_refuted`, never `fixed`."""
    from hex.kernel.retest import retest_run, verdicts_from_run

    lab, policy = wide_lab
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id="run_retest_labels")
    result = agent.explore(lab.targets.facts(agent.registry), workers=4)
    refuted = [f for f in result.findings if f.verdict == "refuted"]
    assert refuted, "the modern lab should produce at least one refuted claim"

    outcomes = retest_run(
        result.evidence, agent=agent, verdicts=verdicts_from_run(result)
    )
    by_evidence = {o.evidence_id: o for o in outcomes}
    for finding in refuted:
        outcome = by_evidence.get(finding.evidence_id)
        if outcome is None:  # pragma: no cover - defensive
            continue
        assert outcome.outcome in {"still_refuted", "cannot_confirm"}, (
            finding.fact,
            outcome.outcome,
        )


def test_worker_counts_are_reported_in_counts(parallel):
    payload = parallel.to_dict()
    assert payload["workers"]["workers"] == 8
    assert payload["counts"]["proven"] == len(parallel.proven)
    assert set(payload["workers"]["busy_by_worker"]) <= {f"w{i}" for i in range(8)}


def test_workers_must_be_positive(lab, policy):
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id="run_bad_workers")
    with pytest.raises(ValueError):
        agent.explore(lab.targets.facts(agent.registry), workers=0)
