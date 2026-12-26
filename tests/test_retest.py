"""The retest loop: replay the capture, ask the verifier again, say it plainly."""

from __future__ import annotations

import dataclasses

import pytest

from hex.bench.harness import run_scenario
from hex.bench.scenarios import get_scenario
from hex.kernel.retest import retest_evidence, retest_run
from hex.kernel.verifiers import Verdict, Verification
from hex.runtime import Runtime
from hex.store import Store

SCENARIO = "web-admin-flag"


@pytest.fixture
def stored(tmp_path, lab):
    store = Store(tmp_path / "retest.db")
    scenario = get_scenario(SCENARIO)
    run, result = run_scenario(scenario, lab=lab, store=store, run_id="rt-run")
    runtime = Runtime(policy=scenario.policy)
    agent = runtime.agent(policy=scenario.policy, run_id="rt-agent")
    return store, result, agent


def test_proven_claims_are_still_reproducible(stored, lab):
    store, result, agent = stored
    verdicts = {f.evidence_id: f.verdict for f in result.findings}
    outcomes = retest_run(store.evidence("rt-run"), agent=agent, verdicts=verdicts)

    assert {o.action_id for o in outcomes} == {"web.recon", "web.session_guess",
                                              "web.login_bypass", "web.admin_flag"}
    by_action = {o.action_id: o for o in outcomes}
    assert by_action["web.admin_flag"].outcome == "still_reproducible"
    assert by_action["web.admin_flag"].replayed is True
    # a claim that was refuted in the original run stays refuted
    assert by_action["web.session_guess"].outcome == "still_refuted"
    assert any(e.kind == "retest" for e in agent.audit)


def test_unreachable_target_is_cannot_confirm_not_fixed(stored):
    store, result, agent = stored
    evidence = store.evidence("rt-run")
    # point the capture at a closed port: the interaction cannot be reproduced
    dead = dataclasses.replace(
        evidence[0], replay={**evidence[0].replay, "url": "http://127.0.0.1:9/does-not-exist"}
    )
    outcome = retest_evidence(dead, agent=agent)
    assert outcome.outcome == "cannot_confirm"
    assert outcome.replayed is False


def test_a_patched_verifier_reports_fixed(stored, monkeypatch):
    store, result, agent = stored
    evidence = store.evidence("rt-run")[-1]

    def refute(ev, ctx, *, require_replay=True):
        return Verification(
            verdict=Verdict.REFUTED,
            verifier_id=ev.verifier,
            verifier_version="1",
            checks=(),
            reason="test double: the service no longer returns the flag",
            evidence_hash=ev.hash,
        )

    monkeypatch.setattr(agent.packs.verifiers, "verify", refute)
    outcome = retest_evidence(evidence, agent=agent, original_verdict="proven")
    assert outcome.outcome == "fixed"
    assert outcome.replayed is True
    assert "no longer returns" in outcome.detail


def test_inconclusive_verifier_cannot_be_upgraded(stored, monkeypatch):
    store, result, agent = stored
    evidence = store.evidence("rt-run")[-1]

    def shrug(ev, ctx, *, require_replay=True):
        return Verification(
            verdict=Verdict.INCONCLUSIVE,
            verifier_id=ev.verifier,
            verifier_version="1",
            checks=(),
            reason="test double: cannot tell",
            evidence_hash=ev.hash,
        )

    monkeypatch.setattr(agent.packs.verifiers, "verify", shrug)
    outcome = retest_evidence(evidence, agent=agent, original_verdict="proven")
    assert outcome.outcome == "cannot_confirm"


def test_retests_are_persisted(stored):
    store, result, agent = stored
    outcomes = retest_run(store.evidence("rt-run"), agent=agent)
    store.save_retests("rt-run", outcomes)
    saved = store.retests("rt-run")
    assert len(saved) == len(outcomes)
    assert {"evidence_id", "outcome", "detail"} <= set(saved[0])


def test_policy_still_applies_to_a_retest(stored):
    """A retest is not a way around the policy: a target now out of scope fails."""
    from hex.kernel.policy import Policy

    store, result, agent = stored
    restricted = Policy(name="narrow", scope={"hosts": ["10.0.0.0/8"], "cloud_accounts": []})
    runtime = Runtime(policy=restricted)
    narrow_agent = runtime.agent(policy=restricted, run_id="narrow")
    outcomes = retest_run(store.evidence("rt-run")[:2], agent=narrow_agent)
    assert [o.outcome for o in outcomes] == ["cannot_confirm", "cannot_confirm"]
    assert all("scope" in o.detail or "refused" in o.detail for o in outcomes)


def test_retest_costs_no_model_calls(stored):
    store, result, agent = stored
    outcomes = retest_run(store.evidence("rt-run"), agent=agent)
    assert outcomes
    usage = agent.llm.usage() if hasattr(agent.llm, "usage") else {"model_calls": 0}
    assert usage["model_calls"] == 0
