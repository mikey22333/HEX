"""End-to-end kernel behaviour against the disposable lab."""

from __future__ import annotations

from hex.bench.scenarios import lab_policy
from hex.kernel.engine import Objective
from hex.kernel.evidence import verify_chain
from hex.kernel.facts import FactPattern
from hex.kernel.policy import Approvals, Budgets, Policy, Risk
from hex.kernel.verifiers import Verdict, Verification
from hex.runtime import Runtime


def chain_initial(agent, lab):
    return lab.targets.facts(agent.registry) + (
        agent.registry.parse("cloud:target_object(bucket=hex-private, key=flag.txt)"),
    )


def test_cross_domain_chain_is_achieved_and_proven(chain_agent, lab):
    agent, objective = chain_agent
    result = agent.run(objective)

    assert result.status == "achieved", result.reason
    proven = {f.fact for f in result.proven}
    assert any(f.startswith("identity:credential") for f in proven)
    assert any(f.startswith("cloud:access_key") for f in proven)
    assert any(f.startswith("cloud:object_read") for f in proven)

    domains = {f.domain for f in result.proven}
    assert {"web", "identity", "network", "cloud"} <= domains

    # every evidence object re-verifies, and every audit entry chains
    assert verify_chain(result.evidence) == []
    assert result.audit.verify() == []
    assert result.integrity()["evidence_chain_ok"]


def test_facts_are_only_added_when_proven(chain_agent, lab, monkeypatch):
    """If the verifier refuses, the fact must not enter the world state."""
    agent, objective = chain_agent

    def always_inconclusive(evidence, ctx, *, require_replay=True):
        return Verification(
            verdict=Verdict.INCONCLUSIVE,
            verifier_id=evidence.verifier,
            verifier_version="1",
            checks=(),
            reason="test: verifier refuses to commit",
            evidence_hash=evidence.hash,
        )

    monkeypatch.setattr(agent.verifiers, "verify", always_inconclusive)
    result = agent.run(objective)
    assert result.status != "achieved"
    assert result.proven == []
    assert set(agent.facts) == set(objective.initial), (
        "no unproven fact may enter the world state"
    )


def test_refuted_decoy_is_not_believed_and_is_retried_around(chain_agent, lab):
    agent, objective = chain_agent
    result = agent.run(objective)
    refuted = [f for f in result.refuted if f.action_id == "web.session_guess"]
    assert refuted, "the decoy endpoint must be tried and refuted"
    assert "hex_legacy" in refuted[0].reason or "session" in refuted[0].reason.lower()
    # the session was eventually proven by the injection path
    assert any(f.action_id == "web.login_bypass" and f.verdict == "proven" for f in result.findings)


def test_run_is_reproducible(chain_agent, lab):
    from hex.runtime import Runtime as RT

    agent, objective = chain_agent
    first = agent.run(objective)

    agent2 = RT(policy=agent.policy_engine.policy).deterministic_agent(run_id="test-chain")
    objective2 = Objective.build(
        objective.goal.render(agent2.registry),
        [f.render(agent2.registry) for f in objective.initial],
        registry=agent2.registry,
        name=objective.name,
    )
    second = agent2.run(objective2)
    assert first.fingerprint == second.fingerprint
    assert [e.action_id for e in first.evidence] == [e.action_id for e in second.evidence]


def test_out_of_scope_objective_is_refused(runtime, lab):
    agent = runtime.agent(policy=runtime.policy)
    initial = [agent.registry.parse("network:target(host=10.9.9.9, port=22)")]
    objective = Objective.build(
        "network:service(host=10.9.9.9, port=22, banner=$b)",
        initial,
        registry=agent.registry,
        name="out of scope",
    )
    result = agent.run(objective)
    assert result.status == "refused"
    assert result.evidence == []
    assert any(e.decision == "deny" for e in result.audit)


def test_budget_stops_the_run(lab):
    policy = Policy(
        scope={"hosts": ["127.0.0.0/8"], "cloud_accounts": ["hexlab-prod"]},
        budgets=Budgets(max_steps=2, max_cost=50, max_wall_seconds=60, max_requests=50, max_replans=4),
    )
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy)
    initial = chain_initial(agent, lab)
    objective = Objective.build(
        "cloud:object_read(bucket=hex-private, key=flag.txt, digest=$d)",
        initial,
        registry=agent.registry,
        name="budget",
    )
    result = agent.run(objective)
    assert result.status == "budget_exhausted"
    assert result.budget["steps"] <= 2


def test_high_risk_action_is_blocked_without_approval(lab):
    """No pack action is high risk, so raise the gate to demand approval for medium."""
    policy = Policy(
        scope={"hosts": ["127.0.0.0/8"], "cloud_accounts": ["hexlab-prod"]},
        approvals=Approvals(require_for_risk=[Risk.LOW, Risk.MEDIUM, Risk.HIGH], mode="deny"),
    )
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy)
    initial = chain_initial(agent, lab)
    objective = Objective.build(
        "web:admin_flag(url=$u, value=$v)", initial, registry=agent.registry, name="approval"
    )
    result = agent.run(objective)
    assert result.status != "achieved"
    assert any(step.status == "denied" for step in result.steps)
    assert any(e.rule_id.startswith("approval") for e in result.audit)


def test_goal_already_proven_costs_nothing(runtime, lab):
    agent = runtime.agent(policy=runtime.policy)
    fact = agent.registry.parse(f"web:target(url={lab.targets.web_url})")
    objective = Objective(
        goal=FactPattern("web", "target", ("$url",)), initial=(fact,), name="trivial"
    )
    result = agent.run(objective)
    assert result.status == "achieved"
    assert result.steps == []
    assert result.evidence == []


def test_open_ended_uses_the_llm_only_for_proposal(runtime, lab):
    """A brief is resolved by the local gate: 0 model calls, same plan."""
    agent = runtime.agent(policy=runtime.policy)
    brief = (
        f"Test {lab.targets.web_url} and the operator node at "
        f"{lab.targets.netd_host}:{lab.targets.netd_port}, account={lab.targets.account}."
    )
    result = agent.run_open_ended(brief)
    assert result.llm["model_calls"] == 0, "the local resolvers answered; no model was needed"
    assert result.llm["local_resolutions"] >= 1
    assert {"perceive", "propose"} <= {c["op"] for c in result.llm["ledger"]}
    assert all(c["source"] in {"local", "cache"} for c in result.llm["ledger"])


def test_model_mode_is_the_artex_style_baseline(lab):
    """Same objective, every decision goes through the port: 2 model calls."""
    from hex.llm import StubLLM

    port = StubLLM()
    runtime = Runtime(policy=lab_policy(), llm=port, llm_mode="model")
    agent = runtime.agent(policy=runtime.policy)
    brief = (
        f"Test {lab.targets.web_url} and the operator node at "
        f"{lab.targets.netd_host}:{lab.targets.netd_port}, account={lab.targets.account}."
    )
    result = agent.run_open_ended(brief)
    assert result.llm["model_calls"] == 2
    assert result.llm["model_duty_cycle"] == 1.0
    assert [c["op"] for c in port.calls] == ["perceive", "propose"]


def test_llm_budget_blocks_the_model_and_keeps_the_local_answer(lab):
    from hex.llm import LLMBudget, LLMController, StubLLM

    controller = LLMController(
        port=StubLLM(), mode="model", budget=LLMBudget(max_model_calls=1)
    )
    runtime = Runtime(policy=lab_policy(), llm=controller)
    agent = runtime.agent(policy=runtime.policy)
    brief = f"Assess {lab.targets.web_url} for account {lab.targets.account}."
    result = agent.run_open_ended(brief)
    assert result.llm["model_calls"] == 1
    assert result.llm["refused"] == 1
    assert any(e.rule_id == "llm.refused" and e.decision == "deny" for e in result.audit)
