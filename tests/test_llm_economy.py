"""LLM frugality: local resolvers first, a budgeted and audited escalation path."""

from __future__ import annotations

import pytest

from hex.llm import (
    LLMBudget,
    LLMController,
    StubLLM,
    local_perceive,
    local_proposals,
)
from hex.runtime import Runtime


class CountingPort(StubLLM):
    """A port that records every call, so "was a model consulted?" is observable."""

    def __init__(self) -> None:
        super().__init__()
        self.real_calls: list[str] = []

    def perceive(self, brief, *, registry):
        self.real_calls.append("perceive")
        return super().perceive(brief, registry=registry)

    def propose_goals(self, *, observed, library, registry, limit=3):
        self.real_calls.append("propose")
        return super().propose_goals(
            observed=observed, library=library, registry=registry, limit=limit
        )


@pytest.fixture
def registry(runtime):
    return runtime._assemble(runtime.policy, runtime.clock)[0].facts


def test_local_perception_parses_a_real_brief(registry):
    brief = (
        "Assess http://10.0.0.7:8080/ and the node at 10.0.0.9:2222. "
        "The cloud endpoint http://10.0.0.7:9000/v1 belongs to account acme-prod."
    )
    facts = local_perceive(brief, registry=registry)
    rendered = [f.render(registry) for f in facts]
    assert "web:target(url=http://10.0.0.7:8080/)" in rendered
    assert "network:target(host=10.0.0.9, port=2222)" in rendered
    assert any(r.startswith("cloud:endpoint(") for r in rendered)
    # host:port inside a URL must not become a second, phantom target
    assert "network:target(host=10.0.0.7, port=8080)" not in rendered
    assert not any("9000" in r and r.startswith("network:target") for r in rendered)


def test_local_perception_invents_nothing(registry):
    assert local_perceive("please look into the thing", registry=registry) == ()


def test_local_proposals_prefer_severe_facts(runtime):
    library = runtime._assemble(runtime.policy, runtime.clock)[0].library
    registry = runtime._assemble(runtime.policy, runtime.clock)[0].facts
    proposals = local_proposals(observed=(), library=library, registry=registry, limit=3)
    assert proposals
    severities = [p.rationale.split(" is a ")[1].split("-")[0] for p in proposals]
    assert severities[0] in {"critical", "high"}


def test_local_mode_never_touches_the_port(registry):
    port = CountingPort()
    gate = LLMController(port=port, mode="local")
    brief = "Assess http://10.0.0.7:8080/ for account acme-prod."
    gate.perceive(brief, registry=registry)
    gate.propose_goals(observed=(), library=_library(), registry=registry)
    assert port.real_calls == []
    usage = gate.usage()
    assert usage["model_calls"] == 0
    assert usage["local_resolutions"] == 2


def test_local_first_escalates_only_when_the_parser_cannot_answer(registry):
    port = CountingPort()
    gate = LLMController(port=port, mode="local-first")
    # parseable: no model call
    gate.perceive("Assess http://10.0.0.7:8080/", registry=registry)
    assert port.real_calls == []
    # unparseable: exactly one escalation
    gate.perceive("something feels off about the shop front", registry=registry)
    assert port.real_calls == ["perceive"]
    assert gate.model_calls == 1
    assert gate.local_resolutions == 1


def test_model_mode_is_the_baseline(registry):
    port = CountingPort()
    gate = LLMController(port=port, mode="model")
    gate.perceive("Assess http://10.0.0.7:8080/", registry=registry)
    gate.propose_goals(observed=(), library=_library(), registry=registry)
    assert port.real_calls == ["perceive", "propose"]
    assert gate.usage()["model_duty_cycle"] == 1.0


def test_repeat_questions_are_served_from_cache(registry):
    gate = LLMController(port=CountingPort(), mode="model")
    brief = "Assess http://10.0.0.7:8080/"
    gate.perceive(brief, registry=registry)
    gate.perceive(brief, registry=registry)
    usage = gate.usage()
    assert usage["model_calls"] == 1
    assert usage["cache_hits"] == 1


def test_budget_stops_the_model_and_keeps_a_local_answer(registry):
    gate = LLMController(port=CountingPort(), mode="model", budget=LLMBudget(max_model_calls=1))
    gate.perceive("Assess http://10.0.0.7:8080/", registry=registry)
    gate.perceive("Assess http://10.0.0.8:8080/", registry=registry)
    usage = gate.usage()
    assert usage["model_calls"] == 1
    assert usage["refused"] == 1
    assert usage["ledger"][-1]["source"] == "refused"


def test_budget_can_switch_the_model_off_entirely(registry):
    gate = LLMController(port=CountingPort(), mode="model", budget=LLMBudget(allow_model=False))
    gate.perceive("something odd over there", registry=registry)
    assert gate.model_calls == 0
    assert gate.usage()["refused"] == 1


def test_llm_decisions_land_in_the_run_audit(lab):
    from hex.bench.scenarios import lab_policy

    runtime = Runtime(policy=lab_policy(), llm_mode="model")
    agent = runtime.agent(policy=runtime.policy, run_id="audit-llm")
    brief = f"Assess {lab.targets.web_url} for account {lab.targets.account}."
    result = agent.run_open_ended(brief)
    llm_entries = [e for e in result.audit if e.kind == "llm"]
    model_entries = [e for e in llm_entries if e.rule_id == "llm.model"]
    assert len(model_entries) == 2, "one entry per model call, not per decision"
    assert result.llm["model_calls"] == 2
    # the kernel records what the model proposed, so the trail explains the run
    assert any(e.rule_id == "llm.proposal" for e in llm_entries)
    assert any(e.rule_id == "llm.perception" for e in llm_entries)


def _library():
    runtime = Runtime()
    return runtime._assemble(runtime.policy, runtime.clock)[0].library
