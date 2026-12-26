"""Default-deny policy: scope, approvals, budgets and the audit trail."""

from __future__ import annotations

import pytest

from hex.kernel.actions import Action, PlanStep, Risk
from hex.kernel.audit import AuditLog
from hex.kernel.errors import BudgetExhausted
from hex.kernel.facts import ArgSpec, FactPattern
from hex.kernel.policy import (
    AllowlistGate,
    Approvals,
    AutoApproveGate,
    Budgets,
    BudgetTracker,
    DenyApprovalsGate,
    Policy,
    PolicyEngine,
    Scope,
    Target,
    gate_for_policy,
    host_in_scope,
    url_in_scope,
)


def engine(**policy_kwargs) -> PolicyEngine:
    policy = Policy(**policy_kwargs)
    return PolicyEngine(policy, audit=AuditLog("run_test"))


def test_empty_scope_denies_everything():
    decision = engine().check_targets(
        [{"kind": "url", "value": "http://127.0.0.1:8080/"}], action="web.recon"
    )
    assert not decision.allowed
    assert decision.rule_id == "scope.deny"


def test_wildcard_host_is_refused_by_the_model():
    with pytest.raises(ValueError):
        Scope(hosts=["*"])


@pytest.mark.parametrize(
    "host,expected",
    [
        ("127.0.0.1", True),
        ("10.1.2.3", False),
        ("lab.internal", True),
        ("api.lab.internal", True),
        ("lab.internal.evil.test", False),
    ],
)
def test_host_matching(host, expected):
    scope = Scope(hosts=["127.0.0.0/8", "*.lab.internal", "lab.internal"])
    assert host_in_scope(host, scope)[0] is expected


def test_deny_list_wins_over_allow():
    scope = Scope(hosts=["127.0.0.0/8"], deny_hosts=["127.0.0.5"])
    assert not host_in_scope("127.0.0.5", scope)[0]
    assert host_in_scope("127.0.0.6", scope)[0]


def test_url_prefix_scope():
    scope = Scope(hosts=["127.0.0.0/8"], urls=["http://127.0.0.1:8080/api"])
    assert url_in_scope("http://127.0.0.1:8080/api/users", scope)[0]
    assert not url_in_scope("http://127.0.0.1:8080/admin", scope)[0]


def test_url_outside_host_scope_is_denied():
    scope = Scope(hosts=["10.0.0.0/8"])
    ok, why = url_in_scope("http://127.0.0.1:8080/", scope)
    assert not ok and "not in scope" in why


def test_port_allowlist():
    eng = engine(scope={"hosts": ["127.0.0.0/8"], "ports": [8080]})
    assert eng.check_targets([{"kind": "port", "value": "8080"}], action="x").allowed
    assert not eng.check_targets([{"kind": "port", "value": "22"}], action="x").allowed


def test_cloud_account_scope():
    eng = engine(scope={"hosts": ["127.0.0.0/8"], "cloud_accounts": ["hexlab-prod"]})
    assert eng.check_targets(
        [{"kind": "cloud_account", "value": "hexlab-prod"}], action="cloud.whoami"
    ).allowed
    assert not eng.check_targets(
        [{"kind": "cloud_account", "value": "999999999999"}], action="cloud.whoami"
    ).allowed


def test_no_targets_is_denied():
    assert not engine().check_targets([], action="x").allowed


def test_public_internet_can_be_blocked():
    eng = engine(scope={"hosts": ["0.0.0.0/0"]}, deny_public_internet=True)
    decision = eng.check_targets([{"kind": "host", "value": "8.8.8.8"}], action="x")
    assert not decision.allowed and "public internet" in decision.reason


def test_budgets_fail_closed():
    tracker = BudgetTracker(Budgets(max_steps=2, max_cost=100, max_requests=2, max_wall_seconds=60))
    tracker.consume_step(1.0)
    tracker.consume_step(1.0)
    with pytest.raises(BudgetExhausted):
        tracker.consume_step(1.0)


def test_cost_budget_is_enforced():
    tracker = BudgetTracker(Budgets(max_steps=10, max_cost=2.0, max_requests=10, max_wall_seconds=60))
    tracker.consume_step(1.5)
    with pytest.raises(BudgetExhausted, match="cost budget"):
        tracker.consume_step(1.0)


def test_request_budget_is_enforced():
    tracker = BudgetTracker(Budgets(max_requests=2, max_wall_seconds=60))
    tracker.consume_request(2)
    with pytest.raises(BudgetExhausted, match="request budget"):
        tracker.consume_request(1)


def test_wall_clock_budget_is_enforced():
    now = [0.0]
    tracker = BudgetTracker(Budgets(max_wall_seconds=5), clock=lambda: now[0])
    now[0] = 10.0
    with pytest.raises(BudgetExhausted, match="wall-clock"):
        tracker.check_time()


def _step_and_action(risk: Risk = Risk.HIGH) -> tuple[PlanStep, Action]:
    action = Action(
        id="web.risky",
        domain="web",
        pack="web",
        summary="a risky action",
        preconditions=(FactPattern("web", "target", ("$url",)),),
        effects=(FactPattern("web", "http_service", ("$url", "$title")),),
        params=(ArgSpec("url", "url"),),
        verifier="web.recon.proven",
        risk=risk,
    )
    step = PlanStep(
        index=0,
        node="n1",
        action_id=action.id,
        domain="web",
        pack="web",
        summary=action.summary,
        verifier=action.verifier,
        risk=risk,
        cost=1.0,
        bindings={"url": "http://127.0.0.1:8080/"},
        preconditions=action.preconditions,
        effects=action.effects,
    )
    return step, action


def test_high_risk_needs_approval_by_default():
    eng = PolicyEngine(
        Policy(scope={"hosts": ["127.0.0.0/8"]}, approvals=Approvals(require_for_risk=[Risk.HIGH])),
        gate=DenyApprovalsGate(),
        audit=AuditLog("run"),
    )
    step, action = _step_and_action(Risk.HIGH)
    decision = eng.check_step(step, action, step.bindings)
    assert not decision.allowed
    assert decision.requires_approval


def test_allowlist_gate_grants_named_action():
    eng = PolicyEngine(
        Policy(scope={"hosts": ["127.0.0.0/8"]}, approvals=Approvals(require_for_risk=[Risk.HIGH])),
        gate=AllowlistGate(["web.risky"]),
        audit=AuditLog("run"),
    )
    step, action = _step_and_action(Risk.HIGH)
    assert eng.check_step(step, action, step.bindings).allowed


def test_auto_gate_grants_everything():
    eng = PolicyEngine(
        Policy(scope={"hosts": ["127.0.0.0/8"]}, approvals=Approvals(require_for_risk=[Risk.HIGH])),
        gate=AutoApproveGate(),
        audit=AuditLog("run"),
    )
    step, action = _step_and_action(Risk.HIGH)
    assert eng.check_step(step, action, step.bindings).allowed


def test_low_risk_does_not_need_approval():
    eng = PolicyEngine(
        Policy(scope={"hosts": ["127.0.0.0/8"]}, approvals=Approvals(require_for_risk=[Risk.HIGH])),
        gate=DenyApprovalsGate(),
        audit=AuditLog("run"),
    )
    step, action = _step_and_action(Risk.LOW)
    assert eng.check_step(step, action, step.bindings).allowed


def test_unbound_parameters_block_the_step():
    eng = PolicyEngine(Policy(scope={"hosts": ["127.0.0.0/8"]}), audit=AuditLog("run"))
    step, action = _step_and_action(Risk.LOW)
    decision = eng.check_step(step, action, {"url": "$a1_url"})
    assert not decision.allowed
    assert decision.rule_id == "precondition.unbound"


def test_targets_are_derived_from_parameter_kinds():
    _, action = _step_and_action()
    targets = PolicyEngine.targets_of(action, {"url": "http://127.0.0.1:8080/"})
    assert targets == (Target("url", "http://127.0.0.1:8080/"),)


def test_every_decision_is_audited():
    audit = AuditLog("run_test")
    eng = PolicyEngine(Policy(scope={"hosts": ["127.0.0.0/8"]}), audit=audit)
    eng.check_targets([{"kind": "host", "value": "127.0.0.1"}], action="a")
    eng.check_targets([{"kind": "host", "value": "10.0.0.1"}], action="b")
    assert len(audit) == 2
    assert audit.verify() == []
    assert audit.denials()[0].rule_id == "scope.deny"


def test_gate_for_policy_follows_mode():
    assert isinstance(gate_for_policy(Policy(approvals=Approvals(mode="auto"))), AutoApproveGate)
    assert isinstance(gate_for_policy(Policy(approvals=Approvals(mode="deny"))), AllowlistGate)
