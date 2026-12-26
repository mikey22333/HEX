"""The symbolic planner: valid, deterministic, dependency-closed plans."""

from __future__ import annotations

import pytest

from hex.kernel.actions import Action, ActionError, ActionLibrary
from hex.kernel.facts import ArgSpec, FactPattern, FactRegistry
from hex.kernel.planner import Planner, target_key


@pytest.fixture(scope="module")
def kernel():
    """A fully loaded kernel (facts, actions, verifiers) with no transports used."""
    from hex.runtime import Runtime

    runtime = Runtime()
    return runtime._assemble(runtime.policy, runtime.clock)


@pytest.fixture(scope="module")
def registry(kernel) -> FactRegistry:
    return kernel[0].facts


@pytest.fixture(scope="module")
def library(kernel) -> ActionLibrary:
    return kernel[0].library


@pytest.fixture
def chain_facts(registry):
    return [
        registry.parse("web:target(url=http://127.0.0.1:8080/)"),
        registry.parse("network:target(host=127.0.0.1, port=2222)"),
        registry.parse("cloud:endpoint(url=http://127.0.0.1:8081/v1, account=hexlab-prod)"),
        registry.parse("cloud:target_object(bucket=hex-private, key=flag.txt)"),
    ]


def test_plan_reaches_a_cross_domain_goal(library, registry, chain_facts):
    plan = Planner(library, registry, max_depth=12).plan(
        "cloud:object_read(bucket=hex-private, key=flag.txt, digest=$d)", chain_facts
    )
    assert plan, plan.reason
    actions = [s.action_id for s in plan.steps]
    assert "cloud.read_object" in actions
    assert "network.token_login" in actions
    # the planner takes the cheapest way in; which of the two session actions it
    # picks is a cost decision, and the verifier decides whether that one is true
    assert {"web.session_guess", "web.login_bypass"} & set(actions)
    assert set(plan.domains) >= {"web", "network", "cloud"}


def test_plan_is_dependency_closed(library, registry, chain_facts):
    plan = Planner(library, registry, max_depth=12).plan(
        "cloud:object_read(bucket=hex-private, key=flag.txt, digest=$d)", chain_facts
    )
    seen: set[str] = set()
    for step in plan.steps:
        for dep in step.deps:
            assert dep in seen, f"step {step.index} depends on future step {dep}"
        seen.add(step.node)


def test_plan_is_deterministic(library, registry, chain_facts):
    first = Planner(library, registry, max_depth=12).plan(
        "web:admin_flag(url=$u, value=$v)", chain_facts
    )
    second = Planner(library, registry, max_depth=12).plan(
        "web:admin_flag(url=$u, value=$v)", chain_facts
    )
    assert [s.action_id for s in first.steps] == [s.action_id for s in second.steps]
    assert first.cost == second.cost


def test_no_plan_when_prerequisites_are_missing(library, registry):
    plan = Planner(library, registry, max_depth=12).plan(
        "cloud:object_read(bucket=hex-private, key=flag.txt, digest=$d)", []
    )
    assert not plan
    assert "no path" in plan.reason


def test_goal_on_an_unknown_target_is_not_plannable(library, registry, chain_facts):
    plan = Planner(library, registry, max_depth=12).plan(
        "web:admin_flag(url=http://example.test/, value=$v)", chain_facts
    )
    # nothing in the facts names example.test, so there is no way to reach it
    assert not plan


def test_goal_already_known_gives_empty_plan(library, registry, chain_facts):
    facts = chain_facts + [registry.parse("web:target(url=http://127.0.0.1:8080/)")]
    plan = Planner(library, registry).plan("web:target(url=$u)", facts)
    assert plan and plan.steps == ()


def test_shallow_depth_limit_prevents_long_chains(library, registry, chain_facts):
    plan = Planner(library, registry, max_depth=1).plan(
        "cloud:object_read(bucket=hex-private, key=flag.txt, digest=$d)", chain_facts
    )
    assert not plan


def test_avoid_skips_a_refuted_instance(library, registry, chain_facts):
    facts = chain_facts + [
        registry.parse("web:http_service(url=http://127.0.0.1:8080/, title=Contoso Intranet)")
    ]
    key = target_key(library.get("web.session_guess"), {"url": "http://127.0.0.1:8080/"})
    plan = Planner(library, registry, max_depth=12).plan(
        "web:authenticated_session(url=$u, principal=$p)", facts, avoid=frozenset({key})
    )
    assert plan, plan.reason
    assert [s.action_id for s in plan.steps] == ["web.login_bypass"]


def test_planner_does_not_repeat_an_instance(library, registry, chain_facts):
    plan = Planner(library, registry, max_depth=12).plan(
        "cloud:object_read(bucket=hex-private, key=flag.txt, digest=$d)", chain_facts
    )
    keys = [(s.action_id, tuple(sorted(s.bindings.items()))) for s in plan.steps]
    assert len(keys) == len(set(keys))


def test_unbound_effect_values_are_marked_symbolic(library, registry, chain_facts):
    plan = Planner(library, registry, max_depth=12).plan(
        "cloud:object_read(bucket=hex-private, key=flag.txt, digest=$d)", chain_facts
    )
    last = plan.steps[-1]
    assert last.bindings["key_id"].startswith("$"), "runtime-discovered values stay symbolic in the plan"
    assert plan.unbound_vars, "the plan should expose which values are still symbolic"


def test_plan_serialises_to_dot(library, registry, chain_facts):
    plan = Planner(library, registry, max_depth=12).plan(
        "web:admin_flag(url=$u, value=$v)", chain_facts
    )
    dot = plan.to_dot(registry)
    assert dot.startswith("digraph plan")
    assert "web.admin_flag" in dot


# --------------------------------------------------------------------------- #
# schema safety
# --------------------------------------------------------------------------- #


def test_parameter_must_be_groundable(registry):
    action = Action(
        id="x.bad",
        domain="web",
        pack="x",
        summary="parameter never appears in a precondition",
        preconditions=(),
        effects=(FactPattern("web", "target", ("$url",)),),
        params=(ArgSpec("url", "url"),),
        verifier="x.v",
    )
    with pytest.raises(ActionError, match="ground them from facts"):
        action.check_safety()


def test_unbound_effect_variables_become_implicit_outputs(registry):
    action = Action(
        id="x.ok",
        domain="web",
        pack="x",
        summary="title is discovered by the adapter",
        preconditions=(FactPattern("web", "target", ("$url",)),),
        effects=(FactPattern("web", "http_service", ("$url", "$title")),),
        params=(ArgSpec("url", "url"),),
        verifier="x.v",
    )
    action.check_safety()
    assert action.declared_outputs == ("title",)


def test_declared_outputs_must_be_effect_variables(registry):
    action = Action(
        id="x.bad3",
        domain="web",
        pack="x",
        summary="outputs name something that is not an effect",
        preconditions=(FactPattern("web", "target", ("$url",)),),
        effects=(FactPattern("web", "http_service", ("$url", "$title")),),
        params=(ArgSpec("url", "url"),),
        verifier="x.v",
        outputs=("title", "nonsense"),
    )
    with pytest.raises(ActionError):
        action.check_safety()


def test_unknown_fact_type_is_rejected_by_library(registry):
    action = Action(
        id="x.unknown",
        domain="web",
        pack="x",
        summary="uses an unregistered predicate",
        preconditions=(FactPattern("web", "target", ("$url",)),),
        effects=(FactPattern("web", "made_up", ("$url",)),),
        params=(ArgSpec("url", "url"),),
        verifier="x.v",
    )
    with pytest.raises(ActionError, match="unknown fact type"):
        ActionLibrary(registry=registry).add(action)
