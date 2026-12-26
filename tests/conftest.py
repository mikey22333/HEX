"""Shared fixtures: one lab for the whole suite, helpers to build agents."""

from __future__ import annotations

import pytest

from hex.kernel.engine import Objective
from hex.lab import Lab
from hex.runtime import Runtime


@pytest.fixture(scope="session")
def lab():
    with Lab() as running:
        yield running


@pytest.fixture(scope="session")
def legacy_lab():
    with Lab(mode="legacy") as running:
        yield running


@pytest.fixture
def policy():
    from hex.bench.scenarios import lab_policy

    return lab_policy()


@pytest.fixture
def runtime(policy):
    return Runtime(policy=policy)


@pytest.fixture
def chain_agent(runtime, lab):
    """A deterministic agent with the cross-domain scenario loaded."""
    agent = runtime.deterministic_agent(run_id="test-chain")
    initial = lab.targets.facts(agent.registry) + (
        agent.registry.parse("cloud:target_object(bucket=hex-private, key=flag.txt)"),
    )
    objective = Objective.build(
        "cloud:object_read(bucket=hex-private, key=flag.txt, digest=$digest)",
        initial,
        registry=agent.registry,
        name="chain",
    )
    return agent, objective
