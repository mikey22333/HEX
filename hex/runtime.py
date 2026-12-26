"""Runtime wiring: policy + packs + transports + clock -> an executable agent.

This is the seam the CLI, the API and the benchmark harness all use, so there is
exactly one way to build a HEX agent and one place where defaults live.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .kernel.clock import Clock, FrozenClock, SystemClock
from .kernel.engine import Agent
from .kernel.policy import ApprovalGate, Policy, PolicyEngine, gate_for_policy
from .kernel.transport import HttpClient, TcpClient, TlsClient, Transports
from .llm import LLMBudget, LLMController, LLMPort, StubLLM
from .packs import CapabilityPack, PackContext, PackRegistry, build_registries, builtin_packs

__all__ = ["Runtime", "gate_for"]


def gate_for(policy: Policy) -> ApprovalGate:
    """The approval gate for a policy (see :func:`hex.kernel.policy.gate_for_policy`)."""
    return gate_for_policy(policy)


@dataclass
class Runtime:
    """A configured kernel, able to produce agents (one per run)."""

    policy: Policy = field(default_factory=Policy)
    clock: Clock = field(default_factory=SystemClock)
    llm: LLMPort = field(default_factory=StubLLM)
    llm_mode: str = "local-first"
    llm_budget: LLMBudget = field(default_factory=LLMBudget)
    store: Any = None
    packs: Sequence[CapabilityPack] = field(default_factory=builtin_packs)
    timeout: float = 5.0

    def _assemble(self, policy: Policy, clock: Clock):
        facts, verifiers, library = build_registries()
        policy_engine = PolicyEngine(policy, gate=gate_for(policy), clock=clock.monotonic)
        transports = Transports(
            http=HttpClient(
                policy=policy_engine,
                timeout=self.timeout,
                # scanner semantics when the policy says so: an invalid
                # certificate is a finding, and the TLS pack reports it
                verify=not policy.allow_invalid_tls,
            ),
            tcp=TcpClient(policy=policy_engine, timeout=self.timeout),
            tls=TlsClient(policy=policy_engine, timeout=self.timeout),
        )
        registry = PackRegistry(facts, verifiers, library)
        ctx = PackContext(transports=transports, policy=policy_engine, settings={})
        loaded = [registry.load(pack, ctx) for pack in self.packs]
        return registry, policy_engine, transports, loaded

    # -- factories --------------------------------------------------------- #

    def agent(
        self,
        *,
        run_id: str | None = None,
        policy: Policy | None = None,
        clock: Clock | None = None,
        deterministic: bool | None = None,
        max_iterations: int = 8,
    ) -> Agent:
        effective_policy = policy or self.policy
        if clock is not None:
            effective_clock = clock
        elif deterministic:
            # reproducible runs need a reproducible clock: capture timestamps are
            # part of the evidence hash
            effective_clock = FrozenClock()
        else:
            effective_clock = self.clock
        registry, policy_engine, transports, _ = self._assemble(effective_policy, effective_clock)
        llm = self.llm
        if not isinstance(llm, LLMController):
            # local-first by default: the deterministic resolvers answer unless
            # they cannot, and the model is a budgeted escalation path
            llm = LLMController(port=llm, budget=self.llm_budget, mode=self.llm_mode)
        agent = Agent(
            packs=registry,
            policy_engine=policy_engine,
            llm=llm,
            clock=effective_clock,
            store=self.store,
            run_id=run_id,
            deterministic=deterministic,
            max_iterations=max_iterations,
        )
        agent.transports = transports  # kept alive for the run; closed by close()
        return agent

    def deterministic_agent(self, *, run_id: str | None = None, seed: str = "hex") -> Agent:
        """Agent with a frozen clock and deterministic nonces (reproducibility runs)."""
        clock = FrozenClock()
        return self.agent(run_id=run_id, clock=clock, deterministic=True)

    # -- introspection ----------------------------------------------------- #

    def catalog(self) -> dict:
        registry, _, _, loaded = self._assemble(self.policy, self.clock)
        return {
            "packs": registry.manifests(),
            "actions": registry.library.to_dict(),
            "facts": [ft.signature() for ft in registry.facts],
            "verifiers": registry.verifiers.catalog(),
            "policy": self.policy.model_dump(mode="json"),
            "llm": {
                "mode": self.llm_mode,
                "budget": self.llm_budget.to_dict(),
                "port": self.llm.describe() if hasattr(self.llm, "describe") else {},
            },
        }

    def close(self) -> None:
        return None


def runtime_from_policy_file(path: str | Path, **kwargs: Any) -> Runtime:
    return Runtime(policy=Policy.from_file(path), **kwargs)
