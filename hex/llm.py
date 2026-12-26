"""LLM port - perception and proposal only.

This module is deliberately small and deliberately powerless.  The model can

* **perceive**: turn an operator brief into typed facts (targets), and
* **propose**: suggest goals that are worth planning for.

It cannot plan (the planner does that symbolically), cannot execute (packs do),
and cannot decide whether a finding is proven (code-owned verifiers do).

Two implementations ship today:

* :class:`StubLLM` - deterministic, offline heuristics.  Used by tests, the
  benchmark harness and any run without an API key, so behaviour is reproducible.
* :class:`OpenAICompatibleLLM` - the plug-in point for a real model.  Every
  method that would call out is still a ``TODO`` on purpose: the kernel is
  model-independent, and the symbolic parts must stay testable without one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol, Sequence

from .kernel.actions import ActionLibrary
from .kernel.errors import HexError
from .kernel.facts import Fact, FactPattern, FactRegistry, FactType

__all__ = ["Proposal", "LLMPort", "StubLLM", "OpenAICompatibleLLM", "build_llm"]

_URL_RE = re.compile(r"https?://[^\s,;\"'<>]+")
_HOSTPORT_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][a-z0-9.-]*\.[a-z]{2,}):(\d{1,5})\b")
_ACCOUNT_RE = re.compile(r"\baccount[=: ]([a-z0-9][a-z0-9-]{2,31})\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Proposal:
    """A candidate goal suggested by the model."""

    goal: FactPattern
    rationale: str
    confidence: float = 0.5

    def to_dict(self, registry: FactRegistry | None = None) -> dict:
        return {
            "goal": self.goal.render(registry),
            "rationale": self.rationale,
            "confidence": self.confidence,
        }


class LLMPort(Protocol):
    """What the kernel needs from a model.  Nothing more."""

    def describe(self) -> dict: ...

    def perceive(self, brief: str, *, registry: FactRegistry) -> Sequence[Fact]: ...

    def propose_goals(
        self,
        *,
        observed: Sequence[Fact],
        library: ActionLibrary,
        registry: FactRegistry,
        limit: int = 3,
    ) -> Sequence[Proposal]: ...


class StubLLM:
    """Deterministic offline implementation (no model, no network)."""

    name = "stub"
    model = "deterministic-heuristics/1"

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def describe(self) -> dict:
        return {
            "name": self.name,
            "model": self.model,
            "capabilities": ["perception", "proposal"],
            "plans": False,
            "executes": False,
            "decides_verdicts": False,
        }

    # -- perception -------------------------------------------------------- #

    def perceive(self, brief: str, *, registry: FactRegistry) -> tuple[Fact, ...]:
        """Pull typed targets out of free text.  Deterministic and explainable."""
        self.calls.append({"op": "perceive", "brief_len": len(brief)})
        found: list[Fact] = []
        for url in dict.fromkeys(_URL_RE.findall(brief)):
            url = url.rstrip(".)")
            if registry.has("web", "target"):
                found.append(registry.make("web", "target", url))
        for host, port in dict.fromkeys(_HOSTPORT_RE.findall(brief)):
            if registry.has("network", "target"):
                found.append(registry.make("network", "target", host, str(int(port))))
        for account in dict.fromkeys(_ACCOUNT_RE.findall(brief)):
            if registry.has("cloud", "endpoint") and found:
                endpoint = next((f for f in found if f.domain == "web"), None)
                if endpoint is not None:
                    base = endpoint.args[0]
                    if registry.has("cloud", "endpoint"):
                        found.append(registry.make("cloud", "endpoint", base.rstrip("/") + "/v1", account))
        # de-duplicate, keep order
        seen: set[Fact] = set()
        out = []
        for f in found:
            if f not in seen:
                seen.add(f)
                out.append(registry.validate(f))
        return tuple(out)

    # -- proposal ---------------------------------------------------------- #

    def propose_goals(
        self,
        *,
        observed: Sequence[Fact],
        library: ActionLibrary,
        registry: FactRegistry,
        limit: int = 3,
    ) -> tuple[Proposal, ...]:
        """Rank the pack's impact-bearing fact types as candidate goals."""
        self.calls.append({"op": "propose", "observed": len(observed)})
        weight = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        candidates: list[tuple[tuple[int, str], Proposal]] = []
        for fact_type in registry:
            if fact_type.severity not in {"critical", "high", "medium"}:
                continue
            pattern = _generalise(fact_type)
            if not any(s.effects and any(e.key == pattern.key for e in s.effects) for s in library.ordered()):
                continue
            candidates.append(
                (
                    (weight[fact_type.severity], fact_type.key),
                    Proposal(
                        goal=pattern,
                        rationale=(
                            f"{fact_type.key} is a {fact_type.severity}-severity fact the packs can "
                            f"observe and verify"
                        ),
                        confidence=round(1.0 - 0.1 * weight[fact_type.severity], 2),
                    ),
                )
            )
        candidates.sort(key=lambda item: item[0])
        return tuple(p for _, p in candidates[:limit])


def _generalise(fact_type: FactType) -> FactPattern:
    """Turn a fact type into a goal pattern with variables for its arguments."""
    args: list[str] = []
    for spec in fact_type.args:
        args.append(f"${spec.name}")
    return FactPattern(fact_type.domain, fact_type.predicate, tuple(args))


class OpenAICompatibleLLM:
    """Plug-in point for a real model (TODO: not wired up yet).

    Deliberately unimplemented so that nothing in the kernel depends on a
    network model being available.  When it is wired up it must stay inside the
    same port: propose typed goals, perceive typed facts, return JSON that is
    validated against the fact registry - never free-form plans and never a
    verdict.
    """

    name = "openai-compatible"
    model = "unconfigured"

    def __init__(self, *, base_url: str = "", api_key: str = "", model: str = "") -> None:
        self.base_url = base_url
        self.model = model or self.model
        self._api_key_present = bool(api_key)

    def describe(self) -> dict:
        return {
            "name": self.name,
            "model": self.model,
            "base_url_configured": bool(self.base_url),
            "api_key_configured": self._api_key_present,
            "capabilities": ["perception", "proposal"],
            "implemented": False,
        }

    def perceive(self, brief: str, *, registry: FactRegistry) -> Sequence[Fact]:
        raise NotImplementedError(
            "TODO(llm): call the configured OpenAI-compatible endpoint, ask for JSON "
            "facts, then validate every fact with registry.validate(). Until this is "
            "implemented, use StubLLM - the kernel and all verifiers are model-free."
        )

    def propose_goals(
        self,
        *,
        observed: Sequence[Fact],
        library: ActionLibrary,
        registry: FactRegistry,
        limit: int = 3,
    ) -> Sequence[Proposal]:
        raise NotImplementedError(
            "TODO(llm): propose goal patterns from the fact registry only; reject any "
            "answer that is not a registered fact pattern."
        )


def build_llm(kind: str = "stub", **kwargs: Any) -> LLMPort:
    if kind == "stub":
        return StubLLM()
    if kind in {"openai", "openai-compatible", "llm"}:
        return OpenAICompatibleLLM(**kwargs)
    raise HexError(f"unknown LLM kind: {kind!r}")
