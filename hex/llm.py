"""LLM port - perception and proposal only, and only when needed.

The model can

* **perceive**: turn an operator brief into typed facts (targets), and
* **propose**: suggest goals that are worth planning for.

It cannot plan (the planner does that symbolically), cannot execute (packs do),
and cannot decide whether a finding is proven (code-owned verifiers do).

Four pieces ship today:

* **local resolvers** (:func:`local_perceive`, :func:`local_proposals`) -
  deterministic parsers and rankings that answer most briefs with *zero model
  calls*.
* :class:`StubLLM` - a port that answers entirely from the local resolvers, so
  the kernel, the tests and the benchmark run offline and reproducibly.
* :class:`LLMController` - the gate in front of any port.  It decides *whether a
  model is needed at all*, enforces a call/token budget, caches answers and
  keeps a ledger.  This is where the project's LLM frugality is enforced and
  measured; see ``docs/LLM_ECONOMY.md``.
* :class:`OpenAICompatibleLLM` - the plug-in point for a real model.  Every
  method that would call out is still a ``TODO`` on purpose: the kernel is
  model-independent, and the symbolic parts must stay testable without one.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Protocol, Sequence

from .kernel.actions import ActionLibrary
from .kernel.errors import HexError
from .kernel.facts import Fact, FactPattern, FactRegistry, FactType

__all__ = [
    "LLMBudget",
    "LLMCall",
    "LLMController",
    "LLMPort",
    "OpenAICompatibleLLM",
    "Proposal",
    "StubLLM",
    "build_llm",
    "local_perceive",
    "local_proposals",
]

_URL_RE = re.compile(r"https?://[^\s,;\"'<>]+")
_HOSTPORT_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][a-z0-9.-]*\.[a-z]{2,}):(\d{1,5})\b")
_ACCOUNT_RE = re.compile(
    r"\b(?:cloud\s+)?account\s*(?:=|:|is\s+)?\s*([a-z0-9][a-z0-9-]{2,31})\b", re.IGNORECASE
)
_CLOUD_ENDPOINT_RE = re.compile(r"cloud\s+endpoint\s+(https?://[^\s,;\"'<>]+)", re.IGNORECASE)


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


# --------------------------------------------------------------------------- #
# local resolvers - no model, no network, no variance
# --------------------------------------------------------------------------- #


def local_perceive(brief: str, *, registry: FactRegistry) -> tuple[Fact, ...]:
    """Pull typed targets out of free text deterministically.

    This is a small, explainable parser rather than a classifier, and that is
    the point: for the briefs an operator actually writes ("test
    http://host:8080/ and the node at 10.0.0.5:2222 for account acme") it is
    exact, costs nothing, and cannot be talked into inventing a target.
    """
    found: list[Fact] = []
    urls = [u.rstrip(".)") for u in dict.fromkeys(_URL_RE.findall(brief))]
    cloud_urls = {u.rstrip(".)") for u in _CLOUD_ENDPOINT_RE.findall(brief)}
    for url in urls:
        if url in cloud_urls:
            continue  # an API endpoint, not a web application
        if registry.has("web", "target"):
            found.append(registry.make("web", "target", url))
    # host:port pairs *inside* a URL are part of that URL, not separate targets
    bare = brief
    for url in urls:
        bare = bare.replace(url, " ")
    for host, port in dict.fromkeys(_HOSTPORT_RE.findall(bare)):
        if registry.has("network", "target"):
            found.append(registry.make("network", "target", host, str(int(port))))
    accounts = list(dict.fromkeys(_ACCOUNT_RE.findall(brief)))
    if accounts and registry.has("cloud", "endpoint"):
        # a cloud endpoint is only usable when the brief names it explicitly
        for endpoint in dict.fromkeys(_CLOUD_ENDPOINT_RE.findall(brief)):
            try:
                found.append(
                    registry.make("cloud", "endpoint", endpoint.rstrip(".)"), accounts[0])
                )
            except HexError:  # pragma: no cover - defensive: malformed endpoint
                continue
    # de-duplicate, keep order
    seen: set[Fact] = set()
    out: list[Fact] = []
    for fact in found:
        if fact not in seen:
            seen.add(fact)
            out.append(registry.validate(fact))
    return tuple(out)


def local_proposals(
    *,
    observed: Sequence[Fact],
    library: ActionLibrary,
    registry: FactRegistry,
    limit: int = 3,
) -> tuple[Proposal, ...]:
    """Rank the packs' impact-bearing fact types as candidate goals.

    Purely structural: severity of the fact type, then the fact key.  No model
    is consulted, so the ranking is identical across runs.
    """
    weight = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    candidates: list[tuple[tuple[int, str], Proposal]] = []
    for fact_type in registry:
        if fact_type.severity not in {"critical", "high", "medium"}:
            continue
        pattern = _generalise(fact_type)
        produced = any(
            step.effects and any(e.key == pattern.key for e in step.effects)
            for step in library.ordered()
        )
        if not produced:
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
    return FactPattern(
        fact_type.domain,
        fact_type.predicate,
        tuple(f"${spec.name}" for spec in fact_type.args),
    )


# --------------------------------------------------------------------------- #
# ports
# --------------------------------------------------------------------------- #


class StubLLM:
    """Deterministic offline port (no model, no network).

    It answers from the local resolvers, so a run with the stub is a run with no
    model at all.  ``calls`` records what the kernel asked for, which is what
    the tests and the benchmark inspect.
    """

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

    def perceive(self, brief: str, *, registry: FactRegistry) -> tuple[Fact, ...]:
        self.calls.append({"op": "perceive", "brief_len": len(brief)})
        return local_perceive(brief, registry=registry)

    def propose_goals(
        self,
        *,
        observed: Sequence[Fact],
        library: ActionLibrary,
        registry: FactRegistry,
        limit: int = 3,
    ) -> tuple[Proposal, ...]:
        self.calls.append({"op": "propose", "observed": len(observed)})
        return local_proposals(
            observed=observed, library=library, registry=registry, limit=limit
        )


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


# --------------------------------------------------------------------------- #
# the economy layer
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class LLMBudget:
    """How much model the operator is willing to pay for."""

    max_model_calls: int = 8
    max_tokens: int = 20_000
    allow_model: bool = True

    def to_dict(self) -> dict:
        return {
            "max_model_calls": self.max_model_calls,
            "max_tokens": self.max_tokens,
            "allow_model": self.allow_model,
        }


@dataclass(slots=True)
class LLMCall:
    """One decision about one request to the model port."""

    op: str
    source: str          # local | cache | model | refused
    model_calls: int
    tokens: int
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "op": self.op,
            "source": self.source,
            "model_calls": self.model_calls,
            "tokens": self.tokens,
            "detail": self.detail,
        }


@dataclass(slots=True)
class LLMController:
    """Local-first gate in front of a model port.

    Modes:

    ``local``
        Never call the model.  Only the deterministic resolvers answer.  This is
        the default for structured objectives and for the benchmark.
    ``local-first``
        Try the local resolvers; call the model only when they cannot answer,
        and only while the budget lasts.  Cached answers are free.
    ``model``
        Call the model every time - the ARTEX-style baseline.  Present so the
        comparison can be *run* instead of asserted.

    Whatever the mode, the model only ever perceives or proposes.  Planning,
    execution and verdicts stay in the kernel.
    """

    port: LLMPort = field(default_factory=StubLLM)
    budget: LLMBudget = field(default_factory=LLMBudget)
    mode: str = "local-first"
    audit: Any = None
    # ~4 characters per token is the usual rough English estimate
    chars_per_token: int = 4
    calls: list[LLMCall] = field(default_factory=list, init=False, repr=False)
    _cache: dict[str, Any] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.mode not in {"local", "local-first", "model"}:
            raise HexError(f"unknown llm mode: {self.mode!r}")

    # -- accounting -------------------------------------------------------- #

    def _record(self, op: str, source: str, tokens: int = 0, detail: str = "") -> None:
        model_calls = 1 if source == "model" else 0
        call = LLMCall(op=op, source=source, model_calls=model_calls, tokens=tokens, detail=detail)
        self.calls.append(call)
        if self.audit is not None:
            self.audit.record(
                kind="llm",
                subject=op,
                decision="allow" if source != "refused" else "deny",
                rule_id=f"llm.{source}",
                detail=detail or f"{op} resolved by {source}",
            )

    @property
    def model_calls(self) -> int:
        return sum(c.model_calls for c in self.calls)

    @property
    def local_resolutions(self) -> int:
        return sum(1 for c in self.calls if c.source == "local")

    @property
    def cache_hits(self) -> int:
        return sum(1 for c in self.calls if c.source == "cache")

    @property
    def refused(self) -> int:
        return sum(1 for c in self.calls if c.source == "refused")

    @property
    def tokens(self) -> int:
        return sum(c.tokens for c in self.calls)

    def _budget_left(self) -> bool:
        if not self.budget.allow_model:
            return False
        return (
            self.model_calls < self.budget.max_model_calls
            and self.tokens < self.budget.max_tokens
        )

    def _estimate(self, text: str) -> int:
        return max(1, len(text) // self.chars_per_token)

    def _key(self, op: str, payload: str) -> str:
        digest = hashlib.sha256(payload.encode()).hexdigest()[:32]
        return f"{op}:{digest}"

    def usage(self) -> dict:
        """The snapshot that ends up in a run result and in the benchmark."""
        total = len(self.calls)
        return {
            "mode": self.mode,
            "model_calls": self.model_calls,
            "local_resolutions": self.local_resolutions,
            "cache_hits": self.cache_hits,
            "refused": self.refused,
            "decisions": total,
            "tokens": self.tokens,
            "budget": self.budget.to_dict(),
            "model_duty_cycle": round(self.model_calls / total, 3) if total else 0.0,
            "ledger": [c.to_dict() for c in self.calls],
        }

    # -- the port, gated --------------------------------------------------- #

    def perceive(self, brief: str, *, registry: FactRegistry) -> Sequence[Fact]:
        local = local_perceive(brief, registry=registry)
        if self.mode == "local":
            self._record("perceive", "local", detail=f"{len(local)} target(s) parsed locally")
            return local
        if self.mode == "local-first" and local:
            self._record("perceive", "local", detail=f"{len(local)} target(s) parsed locally")
            return local
        key = self._key("perceive", brief)
        if key in self._cache:
            self._record("perceive", "cache", detail="reused a previous answer")
            return self._cache[key]
        if not self._budget_left():
            self._record("perceive", "refused", detail="llm budget exhausted; local result kept")
            return local
        tokens = self._estimate(brief)
        facts = tuple(self.port.perceive(brief, registry=registry))
        self._cache[key] = facts
        self._record("perceive", "model", tokens=tokens, detail=f"{len(facts)} target(s) from the model")
        return facts

    def propose_goals(
        self,
        *,
        observed: Sequence[Fact],
        library: ActionLibrary,
        registry: FactRegistry,
        limit: int = 3,
    ) -> Sequence[Proposal]:
        local = local_proposals(
            observed=observed, library=library, registry=registry, limit=limit
        )
        if self.mode == "local":
            self._record("propose", "local", detail=f"{len(local)} goal(s) ranked locally")
            return local
        if self.mode == "local-first" and local:
            self._record("propose", "local", detail=f"{len(local)} goal(s) ranked locally")
            return local
        key = self._key("propose", "|".join(f.render(registry) for f in observed) + str(limit))
        if key in self._cache:
            self._record("propose", "cache", detail="reused a previous answer")
            return self._cache[key]
        if not self._budget_left():
            self._record("propose", "refused", detail="llm budget exhausted; local result kept")
            return local
        tokens = self._estimate("|".join(f.render(registry) for f in observed) or "x")
        proposals = tuple(
            self.port.propose_goals(
                observed=observed, library=library, registry=registry, limit=limit
            )
        )
        self._cache[key] = proposals
        self._record("propose", "model", tokens=tokens, detail=f"{len(proposals)} goal(s) from the model")
        return proposals

    def describe(self) -> dict:
        return {
            "controller": "local-first gate",
            "mode": self.mode,
            "budget": self.budget.to_dict(),
            "port": getattr(self.port, "describe", lambda: {"name": "unknown"})(),
        }


def build_llm(kind: str = "stub", **kwargs: Any) -> LLMPort:
    if kind == "stub":
        return StubLLM()
    if kind in {"openai", "openai-compatible", "llm"}:
        return OpenAICompatibleLLM(**kwargs)
    raise HexError(f"unknown LLM kind: {kind!r}")
