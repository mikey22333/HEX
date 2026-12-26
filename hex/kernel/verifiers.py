"""Code-owned verifier registry.

The kernel never trusts a pack's claim that something is vulnerable.  A pack
supplies evidence; a verifier - registered in code, identified by a stable id
and version, never supplied by a model - decides whether that evidence *proves*
the fact, *refutes* it, or leaves it *inconclusive*.

Rules enforced here (all fail-closed):

* an evidence kind with no registered verifier is INCONCLUSIVE, never PROVEN;
* a verifier that raises is INCONCLUSIVE, never PROVEN;
* a PROVEN verdict requires a successful replay of the recorded interaction, so
  a finding can only rest on evidence that can be reproduced;
* a PROVEN verdict must be attached to at least one observed fact.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Mapping, Sequence

from .errors import HexError, PolicyDenied
from .evidence import Evidence, canonical_json
from .facts import decode_fact

__all__ = [
    "Verdict",
    "Check",
    "Verification",
    "VerifierSpec",
    "VerifierRegistry",
    "ReplayContext",
    "VerifierFn",
    "decide",
    "replay_check",
    "observed_args",
]


class Verdict(str, Enum):
    PROVEN = "proven"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"

    @property
    def is_finding(self) -> bool:
        return self is Verdict.PROVEN


@dataclass(frozen=True, slots=True)
class Check:
    """One named assertion made by a verifier."""

    name: str
    passed: bool
    detail: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class Verification:
    verdict: Verdict
    verifier_id: str
    verifier_version: str
    checks: tuple[Check, ...]
    reason: str
    evidence_hash: str
    replayed: bool = False

    @property
    def failed_checks(self) -> tuple[Check, ...]:
        return tuple(c for c in self.checks if not c.passed)

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "verifier_id": self.verifier_id,
            "verifier_version": self.verifier_version,
            "checks": [c.to_dict() for c in self.checks],
            "reason": self.reason,
            "evidence_hash": self.evidence_hash,
            "replayed": self.replayed,
        }


VerifierFn = Callable[[Evidence, "ReplayContext"], Verification]


@dataclass(frozen=True, slots=True)
class VerifierSpec:
    id: str
    version: str
    kinds: tuple[str, ...]
    fn: VerifierFn
    doc: str = ""

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.id}@{self.version}"


# --------------------------------------------------------------------------- #
# replay
# --------------------------------------------------------------------------- #


class ReplayContext:
    """Re-execution handle given to verifiers.

    A verifier can replay the captured interaction (``replay_original``) and, if
    it needs more than one request to prove a claim, probe further
    (``probe``).  Every replayed request is re-checked against the policy engine
    so a verifier cannot be used to escape scope.
    """

    def __init__(self, evidence: Evidence, adapter: Any, policy: Any = None, audit: Any = None) -> None:
        self.evidence = evidence
        self.adapter = adapter
        self.policy = policy
        self.audit = audit
        self.replay_attempted = False
        self.replay_match = False
        self.replay_detail = "not attempted"
        self.probes: list[dict] = []

    # -- helpers ----------------------------------------------------------- #

    def _authorise(self, spec: Mapping[str, Any]) -> None:
        if self.policy is None:
            return
        targets = spec.get("targets") or []
        decision = self.policy.check_targets(
            targets, action=f"replay:{self.evidence.action_id}", actor="verifier"
        )
        if not decision.allowed:
            raise PolicyDenied(
                f"replay outside policy scope: {decision.reason}",
                rule=decision.rule_id,
                target=decision.target,
            )

    def replay_original(self) -> bool:
        """Re-run the recorded interaction and compare request/response digests."""
        if self.replay_attempted:
            return self.replay_match
        self.replay_attempted = True
        spec = dict(self.evidence.replay)
        if not spec:
            self.replay_detail = "evidence carries no replay specification"
            return False
        try:
            self._authorise(spec)
            result = self.adapter.replay(spec)
        except HexError as exc:
            self.replay_detail = f"replay refused: {exc}"
            return False
        except Exception as exc:  # pragma: no cover - transport specific
            self.replay_detail = f"replay failed: {type(exc).__name__}: {exc}"
            return False
        captured = canonical_json(
            {"request": dict(self.evidence.request), "response": dict(self.evidence.response)}
        )
        observed = canonical_json(
            {"request": dict(result.get("request", {})), "response": dict(result.get("response", {}))}
        )
        self.replay_match = hashlib.sha256(captured.encode()).digest() == hashlib.sha256(
            observed.encode()
        ).digest()
        self.replay_detail = "replayed response matches the captured response" if self.replay_match else (
            "replayed response differs from the captured response"
        )
        return self.replay_match

    def probe(self, spec: Mapping[str, Any]) -> Mapping[str, Any]:
        """Execute an additional, policy-checked interaction for a proof."""
        self._authorise(spec)
        result = self.adapter.replay(dict(spec))
        self.probes.append({"spec": dict(spec), "result": dict(result)})
        return result

    def ok(self, name: str, passed: bool, detail: str = "") -> Check:
        return Check(name=name, passed=bool(passed), detail=detail)


# --------------------------------------------------------------------------- #
# registry
# --------------------------------------------------------------------------- #


def observed_args(evidence: Evidence, key: str) -> list[str] | None:
    """Arguments of the first observed fact with ``key`` (``domain:predicate``)."""
    for raw in evidence.observed_facts:
        fact = decode_fact(raw)
        if fact is not None and fact.key == key:
            return list(fact.args)
    return None


def replay_check(ctx: ReplayContext) -> Check:
    """Replay the captured interaction and report it as a named check."""
    ctx.replay_original()
    return Check("replay", ctx.replay_match, ctx.replay_detail)


def decide(
    checks: Sequence[Check],
    *,
    verifier_id: str,
    verifier_version: str,
    evidence: Evidence,
    success: str,
    refuted: str,
    replayed: bool,
) -> Verification:
    """Turn a set of checks into a verdict.

    * all checks pass -> PROVEN (the registry still enforces replay)
    * a semantic check fails -> REFUTED (we looked, and the claim is false)
    * only replay fails -> INCONCLUSIVE (we cannot stand behind the capture)
    """
    semantic = [c for c in checks if c.name != "replay"]
    replay = next((c for c in checks if c.name == "replay"), None)
    checks = tuple(checks)
    if all(c.passed for c in semantic):
        if replay is None or replay.passed:
            return Verification(
                verdict=Verdict.PROVEN,
                verifier_id=verifier_id,
                verifier_version=verifier_version,
                checks=checks,
                reason=success,
                evidence_hash=evidence.hash,
                replayed=replayed,
            )
        return Verification(
            verdict=Verdict.INCONCLUSIVE,
            verifier_id=verifier_id,
            verifier_version=verifier_version,
            checks=checks,
            reason=f"semantics held but replay did not reproduce the capture: "
            f"{replay.detail if replay else 'no replay'}",
            evidence_hash=evidence.hash,
            replayed=replayed,
        )
    failed = next(c for c in semantic if not c.passed)
    return Verification(
        verdict=Verdict.REFUTED,
        verifier_id=verifier_id,
        verifier_version=verifier_version,
        checks=checks,
        reason=f"{refuted} ({failed.name}: {failed.detail})" if failed.detail else f"{refuted} ({failed.name})",
        evidence_hash=evidence.hash,
        replayed=replayed,
    )


class VerifierRegistry:
    """Registry of verifiers that were registered by kernel or pack code."""

    def __init__(self) -> None:
        self._specs: dict[str, VerifierSpec] = {}

    # -- registration ------------------------------------------------------ #

    def add(self, spec: VerifierSpec) -> VerifierSpec:
        if spec.id in self._specs:
            raise ValueError(f"duplicate verifier id: {spec.id}")
        if not spec.kinds:
            raise ValueError(f"verifier {spec.id} declares no evidence kinds")
        self._specs[spec.id] = spec
        return spec

    def register(
        self,
        verifier_id: str,
        *,
        version: str = "1",
        kinds: Sequence[str],
        doc: str = "",
    ) -> Callable[[VerifierFn], VerifierFn]:
        def decorate(fn: VerifierFn) -> VerifierFn:
            self.add(VerifierSpec(verifier_id, version, tuple(kinds), fn, doc or (fn.__doc__ or "")))
            return fn

        return decorate

    # -- lookup ------------------------------------------------------------ #

    def __contains__(self, verifier_id: object) -> bool:
        return verifier_id in self._specs

    def __len__(self) -> int:
        return len(self._specs)

    def get(self, verifier_id: str) -> VerifierSpec | None:
        return self._specs.get(verifier_id)

    def ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._specs))

    def catalog(self) -> list[dict]:
        return [
            {
                "id": s.id,
                "version": s.version,
                "kinds": list(s.kinds),
                "doc": s.doc.strip().splitlines()[0] if s.doc else "",
            }
            for s in sorted(self._specs.values(), key=lambda s: s.id)
        ]

    # -- the decisive call -------------------------------------------------- #

    def verify(
        self,
        evidence: Evidence,
        ctx: ReplayContext,
        *,
        require_replay: bool = True,
    ) -> Verification:
        """Decide a verdict for ``evidence``.  Never raises: doubts fail closed."""
        spec = self.get(evidence.verifier)
        if spec is None:
            return Verification(
                verdict=Verdict.INCONCLUSIVE,
                verifier_id=evidence.verifier,
                verifier_version="?",
                checks=(Check("verifier_registered", False, "no code-owned verifier with this id"),
                ),
                reason=f"no registered verifier {evidence.verifier!r}; refusing to trust pack output",
                evidence_hash=evidence.hash,
            )
        if evidence.kind not in spec.kinds:
            return Verification(
                verdict=Verdict.INCONCLUSIVE,
                verifier_id=spec.id,
                verifier_version=spec.version,
                checks=(Check("kind_supported", False, f"{evidence.kind} not in {spec.kinds}"),),
                reason=f"verifier {spec.id} does not handle evidence kind {evidence.kind}",
                evidence_hash=evidence.hash,
            )
        try:
            result = spec.fn(evidence, ctx)
        except PolicyDenied as exc:
            return Verification(
                verdict=Verdict.INCONCLUSIVE,
                verifier_id=spec.id,
                verifier_version=spec.version,
                checks=(Check("policy", False, str(exc)),),
                reason=f"verification blocked by policy: {exc}",
                evidence_hash=evidence.hash,
            )
        except Exception as exc:
            return Verification(
                verdict=Verdict.INCONCLUSIVE,
                verifier_id=spec.id,
                verifier_version=spec.version,
                checks=(Check("verifier_ran", False, f"{type(exc).__name__}: {exc}"),),
                reason=f"verifier crashed: {type(exc).__name__}",
                evidence_hash=evidence.hash,
            )

        checks = list(result.checks)
        verdict = result.verdict
        reason = result.reason
        if verdict is Verdict.PROVEN and not evidence.observed_facts:
            verdict = Verdict.INCONCLUSIVE
            checks.append(Check("fact_attached", False, "proof demonstrates no fact"))
            reason = "verifier claimed proof but attached no fact"
        if verdict is Verdict.PROVEN and require_replay and not ctx.replay_match:
            verdict = Verdict.INCONCLUSIVE
            checks.append(
                Check(
                    "replay",
                    False,
                    ctx.replay_detail or "evidence was not replayed",
                )
            )
            reason = "proof requires a replayable interaction, but replay did not reproduce it"
        return Verification(
            verdict=verdict,
            verifier_id=spec.id,
            verifier_version=spec.version,
            checks=tuple(checks),
            reason=reason,
            evidence_hash=evidence.hash,
            replayed=ctx.replay_match,
        )
