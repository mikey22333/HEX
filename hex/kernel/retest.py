"""Retest loop: re-run a recorded claim and say what happened.

A finding is a claim about a moment.  Services get patched, configs change,
decoys get added.  ARTEX solves this with a retester *agent*; HEX does it with
the replay specification that is already inside every evidence object, which
means a retest costs no model calls, no planning and no new scope: it re-executes
the recorded interaction through the same policy engine and asks the same
verifier again.

Outcomes:

``still_reproducible``
    the interaction replayed byte for byte and the verifier returned PROVEN.
``fixed``
    the interaction replayed, but the verifier now returns REFUTED where it once
    returned PROVEN - the thing the claim depended on is gone.
``still_refuted``
    the interaction replayed and the verifier still refutes it; a refuted claim
    stays refuted rather than being promoted to "fixed".
``cannot_confirm``
    the target is unreachable, the policy no longer allows the target, the
    response changed, or the verifier refuses to commit.  Never silently
    upgraded to "fixed".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .errors import HexError
from .verifiers import ReplayContext, Verdict

__all__ = ["RetestOutcome", "retest_evidence", "retest_run", "verdicts_from_run"]


@dataclass(slots=True)
class RetestOutcome:
    evidence_id: str
    action_id: str
    pack: str
    fact: str
    outcome: str
    detail: str
    verdict: str
    replayed: bool
    checked_at: str = ""

    def to_dict(self) -> dict:
        return {
            "evidence_id": self.evidence_id,
            "action_id": self.action_id,
            "pack": self.pack,
            "fact": self.fact,
            "outcome": self.outcome,
            "detail": self.detail,
            "verdict": self.verdict,
            "replayed": self.replayed,
            "checked_at": self.checked_at,
        }


def _claimed_fact(evidence: Any) -> str:
    from .facts import decode_fact

    for raw in evidence.observed_facts:
        fact = decode_fact(raw)
        if fact is not None:
            return f"{fact.domain}:{fact.predicate}({', '.join(fact.args)})"
    return ""


def retest_evidence(
    evidence: Any,
    *,
    agent: Any,
    original_verdict: str = "",
    checked_at: str = "",
) -> RetestOutcome:
    """Re-execute one evidence object and re-ask its verifier.

    ``agent`` provides the assembled pack registry, the policy engine and the
    audit log; a fresh :class:`ReplayContext` is used so nothing leaks from the
    original verification.
    """
    policy_engine = agent.policy_engine
    packs = agent.packs
    fact = _claimed_fact(evidence)
    try:
        adapter = packs.adapter_for(evidence.pack)
    except HexError as exc:
        return RetestOutcome(
            evidence_id=evidence.evidence_id,
            action_id=evidence.action_id,
            pack=evidence.pack,
            fact=fact,
            outcome="cannot_confirm",
            detail=f"pack {evidence.pack!r} is not loaded: {exc}",
            verdict="",
            replayed=False,
            checked_at=checked_at,
        )

    ctx = ReplayContext(evidence, adapter, policy=policy_engine, audit=agent.audit)
    matched = ctx.replay_original()
    verdict = ""
    detail = ctx.replay_detail

    if matched:
        verification = packs.verifiers.verify(
            evidence,
            ctx,
            require_replay=getattr(policy_engine.policy, "require_replay", True),
        )
        verdict = verification.verdict.value
        detail = verification.reason or detail
        if verification.verdict is Verdict.PROVEN:
            agent.audit.record(
                kind="retest",
                subject=evidence.evidence_id,
                decision="allow",
                rule_id="retest.still_reproducible",
                detail=f"{evidence.action_id}: replayed and re-proven",
            )
            return RetestOutcome(
                evidence_id=evidence.evidence_id,
                action_id=evidence.action_id,
                pack=evidence.pack,
                fact=fact,
                outcome="still_reproducible",
                detail=detail,
                verdict=verdict,
                replayed=True,
                checked_at=checked_at,
            )
        if verification.verdict is Verdict.REFUTED:
            # a claim that was already refuted stays refuted; only a previously
            # proven claim can become "fixed"
            outcome = "still_refuted" if original_verdict == "refuted" else "fixed"
            agent.audit.record(
                kind="retest",
                subject=evidence.evidence_id,
                decision="allow",
                rule_id=f"retest.{outcome}",
                detail=f"{evidence.action_id}: verifier now refutes the claim",
            )
            return RetestOutcome(
                evidence_id=evidence.evidence_id,
                action_id=evidence.action_id,
                pack=evidence.pack,
                fact=fact,
                outcome=outcome,
                detail=detail,
                verdict=verdict,
                replayed=True,
                checked_at=checked_at,
            )

    agent.audit.record(
        kind="retest",
        subject=evidence.evidence_id,
        decision="allow",
        rule_id="retest.cannot_confirm",
        detail=detail,
    )
    return RetestOutcome(
        evidence_id=evidence.evidence_id,
        action_id=evidence.action_id,
        pack=evidence.pack,
        fact=fact,
        outcome="cannot_confirm",
        detail=detail,
        verdict=verdict,
        replayed=bool(matched),
        checked_at=checked_at,
    )


def verdicts_from_run(result: Any) -> dict[str, str]:
    """Map each evidence object to the verdict the original run recorded for it.

    Without this the retester cannot tell "this was a finding and it is gone"
    (``fixed``) from "this never was a finding and still is not"
    (``still_refuted``) - and would relabel every refutation as a fix, which is
    the single most flattering lie a retest can tell.
    """
    verdicts: dict[str, str] = {}
    for step in getattr(result, "steps", ()):
        if step.evidence_id and step.verdict:
            verdicts[step.evidence_id] = step.verdict
    for finding in getattr(result, "findings", ()):
        if finding.evidence_id and finding.verdict:
            verdicts[finding.evidence_id] = finding.verdict
    return verdicts


def retest_run(
    evidence: Iterable[Any],
    *,
    agent: Any,
    evidence_ids: Iterable[str] | None = None,
    verdicts: dict[str, str] | None = None,
    checked_at: str = "",
) -> list[RetestOutcome]:
    """Retest a run's evidence, optionally only the named objects.

    ``verdicts`` maps evidence id to the verdict recorded in the original run,
    which is what distinguishes "fixed" (was proven, now refuted) from
    "still_refuted" (was refuted, still is).
    """
    wanted = set(evidence_ids or ())
    outcomes: list[RetestOutcome] = []
    for item in evidence:
        if wanted and item.evidence_id not in wanted:
            continue
        outcomes.append(
            retest_evidence(
                item,
                agent=agent,
                original_verdict=(verdicts or {}).get(item.evidence_id, ""),
                checked_at=checked_at,
            )
        )
    return outcomes
