"""The intent frontier: what can be *proven next*, and who gets to try.

The sequential driver plans backwards from a goal and walks the plan.  That is
the right shape for a deep chain, and the wrong shape for an estate: one goal, one
worker, one request at a time.  Real engagements are breadth-first — many assets,
many independent checks, a few chains that matter.

This module builds the frontier the pool executes:

* an **intent** is one fully-grounded action instance - ``(action, bindings)`` -
  whose *every* precondition is already satisfied by a proven fact;
* intents are deduplicated by ``(action id, bindings)``, so ten workers cannot
  make the same request ten times, and retired instances (``avoid``) never
  reappear;
* the frontier is recomputed after each wave, so proving a fact *unlocks* the
  next layer - exactly the dependency structure the planner uses, evaluated
  one step at a time instead of backwards from a goal.

The frontier does not decide truth and does not touch the network: it reads the
current world state and proposes work.  Which intents are *allowed* is the policy
engine's call, and which are *true* is the verifier's.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import islice
from typing import Iterable, Mapping, Sequence

from .actions import Action, ActionLibrary
from .facts import Fact, FactRegistry, apply_subst, is_var, unify_fact, walk
from .planner import target_key

__all__ = ["Intent", "ground_intents", "FrontierStats"]


@dataclass(frozen=True, slots=True)
class Intent:
    """One grounded action instance the kernel could execute next."""

    key: str
    action_id: str
    domain: str
    pack: str
    bindings: tuple[tuple[str, str], ...]
    target: tuple
    cost: float = 0.0
    support: tuple[str, ...] = ()

    @property
    def binding_map(self) -> dict[str, str]:
        return dict(self.bindings)

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "action_id": self.action_id,
            "domain": self.domain,
            "pack": self.pack,
            "bindings": dict(self.bindings),
            "cost": self.cost,
            "support": list(self.support),
        }


@dataclass(slots=True)
class FrontierStats:
    """Counters the pool reports after a run."""

    waves: int = 0
    claimed: int = 0
    executed: int = 0
    proven: int = 0
    refuted: int = 0
    inconclusive: int = 0
    denied: int = 0
    failed: int = 0
    skipped_duplicate: int = 0
    frontier_sizes: tuple[int, ...] = ()
    workers: int = 1
    wall_seconds: float = 0.0
    worker_busy: dict[str, int] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.worker_busy is None:
            self.worker_busy = {}

    @property
    def speedup(self) -> float:
        """Steps per second of wall clock - the honest, simple throughput number."""
        return round(self.executed / self.wall_seconds, 3) if self.wall_seconds else 0.0

    def to_dict(self) -> dict:
        return {
            "waves": self.waves,
            "claimed": self.claimed,
            "executed": self.executed,
            "proven": self.proven,
            "refuted": self.refuted,
            "inconclusive": self.inconclusive,
            "denied": self.denied,
            "failed": self.failed,
            "skipped_duplicate": self.skipped_duplicate,
            "frontier_sizes": list(self.frontier_sizes),
            "workers": self.workers,
            "wall_seconds": round(self.wall_seconds, 3),
            "throughput": self.speedup,
            "busy_by_worker": dict(self.worker_busy or {}),
        }


def _match_preconditions(
    patterns: Sequence,
    subst: Mapping[str, str],
    facts: Sequence[Fact],
    limit: int,
) -> Iterable[dict[str, str]]:
    """Yield substitutions that satisfy every precondition pattern, in order."""
    if not patterns:
        yield dict(subst)
        return
    pattern = apply_subst(subst, patterns[0])
    rest = patterns[1:]
    produced = 0
    for fact in facts:
        merged = unify_fact(pattern, fact, dict(subst)) if subst else unify_fact(pattern, fact)
        if merged is None:
            continue
        for out in _match_preconditions(rest, merged, facts, limit):
            yield out
            produced += 1
            if produced >= limit:
                return


def ground_intents(
    library: ActionLibrary,
    registry: FactRegistry,
    facts: Iterable[Fact],
    *,
    avoid: frozenset[tuple] | set[tuple] = frozenset(),
    executed: Iterable[str] = (),
    domains: Sequence[str] | None = None,
    per_action: int = 8,
    limit: int | None = None,
) -> list[Intent]:
    """Every fully-grounded action instance whose preconditions already hold.

    ``per_action`` bounds the fan-out of one action against a large fact set
    (a hundred hosts should not produce a thousand intents in one wave), which
    keeps a wave small enough to reason about and to display.
    """
    world = tuple(facts)
    if not world:
        return []
    done = set(executed)
    want = set(domains) if domains else None
    out: list[Intent] = []
    for action in library.ordered():
        if want is not None and action.domain not in want:
            continue
        if getattr(action, "requires_goal", False):  # pragma: no cover - opt-out hook
            continue
        per = 0
        for subst in _match_preconditions(action.preconditions, {}, world, per_action * 4):
            bindings: dict[str, str] = {}
            for spec in action.params:
                value = walk(subst, f"${spec.name}")
                if is_var(str(value)):
                    break
                bindings[spec.name] = str(value)
            else:
                # precondition variables that are not parameters (observed values
                # such as a leaked token) travel with the instance
                for name, value in sorted(subst.items()):
                    if not name.startswith("$") or is_var(str(value)):
                        continue
                    bindings.setdefault(name[1:], str(value))
                key = _intent_key(action, bindings)
                if key in done:
                    continue
                target = target_key(action, bindings)
                if target in avoid:
                    continue
                support = tuple(
                    sorted(
                        fact.render(registry)
                        for fact in world
                        if any(unify_fact(p, fact) is not None for p in action.preconditions)
                    )
                )
                out.append(
                    Intent(
                        key=key,
                        action_id=action.id,
                        domain=action.domain,
                        pack=action.pack,
                        bindings=tuple(sorted(bindings.items())),
                        target=target,
                        cost=action.cost,
                        support=support,
                    )
                )
                done.add(key)
                per += 1
                if per >= per_action:
                    break
    out.sort(key=lambda intent: (intent.cost, intent.action_id, intent.bindings))
    if limit is not None:
        return list(islice(out, limit))
    return out


def _intent_key(action: Action, bindings: Mapping[str, str]) -> str:
    pairs = ",".join(f"{k}={v}" for k, v in sorted(bindings.items()))
    return f"{action.id}[{pairs}]"
