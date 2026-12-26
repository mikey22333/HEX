"""Symbolic effect-graph planner.

Plans are *paths over typed preconditions and effects*, found by regression
search: starting from the goal pattern the planner picks an action whose effect
unifies with the goal, then recursively discharges that action's preconditions
against the initial facts or against the effects of other actions.

Nothing in this module talks to the network and nothing calls a language model.
That is deliberate: a plan produced here is valid by construction (every step's
preconditions are discharged by an earlier step or by a known fact), which is
the property free-text LLM planning cannot give us.  The LLM is used elsewhere,
for perception and proposal only.

The search returns a dependency-closed plan:

* steps are topologically ordered (creation order is already topological, since
  preconditions are solved before the step that needs them);
* every step records the node ids that discharge its preconditions, which the
  executor uses to bind variables to values discovered at run time;
* the same goal and fact set always produce the same plan, so runs are
  reproducible.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import count
from typing import Iterable, Sequence

from .actions import Action, ActionLibrary, Plan, PlanStep
from .facts import (
    Fact,
    FactPattern,
    FactRegistry,
    apply_subst,
    is_var,
    unify_fact,
    unify_patterns,
    walk,
)

__all__ = ["Planner", "PlanSearchStats", "target_key"]

_TARGET_KINDS = {"url", "host", "port", "account"}


def target_key(action: Action, values: dict[str, str]) -> tuple:
    """Identity of an action instance for refutation memory: action + targets."""
    pairs = tuple(
        sorted(
            (spec.name, str(values[spec.name]))
            for spec in action.params
            if spec.kind in _TARGET_KINDS
            and values.get(spec.name)
            and not is_var(str(values[spec.name]))
        )
    )
    return (action.id, pairs)


@dataclass(frozen=True, slots=True)
class PlanSearchStats:
    expansions: int
    depth_limit: int
    truncated: bool

    def to_dict(self) -> dict:
        return {
            "expansions": self.expansions,
            "depth_limit": self.depth_limit,
            "truncated": self.truncated,
        }


@dataclass(slots=True)
class _Node:
    ident: str
    action: Action
    deps: tuple[str, ...]
    initial_support: tuple[str, ...]


class Planner:
    """Regression planner over a typed action library."""

    def __init__(
        self,
        library: ActionLibrary,
        registry: FactRegistry | None = None,
        *,
        max_depth: int = 6,
        max_steps: int = 12,
        max_expansions: int = 4000,
    ) -> None:
        self.library = library
        self.registry = registry or library.registry
        self.max_depth = max_depth
        self.max_steps = max_steps
        self.max_expansions = max_expansions
        # counters persist across plans: node ids stay unique for one planner,
        # which lets the agent track executed steps across replans
        self._tags = count(1)
        self._ident = count(1)

    # -- public API -------------------------------------------------------- #

    def plan(
        self,
        goal: FactPattern | str,
        initial: Iterable[Fact] | Iterable[str] = (),
        *,
        max_depth: int | None = None,
        max_steps: int | None = None,
        avoid: frozenset[tuple] = frozenset(),
    ) -> Plan:
        """Search for a plan achieving ``goal`` from ``initial`` facts."""
        goal = self.registry.parse_pattern(goal) if isinstance(goal, str) else self.registry.normalise(goal)
        self.registry.validate_pattern(goal)

        facts = self._normalise(initial)
        self._facts = facts
        self._nodes: list[_Node] = []
        self._expansions = 0
        self._truncated = False
        self._avoid = avoid
        depth = self.max_depth if max_depth is None else max_depth
        self._max_steps = self.max_steps if max_steps is None else max_steps

        result = self._solve_all([goal], {}, depth, frozenset(), (), self._nodes)
        if result is None:
            reason = (
                "search budget exhausted before a plan was found"
                if self._truncated
                else f"no path from the known facts to {goal.render(self.registry)}"
            )
            return Plan(goal=goal, steps=(), cost=0.0, complete=False, reason=reason)

        subst = result[0]
        return self._assemble(goal, subst)

    # -- internals --------------------------------------------------------- #

    def _normalise(self, initial: Iterable[Fact] | Iterable[str]) -> tuple[Fact, ...]:
        out: list[Fact] = []
        for item in initial:
            fact = self.registry.parse(item) if isinstance(item, str) else self.registry.validate(item)
            out.append(fact)
        return tuple(sorted(set(out)))

    def _solve_all(
        self,
        goals: Sequence[FactPattern],
        subst: dict[str, str],
        depth: int,
        trail: frozenset[tuple],
        achieved: tuple[tuple[FactPattern, str], ...],
        nodes: list[_Node],
    ) -> tuple[dict[str, str], list[str], list[str]] | None:
        """Discharge a conjunction of goals.

        Returns ``(substitution, provider_node_ids, initial_supports, achieved)``
        or None.  ``achieved`` carries the effects proven on this search branch so
        far, so one discovery can discharge several sibling preconditions
        without being re-planned.
        """
        if not goals:
            return subst, [], [], achieved
        self._expansions += 1
        if self._expansions > self.max_expansions:
            self._truncated = True
            return None
        if len(nodes) > self._max_steps:
            return None

        goal = apply_subst(subst, goals[0])
        rest = list(goals[1:])

        # 1. already produced on this branch
        for pattern, node_id in achieved:
            s = unify_patterns(goal, pattern, subst)
            if s is not None:
                out = self._solve_all(rest, s, depth, trail, achieved, nodes)
                if out is not None:
                    return out[0], [node_id, *out[1]], out[2], out[3]

        # 2. already true in the initial state
        for fact in self._facts:
            s = unify_fact(goal, fact, subst)
            if s is not None:
                out = self._solve_all(rest, s, depth, trail, achieved, nodes)
                if out is not None:
                    return out[0], out[1], [fact.render(self.registry), *out[2]], out[3]

        if depth <= 0:
            return None

        # 3. an action whose effect unifies with the goal
        for action in self.library.providers(goal):
            for index, _effect in enumerate(action.effects):
                fresh = action.fresh(f"a{next(self._tags)}")
                effect = fresh.effects[index]
                s1 = unify_patterns(goal, effect, subst)
                if s1 is None:
                    continue
                key = fresh.instance_key(s1)
                if key in trail:
                    continue
                if self._avoid:
                    resolved = {
                        orig: walk(s1, var) for var, orig in fresh.var_origin.items()
                    }
                    if self._avoided(action, resolved):
                        continue
                pre = [apply_subst(s1, p) for p in fresh.preconditions]
                mark = len(nodes)
                sub = self._solve_all(pre, s1, depth - 1, trail | {key}, achieved, nodes)
                if sub is None:
                    del nodes[mark:]
                    continue
                s2, deps, initial, sub_achieved = sub
                node = _Node(
                    ident=f"n{next(self._ident)}",
                    action=fresh,
                    deps=tuple(dict.fromkeys(deps)),
                    initial_support=tuple(initial),
                )
                nodes.append(node)
                produced = apply_subst(s2, fresh.effects[index])
                out = self._solve_all(
                    rest, s2, depth, trail, sub_achieved + ((produced, node.ident),), nodes
                )
                if out is None:
                    del nodes[mark:]
                    continue
                return out[0], [node.ident, *out[1]], out[2], out[3]
        return None

    def _avoided(self, action: Action, resolved: dict[str, str]) -> bool:
        """True when this instance was refuted earlier in the run.

        Matching is by action id plus every target value already known for the
        instance; a still-symbolic target counts as "consistent", because the
        same plan is being re-searched for the same objective.
        """
        for action_id, pairs in self._avoid:
            if action_id != action.id:
                continue
            if all(
                (got := resolved.get(name)) is not None
                and (is_var(got) or str(got) == str(value))
                for name, value in pairs
            ):
                return True
        return False

    def _assemble(self, goal: FactPattern, subst: dict[str, str]) -> Plan:
        steps: list[PlanStep] = []
        for index, node in enumerate(self._nodes):
            action = self.library.get(node.action.id)
            var_names: dict[str, str] = {}
            for fresh_var, original in node.action.var_origin.items():
                canonical = walk(subst, fresh_var)
                if is_var(canonical):  # literals are already in the bindings
                    var_names.setdefault(canonical, original)
            required = {spec.name for spec in action.params}
            for var in node.action.precondition_vars:
                original = node.action.var_origin.get(var)
                if original:
                    required.add(original)
            inverse_origin = {orig: fresh for fresh, orig in node.action.var_origin.items()}
            bindings: dict[str, str] = {}
            for name in required:
                fresh_var = inverse_origin.get(name)
                bindings[name] = walk(subst, fresh_var) if fresh_var else f"${name}"
            steps.append(
                PlanStep(
                    index=index,
                    node=node.ident,
                    action_id=action.id,
                    domain=action.domain,
                    pack=action.pack,
                    summary=action.summary,
                    verifier=action.verifier,
                    risk=action.risk,
                    cost=action.cost,
                    bindings=bindings,
                    preconditions=tuple(apply_subst(subst, p) for p in node.action.preconditions),
                    effects=tuple(apply_subst(subst, p) for p in node.action.effects),
                    deps=node.deps,
                    initial_support=node.initial_support,
                    tags=action.tags,
                    var_names=tuple(sorted(var_names.items())),
                    required_names=tuple(sorted(required)),
                )
            )
        plan = Plan(
            goal=goal,
            steps=tuple(steps),
            cost=round(sum(s.cost for s in steps), 3),
            complete=True,
        )
        return plan
