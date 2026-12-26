"""Typed action schemas: preconditions and effects are fact patterns.

An :class:`Action` is a STRIPS-style schema.  It declares the typed patterns it
requires, the typed patterns it produces, the parameters that must be bound
before it can run, and the *verifier* responsible for deciding whether the
produced facts were really observed.  Two invariants are enforced when an
action is added to a library:

1. all patterns are registered, correctly typed and correctly arity'd;
2. every variable is *safe* - an effect variable must be bound by a parameter
   or a precondition, and a precondition variable must be bound by a parameter
   or an effect.  Unsafe schemas are rejected, so a plan can never contain a
   step whose outputs are undefined.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from itertools import count
from typing import Iterable, Iterator, Mapping

from .facts import ArgSpec, FactPattern, FactRegistry, is_var

__all__ = ["Risk", "Action", "ActionLibrary", "PlanStep", "Plan", "ActionError"]

_ID_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$")


class ActionError(ValueError):
    """Raised for malformed or unsafe action schemas."""


class Risk(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return {"low": 1, "medium": 2, "high": 3}[self.value]


@dataclass(frozen=True, slots=True)
class Action:
    """A typed action schema contributed by a capability pack."""

    id: str
    domain: str
    pack: str
    summary: str
    preconditions: tuple[FactPattern, ...]
    effects: tuple[FactPattern, ...]
    params: tuple[ArgSpec, ...]
    verifier: str
    risk: Risk = Risk.LOW
    cost: float = 1.0
    tags: tuple[str, ...] = ()
    outputs: tuple[str, ...] = ()
    var_origin: Mapping[str, str] = field(default_factory=dict, compare=False, repr=False)

    def __post_init__(self) -> None:
        if not _ID_RE.match(self.id):
            raise ActionError(f"bad action id: {self.id!r}")
        if not self.effects:
            raise ActionError(f"{self.id}: action declares no effects")
        if self.cost <= 0:
            raise ActionError(f"{self.id}: cost must be positive")

    # -- variables --------------------------------------------------------- #

    @property
    def param_vars(self) -> frozenset[str]:
        return frozenset(f"${p.name}" for p in self.params)

    @property
    def effect_vars(self) -> frozenset[str]:
        out: set[str] = set()
        for p in self.effects:
            out |= p.vars()
        return frozenset(out)

    @property
    def precondition_vars(self) -> frozenset[str]:
        out: set[str] = set()
        for p in self.preconditions:
            out |= p.vars()
        return frozenset(out)

    def all_vars(self) -> frozenset[str]:
        return self.param_vars | self.effect_vars | self.precondition_vars

    @property
    def declared_outputs(self) -> tuple[str, ...]:
        """Variables the adapter must return values for.

        Every effect variable has to be bound either before execution (by a
        parameter or by a precondition satisfied upstream) or by the adapter's
        returned outputs.  Listing them makes the adapter contract explicit and
        lets the kernel verify it after execution instead of trusting it.
        """
        bound = self.param_vars | self.precondition_vars
        derived = tuple(sorted(v[1:] for v in self.effect_vars - bound))
        return tuple(sorted(self.outputs)) if self.outputs else derived

    def check_safety(self) -> None:
        ungroundable = self.param_vars - self.precondition_vars
        if ungroundable:
            raise ActionError(
                f"{self.id}: parameters must appear in a precondition so the planner can "
                f"ground them from facts; ungroundable: {sorted(ungroundable)}"
            )
        need = self.effect_vars - self.param_vars - self.precondition_vars
        declared = {f"${o}" for o in self.declared_outputs}
        missing = need - declared
        if missing:
            raise ActionError(
                f"{self.id}: effect variables must be bound by params, preconditions or "
                f"declared outputs; missing: {sorted(missing)}"
            )
        unknown = declared - self.effect_vars
        if unknown:
            raise ActionError(
                f"{self.id}: declared outputs are not effect variables: {sorted(unknown)}"
            )

    def fresh(self, tag: str) -> "Action":
        """Return a copy whose variables are renamed with a unique ``tag``."""

        def rename(value: str) -> str:
            return f"${tag}_{value[1:]}" if is_var(value) else value

        pre = tuple(FactPattern(p.domain, p.predicate, tuple(rename(a) for a in p.args)) for p in self.preconditions)
        eff = tuple(FactPattern(p.domain, p.predicate, tuple(rename(a) for a in p.args)) for p in self.effects)
        origin = {rename(v): v[1:] for v in sorted(self.all_vars())}
        return Action(
            id=self.id,
            domain=self.domain,
            pack=self.pack,
            summary=self.summary,
            preconditions=pre,
            effects=eff,
            params=self.params,
            verifier=self.verifier,
            risk=self.risk,
            cost=self.cost,
            tags=self.tags,
            outputs=self.outputs,
            var_origin=origin,
        )

    def instance_key(self, subst: Mapping[str, str]) -> tuple:
        """Canonical identity of one (partly) grounded instance.

        Used as a repeat/cycle guard: planning the same action with the same
        bound values twice on one branch can never add information.
        """
        from .facts import walk

        pairs = []
        for var in sorted(self.all_vars()):
            if var in subst:
                pairs.append((self.var_origin.get(var, var), walk(subst, var)))
        return (self.id, tuple(sorted(pairs)))

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.id}({', '.join(p.name for p in self.params)})"


# --------------------------------------------------------------------------- #
# plans
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class PlanStep:
    """One grounded step inside a plan, with its dependency edges."""

    index: int
    node: str
    action_id: str
    domain: str
    pack: str
    summary: str
    verifier: str
    risk: Risk
    cost: float
    bindings: Mapping[str, str]
    preconditions: tuple[FactPattern, ...]
    effects: tuple[FactPattern, ...]
    deps: tuple[str, ...] = ()
    initial_support: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    var_names: tuple[tuple[str, str], ...] = ()
    required_names: tuple[str, ...] = ()

    def unbound(self) -> dict[str, str]:
        return {k: v for k, v in self.bindings.items() if is_var(v)}

    def to_dict(self, registry: FactRegistry | None = None) -> dict:
        return {
            "index": self.index,
            "node": self.node,
            "action_id": self.action_id,
            "domain": self.domain,
            "pack": self.pack,
            "summary": self.summary,
            "verifier": self.verifier,
            "risk": self.risk.value,
            "cost": self.cost,
            "bindings": dict(self.bindings),
            "preconditions": [p.render(registry) for p in self.preconditions],
            "effects": [p.render(registry) for p in self.effects],
            "deps": list(self.deps),
            "initial_support": list(self.initial_support),
            "var_names": dict(self.var_names),
            "required_names": list(self.required_names),
        }


@dataclass(frozen=True, slots=True)
class Plan:
    """An ordered, dependency-closed path through the effect graph."""

    goal: FactPattern
    steps: tuple[PlanStep, ...]
    cost: float
    complete: bool = True
    reason: str = ""

    def __bool__(self) -> bool:
        return self.complete

    def __len__(self) -> int:
        return len(self.steps)

    @property
    def domains(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(s.domain for s in self.steps))

    @property
    def unbound_vars(self) -> set[str]:
        out: set[str] = set()
        for s in self.steps:
            out |= set(s.unbound())
        return out

    def to_dict(self, registry: FactRegistry | None = None) -> dict:
        return {
            "goal": self.goal.render(registry),
            "cost": self.cost,
            "complete": self.complete,
            "reason": self.reason,
            "domains": list(self.domains),
            "steps": [s.to_dict(registry) for s in self.steps],
        }

    def to_dot(self, registry: FactRegistry | None = None) -> str:
        """Graphviz rendering of the plan (precondition -> action -> effect)."""
        lines = ["digraph plan {", '  rankdir=LR; node [shape=box, fontname="monospace"];']
        lines.append(f'  goal [shape=ellipse, label="{_dot(self.goal.render(registry))}"];')
        for step in self.steps:
            label = _dot(f"{step.index}. {step.action_id}\\n[{step.domain}]")
            lines.append(f'  n{step.index} [label="{label}", style="rounded"];')
        for step in self.steps:
            for dep in step.deps:
                dep_step = self._by_node(dep)
                if dep_step is not None:
                    lines.append(f"  n{dep_step.index} -> n{step.index};")
        if self.steps:
            lines.append(f"  n{self.steps[-1].index} -> goal [style=dashed];")
        lines.append("}")
        return "\n".join(lines)

    def _by_node(self, node: str) -> PlanStep | None:
        for s in self.steps:
            if s.node == node:
                return s
        return None

    def graph(self):
        """A NetworkX DiGraph of the plan, used by the dashboard."""
        import networkx as nx

        g = nx.DiGraph()
        g.add_node("goal", kind="goal", label=self.goal.render())
        for s in self.steps:
            g.add_node(s.node, kind="action", label=f"{s.index}. {s.action_id}", domain=s.domain)
            for dep in s.deps:
                g.add_edge(dep, s.node)
            for e in s.effects:
                g.add_edge(s.node, "goal", effect=e.render())
        return g


def _dot(text: str) -> str:
    return text.replace('"', "'").replace("\n", "\\n")


# --------------------------------------------------------------------------- #
# library
# --------------------------------------------------------------------------- #


class ActionLibrary:
    """The set of action schemas the planner may use."""

    def __init__(self, actions: Iterable[Action] = (), registry: FactRegistry | None = None) -> None:
        self._actions: dict[str, Action] = {}
        self.registry = registry or FactRegistry()
        self._seq = count()
        for a in actions:
            self.add(a)

    def add(self, action: Action) -> Action:
        if action.id in self._actions:
            raise ActionError(f"duplicate action id: {action.id}")
        if self.registry is not None:
            for p in action.preconditions + action.effects:
                if not self.registry.has(p.domain, p.predicate):
                    raise ActionError(
                        f"{action.id}: unknown fact type {p.key}; register it before the action"
                    )
                self.registry.validate_pattern(p)
        action.check_safety()
        self._actions[action.id] = action
        return action

    def extend(self, actions: Iterable[Action]) -> "ActionLibrary":
        for a in actions:
            self.add(a)
        return self

    def get(self, action_id: str) -> Action:
        try:
            return self._actions[action_id]
        except KeyError as exc:
            raise ActionError(f"unknown action: {action_id}") from exc

    def __contains__(self, action_id: object) -> bool:
        return action_id in self._actions

    def __len__(self) -> int:
        return len(self._actions)

    def __iter__(self) -> Iterator[Action]:
        return iter(self.ordered())

    def ordered(self) -> tuple[Action, ...]:
        """Deterministic candidate order: cheapest first, then by id."""
        return tuple(sorted(self._actions.values(), key=lambda a: (a.cost, a.id)))

    def domains(self) -> tuple[str, ...]:
        return tuple(sorted({a.domain for a in self._actions.values()}))

    def providers(self, goal: FactPattern) -> tuple[Action, ...]:
        """Actions with an effect that could unify with ``goal``."""
        return tuple(
            a for a in self.ordered() if any(e.key == goal.key for e in a.effects)
        )

    def to_dict(self) -> list[dict]:
        return [
            {
                "id": a.id,
                "domain": a.domain,
                "pack": a.pack,
                "summary": a.summary,
                "risk": a.risk.value,
                "cost": a.cost,
                "verifier": a.verifier,
                "preconditions": [p.render(self.registry) for p in a.preconditions],
                "effects": [p.render(self.registry) for p in a.effects],
                "params": [f"{p.name}:{p.kind}" for p in a.params],
            }
            for a in self.ordered()
        ]
