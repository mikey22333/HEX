"""Typed facts, fact patterns and unification.

Everything the planner reasons over is a *typed fact*: a triple of
(domain, predicate, positional arguments) that has been registered in a
:class:`FactRegistry`.  Facts are the only currency of the kernel; capability
packs cannot smuggle untyped strings into the world state.

Patterns
--------
A :class:`FactPattern` is a fact whose arguments may contain variables,
written as ``$name``.  Patterns are what actions declare (preconditions and
effects) and what the planner searches over.  A pattern with no variables is
*ground* and can be converted to a :class:`Fact`.

Example
-------
>>> ft = FactType("web", "http_service", (ArgSpec("url", "url"), ArgSpec("title", "text")))
>>> reg = FactRegistry([ft])
>>> reg.parse("web:http_service(url=http://lab.local/, title=Home)")
web:http_service(url=http://lab.local/, title=Home)
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable, Iterator, Mapping

__all__ = [
    "ArgSpec",
    "FactType",
    "Fact",
    "FactPattern",
    "FactRegistry",
    "FactTypeError",
    "KINDS",
    "is_pattern",
    "unify_fact",
    "unify_patterns",
    "encode_fact",
    "decode_fact",
    "apply_subst",
    "walk",
    "pattern_vars",
]

VAR = "$"
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_PRED_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_SECRET_RE = re.compile(r"^[A-Za-z0-9_\-./+=:]{3,512}$")
_PRINCIPAL_RE = re.compile(r"^[A-Za-z0-9._@/-]{1,128}$")
_SAFE_TEXT_RE = re.compile(r"^[^\x00-\x08\x0a-\x1f\x7f]{0,400}$")


class FactTypeError(ValueError):
    """Raised when a fact does not match its registered type."""


# --------------------------------------------------------------------------- #
# argument kinds
# --------------------------------------------------------------------------- #


def _check_host(value: str) -> str:
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    if not _HOST_RE.match(value):
        raise FactTypeError(f"not a host: {value!r}")
    return value.lower()


def _check_url(value: str) -> str:
    from urllib.parse import urlsplit

    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"}:
        raise FactTypeError(f"url must be http(s): {value!r}")
    if not parts.hostname:
        raise FactTypeError(f"url has no host: {value!r}")
    return value


def _check_port(value: str) -> str:
    try:
        port = int(value)
    except ValueError as exc:
        raise FactTypeError(f"not a port: {value!r}") from exc
    if not 1 <= port <= 65535:
        raise FactTypeError(f"port out of range: {value!r}")
    return str(port)


def _check_secret(value: str) -> str:
    if not _SECRET_RE.match(value):
        raise FactTypeError(f"not a secret: {value[:8]!r}...")
    return value


def _check_principal(value: str) -> str:
    if not _PRINCIPAL_RE.match(value):
        raise FactTypeError(f"not a principal: {value!r}")
    return value


def _check_account(value: str) -> str:
    if not re.match(r"^[a-z0-9][a-z0-9-]{2,31}$", value):
        raise FactTypeError(f"not a cloud account: {value!r}")
    return value


def _check_text(value: str) -> str:
    if not _SAFE_TEXT_RE.match(value):
        raise FactTypeError(f"unsafe/oversized text: {value[:32]!r}")
    return value


KINDS: dict[str, callable] = {
    "host": _check_host,
    "url": _check_url,
    "port": _check_port,
    "secret": _check_secret,
    "principal": _check_principal,
    "account": _check_account,
    "bucket": _check_text,
    "key": _check_text,
    "path": _check_text,
    "text": _check_text,
}


@dataclass(frozen=True, slots=True)
class ArgSpec:
    """Declared name and kind of one positional fact argument."""

    name: str
    kind: str = "text"
    doc: str = ""

    def __post_init__(self) -> None:
        if not _NAME_RE.match(self.name):
            raise FactTypeError(f"bad argument name: {self.name!r}")
        if self.kind not in KINDS:
            raise FactTypeError(f"unknown argument kind: {self.kind!r}")

    def coerce(self, value: str) -> str:
        return KINDS[self.kind](value)


@dataclass(frozen=True, slots=True)
class FactType:
    """A registered predicate: ``domain:predicate(arg, arg, ...)``."""

    domain: str
    predicate: str
    args: tuple[ArgSpec, ...] = ()
    doc: str = ""
    severity: str = "info"  # informational weight when proven as a finding

    def __post_init__(self) -> None:
        if not _NAME_RE.match(self.domain):
            raise FactTypeError(f"bad domain: {self.domain!r}")
        if not _PRED_RE.match(self.predicate):
            raise FactTypeError(f"bad predicate: {self.predicate!r}")
        names = [a.name for a in self.args]
        if len(set(names)) != len(names):
            raise FactTypeError(f"duplicate argument names in {self.domain}:{self.predicate}")

    @property
    def key(self) -> str:
        return f"{self.domain}:{self.predicate}"

    @property
    def arity(self) -> int:
        return len(self.args)

    def signature(self) -> str:
        return f"{self.key}({', '.join(f'{a.name}:{a.kind}' for a in self.args)})"


# --------------------------------------------------------------------------- #
# ground facts
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True, order=True)
class Fact:
    """A ground, typed assertion about the world."""

    domain: str
    predicate: str
    args: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        return f"{self.domain}:{self.predicate}"

    def as_pattern(self) -> "FactPattern":
        return FactPattern(self.domain, self.predicate, self.args)

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.render()

    def render(self, registry: "FactRegistry | None" = None) -> str:
        if not self.args:
            return self.key
        if registry is not None:
            ft = registry.get(self.domain, self.predicate)
            pairs = ", ".join(f"{a.name}={v}" for a, v in zip(ft.args, self.args))
        else:
            pairs = ", ".join(self.args)
        return f"{self.key}({pairs})"

    def to_dict(self, registry: "FactRegistry | None" = None) -> dict:
        out: dict = {"domain": self.domain, "predicate": self.predicate, "args": list(self.args)}
        if registry is not None:
            ft = registry.get(self.domain, self.predicate)
            out["named"] = {a.name: v for a, v in zip(ft.args, self.args)}
            out["severity"] = ft.severity
        return out


# --------------------------------------------------------------------------- #
# patterns
# --------------------------------------------------------------------------- #


def _split_args(raw: str) -> tuple[str, ...]:
    if not raw.strip():
        return ()
    return tuple(part.strip() for part in raw.split(","))


@dataclass(frozen=True, slots=True)
class FactPattern:
    """A fact whose arguments may be variables (``$name``) or literals."""

    domain: str
    predicate: str
    args: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        return f"{self.domain}:{self.predicate}"

    @property
    def is_ground(self) -> bool:
        return not any(is_var(a) for a in self.args)

    def vars(self) -> set[str]:
        return {a for a in self.args if is_var(a)}

    def to_fact(self) -> Fact:
        if not self.is_ground:
            raise FactTypeError(f"pattern is not ground: {self}")
        return Fact(self.domain, self.predicate, self.args)

    def render(self, registry: "FactRegistry | None" = None) -> str:
        if not self.args:
            return self.key
        if registry is not None:
            try:
                ft = registry.get(self.domain, self.predicate)
                pairs = ", ".join(f"{a.name}={v}" for a, v in zip(ft.args, self.args))
                return f"{self.key}({pairs})"
            except KeyError:
                pass
        return f"{self.key}({', '.join(self.args)})"

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.render()

    @staticmethod
    def parse(text: str) -> "FactPattern":
        """Parse ``domain:predicate(a, b)`` or ``domain:predicate``."""
        text = text.strip()
        if "(" in text:
            head, _, rest = text.partition("(")
            if not rest.endswith(")"):
                raise FactTypeError(f"unbalanced pattern: {text!r}")
            args = _split_args(rest[:-1])
        else:
            head, args = text, ()
        domain, sep, predicate = head.partition(":")
        if not sep:
            raise FactTypeError(f"pattern needs 'domain:predicate': {text!r}")
        return FactPattern(domain.strip(), predicate.strip(), args)


def is_var(term: str) -> bool:
    return term.startswith(VAR)


def pattern_vars(pattern: FactPattern) -> set[str]:
    return pattern.vars()


def is_pattern(obj: object) -> bool:
    return isinstance(obj, FactPattern)


# --------------------------------------------------------------------------- #
# registry
# --------------------------------------------------------------------------- #


class FactRegistry:
    """The closed vocabulary of facts the kernel accepts."""

    def __init__(self, fact_types: Iterable[FactType] = ()) -> None:
        self._types: dict[tuple[str, str], FactType] = {}
        for ft in fact_types:
            self.register(ft)

    def register(self, ft: FactType, *, replace: bool = False) -> FactType:
        key = (ft.domain, ft.predicate)
        if key in self._types and not replace:
            raise FactTypeError(f"fact type already registered: {ft.signature()}")
        self._types[key] = ft
        return ft

    def extend(self, fact_types: Iterable[FactType]) -> "FactRegistry":
        for ft in fact_types:
            self.register(ft)
        return self

    def get(self, domain: str, predicate: str) -> FactType:
        try:
            return self._types[(domain, predicate)]
        except KeyError as exc:
            raise FactTypeError(f"unknown fact type: {domain}:{predicate}") from exc

    def has(self, domain: str, predicate: str) -> bool:
        return (domain, predicate) in self._types

    def __iter__(self) -> Iterator[FactType]:
        return iter(sorted(self._types.values(), key=lambda f: f.key))

    def __len__(self) -> int:
        return len(self._types)

    @property
    def fact_types(self) -> tuple[FactType, ...]:
        return tuple(self)

    # -- validation -------------------------------------------------------- #

    def type_of(self, fact: Fact | FactPattern) -> FactType:
        return self.get(fact.domain, fact.predicate)

    def normalise(self, pattern: FactPattern) -> FactPattern:
        """Accept ``name=value`` arguments and reorder them to the declared order."""
        if not any("=" in a for a in pattern.args):
            return pattern
        ft = self.type_of(pattern)
        values: dict[str, str] = {}
        for arg in pattern.args:
            name, sep, value = arg.partition("=")
            if not sep:
                raise FactTypeError(
                    f"mixed named and positional arguments in {pattern.render()}: {arg!r}"
                )
            values[name.strip()] = value.strip()
        missing = [spec.name for spec in ft.args if spec.name not in values]
        extra = [n for n in values if n not in {spec.name for spec in ft.args}]
        if missing or extra:
            raise FactTypeError(
                f"{pattern.key} named arguments must be exactly "
                f"{[s.name for s in ft.args]}; missing {missing}, unknown {extra}"
            )
        return FactPattern(pattern.domain, pattern.predicate, tuple(values[s.name] for s in ft.args))

    def parse_pattern(self, text: str) -> FactPattern:
        """Parse text into a validated (canonical-order) pattern."""
        pattern = self.normalise(FactPattern.parse(text))
        self.validate_pattern(pattern)
        return pattern

    def validate_pattern(self, pattern: FactPattern) -> FactType:
        pattern = self.normalise(pattern)
        ft = self.type_of(pattern)
        if ft.arity != len(pattern.args):
            raise FactTypeError(
                f"{pattern.key} expects {ft.arity} argument(s), pattern has {len(pattern.args)}"
            )
        for spec, value in zip(ft.args, pattern.args):
            if is_var(value):
                if not _NAME_RE.match(value[1:]):
                    raise FactTypeError(f"bad variable name: {value!r}")
                continue
            spec.coerce(value)
        return ft

    def validate(self, fact: Fact) -> Fact:
        """Type-check and canonicalise a ground fact."""
        ft = self.type_of(fact)
        if ft.arity != len(fact.args):
            raise FactTypeError(
                f"{fact.key} expects {ft.arity} argument(s), got {len(fact.args)}"
            )
        canonical = tuple(spec.coerce(v) for spec, v in zip(ft.args, fact.args))
        return Fact(fact.domain, fact.predicate, canonical)

    def make(self, domain: str, predicate: str, *args: str) -> Fact:
        return self.validate(Fact(domain, predicate, tuple(args)))

    def parse(self, text: str) -> Fact:
        pattern = self.parse_pattern(text)
        if not pattern.is_ground:
            raise FactTypeError(f"expected a ground fact: {text!r}")
        return self.validate(pattern.to_fact())

    def parse_many(self, texts: Iterable[str]) -> tuple[Fact, ...]:
        return tuple(self.parse(t) for t in texts)

    def find_by_key(self, domain: str, predicate: str) -> FactType:
        return self.get(domain, predicate)


# --------------------------------------------------------------------------- #
# substitutions and unification
# --------------------------------------------------------------------------- #


Substitution = Mapping[str, str]


def walk(subst: Substitution, term: str) -> str:
    """Follow variable bindings to a literal or an unbound variable."""
    seen: set[str] = set()
    while is_var(term) and term in subst:
        if term in seen:  # pragma: no cover - guarded by bind()
            raise FactTypeError(f"cyclic substitution at {term}")
        seen.add(term)
        nxt = subst[term]
        if nxt == term:
            break
        term = nxt
    return term


def _occurs_cycle(subst: Substitution, var: str, term: str) -> bool:
    """True if binding ``var -> term`` would create a cycle."""
    cur = walk(subst, term)
    seen = {var}
    while is_var(cur) and cur in subst:
        if cur in seen:
            return True
        seen.add(cur)
        cur = walk(subst, cur)
    return cur in seen


def _bind(subst: dict[str, str], var: str, term: str) -> dict[str, str] | None:
    term = walk(subst, term)
    if term == var:
        return subst
    if is_var(term) and _occurs_cycle(subst, var, term):
        return None
    out = dict(subst)
    if is_var(term):
        # keep chains short: always point the newer variable at the older one
        out[var] = term
    else:
        out[var] = term
    return out


def unify_fact(pattern: FactPattern, fact: Fact, subst: Substitution | None = None) -> dict[str, str] | None:
    """Unify a (possibly non-ground) pattern with a ground fact."""
    if (pattern.domain, pattern.predicate) != (fact.domain, fact.predicate):
        return None
    if len(pattern.args) != len(fact.args):
        return None
    sub: dict[str, str] = dict(subst or {})
    for p, f in zip(pattern.args, fact.args):
        p_inst = walk(sub, p)
        if is_var(p_inst):
            nxt = _bind(sub, p_inst, f)
            if nxt is None:
                return None
            sub = nxt
        elif p_inst != f:
            return None
    return sub


def unify_patterns(
    left: FactPattern, right: FactPattern, subst: Substitution | None = None
) -> dict[str, str] | None:
    """Unify two patterns (used for effect -> precondition chaining)."""
    if (left.domain, left.predicate) != (right.domain, right.predicate):
        return None
    if len(left.args) != len(right.args):
        return None
    sub: dict[str, str] = dict(subst or {})
    for a, b in zip(left.args, right.args):
        a_i, b_i = walk(sub, a), walk(sub, b)
        if is_var(a_i) and is_var(b_i):
            if a_i == b_i:
                continue
            nxt = _bind(sub, a_i, b_i)
            if nxt is None:
                return None
            sub = nxt
        elif is_var(a_i):
            nxt = _bind(sub, a_i, b_i)
            if nxt is None:
                return None
            sub = nxt
        elif is_var(b_i):
            nxt = _bind(sub, b_i, a_i)
            if nxt is None:
                return None
            sub = nxt
        elif a_i != b_i:
            return None
    return sub


def apply_subst(subst: Substitution, pattern: FactPattern) -> FactPattern:
    return FactPattern(
        pattern.domain, pattern.predicate, tuple(walk(subst, a) for a in pattern.args)
    )


# --------------------------------------------------------------------------- #
# canonical encoding for evidence
# --------------------------------------------------------------------------- #


def encode_fact(fact: Fact) -> str:
    """Unambiguous, JSON based encoding used inside evidence objects.

    Name/value rendering is for humans; this is for machines.  Every observed
    fact in an evidence object is stored with this encoding so verifiers can
    recover the exact arguments without a registry.
    """
    import json

    return json.dumps(
        {"d": fact.domain, "p": fact.predicate, "a": list(fact.args)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def decode_fact(text: str) -> Fact | None:
    import json

    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or not {"d", "p", "a"} <= set(data):
        return None
    args = data["a"]
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return None
    return Fact(str(data["d"]), str(data["p"]), tuple(args))
