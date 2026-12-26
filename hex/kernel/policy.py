"""Default-deny policy engine: scope, approvals, budgets, audit.

Every action the agent wants to take is resolved against a policy *before* any
pack code touches a target.  The defaults are deliberately paranoid:

* nothing is in scope unless the policy says so (default-deny);
* every target of every action (HTTP URL, host, port, cloud account) is checked,
  not just the first one;
* budgets are enforced by the kernel, not by the model, and they fail closed;
* risky actions need an approval gate that the operator controls;
* every decision is written to the audit log with the rule that made it.
"""

from __future__ import annotations

import ipaddress
import json
import time
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Mapping, Protocol, Sequence
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .actions import Action, PlanStep, Risk
from .errors import BudgetExhausted, PolicyDenied

__all__ = [
    "policy_for_targets",
    "Policy",
    "Scope",
    "Budgets",
    "Approvals",
    "Decision",
    "PolicyEngine",
    "BudgetTracker",
    "ApprovalGate",
    "AutoApproveGate",
    "DenyApprovalsGate",
    "AllowlistGate",
    "Target",
    "DEFAULT_POLICY",
]


# --------------------------------------------------------------------------- #
# model
# --------------------------------------------------------------------------- #


class Scope(BaseModel):
    """What the agent is allowed to touch.  Empty means "nothing"."""

    model_config = ConfigDict(extra="forbid")

    hosts: list[str] = Field(default_factory=list, description="exact host, CIDR, or *.suffix")
    urls: list[str] = Field(default_factory=list, description="allowed URL prefixes")
    cloud_accounts: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list, description="allowed ports; empty = any on in-scope host")
    deny_hosts: list[str] = Field(default_factory=list)
    deny_urls: list[str] = Field(default_factory=list)

    @field_validator("hosts", "deny_hosts")
    @classmethod
    def _check_hosts(cls, values: list[str]) -> list[str]:
        for v in values:
            _validate_host_pattern(v)
        return [v.strip().lower() for v in values]

    @field_validator("ports")
    @classmethod
    def _check_ports(cls, values: list[int]) -> list[int]:
        for p in values:
            if not 1 <= int(p) <= 65535:
                raise ValueError(f"port out of range: {p}")
        return [int(p) for p in values]

    @field_validator("urls", "deny_urls")
    @classmethod
    def _check_urls(cls, values: list[str]) -> list[str]:
        for v in values:
            parts = urlsplit(v)
            if parts.scheme not in {"http", "https"} or not parts.hostname:
                raise ValueError(f"not an http(s) URL prefix: {v!r}")
        return [v.rstrip("/") for v in values]


class Budgets(BaseModel):
    """Hard limits enforced by the kernel."""

    model_config = ConfigDict(extra="forbid")

    max_steps: int = Field(40, ge=1, le=1000)
    max_cost: float = Field(100.0, gt=0, le=100000)
    max_wall_seconds: float = Field(300.0, gt=0, le=86400)
    max_requests: int = Field(200, ge=1, le=100000)
    max_replans: int = Field(8, ge=0, le=100)


class Approvals(BaseModel):
    """Human-in-the-loop configuration."""

    model_config = ConfigDict(extra="forbid")

    require_for_risk: list[Risk] = Field(default_factory=lambda: [Risk.HIGH])
    granted_actions: list[str] = Field(default_factory=list, description="pre-approved action ids")
    mode: Literal["deny", "pending", "auto"] = "deny"

    @field_validator("require_for_risk", mode="before")
    @classmethod
    def _coerce_risk(cls, values: Iterable[Any]) -> list[Any]:
        return [Risk(v) if not isinstance(v, Risk) else v for v in values]


class Policy(BaseModel):
    """A complete policy document."""

    model_config = ConfigDict(extra="forbid")

    version: str = "1"
    name: str = "untitled"
    description: str = ""
    default_effect: Literal["deny"] = "deny"
    scope: Scope = Field(default_factory=Scope)
    budgets: Budgets = Field(default_factory=Budgets)
    approvals: Approvals = Field(default_factory=Approvals)
    require_replay: bool = True
    allow_private_targets: bool = True
    deny_public_internet: bool = False
    #: Scanner semantics: an endpoint whose certificate does not validate is a
    #: finding, not a reason to refuse to look at it.  Off by default, because
    #: silently ignoring certificate errors is how a client gets MITM'd; a run
    #: that turns it on says so in its policy document.
    allow_invalid_tls: bool = False

    # -- loading ----------------------------------------------------------- #

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Policy":
        return cls.model_validate(dict(data))

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        text = Path(path).read_text(encoding="utf-8")
        if str(path).endswith(".toml"):
            import tomllib

            return cls.from_dict(tomllib.loads(text))
        return cls.from_dict(json.loads(text))

    def to_json(self) -> str:
        return self.model_dump_json(indent=2)

    # -- introspection ----------------------------------------------------- #

    @property
    def empty_scope(self) -> bool:
        return not (self.scope.hosts or self.scope.urls or self.scope.cloud_accounts)


DEFAULT_POLICY = Policy(name="default-deny (nothing in scope)")


def _validate_host_pattern(pattern: str) -> None:
    pattern = pattern.strip()
    if not pattern:
        raise ValueError("empty host pattern")
    if pattern == "*":
        raise ValueError("'*' is not allowed; list explicit hosts or CIDRs")
    candidate = pattern[2:] if pattern.startswith("*.") else pattern
    try:
        ipaddress.ip_network(candidate, strict=False)
        return
    except ValueError:
        pass
    if "/" in candidate:
        raise ValueError(f"bad CIDR: {pattern!r}")
    if not all(part for part in candidate.split(".")):
        raise ValueError(f"bad host pattern: {pattern!r}")


# --------------------------------------------------------------------------- #
# decisions
# --------------------------------------------------------------------------- #


def policy_for_targets(
    targets: Sequence[str],
    *,
    accounts: Sequence[str] = (),
    name: str = "derived-from-targets",
    budgets: "Budgets | None" = None,
    allow_invalid_tls: bool = True,
) -> "Policy":
    """A default-deny policy whose scope is exactly the targets given.

    This is what ``hex pentest --target …`` uses, and the reason it is a function
    instead of a template: "the scope is what I typed" should be a property of the
    code, not of the operator's memory.  Nothing else is reachable, there is no
    wildcard to widen later, and the document is stored with the run.
    """
    from urllib.parse import urlsplit

    hosts: set[str] = set()
    urls: set[str] = set()
    ports: set[int] = set()
    for raw in targets:
        text = str(raw).strip()
        if not text:
            continue
        if "://" in text:
            parts = urlsplit(text)
            host = (parts.hostname or "").lower()
            if not host:
                continue
            port = parts.port or (443 if parts.scheme == "https" else 80)
            hosts.add(host)
            ports.add(int(port))
            urls.add(f"{parts.scheme}://{parts.netloc}{parts.path or '/'}")
            continue
        host, _, port_text = text.partition(":")
        hosts.add(host.strip().lower())
        if port_text.strip().isdigit():
            ports.add(int(port_text.strip()))
    return Policy(
        name=name,
        description="derived from the targets the operator named; everything else denied",
        scope=Scope(
            hosts=sorted(hosts),
            urls=sorted(urls),
            ports=sorted(ports),
            cloud_accounts=sorted({a for a in accounts if a}),
        ),
        allow_invalid_tls=allow_invalid_tls,
        budgets=budgets
        or Budgets(
            max_steps=60,
            max_cost=120.0,
            max_wall_seconds=300.0,
            max_requests=240,
            max_replans=8,
        ),
    )


@dataclass(frozen=True, slots=True)
class Target:
    """A single thing an action wants to touch."""

    kind: Literal["host", "url", "port", "cloud_account"]
    value: str

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.kind}:{self.value}"

    def to_dict(self) -> dict:
        return {"kind": self.kind, "value": self.value}

    @staticmethod
    def parse(raw: Mapping[str, Any]) -> "Target":
        return Target(kind=raw["kind"], value=str(raw["value"]))


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str
    rule_id: str
    target: str = ""
    requires_approval: bool = False
    risk: Risk = Risk.LOW

    def raise_if_denied(self) -> None:
        if not self.allowed:
            raise PolicyDenied(self.reason, rule=self.rule_id, target=self.target)

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "target": self.target,
            "requires_approval": self.requires_approval,
            "risk": self.risk.value,
        }


# --------------------------------------------------------------------------- #
# approval gates
# --------------------------------------------------------------------------- #


class ApprovalGate(Protocol):
    def decide(self, step: PlanStep, action: Action) -> Decision:
        """Return a decision for a step that needs approval."""


class DenyApprovalsGate:
    """Default: refuse anything that needs a human, and say so."""

    def decide(self, step: PlanStep, action: Action) -> Decision:
        return Decision(
            allowed=False,
            reason=f"risk level {action.risk.value} requires approval and no gate granted it",
            rule_id="approval.deny",
            risk=action.risk,
            requires_approval=True,
        )


class AutoApproveGate:
    """Unattended mode (CI, benchmark runs).  Still audited."""

    def decide(self, step: PlanStep, action: Action) -> Decision:
        return Decision(
            allowed=True,
            reason=f"auto-approved {action.risk.value}-risk action",
            rule_id="approval.auto",
            risk=action.risk,
        )


class AllowlistGate:
    """Grants approval only for explicitly listed action ids."""

    def __init__(self, granted: Iterable[str] = ()) -> None:
        self.granted = frozenset(granted)

    def decide(self, step: PlanStep, action: Action) -> Decision:
        if action.id in self.granted:
            return Decision(
                allowed=True,
                reason=f"{action.id} is on the operator allowlist",
                rule_id="approval.allowlist",
                risk=action.risk,
            )
        return Decision(
            allowed=False,
            reason=f"{action.id} ({action.risk.value} risk) needs approval; not on the allowlist",
            rule_id="approval.allowlist",
            risk=action.risk,
            requires_approval=True,
        )


def gate_for_policy(policy: Policy) -> ApprovalGate:
    """Approval gate implied by the policy document.

    ``auto`` grants everything unattended (CI, benchmarks) and is still audited;
    ``deny`` and ``pending`` grant only the actions the operator pre-approved.
    """
    if policy.approvals.mode == "auto":
        return AutoApproveGate()
    return AllowlistGate(policy.approvals.granted_actions)


# --------------------------------------------------------------------------- #
# scope matching
# --------------------------------------------------------------------------- #


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def host_in_scope(host: str, scope: Scope) -> tuple[bool, str]:
    host = host.strip().lower()
    for pattern in scope.deny_hosts:
        if _host_matches(host, pattern):
            return False, f"host {host} matches deny rule {pattern}"
    for pattern in scope.hosts:
        if _host_matches(host, pattern):
            return True, f"host {host} matches scope rule {pattern}"
    return False, f"host {host} is not in scope (default-deny)"


def _host_matches(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower()
    if pattern == host:
        return True
    if "/" in pattern:
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host.endswith("." + suffix)
    if "*" in pattern:
        return fnmatch(host, pattern)
    return False


def url_in_scope(url: str, scope: Scope) -> tuple[bool, str]:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return False, f"not an http(s) URL: {url!r}"
    host = parts.hostname.lower()
    normalised = url.rstrip("/")
    for prefix in scope.deny_urls:
        if normalised == prefix or normalised.startswith(prefix + "/"):
            return False, f"url matches deny rule {prefix}"
    ok, why = host_in_scope(host, scope)
    if not ok:
        return False, why
    if scope.ports:
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if port not in scope.ports:
            return False, f"port {port} is not in the allowed port list"
    if scope.urls:
        if any(normalised == p or normalised.startswith(p + "/") for p in scope.urls):
            return True, f"url matches scope rule {url}"
        return False, f"url {url} is not under any allowed URL prefix"
    return True, f"url host {host} is in scope"


# --------------------------------------------------------------------------- #
# budgets
# --------------------------------------------------------------------------- #


class BudgetTracker:
    """Kernel-owned budget accounting; every method fails closed."""

    def __init__(self, budgets: Budgets, clock: Callable[[], float] = time.monotonic) -> None:
        self.budgets = budgets
        self.clock = clock
        self.started = clock()
        self.steps = 0
        self.cost = 0.0
        self.requests = 0
        self.replans = 0

    @property
    def elapsed(self) -> float:
        return self.clock() - self.started

    def check_time(self) -> None:
        if self.elapsed > self.budgets.max_wall_seconds:
            raise BudgetExhausted(
                f"wall-clock budget exhausted ({self.elapsed:.1f}s > "
                f"{self.budgets.max_wall_seconds:.1f}s)",
                rule="budget.wall_clock",
            )

    def consume_step(self, cost: float) -> None:
        if self.steps + 1 > self.budgets.max_steps:
            raise BudgetExhausted(
                f"step budget exhausted ({self.steps} >= {self.budgets.max_steps})",
                rule="budget.steps",
            )
        if self.cost + cost > self.budgets.max_cost:
            raise BudgetExhausted(
                f"cost budget exhausted ({self.cost:.2f} + {cost:.2f} > {self.budgets.max_cost:.2f})",
                rule="budget.cost",
            )
        self.check_time()
        self.steps += 1
        self.cost = round(self.cost + cost, 3)

    def consume_request(self, n: int = 1) -> None:
        if self.requests + n > self.budgets.max_requests:
            raise BudgetExhausted(
                f"request budget exhausted ({self.requests} >= {self.budgets.max_requests})",
                rule="budget.requests",
            )
        self.check_time()
        self.requests += n

    def consume_replan(self) -> None:
        if self.replans + 1 > self.budgets.max_replans:
            raise BudgetExhausted(
                f"replan budget exhausted ({self.replans} >= {self.budgets.max_replans})",
                rule="budget.replans",
            )
        self.replans += 1

    def snapshot(self) -> dict:
        return {
            "steps": self.steps,
            "cost": self.cost,
            "requests": self.requests,
            "replans": self.replans,
            "elapsed_seconds": round(self.elapsed, 3),
            "limits": self.budgets.model_dump(),
        }

    def to_dict(self) -> dict:
        return self.snapshot()


# --------------------------------------------------------------------------- #
# engine
# --------------------------------------------------------------------------- #


class PolicyEngine:
    """Resolves an action against scope, approvals and budgets; then audits."""

    def __init__(
        self,
        policy: Policy,
        *,
        gate: ApprovalGate | None = None,
        budgets: BudgetTracker | None = None,
        audit: Any = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.policy = policy
        self.gate = gate if gate is not None else gate_for_policy(policy)
        self.budgets = budgets or BudgetTracker(policy.budgets, clock=clock)
        self.audit = audit
        self._decisions: list[Decision] = []

    # -- audit ------------------------------------------------------------- #

    def _record(self, kind: str, subject: str, decision: Decision, actor: str = "kernel") -> Decision:
        self._decisions.append(decision)
        if self.audit is not None:
            self.audit.record(
                kind=kind,
                subject=subject,
                decision="allow" if decision.allowed else "deny",
                rule_id=decision.rule_id,
                detail=decision.reason,
                actor=actor,
            )
        return decision

    @property
    def decisions(self) -> tuple[Decision, ...]:
        return tuple(self._decisions)

    # -- target-level checks ------------------------------------------------ #

    def check_targets(
        self, targets: Sequence[Target | Mapping[str, Any]], *, action: str, actor: str = "kernel"
    ) -> Decision:
        if not targets:
            return self._record(
                "target",
                f"{action}:<none>",
                Decision(False, "action declares no target, cannot be scoped", "scope.no_target"),
                actor,
            )
        for raw in targets:
            target = raw if isinstance(raw, Target) else Target.parse(raw)
            ok, why = self._target_in_scope(target)
            decision = Decision(
                allowed=ok,
                reason=why,
                rule_id="scope.allow" if ok else "scope.deny",
                target=str(target),
            )
            if not ok:
                return self._record("target", f"{action}:{target}", decision, actor)
            self._record("target", f"{action}:{target}", decision, actor)
        return Decision(True, "all targets in scope", "scope.allow", target=str(targets[0] if targets else ""))

    def _target_in_scope(self, target: Target) -> tuple[bool, str]:
        scope = self.policy.scope
        if target.kind == "host":
            if self.policy.deny_public_internet and self._is_public(target.value):
                return False, f"public internet target blocked by policy: {target.value}"
            return host_in_scope(target.value, scope)
        if target.kind == "url":
            if self.policy.deny_public_internet:
                host = urlsplit(target.value).hostname or ""
                if self._is_public(host):
                    return False, f"public internet target blocked by policy: {host}"
            return url_in_scope(target.value, scope)
        if target.kind == "port":
            if scope.ports and int(target.value) not in scope.ports:
                return False, f"port {target.value} is not in the allowed port list"
            return True, f"port {target.value} allowed"
        if target.kind == "cloud_account":
            if target.value in scope.cloud_accounts:
                return True, f"cloud account {target.value} is in scope"
            return False, f"cloud account {target.value} is not in scope (default-deny)"
        return False, f"unknown target kind {target.kind!r}"

    @staticmethod
    def _is_public(host: str) -> bool:
        try:
            ip = ipaddress.ip_address(host)
            return not (ip.is_private or ip.is_loopback or ip.is_link_local)
        except ValueError:
            return not (host.endswith(".local") or host in {"localhost"})

    # -- targets of a plan step -------------------------------------------- #

    @staticmethod
    def targets_of(action: Action, bindings: Mapping[str, str]) -> tuple[Target, ...]:
        targets: list[Target] = []
        for spec in action.params:
            value = bindings.get(spec.name, "")
            if not value or value.startswith("$"):
                continue
            if spec.kind == "url":
                targets.append(Target("url", value))
            elif spec.kind == "host":
                targets.append(Target("host", value))
            elif spec.kind == "port":
                targets.append(Target("port", value))
            elif spec.kind == "account":
                targets.append(Target("cloud_account", value))
        # de-duplicate while keeping order
        seen: set[Target] = set()
        out: list[Target] = []
        for t in targets:
            if t not in seen:
                seen.add(t)
                out.append(t)
        return tuple(out)

    # -- the decision for one step ----------------------------------------- #

    def check_step(
        self,
        step: PlanStep,
        action: Action,
        bindings: Mapping[str, str],
        unbounded: Sequence[str] | None = None,
    ) -> Decision:
        """Full pre-flight check: bound parameters, scope, approvals, budgets.

        ``unbounded`` lists the inputs (parameters and observed values) that are
        still symbolic; effect variables are expected to be symbolic at this
        point because the adapter supplies them.
        """
        if unbounded is None:
            unbounded = [k for k, v in bindings.items() if str(v).startswith("$")]
        unbound = list(unbounded)
        if unbound:
            return self._record(
                "step",
                f"{step.action_id}#{step.index}",
                Decision(
                    False,
                    f"unbound parameter(s) {unbound}: the value was never observed",
                    "precondition.unbound",
                ),
            )
        targets = self.targets_of(action, bindings)
        scope_decision = self.check_targets(targets, action=step.action_id)
        if not scope_decision.allowed:
            return scope_decision

        if action.risk in set(self.policy.approvals.require_for_risk):
            gate_decision = self.gate.decide(step, action)
            if not gate_decision.allowed:
                kind = "approval" if gate_decision.requires_approval else "step"
                return self._record("step", f"{step.action_id}#{step.index}", gate_decision, kind)

        self._record(
            "step",
            f"{step.action_id}#{step.index}",
            Decision(True, "in scope, approved and within budget", "step.allow", risk=action.risk),
        )
        return Decision(True, "allowed", "step.allow", risk=action.risk)

    def consume(self, action: Action) -> None:
        """Charge an action against the run budget (may raise BudgetExhausted)."""
        try:
            self.budgets.consume_step(action.cost)
        except BudgetExhausted as exc:
            if self.audit is not None:
                self.audit.record(
                    kind="budget",
                    subject=action.id,
                    decision="deny",
                    rule_id=exc.rule,
                    detail=str(exc),
                )
            raise

    def consume_request(self, n: int = 1, *, action: str = "request") -> None:
        try:
            self.budgets.consume_request(n)
        except BudgetExhausted as exc:
            if self.audit is not None:
                self.audit.record(
                    kind="budget", subject=action, decision="deny", rule_id=exc.rule, detail=str(exc)
                )
            raise

    def summary(self) -> dict:
        denied = [d for d in self._decisions if not d.allowed]
        return {
            "decisions": len(self._decisions),
            "denied": len(denied),
            "denied_rules": sorted({d.rule_id for d in denied}),
            "budgets": self.budgets.snapshot(),
        }
