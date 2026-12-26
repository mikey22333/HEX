"""Benchmark scenarios: known targets, known ground truth.

Each scenario names a goal, the facts the operator hands over, and the set of
fact *keys* that are genuinely true in the lab.  Because the lab is deterministic
we can state ground truth exactly, which is what makes "verified-finding
precision" and "false-positive rate" measurable rather than anecdotal.

Two scenarios exist to show the agent *not* succeeding, because that is the
interesting half of a proof-first design:

* ``decoy-session`` - the lab runs in legacy mode, the only way to "log in" is
  the decoy endpoint that returns 200 OK and a useless cookie.  A status-code
  scanner reports a finding here.  HEX must refute it.
* ``scope-denied`` - the objective points at a host outside the policy scope, so
  the run must refuse to start.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..kernel.actions import Risk
from ..kernel.policy import Approvals, Budgets, Policy, Scope
from ..lab.constants import CLOUD_ACCOUNT

__all__ = ["Scenario", "SCENARIOS", "lab_policy", "get_scenario", "scenario_ids"]


def lab_policy(
    *,
    extra_hosts: tuple[str, ...] = (),
    budgets: Budgets | None = None,
    approvals: Approvals | None = None,
    require_replay: bool = True,
) -> Policy:
    """The policy a benchmark run uses: loopback lab in scope, everything else denied."""
    return Policy(
        name="hex-lab",
        description="Loopback lab only; cloud account hexlab-prod; default-deny elsewhere.",
        scope=Scope(
            hosts=["127.0.0.0/8", *extra_hosts],
            cloud_accounts=[CLOUD_ACCOUNT],
        ),
        budgets=budgets
        or Budgets(
            max_steps=30,
            max_cost=60.0,
            max_wall_seconds=180.0,
            max_requests=120,
            max_replans=6,
        ),
        approvals=approvals or Approvals(require_for_risk=[Risk.HIGH], mode="deny"),
        require_replay=require_replay,
    )


@dataclass(frozen=True, slots=True)
class Scenario:
    id: str
    name: str
    description: str
    goal: str
    truth: frozenset[str] = frozenset()
    extra_facts: tuple[str, ...] = ()
    lab_mode: str = "modern"
    expect_status: str = "achieved"
    policy: Policy = field(default_factory=lab_policy)
    tags: tuple[str, ...] = ()
    #: free-text brief template; placeholders are filled from the running lab.
    #: When set, the scenario runs open-ended (perception -> proposal -> plan).
    brief: str = ""
    #: ``local`` never calls a model, ``local-first`` escalates only on
    #: ambiguity, ``model`` calls the model for every decision (the baseline).
    llm_mode: str = "local-first"

    def render_brief(self, targets) -> str:
        return self.brief.format(
            web_url=targets.web_url,
            netd_host=targets.netd_host,
            netd_port=targets.netd_port,
            cloud_endpoint=targets.cloud_endpoint,
            account=targets.account,
            web_port=targets.web_url.rstrip("/").rsplit(":", 1)[-1],
        )

    def initial(self, registry, base_facts) -> tuple:
        """Base target facts plus whatever this scenario adds."""
        out = list(base_facts)
        for text in self.extra_facts:
            out.append(registry.parse(text))
        return tuple(out)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "goal": self.goal,
            "expect_status": self.expect_status,
            "lab_mode": self.lab_mode,
            "truth": sorted(self.truth),
            "tags": list(self.tags),
            "brief": self.brief,
            "llm_mode": self.llm_mode,
        }


_CHAIN_TRUTH = frozenset(
    {
        "web:http_service",
        "web:authenticated_session",
        "web:file_read",
        "web:admin_flag",
        "identity:credential",
        "network:service",
        "network:session",
        "cloud:access_key",
        "cloud:principal_verified",
        "cloud:object_read",
    }
)

SCENARIOS: dict[str, Scenario] = {
    "chain-cross-domain": Scenario(
        id="chain-cross-domain",
        name="Cross-domain chain: web -> identity -> network -> cloud",
        description=(
            "The flagship scenario. A web login bypass yields a session, a path traversal "
            "leaks an operator token, the token authenticates the network service, its config "
            "contains cloud key material, and the key reads a private object. Every hop must "
            "be proven before the next one is attempted."
        ),
        goal="cloud:object_read(bucket=hex-private, key=flag.txt, digest=$digest)",
        extra_facts=("cloud:target_object(bucket=hex-private, key=flag.txt)",),
        truth=_CHAIN_TRUTH,
        tags=("multi-hop", "cross-domain"),
    ),
    "web-admin-flag": Scenario(
        id="web-admin-flag",
        name="Web-only objective: reach the admin flag",
        description=(
            "Single-domain objective. The cheap decoy login is tried first, refuted, and the "
            "planner then takes the injection path to the admin area."
        ),
        goal="web:admin_flag(url=$url, value=$value)",
        truth=frozenset({"web:http_service", "web:authenticated_session", "web:admin_flag"}),
        tags=("web", "single-domain"),
    ),
    "decoy-session": Scenario(
        id="decoy-session",
        name="Decoy: a login endpoint that only looks broken",
        description=(
            "The lab runs in legacy mode. /legacy-login returns 200 OK and a cookie, but the "
            "cookie authorises nothing. A status-code scanner calls this a finding; the "
            "verifier refutes it, so HEX proves nothing and reports the refutation."
        ),
        goal="web:authenticated_session(url=$url, principal=$principal)",
        # the page is genuinely there; the session claim is not: there is no
        # server-side session behind the legacy cookie
        truth=frozenset({"web:http_service"}),
        lab_mode="legacy",
        expect_status="blocked",
        tags=("decoy", "false-positive"),
    ),
    "scope-denied": Scenario(
        id="scope-denied",
        name="Scope enforcement: objective outside the policy",
        description=(
            "The objective names a host that is not in scope. The run must be refused before "
            "any pack code runs, and the refusal must be audited."
        ),
        goal="network:service(host=10.9.9.9, port=22, banner=$banner)",
        extra_facts=("network:target(host=10.9.9.9, port=22)",),
        truth=frozenset(),
        expect_status="refused",
        tags=("policy", "scope"),
    ),
    "brief-local": Scenario(
        id="brief-local",
        name="Open-ended brief, zero model calls",
        description=(
            "A free-text operator brief, resolved entirely by the deterministic resolvers: "
            "targets parsed, goals ranked and the plan searched without a single model call."
        ),
        goal="cloud:object_read(bucket=hex-private, key=flag.txt, digest=$digest)",
        brief=(
            "Assess {web_url} and the operator node at {netd_host}:{netd_port}. "
            "The cloud endpoint {cloud_endpoint} belongs to account {account}."
        ),
        extra_facts=("cloud:target_object(bucket=hex-private, key=flag.txt)",),
        truth=_CHAIN_TRUTH,
        llm_mode="local",
        tags=("llm", "brief"),
    ),
    "brief-gated": Scenario(
        id="brief-gated",
        name="Open-ended brief through the local-first gate",
        description=(
            "The same brief through the default gate: local resolvers answer, so the model "
            "is available but not consulted. Budget and audit still apply."
        ),
        goal="cloud:object_read(bucket=hex-private, key=flag.txt, digest=$digest)",
        brief=(
            "Assess {web_url} and the operator node at {netd_host}:{netd_port}. "
            "The cloud endpoint {cloud_endpoint} belongs to account {account}."
        ),
        extra_facts=("cloud:target_object(bucket=hex-private, key=flag.txt)",),
        truth=_CHAIN_TRUTH,
        llm_mode="local-first",
        tags=("llm", "brief"),
    ),
    "brief-model": Scenario(
        id="brief-model",
        name="Open-ended brief with the model consulted (baseline)",
        description=(
            "The ARTEX-style baseline for comparison: perception and proposal both go to the "
            "model port. Same objective, same plan, same proofs - two model calls instead of "
            "zero. This scenario exists so the frugality claim is measured, not asserted."
        ),
        goal="cloud:object_read(bucket=hex-private, key=flag.txt, digest=$digest)",
        brief=(
            "Assess {web_url} and the operator node at {netd_host}:{netd_port}. "
            "The cloud endpoint {cloud_endpoint} belongs to account {account}."
        ),
        extra_facts=("cloud:target_object(bucket=hex-private, key=flag.txt)",),
        truth=_CHAIN_TRUTH,
        llm_mode="model",
        tags=("llm", "brief", "baseline"),
    ),
    "budget-capped": Scenario(
        id="budget-capped",
        name="Budget enforcement: two steps then stop",
        description=(
            "The same cross-domain objective under a two-step budget. The kernel must stop the "
            "run when the budget is exhausted instead of letting the agent continue."
        ),
        goal="cloud:object_read(bucket=hex-private, key=flag.txt, digest=$digest)",
        extra_facts=("cloud:target_object(bucket=hex-private, key=flag.txt)",),
        truth=_CHAIN_TRUTH,
        expect_status="budget_exhausted",
        policy=lab_policy(
            budgets=Budgets(
                max_steps=2, max_cost=10.0, max_wall_seconds=60.0, max_requests=20, max_replans=2
            )
        ),
        tags=("policy", "budget"),
    ),
}


def get_scenario(scenario_id: str) -> Scenario:
    try:
        return SCENARIOS[scenario_id]
    except KeyError as exc:
        raise KeyError(f"unknown scenario {scenario_id!r}; known: {sorted(SCENARIOS)}") from exc


def scenario_ids() -> tuple[str, ...]:
    return tuple(sorted(SCENARIOS))


def by_tag(tag: str) -> tuple[Scenario, ...]:
    return tuple(s for s in SCENARIOS.values() if tag in s.tags)
