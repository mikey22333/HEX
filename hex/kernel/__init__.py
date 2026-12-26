"""The HEX kernel: facts, actions, planner, evidence, verifiers, policy, engine.

Nothing in this package is domain specific, and nothing in it talks to a language
model.  Capability packs provide domains; models may suggest goals and perceive
targets; the kernel plans, authorises, captures, verifies and records.
"""

from __future__ import annotations

from .actions import Action, ActionLibrary, Plan, PlanStep, Risk
from .engine import Agent, Finding, Objective, RunResult, StepRecord
from .evidence import Evidence, chain_fingerprint, verify_chain
from .facts import Fact, FactPattern, FactRegistry, FactType
from .planner import Planner
from .policy import Budgets, Decision, Policy, PolicyEngine, Scope
from .verifiers import Verdict, Verification, VerifierRegistry

__all__ = [
    "Action",
    "ActionLibrary",
    "Agent",
    "Budgets",
    "Decision",
    "Evidence",
    "Fact",
    "FactPattern",
    "FactRegistry",
    "FactType",
    "Finding",
    "Objective",
    "Plan",
    "PlanStep",
    "Planner",
    "Policy",
    "PolicyEngine",
    "Risk",
    "RunResult",
    "Scope",
    "StepRecord",
    "Verdict",
    "Verification",
    "VerifierRegistry",
    "chain_fingerprint",
    "verify_chain",
]
