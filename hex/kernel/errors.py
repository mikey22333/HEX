"""Kernel exception types.

Kept in one module so the kernel, the packs and the API can share them without
import cycles.
"""

from __future__ import annotations

__all__ = [
    "HexError",
    "PackError",
    "PolicyDenied",
    "BudgetExhausted",
    "ApprovalRequired",
    "UnboundParameter",
    "ExecutionError",
    "VerificationError",
]


class HexError(RuntimeError):
    """Base class for kernel errors."""


class PackError(HexError):
    """A capability pack is malformed or failed to load."""


class PolicyDenied(HexError):
    """A policy rule refused an action."""

    def __init__(self, message: str, *, rule: str = "default-deny", target: str = "") -> None:
        super().__init__(message)
        self.rule = rule
        self.target = target


class BudgetExhausted(PolicyDenied):
    """A run budget (steps, cost, wall clock, requests) is exhausted."""


class ApprovalRequired(PolicyDenied):
    """A human approval is required and was not granted."""


class UnboundParameter(HexError):
    """A plan step references a value that has not been observed."""


class ExecutionError(HexError):
    """An adapter failed to execute an action."""


class VerificationError(HexError):
    """A verifier misbehaved (never trusted: mapped to INCONCLUSIVE)."""
