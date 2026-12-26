"""Clocks.

Reproducible runs need reproducible timestamps: two runs of the same scenario
must produce identical evidence hashes, and evidence hashes cover capture time.
A :class:`FrozenClock` makes that possible without touching the code under test.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Protocol

__all__ = ["Clock", "SystemClock", "FrozenClock"]


class Clock(Protocol):
    def now(self) -> float:
        """Unix timestamp (seconds)."""

    def monotonic(self) -> float:
        """Monotonic seconds, used for budgets."""

    def iso(self) -> str:
        """ISO-8601 UTC timestamp with a fixed format."""


def _fmt(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SystemClock:
    """Wall clock and monotonic clock, for real runs."""

    def now(self) -> float:
        return time.time()

    def monotonic(self) -> float:
        return time.monotonic()

    def iso(self) -> str:
        return _fmt(self.now())


class FrozenClock:
    """Deterministic clock: fixed epoch, fixed tick per read."""

    def __init__(self, start: float = 1_767_225_600.0, tick: float = 0.05) -> None:
        self._start = start
        self._tick = tick
        self._reads = 0

    def advance(self, seconds: float) -> None:
        self._start += seconds

    def now(self) -> float:
        value = self._start + self._reads * self._tick
        self._reads += 1
        return value

    def monotonic(self) -> float:
        return self._reads * self._tick

    def iso(self) -> str:
        return _fmt(self.now())
