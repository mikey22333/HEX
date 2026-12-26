"""Append-only, hash-chained audit log.

Every policy decision, execution, verification and approval lands here.  Each
entry commits to the previous entry's hash, so deleting or editing an entry is
detectable with :meth:`AuditLog.verify`.  The store persists the same chain.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Callable, Iterator

from .clock import Clock, SystemClock
from .evidence import digest

__all__ = ["AuditEntry", "AuditLog"]


@dataclass(frozen=True, slots=True)
class AuditEntry:
    seq: int
    ts: str
    run_id: str
    actor: str
    kind: str
    subject: str
    decision: str
    rule_id: str
    detail: str
    prev_hash: str
    hash: str = ""

    def payload(self) -> dict:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "run_id": self.run_id,
            "actor": self.actor,
            "kind": self.kind,
            "subject": self.subject,
            "decision": self.decision,
            "rule_id": self.rule_id,
            "detail": self.detail,
            "prev_hash": self.prev_hash,
        }

    def __post_init__(self) -> None:
        if not self.hash:
            object.__setattr__(self, "hash", digest(self.payload()))

    def to_dict(self) -> dict:
        data = self.payload()
        data["hash"] = self.hash
        return data

    @staticmethod
    def from_dict(data: dict) -> "AuditEntry":
        return AuditEntry(
            seq=int(data["seq"]),
            ts=data["ts"],
            run_id=data["run_id"],
            actor=data["actor"],
            kind=data["kind"],
            subject=data["subject"],
            decision=data["decision"],
            rule_id=data["rule_id"],
            detail=data["detail"],
            prev_hash=data["prev_hash"],
            hash=data.get("hash", ""),
        )


class AuditLog:
    """In-memory chain with an optional persistence sink."""

    GENESIS = "0" * 64

    def __init__(
        self,
        run_id: str,
        *,
        clock: Clock | None = None,
        sink: Callable[[AuditEntry], None] | None = None,
    ) -> None:
        self.run_id = run_id
        self.clock = clock or SystemClock()
        self.sink = sink
        self._entries: list[AuditEntry] = []
        # the pool appends from several threads; a broken chain would be worse
        # than a slow audit log, so the whole append is serialised
        self._lock = threading.RLock()

    def record(
        self,
        *,
        kind: str,
        subject: str,
        decision: str,
        rule_id: str = "",
        detail: str = "",
        actor: str = "kernel",
    ) -> AuditEntry:
        with self._lock:
            return self._record(kind=kind, subject=subject, decision=decision,
                                rule_id=rule_id, detail=detail, actor=actor)

    def _record(
        self,
        *,
        kind: str,
        subject: str,
        decision: str,
        rule_id: str,
        detail: str,
        actor: str,
    ) -> AuditEntry:
        entry = AuditEntry(
            seq=len(self._entries),
            ts=self.clock.iso(),
            run_id=self.run_id,
            actor=actor,
            kind=kind,
            subject=subject,
            decision=decision,
            rule_id=rule_id,
            detail=detail,
            prev_hash=self._entries[-1].hash if self._entries else self.GENESIS,
        )
        self._entries.append(entry)
        if self.sink is not None:
            self.sink(entry)
        return entry

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[AuditEntry]:
        return iter(self._entries)

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def verify(self) -> list[str]:
        problems: list[str] = []
        prev = self.GENESIS
        for index, entry in enumerate(self._entries):
            if entry.seq != index:
                problems.append(f"seq {entry.seq} at position {index}")
            if entry.prev_hash != prev:
                problems.append(f"entry {entry.seq}: prev_hash does not chain")
            if digest(entry.payload()) != entry.hash:
                problems.append(f"entry {entry.seq}: hash mismatch (tampered)")
            prev = entry.hash
        return problems

    def to_dicts(self) -> list[dict]:
        return [e.to_dict() for e in self._entries]

    def of_kind(self, kind: str) -> tuple[AuditEntry, ...]:
        return tuple(e for e in self._entries if e.kind == kind)

    def denials(self) -> tuple[AuditEntry, ...]:
        return tuple(e for e in self._entries if e.decision == "deny")
