"""SQLite persistence: runs, plans, steps, evidence, findings, audit, bench.

The store keeps the full JSON payloads so a run can be reopened, rendered and
*re-verified* later: evidence rows carry the hash that was computed at capture
time, and :meth:`Store.integrity` recomputes it from the stored payload.  Editing
a row therefore breaks the chain, which is exactly what an auditor wants to see.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable, Mapping

from .kernel.audit import AuditEntry
from .kernel.evidence import Evidence, verify_chain

__all__ = ["Store", "evidence_from_dict"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT,
    finished_at TEXT,
    status TEXT,
    goal TEXT,
    objective TEXT,
    policy TEXT,
    packs TEXT,
    result TEXT,
    fingerprint TEXT,
    counts TEXT
);
CREATE TABLE IF NOT EXISTS plans (
    run_id TEXT, iteration INTEGER, goal TEXT, payload TEXT,
    PRIMARY KEY (run_id, iteration)
);
CREATE TABLE IF NOT EXISTS steps (
    run_id TEXT, idx INTEGER, payload TEXT
);
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    run_id TEXT, seq INTEGER, sha256 TEXT, kind TEXT, action_id TEXT,
    verdict TEXT, payload TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    run_id TEXT, verdict TEXT, severity TEXT, domain TEXT, fact TEXT, payload TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    run_id TEXT, seq INTEGER, hash TEXT, payload TEXT,
    PRIMARY KEY (run_id, seq)
);
CREATE TABLE IF NOT EXISTS retests (
    run_id TEXT, evidence_id TEXT, checked_at TEXT, payload TEXT
);
CREATE TABLE IF NOT EXISTS bench (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT, payload TEXT
);
CREATE INDEX IF NOT EXISTS idx_evidence_run ON evidence(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_steps_run ON steps(run_id, idx);
"""


def evidence_from_dict(data: Mapping[str, Any]) -> Evidence:
    """Rebuild an evidence object, keeping the stored hash for integrity checks."""
    return Evidence(
        run_id=data["run_id"],
        seq=int(data["seq"]),
        step_index=int(data["step_index"]),
        plan_node=data.get("plan_node", ""),
        pack=data.get("pack", ""),
        domain=data.get("domain", ""),
        action_id=data.get("action_id", ""),
        verifier=data.get("verifier", ""),
        kind=data.get("kind", ""),
        request=data.get("request", {}),
        response=data.get("response", {}),
        replay=data.get("replay", {}),
        observed_facts=tuple(data.get("observed_facts", ())),
        captured_at=data.get("captured_at", ""),
        nonce=data.get("nonce", ""),
        predecessor=data.get("predecessor"),
        schema=data.get("schema", "hex.evidence/1"),
        extra=data.get("extra", {}),
        sha256=data.get("sha256") or data.get("hash") or "",
    )


class Store:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        if self.path not in {":memory:", ""}:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- writes ------------------------------------------------------------ #

    def _execute(self, sql: str, params: tuple) -> None:
        with self._lock:
            self._conn.execute(sql, params)
            self._conn.commit()

    def start_run(
        self,
        *,
        run_id: str,
        objective: Mapping[str, Any],
        policy: Mapping[str, Any],
        packs: Iterable[str],
        started_at: str,
    ) -> None:
        self._execute(
            "INSERT OR REPLACE INTO runs (run_id, started_at, status, goal, objective, policy, packs)"
            " VALUES (?,?,?,?,?,?,?)",
            (
                run_id,
                started_at,
                "running",
                objective.get("goal", ""),
                json.dumps(objective, sort_keys=True),
                json.dumps(policy, sort_keys=True),
                json.dumps(list(packs), sort_keys=True),
            ),
        )

    def finish_run(self, run_id: str, result: Any) -> None:
        data = result.to_dict(reveal=True)
        self._execute(
            "UPDATE runs SET finished_at=?, status=?, result=?, fingerprint=?, counts=? WHERE run_id=?",
            (
                result.finished_at,
                result.status,
                json.dumps(data, sort_keys=True, default=str),
                result.fingerprint,
                json.dumps(data["counts"], sort_keys=True),
                run_id,
            ),
        )

    def save_plan(self, run_id: str, plan: Any, iteration: int, registry: Any = None) -> None:
        payload = plan.to_dict(registry)
        self._execute(
            "INSERT OR REPLACE INTO plans (run_id, iteration, goal, payload) VALUES (?,?,?,?)",
            (run_id, iteration, payload["goal"], json.dumps(payload, sort_keys=True)),
        )

    def save_step(self, run_id: str, record: Any, iteration: int, goal: str) -> None:
        payload = record.to_dict()
        payload["iteration"] = iteration
        payload["goal"] = goal
        self._execute(
            "INSERT INTO steps (run_id, idx, payload) VALUES (?,?,?)",
            (run_id, record.index, json.dumps(payload, sort_keys=True)),
        )

    def save_evidence(self, evidence: Evidence, verification: Any = None) -> None:
        self._execute(
            "INSERT OR REPLACE INTO evidence (evidence_id, run_id, seq, sha256, kind, action_id, verdict, payload)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (
                evidence.evidence_id,
                evidence.run_id,
                evidence.seq,
                evidence.hash,
                evidence.kind,
                evidence.action_id,
                getattr(verification, "verdict", None).value if verification is not None else "",
                json.dumps(evidence.to_dict(reveal=True), sort_keys=True, default=str),
            ),
        )

    def save_finding(self, finding: Any) -> None:
        payload = finding.to_dict()
        self._execute(
            "INSERT OR REPLACE INTO findings (finding_id, run_id, verdict, severity, domain, fact, payload)"
            " VALUES (?,?,?,?,?,?,?)",
            (
                finding.finding_id,
                finding.run_id,
                finding.verdict,
                finding.severity,
                finding.domain,
                finding.fact,
                json.dumps(payload, sort_keys=True),
            ),
        )

    def save_audit(self, run_id: str, entry: AuditEntry) -> None:
        self._execute(
            "INSERT OR REPLACE INTO audit (run_id, seq, hash, payload) VALUES (?,?,?,?)",
            (run_id, entry.seq, entry.hash, json.dumps(entry.to_dict(), sort_keys=True)),
        )

    def save_retests(self, run_id: str, outcomes: Iterable[Any]) -> None:
        for outcome in outcomes:
            payload = outcome.to_dict() if hasattr(outcome, "to_dict") else dict(outcome)
            self._execute(
                "INSERT INTO retests (run_id, evidence_id, checked_at, payload) VALUES (?,?,?,?)",
                (
                    run_id,
                    payload.get("evidence_id", ""),
                    payload.get("checked_at", ""),
                    json.dumps(payload, sort_keys=True, default=str),
                ),
            )

    def retests(self, run_id: str) -> list[dict]:
        return [
            json.loads(row["payload"])
            for row in self._rows(
                "SELECT payload FROM retests WHERE run_id=? ORDER BY rowid", (run_id,)
            )
        ]

    def save_bench(self, created_at: str, payload: Mapping[str, Any]) -> None:
        self._execute(
            "INSERT INTO bench (created_at, payload) VALUES (?,?)",
            (created_at, json.dumps(payload, sort_keys=True, default=str)),
        )

    # -- reads ------------------------------------------------------------- #

    def _rows(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params))

    def list_runs(self, limit: int = 50) -> list[dict]:
        rows = self._rows(
            "SELECT run_id, started_at, finished_at, status, goal, fingerprint, counts"
            " FROM runs ORDER BY started_at DESC, rowid DESC LIMIT ?",
            (limit,),
        )
        out = []
        for row in rows:
            counts = json.loads(row["counts"]) if row["counts"] else {}
            out.append(
                {
                    "run_id": row["run_id"],
                    "started_at": row["started_at"],
                    "finished_at": row["finished_at"],
                    "status": row["status"],
                    "goal": row["goal"],
                    "fingerprint": row["fingerprint"],
                    "counts": counts,
                }
            )
        return out

    def get_run(self, run_id: str) -> dict | None:
        rows = self._rows("SELECT * FROM runs WHERE run_id=?", (run_id,))
        if not rows:
            return None
        run = dict(rows[0])
        run["objective"] = json.loads(run["objective"]) if run["objective"] else {}
        run["policy_doc"] = json.loads(run["policy"]) if run["policy"] else {}
        run["pack_ids"] = json.loads(run["packs"]) if run["packs"] else []
        run["result"] = json.loads(run["result"]) if run["result"] else {}
        run["counts"] = json.loads(run["counts"]) if run["counts"] else {}
        run.pop("policy", None)
        run.pop("packs", None)
        run["findings"] = [
            json.loads(r["payload"])
            for r in self._rows(
                "SELECT payload FROM findings WHERE run_id=? ORDER BY rowid", (run_id,)
            )
        ]
        run["steps"] = [
            json.loads(r["payload"])
            for r in self._rows(
                "SELECT payload FROM steps WHERE run_id=? ORDER BY rowid", (run_id,)
            )
        ]
        run["plans"] = [
            json.loads(r["payload"])
            for r in self._rows(
                "SELECT payload FROM plans WHERE run_id=? ORDER BY iteration", (run_id,)
            )
        ]
        run["audit"] = [
            json.loads(r["payload"])
            for r in self._rows(
                "SELECT payload FROM audit WHERE run_id=? ORDER BY seq", (run_id,)
            )
        ]
        run["evidence"] = [
            json.loads(r["payload"])
            for r in self._rows(
                "SELECT payload FROM evidence WHERE run_id=? ORDER BY seq", (run_id,)
            )
        ]
        return run

    def evidence(self, run_id: str) -> list[Evidence]:
        rows = self._rows(
            "SELECT payload, sha256 FROM evidence WHERE run_id=? ORDER BY seq", (run_id,)
        )
        out = []
        for row in rows:
            data = json.loads(row["payload"])
            data["sha256"] = row["sha256"]
            out.append(evidence_from_dict(data))
        return out

    def integrity(self, run_id: str) -> dict:
        evidence = self.evidence(run_id)
        chain = verify_chain(evidence)
        audit_rows = self._rows(
            "SELECT payload, hash FROM audit WHERE run_id=? ORDER BY seq", (run_id,)
        )
        problems: list[str] = []
        prev = "0" * 64
        for row in audit_rows:
            data = json.loads(row["payload"])
            entry = AuditEntry.from_dict(data)
            from .kernel.evidence import digest

            if entry.prev_hash != prev:
                problems.append(f"audit entry {entry.seq}: broken chain")
            if digest(entry.payload()) != entry.hash:
                problems.append(f"audit entry {entry.seq}: hash mismatch (tampered)")
            prev = entry.hash
        return {
            "run_id": run_id,
            "evidence_count": len(evidence),
            "evidence_chain_ok": not chain,
            "evidence_problems": chain,
            "audit_count": len(audit_rows),
            "audit_chain_ok": not problems,
            "audit_problems": problems,
        }

    def latest_bench(self) -> dict | None:
        rows = self._rows("SELECT created_at, payload FROM bench ORDER BY id DESC LIMIT 1")
        if not rows:
            return None
        return {"created_at": rows[0]["created_at"], **json.loads(rows[0]["payload"])}

    def bench_history(self, limit: int = 20) -> list[dict]:
        rows = self._rows(
            "SELECT created_at, payload FROM bench ORDER BY id DESC LIMIT ?", (limit,)
        )
        return [{"created_at": r["created_at"], **json.loads(r["payload"])} for r in rows]

    def stats(self) -> dict:
        def count(table: str) -> int:
            return int(self._rows(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"])

        return {
            "runs": count("runs"),
            "findings": count("findings"),
            "evidence": count("evidence"),
            "audit": count("audit"),
            "path": self.path,
        }
