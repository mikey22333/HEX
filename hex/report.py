"""Pentest report: what was proven, what was refuted, what was never touched.

The report is generated from the run record alone - facts, findings, evidence,
the graphs, the audit counters - so it can be regenerated (`hex report --run-id`)
and it cannot say more than the run proved.  Every claim carries the verifier
that decided it and the evidence object it was decided from, and every refutation
is printed too: a report that lists only successes is a marketing document.
"""

from __future__ import annotations

import re
from typing import Any, Sequence

__all__ = ["pentest_report"]

_SECRET_ARG_RE = re.compile(r"\b(secret|key_id|token|password|banner)=([^,)]+)", re.IGNORECASE)


def _redact(text: Any) -> str:
    """Mask credential-shaped fact arguments.

    A pentest report is a document that gets emailed, archived and pasted into
    tickets, so it must not be the thing that leaks the credentials it found.
    The value is still in the evidence object (which is hash-chained and can be
    revealed deliberately); the report shows enough to correlate, not enough to use.
    """

    def repl(match: re.Match) -> str:
        value = match.group(2)
        masked = value if len(value) <= 6 else f"{value[:3]}***{value[-2:]}"
        return f"{match.group(1)}={masked}"

    return _SECRET_ARG_RE.sub(repl, str(text or ""))


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_VERDICT_ORDER = {"proven": 0, "refuted": 1, "inconclusive": 2}


def _sort_findings(findings: Sequence[dict]) -> list[dict]:
    return sorted(
        findings,
        key=lambda f: (
            _VERDICT_ORDER.get(f.get("verdict", ""), 3),
            _SEVERITY_ORDER.get(f.get("severity", ""), 5),
            f.get("fact", ""),
        ),
    )


def f_filed(findings: Sequence[dict], step: Any) -> bool:
    """True when a finding already accounts for this step's inconclusive verdict."""
    return any(
        f.get("action_id") == step.action_id and f["verdict"] == "inconclusive"
        for f in findings
    )


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    out = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        out.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return out


def pentest_report(
    result: Any,
    *,
    scope: dict | None = None,
    retests: Sequence[dict] = (),
    workers: int = 1,
    command: str = "",
    lab: bool = False,
    reveal: bool = False,
) -> str:
    """Render a run as a pentest report (markdown)."""
    show = (lambda text: str(text or "")) if reveal else _redact
    findings = _sort_findings([f.to_dict() for f in result.findings])
    for finding in findings:
        finding["fact"] = show(finding["fact"])
    proven = [f for f in findings if f["verdict"] == "proven"]
    refuted = [f for f in findings if f["verdict"] == "refuted"]
    material = [f for f in proven if f.get("severity") in {"high", "critical"}]
    graph = result.graph or {}
    coverage = graph.get("coverage") or []
    touched = [c for c in coverage if c.get("tested")]
    untouched = [c for c in coverage if not c.get("tested")]
    workers_stats = result.workers or {}
    llm = result.llm or {}
    integrity = result.integrity()

    # evidence verdicts: the finding when one was filed, otherwise the step that
    # produced it (an intent whose effect type-check failed produces evidence and
    # a verdict but no fact, so there is nothing for a finding to attach to)
    verdict_by_evidence = {f.get("evidence_id"): f["verdict"] for f in findings}
    queue: dict[str, list[str]] = {}
    for step in result.steps:
        queue.setdefault(step.action_id, []).append(step.verdict or "")
    for evidence in result.evidence:
        if verdict_by_evidence.get(evidence.evidence_id):
            continue
        pending = queue.get(evidence.action_id) or []
        verdict_by_evidence[evidence.evidence_id] = pending.pop(0) if pending else ""

    asset_counts = (graph.get("assets") or {}).get("counts") or {}
    assets_line = ", ".join(f"{k} {v}" for k, v in sorted(asset_counts.items()) if v) or "–"

    lines: list[str] = [
        f"# HEX pentest report — {result.run_id}",
        "",
        f"**Objective:** `{show(result.objective.goal.render())}`  ",
        f"**Status:** {result.status} — {show(result.reason)}  ",
        f"**Started:** {result.started_at}  **Finished:** {result.finished_at}  ",
        f"**Workers:** {workers} · waves {workers_stats.get('waves', '–')} · "
        f"intents {workers_stats.get('claimed', '–')} · "
        f"throughput {workers_stats.get('throughput', '–')} intents/s  ",
        f"**Model calls:** {llm.get('model_calls', 0)} "
        f"(mode `{llm.get('mode', 'none')}`)  ",
        f"**Evidence chain:** {'intact' if integrity['evidence_chain_ok'] else 'BROKEN'} · "
        f"**Audit chain:** {'intact' if integrity['audit_chain_ok'] else 'BROKEN'}  ",
        f"**Fingerprint:** `{result.fingerprint}`",
        "",
    ]

    if not lab:
        lines += [
            "> Authorisation: this run only touched targets declared in the policy below.",
            "> Keep the written authorisation for these targets with this report.",
            "",
        ]

    # -- scope ------------------------------------------------------------
    lines += ["## Scope enforced", ""]
    scope_doc = scope or (result.policy_summary or {})
    if isinstance(scope_doc, dict) and scope_doc:
        for key in ("hosts", "urls", "ports", "cloud_accounts", "deny_hosts", "deny_urls"):
            values = scope_doc.get(key)
            if values:
                lines.append(f"* **{key}**: {', '.join(str(v) for v in values)}")
        default_effect = scope_doc.get("default_effect")
        if default_effect:
            lines.append(f"* **default effect**: {default_effect}")
        if scope_doc.get("allow_invalid_tls"):
            lines.append(
                "* **TLS verification**: disabled for this scan — certificates that do "
                "not validate were audited rather than refused, and are reported below"
            )
    else:  # pragma: no cover - defensive
        lines.append("* (scope not recorded)")
    _POLICY_RULES = ("scope.", "policy.", "approval.", "budget.", "target.")
    denials = [
        e
        for e in result.audit
        if e.decision == "deny" and str(e.rule_id).startswith(_POLICY_RULES)
    ]
    lines += [
        "",
        f"Out-of-scope or otherwise denied decisions: **{len(denials)}**"
        + (
            " — " + ", ".join(sorted({e.rule_id for e in denials}))
            if denials
            else " (nothing was blocked; every action was in scope)"
        ),
        "",
    ]

    # -- findings ---------------------------------------------------------
    lines += [
        "## Findings",
        "",
        f"{len(proven)} proven fact(s), **{len(material)}** of them high or critical. "
        "A finding appears here only when a code-owned verifier returned PROVEN and the "
        "captured interaction replayed byte for byte.",
        "",
    ]
    if proven:
        lines += _table(
            ["severity", "fact", "verifier", "evidence"],
            [
                [
                    f["severity"],
                    f"`{f['fact']}`",
                    f"`{f['verifier_id']}@{f['verifier_version']}`",
                    f"`{f['evidence_id']}`",
                ]
                for f in proven
            ],
        )
        lines += ["", "<details><summary>Why each finding holds</summary>", ""]
        for f in proven:
            checks = ", ".join(
                f"{c['name']}={'ok' if c['passed'] else 'fail'}" for c in f.get("checks", [])
            )
            lines.append(f"* `{f['fact']}` — {show(f['reason'])} ({checks})")
        lines += ["", "</details>", ""]
    else:
        lines += ["No fact was proven in this run.", ""]

    # -- refutations ------------------------------------------------------
    lines += ["## Refuted and inconclusive claims", ""]
    if refuted:
        lines.append(
            "These looked plausible (or were worth trying) and did **not** survive "
            "verification. They are listed because a pentest that hides its misses is "
            "lying about its coverage."
        )
        lines.append("")
        lines += _table(
            ["fact", "why it was refused", "action"],
            [[f"`{f['fact']}`", show(f["reason"]), f"`{f['action_id']}`"] for f in refuted],
        )
    else:
        lines.append("Nothing was refuted in this run.")
    lines.append("")

    inconclusive = [f for f in findings if f["verdict"] == "inconclusive"]
    inconclusive += [
        {
            "fact": f"(no fact produced) `{s.action_id}`",
            "reason": s.reason,
            "action_id": s.action_id,
        }
        for s in result.steps
        if s.verdict == "inconclusive" and not f_filed(findings, s)
    ]
    if inconclusive:
        lines += ["## Inconclusive attempts", ""]
        lines += _table(
            ["what was tried", "why it settled nothing", "action"],
            [[f"`{i['fact']}`", show(i["reason"]), f"`{i['action_id']}`"] for i in inconclusive],
        )
        lines.append("")

    # -- coverage ---------------------------------------------------------
    lines += [
        "## Coverage",
        "",
        f"Assets discovered: {assets_line}  ",
        f"Assets touched: **{len(touched)}** of {len(coverage)}" if coverage else "Assets touched: –",
        "",
    ]
    if touched:
        lines += _table(
            ["asset", "kind", "evidence nodes"],
            [[c["value"], c["kind"], c["evidence_nodes"]] for c in touched],
        )
        lines.append("")
    if untouched:
        lines += [
            "Discovered but never tested (the frontier closed, the budget ran out, or the "
            "policy forbade it):",
            "",
        ]
        lines += [f"* `{c['kind']}:{c['value']}`" for c in untouched]
        lines.append("")

    # -- retests ----------------------------------------------------------
    if retests:
        lines += [
            "## Retest",
            "",
            "Every evidence object replayed on demand; the verifier was asked again.",
            "",
        ]
        lines += _table(
            ["action", "outcome", "detail"],
            [
                [r.get("action_id", ""), r.get("outcome", ""), show(r.get("detail", ""))[:150]]
                for r in retests
            ],
        )
        lines.append("")

    # -- evidence ---------------------------------------------------------
    lines += ["## Evidence", ""]
    if result.evidence:
        lines += _table(
            ["seq", "action", "kind", "verdict", "hash"],
            [
                [
                    e.seq,
                    f"`{e.action_id}`",
                    e.kind,
                    verdict_by_evidence.get(e.evidence_id) or "–",
                    f"`{e.hash[:16]}`",
                ]
                for e in result.evidence
            ],
        )
    else:
        lines.append("No evidence objects were captured.")
    lines += [
        "",
        ("_Credentials are masked above; re-run with `--reveal` (or read the evidence "
         "object) to see the full values._")
        if not reveal
        else "",
        "",
        f"Budget consumed: {result.budget.get('steps', 0)} steps, "
        f"{result.budget.get('requests', 0)} requests, "
        f"{result.budget.get('cost', 0)} cost units.",
        "",
    ]

    # -- reproduce --------------------------------------------------------
    lines += [
        "## Reproduce this report",
        "",
        "```bash",
    ]
    if command:
        lines.append(command)
    lines += [
        f"hex verify --run-id {result.run_id}          # re-check both hash chains",
        f"hex retest --run-id {result.run_id}          # replay every claim",
        f"hex graph  --run-id {result.run_id} --dot    # assets + lineage",
        "```",
        "",
        "_Generated by HEX from run data only. Every claim above is tied to an evidence "
        "object and the verifier that decided it._",
    ]
    return "\n".join(lines)
