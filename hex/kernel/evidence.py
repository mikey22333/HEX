"""Typed, hashed, replayable evidence.

An evidence object is the only thing the kernel will accept as proof.  It
carries the action that produced it, the exact request it made, a normalised
response, a *replay specification* (enough to re-execute the interaction), the
facts it is claimed to demonstrate, and a hash over the canonical JSON of all of
it.  Evidence objects form a hash chain per run, so removing or editing one
breaks the chain.

Design notes
------------
* Hashing is over canonical JSON (sorted keys, no whitespace, UTF-8), so the
  same interaction captured twice hashes identically.  Reproducible runs are
  therefore comparable by evidence hash.
* Bodies are stored as a digest plus a bounded excerpt: evidence stays small and
  deterministic while still being inspectable.
* Nothing here is domain specific: ``kind`` is a free-form string that packs
  choose (``http_exchange``, ``tcp_session``, ``cloud_api_call``, ...) and the
  replay spec is opaque to the kernel, interpreted by the pack that produced it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

__all__ = [
    "Evidence",
    "EVIDENCE_SCHEMA",
    "canonical_json",
    "digest",
    "normalise_http",
    "normalise_tcp",
    "normalise_tls",
    "verify_chain",
    "redact",
]

EVIDENCE_SCHEMA = "hex.evidence/1"
_MAX_EXCERPT = 512
_SECRET_KEY_HINTS = ("secret", "token", "password", "authorization", "cookie", "key")


# --------------------------------------------------------------------------- #
# canonicalisation helpers
# --------------------------------------------------------------------------- #


def canonical_json(payload: Any) -> str:
    """Deterministic JSON used for hashing (and for reproducible snapshots)."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def digest(payload: Any) -> str:
    if isinstance(payload, str):
        raw = payload.encode("utf-8")
    elif isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
    else:
        raw = canonical_json(payload).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _excerpt(text: str, limit: int = _MAX_EXCERPT) -> str:
    return text if len(text) <= limit else text[:limit] + f"...[{len(text) - limit} bytes elided]"


def normalise_http(
    *,
    status: int,
    headers: Mapping[str, str] | Iterable[tuple[str, str]] = (),
    body: str = "",
    keep_headers: Sequence[str] = (
        "content-type",
        "server",
        "set-cookie",
        "x-hex-session",
        # security-relevant headers are part of the capture: a finding about a
        # missing header has to be replayable, so the headers must be hashed
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "strict-transport-security",
        "referrer-policy",
        "permissions-policy",
    ),
) -> dict:
    """Normalise an HTTP response into a hashable, deterministic record."""
    items = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
    selected = sorted(
        (str(k).lower(), str(v)) for k, v in items if str(k).lower() in keep_headers
    )
    return {
        "status": int(status),
        "headers": {k: v for k, v in selected},
        "body_digest": digest(body),
        "body_len": len(body),
        "body_excerpt": _excerpt(body),
    }


def normalise_tcp(*, sent: str, received: str, host: str, port: int) -> dict:
    return {
        "host": host,
        "port": int(port),
        "sent_digest": digest(sent),
        "received_digest": digest(received),
        "received_len": len(received),
        "received_excerpt": _excerpt(received),
    }


def normalise_tls(info: Mapping[str, Any]) -> dict:
    """Normalise a TLS handshake into a hashable, replay-comparable record.

    Only fields that are a property of the endpoint (not of the moment we looked)
    are kept, so replaying the handshake later produces the same record and a
    certificate that changed shows up as a replay mismatch rather than as a
    silently different hash.
    """
    return {
        "host": str(info.get("host", "")),
        "port": int(info.get("port", 0) or 0),
        "protocol": str(info.get("protocol", "")),
        "cipher": str(info.get("cipher", "")),
        "subject": str(info.get("subject", "")),
        "issuer": str(info.get("issuer", "")),
        "not_after": str(info.get("not_after", "")),
        "not_before": str(info.get("not_before", "")),
        "self_signed": bool(info.get("self_signed", False)),
        "sha256": str(info.get("sha256", "")),
    }


def redact(value: Any, *, enabled: bool = True) -> Any:
    """Mask credential-looking values for display (never used for hashing)."""
    if not enabled:
        return value
    if isinstance(value, Mapping):
        out = {}
        for k, v in value.items():
            if isinstance(v, str) and any(h in str(k).lower() for h in _SECRET_KEY_HINTS):
                out[k] = _mask(v)
            else:
                out[k] = redact(v, enabled=enabled)
        return out
    if isinstance(value, list):
        return [redact(v, enabled=enabled) for v in value]
    return value


def _mask(value: str) -> str:
    if not value:
        return value
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:3]}***{value[-2:]}"


# --------------------------------------------------------------------------- #
# evidence
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class Evidence:
    """A single captured interaction, addressed by its hash."""

    run_id: str
    seq: int
    step_index: int
    plan_node: str
    pack: str
    domain: str
    action_id: str
    verifier: str
    kind: str
    request: Mapping[str, Any]
    response: Mapping[str, Any]
    replay: Mapping[str, Any]
    observed_facts: tuple[str, ...] = ()
    captured_at: str = ""
    nonce: str = ""
    predecessor: str | None = None
    schema: str = EVIDENCE_SCHEMA
    extra: Mapping[str, Any] = field(default_factory=dict)
    sha256: str = field(default="", compare=False)

    def __post_init__(self) -> None:
        if not self.sha256:
            object.__setattr__(self, "sha256", digest(self.payload()))

    # -- hashing ----------------------------------------------------------- #

    def payload(self) -> dict:
        """Everything the hash commits to.

        ``run_id`` is deliberately excluded: the hash identifies the *interaction*
        so two runs of one scenario can be compared byte for byte.  The evidence
        id is scoped to the run instead.
        """
        return {
            "schema": self.schema,
            "seq": self.seq,
            "step_index": self.step_index,
            "plan_node": self.plan_node,
            "pack": self.pack,
            "domain": self.domain,
            "action_id": self.action_id,
            "verifier": self.verifier,
            "kind": self.kind,
            "request": dict(self.request),
            "response": dict(self.response),
            "replay": dict(self.replay),
            "observed_facts": list(self.observed_facts),
            "captured_at": self.captured_at,
            "nonce": self.nonce,
            "predecessor": self.predecessor,
            "extra": dict(self.extra),
        }

    @property
    def hash(self) -> str:
        return self.sha256 or digest(self.payload())

    @property
    def evidence_id(self) -> str:
        return "ev_" + digest({"run_id": self.run_id, "hash": self.hash})[:16]

    def to_dict(self, *, reveal: bool = True) -> dict:
        data = self.payload()
        # run_id is not part of the hash, but callers need the link
        data["run_id"] = self.run_id
        if not reveal:
            data["request"] = redact(dict(self.request))
            data["replay"] = redact(dict(self.replay))
            data["response"] = dict(self.response)
        data["hash"] = self.hash
        data["evidence_id"] = self.evidence_id
        return data

    def integrity_ok(self) -> bool:
        """True when the stored hash still matches the (possibly reloaded) payload."""
        return self.hash == digest(self.payload())


def verify_chain(evidence: Iterable[Evidence]) -> list[str]:
    """Check a run's evidence chain; returns a list of problems (empty = good)."""
    problems: list[str] = []
    prev: str | None = None
    expected_seq = 0
    for ev in sorted(evidence, key=lambda e: e.seq):
        if ev.seq != expected_seq:
            problems.append(f"seq gap: expected {expected_seq}, found {ev.seq} ({ev.evidence_id})")
        expected_seq = ev.seq + 1
        if ev.predecessor != prev:
            problems.append(
                f"broken chain at {ev.evidence_id}: predecessor {ev.predecessor!r} != {prev!r}"
            )
        if not ev.integrity_ok():
            problems.append(f"hash mismatch at {ev.evidence_id}")
        prev = ev.hash
    return problems


def chain_fingerprint(evidence: Iterable[Evidence]) -> str:
    """Stable fingerprint of a whole evidence chain (used for reproducibility)."""
    hashes = [ev.hash for ev in sorted(evidence, key=lambda e: e.seq)]
    return digest({"chain": hashes})
