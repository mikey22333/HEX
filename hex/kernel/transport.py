"""Policy-aware transports.

Every byte the agent sends goes through one of these wrappers: they charge the
run's request budget and (optionally) re-check scope, so a capability pack
cannot quietly talk to something the policy engine has not seen.
"""

from __future__ import annotations

import socket
import ssl
import tempfile
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urlsplit

import httpx

from .errors import ExecutionError, PolicyDenied

__all__ = ["HttpClient", "TcpClient", "TcpResult", "TlsClient", "Transports"]


class HttpClient:
    """Thin httpx wrapper with request accounting and scope re-checks."""

    def __init__(
        self,
        *,
        policy: Any = None,
        timeout: float = 5.0,
        allow_redirects: bool = False,
        transport: httpx.BaseTransport | None = None,
        headers: Mapping[str, str] | None = None,
        verify: bool = True,
    ) -> None:
        self.policy = policy
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=allow_redirects,
            transport=transport,
            headers={"user-agent": "hex-agent/0.1 (+proof-first)"},
            trust_env=False,
            verify=verify,
        )
        if headers:
            self._client.headers.update(dict(headers))

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: str | bytes | None = None,
        cookies: Mapping[str, str] | None = None,
        agent_action: str = "http",
    ) -> httpx.Response:
        # Evidence must not depend on hidden client state: every request carries
        # exactly the credentials recorded in the evidence object.
        self._client.cookies.clear()
        if self.policy is not None:
            decision = self.policy.check_targets(
                [{"kind": "url", "value": url}], action=agent_action, actor="adapter"
            )
            if not decision.allowed:
                raise PolicyDenied(decision.reason, rule=decision.rule_id, target=url)
            self.policy.consume_request(1, action=agent_action)
        try:
            return self._client.request(
                method, url, headers=dict(headers or {}), content=content, cookies=dict(cookies or {})
            )
        except httpx.HTTPError as exc:
            raise ExecutionError(f"{method} {url} failed: {type(exc).__name__}: {exc}") from exc

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class TlsClient:
    """Reads a TLS service's certificate and negotiated parameters.

    Like the other transports it asks the policy engine first and charges the
    request budget, so a verifier cannot use it to reach a host the run never
    scoped.  Certificate verification is deliberately *disabled*: this is a
    scanner, and "the certificate does not validate" is one of the findings, not
    an error.  Nothing is trusted from the peer - the fields are reported and the
    verifier re-reads them on replay.
    """

    def __init__(self, *, policy: Any = None, timeout: float = 5.0) -> None:
        self.policy = policy
        self.timeout = timeout

    def inspect(self, url: str, *, agent_action: str = "tls") -> dict:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = int(parts.port or 443)
        if not host:
            raise ExecutionError(f"not a TLS target: {url!r}")
        if self.policy is not None:
            decision = self.policy.check_targets(
                [{"kind": "url", "value": url}], action=agent_action, actor="adapter"
            )
            if not decision.allowed:
                raise PolicyDenied(decision.reason, rule=decision.rule_id, target=url)
            self.policy.consume_request(1, action=agent_action)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as raw:
                raw.settimeout(self.timeout)
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True) or b""
                    protocol = tls.version() or ""
                    cipher = (tls.cipher() or ("",))[0]
        except (OSError, ssl.SSLError) as exc:
            raise ExecutionError(f"tls {host}:{port} failed: {type(exc).__name__}: {exc}") from exc
        cert = _decode_der(der)
        subject = _name(cert.get("subject", ()))
        issuer = _name(cert.get("issuer", ()))
        return {
            "host": host,
            "port": port,
            "protocol": protocol,
            "cipher": cipher,
            "subject": subject,
            "issuer": issuer,
            "not_after": str(cert.get("notAfter", "")),
            "not_before": str(cert.get("notBefore", "")),
            "self_signed": bool(subject) and subject == issuer,
            "sha256": digest_hex(der),
        }


_LEGACY_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def tls_weaknesses(info: Mapping[str, Any], *, now: float | None = None) -> tuple[str, ...]:
    """Everything wrong with a handshake, ranked, as stable strings."""
    import time

    reasons: list[str] = []
    stamp = time.time() if now is None else now
    not_after = str(info.get("not_after", ""))
    if not_after:
        parsed = _parse_cert_time(not_after)
        if parsed is not None and parsed < stamp:
            reasons.append("certificate-expired")
    if info.get("self_signed"):
        reasons.append("certificate-self-signed")
    if str(info.get("protocol", "")) in _LEGACY_PROTOCOLS:
        reasons.append(f"legacy-protocol:{info.get('protocol')}")
    return tuple(reasons)


def _parse_cert_time(value: str) -> float | None:
    import calendar
    import time

    try:
        parsed = time.strptime(value, "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None
    return float(calendar.timegm(parsed))


def _name(field_value: Any) -> str:
    """Flatten ssl's nested subject/issuer structure into one stable string."""
    flat: list[str] = []
    for rdn in field_value or ():
        for key, value in rdn:
            flat.append(f"{key}={value}")
    return ",".join(flat)


def digest_hex(der: bytes) -> str:
    import hashlib

    return hashlib.sha256(der).hexdigest() if der else ""


def _decode_der(der: bytes) -> dict:
    """Decode a DER certificate without third-party dependencies.

    CPython exposes ``_test_decode_cert`` (what ``getpeercert`` uses internally)
    but only for PEM files, so the DER is wrapped as PEM first.  If a future
    Python removes the helper the fields are simply absent and the TLS actions
    cannot ground a claim - which is the honest failure mode.
    """
    decoder = getattr(ssl, "_ssl", None)
    decode = getattr(decoder, "_test_decode_cert", None) if decoder else None
    if not der or decode is None:
        return {}
    import base64
    import os

    pem = (
        b"-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(der).replace(b"\n", b"\n")
        + b"-----END CERTIFICATE-----\n"
    )
    path = ""
    try:
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as handle:
            path = handle.name
            handle.write(pem)
        return dict(decode(path))
    except (OSError, ValueError, ssl.SSLError):  # pragma: no cover - defensive
        return {}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:  # pragma: no cover
                pass


@dataclass(frozen=True, slots=True)
class TcpResult:
    host: str
    port: int
    sent: bytes
    received: bytes

    @property
    def text(self) -> str:
        return self.received.decode("utf-8", errors="replace")


class TcpClient:
    """Minimal line-oriented TCP client (enough for banner/auth style services)."""

    def __init__(self, *, policy: Any = None, timeout: float = 3.0) -> None:
        self.policy = policy
        self.timeout = timeout

    def exchange(
        self,
        host: str,
        port: int,
        payload: bytes | str,
        *,
        agent_action: str = "tcp",
        read_until: bytes | None = None,
        min_occurrences: int = 1,
        max_bytes: int = 65536,
        read_timeout: float | None = None,
    ) -> TcpResult:
        data = payload.encode() if isinstance(payload, str) else payload
        if self.policy is not None:
            decision = self.policy.check_targets(
                [{"kind": "host", "value": host}, {"kind": "port", "value": str(port)}],
                action=agent_action,
                actor="adapter",
            )
            if not decision.allowed:
                raise PolicyDenied(decision.reason, rule=decision.rule_id, target=f"{host}:{port}")
            self.policy.consume_request(1, action=agent_action)

        chunks: list[bytes] = []
        total = 0
        try:
            # A passive banner grab must not wait the full connection timeout for
            # a silent service: it is told how long "quiet" means, and stops.
            quiet_after = self.timeout if read_timeout is None else min(self.timeout, read_timeout)
            with socket.create_connection((host, int(port)), timeout=self.timeout) as sock:
                sock.settimeout(quiet_after)
                sock.sendall(data)
                while total < max_bytes:
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if read_until is not None and b"".join(chunks).count(read_until) >= min_occurrences:
                        break
        except OSError as exc:
            raise ExecutionError(f"tcp {host}:{port} failed: {type(exc).__name__}: {exc}") from exc
        return TcpResult(host=host, port=int(port), sent=data, received=b"".join(chunks))


@dataclass
class Transports:
    """Bundle handed to packs so tests can swap real I/O for fakes."""

    http: HttpClient
    tcp: TcpClient
    tls: TlsClient | None = None
    settings: dict[str, Any] = field(default_factory=dict)

    def close(self) -> None:
        self.http.close()
