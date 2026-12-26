"""Policy-aware transports.

Every byte the agent sends goes through one of these wrappers: they charge the
run's request budget and (optionally) re-check scope, so a capability pack
cannot quietly talk to something the policy engine has not seen.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Any, Mapping

import httpx

from .errors import ExecutionError, PolicyDenied

__all__ = ["HttpClient", "TcpClient", "TcpResult", "Transports"]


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
    ) -> None:
        self.policy = policy
        self._client = httpx.Client(
            timeout=timeout,
            follow_redirects=allow_redirects,
            transport=transport,
            headers={"user-agent": "hex-agent/0.1 (+proof-first)"},
            trust_env=False,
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
            with socket.create_connection((host, int(port)), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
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
    settings: dict[str, Any] = field(default_factory=dict)

    def close(self) -> None:
        self.http.close()
