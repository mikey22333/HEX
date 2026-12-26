"""Network capability pack: TCP service probe, token login, config disclosure.

The pivot between domains: the token this pack spends comes from the web pack
(``identity:credential``), and the key material it extracts feeds the cloud pack
(``cloud:access_key``).  It uses a real TCP socket, so the evidence is a genuine
wire capture rather than a simulation.
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from ..kernel.actions import Action, Risk
from ..kernel.evidence import normalise_tcp
from ..kernel.facts import ArgSpec, FactPattern, FactType
from ..kernel.verifiers import (
    Check,
    ReplayContext,
    Verification,
    VerifierRegistry,
    decide,
    observed_args,
    replay_check,
)
from .base import ActionResult, CapabilityPack, PackContext

__all__ = ["NetworkPack", "NetworkAdapter", "NETWORK_FACT_TYPES", "NETWORK_ACTIONS"]

PACK_ID = "network"


NETWORK_FACT_TYPES: tuple[FactType, ...] = (
    FactType(
        "network",
        "target",
        (ArgSpec("host", "host"), ArgSpec("port", "port")),
        doc="A host/port pair in scope",
        severity="info",
    ),
    FactType(
        "network",
        "service",
        (ArgSpec("host", "host"), ArgSpec("port", "port"), ArgSpec("banner", "text")),
        doc="A TCP service that identified itself",
        severity="low",
    ),
    FactType(
        "network",
        "banner",
        (ArgSpec("host", "host"), ArgSpec("port", "port"), ArgSpec("text", "text")),
        doc="Whatever a service says before it is spoken to (protocol-agnostic greeting)",
        severity="info",
    ),
    FactType(
        "network",
        "session",
        (ArgSpec("host", "host"), ArgSpec("port", "port"), ArgSpec("principal", "principal")),
        doc="An authenticated session on the network service",
        severity="high",
    ),
)


NETWORK_ACTIONS: tuple[Action, ...] = (
    Action(
        id="network.probe",
        domain="network",
        pack=PACK_ID,
        summary="Connect to the host/port and capture the service banner",
        preconditions=(
            FactPattern("network", "target", ("$host", "$port")),
        ),
        effects=(
            FactPattern("network", "service", ("$host", "$port", "$banner")),
        ),
        params=(ArgSpec("host", "host"), ArgSpec("port", "port")),
        verifier="network.service.proven",
        risk=Risk.LOW,
        cost=1.0,
        tags=("recon",),
    ),
    Action(
        id="network.banner",
        domain="network",
        pack=PACK_ID,
        summary="Connect and read the greeting, without assuming a protocol",
        preconditions=(FactPattern("network", "target", ("$host", "$port")),),
        effects=(FactPattern("network", "banner", ("$host", "$port", "$text")),),
        params=(ArgSpec("host", "host"), ArgSpec("port", "port")),
        verifier="network.banner.proven",
        risk=Risk.LOW,
        cost=1.0,
        tags=("recon", "generic"),
    ),
    Action(
        id="network.token_login",
        domain="network",
        pack=PACK_ID,
        summary="Authenticate to the service with a leaked token",
        preconditions=(
            FactPattern("network", "service", ("$host", "$port", "$banner")),
            FactPattern("identity", "credential", ("$principal", "$secret")),
        ),
        effects=(
            FactPattern("network", "session", ("$host", "$port", "$principal")),
        ),
        params=(ArgSpec("host", "host"), ArgSpec("port", "port")),
        verifier="network.session.proven",
        risk=Risk.MEDIUM,
        cost=2.0,
        tags=("auth", "lateral"),
    ),
    Action(
        id="network.read_config",
        domain="network",
        pack=PACK_ID,
        summary="Pull the operator config, including cloud key material",
        preconditions=(
            FactPattern("network", "session", ("$host", "$port", "$principal")),
            FactPattern("identity", "credential", ("$principal", "$secret")),
        ),
        effects=(
            FactPattern(
                "cloud", "access_key", ("$account", "$principal", "$key_id", "$secret_key")
            ),
        ),
        params=(ArgSpec("host", "host"), ArgSpec("port", "port")),
        verifier="network.config.proven",
        risk=Risk.MEDIUM,
        cost=2.0,
        tags=("disclosure", "pivot"),
    ),
)


class NetworkAdapter:
    """Executes network actions over a real socket and replays them verbatim."""

    pack_id = PACK_ID

    def __init__(self, ctx: PackContext) -> None:
        self.ctx = ctx
        self.tcp = ctx.tcp

    def execute(self, action_id: str, bindings: Mapping[str, str]) -> ActionResult:
        if action_id == "network.probe":
            return self._probe(bindings)
        if action_id == "network.banner":
            return self._banner(bindings)
        if action_id == "network.token_login":
            return self._login(bindings)
        if action_id == "network.read_config":
            return self._config(bindings)
        raise ValueError(f"network pack cannot execute {action_id}")

    def replay(self, spec: Mapping[str, Any]) -> Mapping[str, Any]:
        if spec.get("kind") != "tcp":
            raise ValueError(f"network pack cannot replay kind {spec.get('kind')!r}")
        read_until = spec.get("read_until")
        request, response, _ = self._exchange(
            str(spec["host"]),
            str(spec["port"]),
            str(spec.get("payload", "")),
            read_until=read_until.encode() if isinstance(read_until, str) else read_until,
            min_occurrences=int(spec.get("min_occurrences", 1)),
            # an impatient capture (a banner grab) must replay impatiently too,
            # or the replay pays the full socket timeout and the run looks slow
            # for reasons that have nothing to do with the finding
            read_timeout=spec.get("read_timeout"),
        )
        return {"request": request, "response": response}

    # -- plumbing ---------------------------------------------------------- #

    def _exchange(
        self,
        host: str,
        port: str,
        payload: str,
        *,
        read_until: bytes | None = None,
        min_occurrences: int = 1,
        read_timeout: float | None = None,
    ):
        result = self.tcp.exchange(
            host,
            int(port),
            payload.encode(),
            read_until=read_until,
            min_occurrences=min_occurrences,
            read_timeout=read_timeout,
            agent_action=f"{PACK_ID}.exchange",
        )
        request = {"kind": "tcp", "host": host, "port": int(port), "payload": payload}
        response = normalise_tcp(
            sent=payload, received=result.text, host=host, port=int(port)
        )
        return request, response, result

    def _result(
        self,
        request,
        response,
        *,
        host,
        port,
        payload,
        outputs,
        read_until=None,
        min_occurrences: int = 1,
    ) -> ActionResult:
        return ActionResult(
            kind="tcp_session",
            request=request,
            response=response,
            replay={
                "kind": "tcp",
                "targets": [{"kind": "host", "value": host}, {"kind": "port", "value": str(port)}],
                "host": host,
                "port": int(port),
                "payload": payload,
                "read_until": read_until,
                "min_occurrences": min_occurrences,
            },
            outputs=outputs,
        )

    # -- actions ----------------------------------------------------------- #

    def _probe(self, bindings: Mapping[str, str]) -> ActionResult:
        host, port = bindings["host"], bindings["port"]
        payload = "HELLO\n"
        request, response, result = self._exchange(
            host, port, payload, read_until=b"END\n", min_occurrences=1
        )
        banner = result.text.splitlines()[0] if result.text else ""
        return self._result(
            request,
            response,
            host=host,
            port=port,
            payload=payload,
            outputs={"banner": banner},
            read_until=b"END\n",
        )

    #: how long a passive banner grab waits for a silent service
    BANNER_QUIET_SECONDS = 1.0

    def _banner(self, bindings: Mapping[str, str]) -> ActionResult:
        """Passive banner grab: send nothing, keep whatever arrives.

        Unlike ``network.probe`` there is no protocol assumption and no sentinel
        to wait for, so this works against real services (SSH, SMTP, Redis, a
        bare HTTP server) instead of only the lab's line protocol.
        """
        raw = self.tcp.exchange(
            bindings["host"],
            int(bindings["port"]),
            b"",
            agent_action=f"{PACK_ID}.banner",
            read_timeout=self.BANNER_QUIET_SECONDS,
        )
        text = raw.text.strip()
        first_line = text.splitlines()[0][:200] if text else ""
        request = {"kind": "tcp", "host": bindings["host"], "port": int(bindings["port"]), "payload": ""}
        response = normalise_tcp(
            sent="", received=raw.text, host=bindings["host"], port=int(bindings["port"])
        )
        return ActionResult(
            kind="tcp_session",
            request=request,
            response=response,
            replay={
                "kind": "tcp",
                "targets": [
                    {"kind": "host", "value": bindings["host"]},
                    {"kind": "port", "value": bindings["port"]},
                ],
                "host": bindings["host"],
                "port": int(bindings["port"]),
                "payload": "",
                "read_until": None,
                "min_occurrences": 1,
                "read_timeout": self.BANNER_QUIET_SECONDS,
            },
            outputs={"text": first_line},
            detail=f"{len(text)} byte(s) of greeting",
        )

    def _login(self, bindings: Mapping[str, str]) -> ActionResult:
        host, port = bindings["host"], bindings["port"]
        secret = bindings["secret"]
        payload = f"AUTH {secret}\n"
        request, response, result = self._exchange(
            host, port, payload, read_until=b"END\n", min_occurrences=1
        )
        return self._result(
            request,
            response,
            host=host,
            port=port,
            payload=payload,
            outputs={},
            read_until=b"END\n",
        )

    def _config(self, bindings: Mapping[str, str]) -> ActionResult:
        host, port = bindings["host"], bindings["port"]
        secret = bindings["secret"]
        payload = f"AUTH {secret}\nCONFIG\n"
        request, response, result = self._exchange(
            host, port, payload, read_until=b"END\n", min_occurrences=2
        )
        data: dict[str, Any] = {}
        text = result.text
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            try:
                data = json.loads(text[start : end + 1])
            except ValueError:
                data = {}
        return self._result(
            request,
            response,
            host=host,
            port=port,
            payload=payload,
            outputs={
                "account": str(data.get("account", "")),
                "key_id": str(data.get("access_key_id", "")),
                "secret_key": str(data.get("secret_access_key", "")),
            },
            read_until=b"END\n",
            min_occurrences=2,
        )


def _config_json(evidence) -> dict:
    excerpt = str(evidence.response.get("received_excerpt", ""))
    start, end = excerpt.find("{"), excerpt.rfind("}")
    if start < 0 or end <= start:
        return {}
    try:
        return json.loads(excerpt[start : end + 1])
    except ValueError:
        return {}


def _register_network_verifiers(registry: VerifierRegistry) -> None:
    @registry.register("network.banner.proven", version="1", kinds=["tcp_session"])
    def _banner(evidence, ctx: ReplayContext) -> Verification:
        """A service that greets on connect, still greets on replay."""
        args = observed_args(evidence, "network:banner") or ["", "", ""]
        received = str(evidence.response.get("received_excerpt", ""))
        checks = [
            replay_check(ctx),
            Check("greeting_received", bool(received.strip()), "the service greeted us"),
            Check(
                "greeting_matches_fact",
                bool(args[2]) and args[2] in received,
                f"greeting {args[2]!r} appears on the wire",
            ),
        ]
        return decide(
            checks,
            verifier_id="network.banner.proven",
            verifier_version="1",
            evidence=evidence,
            success=f"{args[0]}:{args[1]} greets with {args[2]!r}",
            refuted="the service did not greet on connect",
            replayed=ctx.replay_match,
        )

    @registry.register("network.service.proven", version="1", kinds=["tcp_session"])
    def _service(evidence, ctx: ReplayContext) -> Verification:
        """The service identified itself on replay."""
        args = observed_args(evidence, "network:service") or ["", "", ""]
        received = str(evidence.response.get("received_excerpt", ""))
        checks = [
            replay_check(ctx),
            Check("banner_received", bool(received), "the service sent something"),
            Check(
                "banner_matches_fact",
                bool(args[2]) and args[2] in received,
                f"banner {args[2]!r} appears on the wire",
            ),
        ]
        return decide(
            checks,
            verifier_id="network.service.proven",
            verifier_version="1",
            evidence=evidence,
            success="the TCP service is reachable and identifies itself",
            refuted="no usable service banner was captured",
            replayed=ctx.replay_match,
        )

    @registry.register("network.session.proven", version="1", kinds=["tcp_session"])
    def _session(evidence, ctx: ReplayContext) -> Verification:
        """An accepted AUTH, reproduced on replay."""
        received = str(evidence.response.get("received_excerpt", ""))
        checks = [
            replay_check(ctx),
            Check("no_error", "ERR" not in received, "service did not reject the credential"),
            Check("accepted", "OK" in received, "service accepted the credential"),
        ]
        return decide(
            checks,
            verifier_id="network.session.proven",
            verifier_version="1",
            evidence=evidence,
            success="the service accepted the leaked credential",
            refuted="the credential was rejected by the service",
            replayed=ctx.replay_match,
        )

    @registry.register("network.config.proven", version="1", kinds=["tcp_session"])
    def _config(evidence, ctx: ReplayContext) -> Verification:
        """A config blob containing complete, well-formed key material."""
        args = observed_args(evidence, "cloud:access_key") or ["", "", "", ""]
        data = _config_json(evidence)
        key_id = str(data.get("access_key_id", ""))
        secret = str(data.get("secret_access_key", ""))
        checks = [
            replay_check(ctx),
            Check("config_served", bool(data), "the service returned a config document"),
            Check("key_id_present", bool(key_id), "access key id present"),
            Check("secret_present", len(secret) >= 16, "secret access key present"),
            Check("key_id_matches_fact", key_id == args[2], "the key in evidence is the one in the fact"),
            Check("account_matches_fact", str(data.get("account", "")) == args[0], "account matches"),
        ]
        return decide(
            checks,
            verifier_id="network.config.proven",
            verifier_version="1",
            evidence=evidence,
            success="the service disclosed cloud key material",
            refuted="the service did not disclose usable key material",
            replayed=ctx.replay_match,
        )


class NetworkPack(CapabilityPack):
    id = PACK_ID
    name = "Network service testing"
    version = "0.1.0"
    domains = ("network",)
    description = (
        "TCP service discovery, credential-based authentication and configuration "
        "disclosure on a lab operator node."
    )

    def fact_types(self) -> tuple[FactType, ...]:
        return NETWORK_FACT_TYPES

    def actions(self) -> tuple[Action, ...]:
        return NETWORK_ACTIONS

    def register_verifiers(self, registry: VerifierRegistry) -> None:
        _register_network_verifiers(registry)

    def make_adapter(self, ctx: PackContext) -> NetworkAdapter:
        return NetworkAdapter(ctx)
