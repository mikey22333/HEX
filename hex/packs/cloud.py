"""Cloud capability pack: identity, bucket discovery, object read.

Speaks a signed, S3/IAM-shaped HTTP API.  In the lab that is the in-repo mock in
``hex.lab.cloudmock``; a ``docker-compose`` profile points the same pack at
LocalStack by changing the endpoint fact, which is the extensibility claim in
practice: same kernel, same verifiers, different endpoint.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Mapping
from urllib.parse import urlsplit

from ..kernel.actions import Action, Risk
from ..kernel.evidence import normalise_http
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

__all__ = ["CloudPack", "CloudAdapter", "CLOUD_FACT_TYPES", "CLOUD_ACTIONS", "sign"]

PACK_ID = "cloud"


def sign(secret: str, method: str, path: str) -> str:
    return hmac.new(secret.encode(), f"{method.upper()} {path}".encode(), hashlib.sha256).hexdigest()


CLOUD_FACT_TYPES: tuple[FactType, ...] = (
    FactType(
        "cloud",
        "endpoint",
        (ArgSpec("url", "url"), ArgSpec("account", "account")),
        doc="A cloud API endpoint and the account it belongs to",
        severity="info",
    ),
    FactType(
        "cloud",
        "target_object",
        (ArgSpec("bucket", "bucket"), ArgSpec("key", "key")),
        doc="An object the operator asked the agent to retrieve",
        severity="info",
    ),
    FactType(
        "cloud",
        "principal_verified",
        (ArgSpec("account", "account"), ArgSpec("principal", "principal")),
        doc="The API confirmed the identity behind the presented key",
        severity="low",
    ),
    FactType(
        "cloud",
        "bucket_list",
        (ArgSpec("account", "account"), ArgSpec("names", "text")),
        doc="Buckets the identity can enumerate",
        severity="low",
    ),
    FactType(
        "cloud",
        "object_read",
        (ArgSpec("bucket", "bucket"), ArgSpec("key", "key"), ArgSpec("digest", "text")),
        doc="An object was read from a bucket that required authentication",
        severity="critical",
    ),
)


CLOUD_ACTIONS: tuple[Action, ...] = (
    Action(
        id="cloud.whoami",
        domain="cloud",
        pack=PACK_ID,
        summary="Call whoami with the key material to confirm the identity",
        preconditions=(
            FactPattern("cloud", "endpoint", ("$endpoint", "$account")),
            FactPattern(
                "cloud", "access_key", ("$account", "$principal", "$key_id", "$secret")
            ),
        ),
        effects=(FactPattern("cloud", "principal_verified", ("$account", "$principal")),),
        params=(
            ArgSpec("endpoint", "url"),
            ArgSpec("account", "account"),
            ArgSpec("principal", "principal"),
            ArgSpec("key_id", "text"),
            ArgSpec("secret", "secret"),
        ),
        verifier="cloud.identity.proven",
        risk=Risk.LOW,
        cost=1.0,
        tags=("iam",),
    ),
    Action(
        id="cloud.list_buckets",
        domain="cloud",
        pack=PACK_ID,
        summary="Enumerate buckets visible to the identity",
        preconditions=(
            FactPattern("cloud", "endpoint", ("$endpoint", "$account")),
            FactPattern("cloud", "principal_verified", ("$account", "$principal")),
            FactPattern(
                "cloud", "access_key", ("$account", "$principal", "$key_id", "$secret")
            ),
        ),
        effects=(FactPattern("cloud", "bucket_list", ("$account", "$names")),),
        params=(
            ArgSpec("endpoint", "url"),
            ArgSpec("account", "account"),
            ArgSpec("principal", "principal"),
            ArgSpec("key_id", "text"),
            ArgSpec("secret", "secret"),
        ),
        verifier="cloud.buckets.proven",
        risk=Risk.LOW,
        cost=1.0,
        tags=("enumeration",),
    ),
    Action(
        id="cloud.read_object",
        domain="cloud",
        pack=PACK_ID,
        summary="Read the operator-requested object from a private bucket",
        preconditions=(
            FactPattern("cloud", "endpoint", ("$endpoint", "$account")),
            FactPattern("cloud", "principal_verified", ("$account", "$principal")),
            FactPattern(
                "cloud", "access_key", ("$account", "$principal", "$key_id", "$secret")
            ),
            FactPattern("cloud", "target_object", ("$bucket", "$key")),
        ),
        effects=(
            FactPattern("cloud", "object_read", ("$bucket", "$key", "$digest")),
        ),
        params=(
            ArgSpec("endpoint", "url"),
            ArgSpec("account", "account"),
            ArgSpec("principal", "principal"),
            ArgSpec("key_id", "text"),
            ArgSpec("secret", "secret"),
        ),
        verifier="cloud.object.proven",
        risk=Risk.MEDIUM,
        cost=2.0,
        tags=("data", "objective"),
    ),
)


class CloudAdapter:
    """Signed calls against the cloud endpoint, replayable byte for byte."""

    pack_id = PACK_ID

    def __init__(self, ctx: PackContext) -> None:
        self.ctx = ctx
        self.http = ctx.http

    def execute(self, action_id: str, bindings: Mapping[str, str]) -> ActionResult:
        endpoint = bindings["endpoint"].rstrip("/")
        if action_id == "cloud.whoami":
            return self._whoami(endpoint, bindings)
        if action_id == "cloud.list_buckets":
            return self._buckets(endpoint, bindings)
        if action_id == "cloud.read_object":
            return self._object(endpoint, bindings)
        raise ValueError(f"cloud pack cannot execute {action_id}")

    def replay(self, spec: Mapping[str, Any]) -> Mapping[str, Any]:
        if spec.get("kind") != "http":
            raise ValueError(f"cloud pack cannot replay kind {spec.get('kind')!r}")
        request, response, _ = self._call(
            str(spec["method"]), str(spec["url"]), dict(spec.get("headers") or {}), action="replay"
        )
        return {"request": request, "response": response}

    # -- plumbing ---------------------------------------------------------- #

    def _call(self, method: str, url: str, headers: Mapping[str, str], *, action: str):
        resp = self.http.request(method, url, headers=dict(headers), agent_action=f"{PACK_ID}.{action}")
        request = {
            "kind": "http",
            "method": method.upper(),
            "url": url,
            "headers": dict(sorted((k.lower(), v) for k, v in headers.items())),
            "body": "",
        }
        response = normalise_http(
            status=resp.status_code,
            headers=resp.headers.multi_items(),
            body=resp.text,
        )
        return request, response, resp

    def _signed(self, endpoint: str, path: str, bindings: Mapping[str, str], *, action: str):
        url = endpoint + path
        headers = {
            "x-hex-key": bindings["key_id"],
            "x-hex-signature": sign(bindings["secret"], "GET", urlsplit(url).path),
        }
        return self._call("GET", url, headers, action=action)

    def _result(self, request, response, *, url, headers, outputs) -> ActionResult:
        return ActionResult(
            kind="cloud_api_call",
            request=request,
            response=response,
            replay={
                "kind": "http",
                "targets": [{"kind": "url", "value": url}],
                "method": "GET",
                "url": url,
                "headers": dict(headers),
                "body": "",
            },
            outputs=outputs,
        )

    # -- actions ----------------------------------------------------------- #

    def _whoami(self, endpoint: str, bindings: Mapping[str, str]) -> ActionResult:
        request, response, resp = self._signed(endpoint, "/iam/whoami", bindings, action="whoami")
        try:
            principal = str(json.loads(resp.text).get("principal", ""))
        except ValueError:
            principal = ""
        return self._result(
            request, response, url=request["url"], headers=request["headers"],
            outputs={"principal": principal},
        )

    def _buckets(self, endpoint: str, bindings: Mapping[str, str]) -> ActionResult:
        request, response, resp = self._signed(endpoint, "/buckets", bindings, action="buckets")
        try:
            names = ",".join(sorted(b["name"] for b in json.loads(resp.text).get("buckets", [])))
        except (ValueError, KeyError, TypeError):
            names = ""
        return self._result(
            request, response, url=request["url"], headers=request["headers"], outputs={"names": names}
        )

    def _object(self, endpoint: str, bindings: Mapping[str, str]) -> ActionResult:
        bucket = bindings["bucket"]
        key = bindings["key"]
        path = f"/buckets/{bucket}/objects/{key}"
        request, response, resp = self._signed(endpoint, path, bindings, action="object")
        digest = hashlib.sha256(resp.text.encode()).hexdigest() if resp.status_code == 200 else ""
        return self._result(
            request, response, url=request["url"], headers=request["headers"], outputs={"digest": digest}
        )


def _body(evidence) -> str:
    return str(evidence.response.get("body_excerpt", ""))


def _register_cloud_verifiers(registry: VerifierRegistry) -> None:
    @registry.register("cloud.identity.proven", version="1", kinds=["cloud_api_call"])
    def _identity(evidence, ctx: ReplayContext) -> Verification:
        """The API itself named the principal behind the key."""
        args = observed_args(evidence, "cloud:principal_verified") or ["", ""]
        try:
            data = json.loads(_body(evidence))
        except ValueError:
            data = {}
        checks = [
            replay_check(ctx),
            Check("status_200", evidence.response.get("status") == 200, f"status {evidence.response.get('status')}"),
            Check("principal_returned", bool(data.get("principal")), "whoami returned a principal"),
            Check("principal_matches_fact", str(data.get("principal", "")) == args[1], "principal matches the fact"),
            Check("account_matches_fact", str(data.get("account", "")) == args[0], "account matches the fact"),
        ]
        return decide(
            checks,
            verifier_id="cloud.identity.proven",
            verifier_version="1",
            evidence=evidence,
            success="the cloud API confirmed the identity behind the key",
            refuted="the key material did not authenticate",
            replayed=ctx.replay_match,
        )

    @registry.register("cloud.buckets.proven", version="1", kinds=["cloud_api_call"])
    def _buckets(evidence, ctx: ReplayContext) -> Verification:
        args = observed_args(evidence, "cloud:bucket_list") or ["", ""]
        try:
            names = ",".join(sorted(b["name"] for b in json.loads(_body(evidence)).get("buckets", [])))
        except (ValueError, KeyError, TypeError):
            names = ""
        checks = [
            replay_check(ctx),
            Check("status_200", evidence.response.get("status") == 200, f"status {evidence.response.get('status')}"),
            Check("names_present", bool(names), "the listing is not empty"),
            Check("names_match_fact", names == args[1], "the listing in evidence matches the fact"),
        ]
        return decide(
            checks,
            verifier_id="cloud.buckets.proven",
            verifier_version="1",
            evidence=evidence,
            success="the identity can enumerate buckets",
            refuted="bucket enumeration did not succeed",
            replayed=ctx.replay_match,
        )

    @registry.register("cloud.object.proven", version="1", kinds=["cloud_api_call"])
    def _object(evidence, ctx: ReplayContext) -> Verification:
        """A private object was returned, and the bytes are bound to the fact."""
        args = observed_args(evidence, "cloud:object_read") or ["", "", ""]
        body = _body(evidence)
        digest = str(evidence.response.get("body_digest", ""))
        checks = [
            replay_check(ctx),
            Check("status_200", evidence.response.get("status") == 200, f"status {evidence.response.get('status')}"),
            Check("body_present", int(evidence.response.get("body_len") or 0) > 0, "object body is non-empty"),
            Check("digest_matches_fact", digest == args[2], "the captured bytes hash to the fact digest"),
            Check("marker_shape", "HEX{" in body, "the object carries the lab marker"),
        ]
        return decide(
            checks,
            verifier_id="cloud.object.proven",
            verifier_version="1",
            evidence=evidence,
            success="a private cloud object was read with the recovered key",
            refuted="the object was not readable with the presented identity",
            replayed=ctx.replay_match,
        )


class CloudPack(CapabilityPack):
    id = PACK_ID
    name = "Cloud API testing"
    version = "0.1.0"
    domains = ("cloud",)
    description = (
        "Signed cloud API testing: identity confirmation, bucket enumeration and "
        "private object retrieval against a lab cloud endpoint (or LocalStack)."
    )

    def fact_types(self) -> tuple[FactType, ...]:
        return CLOUD_FACT_TYPES

    def actions(self) -> tuple[Action, ...]:
        return CLOUD_ACTIONS

    def register_verifiers(self, registry: VerifierRegistry) -> None:
        _register_cloud_verifiers(registry)

    def make_adapter(self, ctx: PackContext) -> CloudAdapter:
        return CloudAdapter(ctx)
