"""Disposable "cloud" API for the HEX lab (an S3/IAM-shaped mock).

Signing is HMAC-SHA256 over ``METHOD path`` with the secret access key, sent as::

    x-hex-key:       AKIA...
    x-hex-signature: <hex hmac>

No clock, no nonce, no canonical-request subtleties: the point is a *replayable*
cloud-shaped API where an unauthenticated call fails and an authenticated call
returns an object.  A LocalStack profile in ``docker-compose.yml`` provides the
real-SDK equivalent for demonstrations that need one.
"""

from __future__ import annotations

import hashlib
import hmac
import json

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from .constants import (
    AWS_KEY_ID,
    AWS_SECRET,
    CLOUD_ACCOUNT,
    CLOUD_BUCKETS,
    CLOUD_FLAG,
    OPS_PRINCIPAL,
)

__all__ = ["create_app", "sign"]

_OBJECTS: dict[str, dict[str, str]] = {
    "hex-private": {
        "flag.txt": CLOUD_FLAG,
        "manifest.json": json.dumps({"bucket": "hex-private", "classification": "restricted"}),
    },
    "hex-public": {
        "readme.txt": "Contoso public bucket. Nothing sensitive here.",
        "flag.txt": "HEX{public_decoy_not_a_finding}",
    },
}


def sign(secret: str, method: str, path: str) -> str:
    return hmac.new(secret.encode(), f"{method.upper()} {path}".encode(), hashlib.sha256).hexdigest()


def create_app() -> FastAPI:
    app = FastAPI(title="Contoso Cloud Mock (HEX lab)", docs_url=None, redoc_url=None, openapi_url=None)

    def _identity(request: Request) -> tuple[str, str] | None:
        key_id = request.headers.get("x-hex-key", "")
        signature = request.headers.get("x-hex-signature", "")
        if not key_id or not signature:
            return None
        if not hmac.compare_digest(key_id, AWS_KEY_ID):
            return None
        expected = sign(AWS_SECRET, request.method, request.url.path)
        if not hmac.compare_digest(signature, expected):
            return None
        return CLOUD_ACCOUNT, OPS_PRINCIPAL

    def _unauthenticated() -> Response:
        return JSONResponse({"error": "access denied"}, status_code=403)

    @app.get("/v1/iam/whoami")
    def whoami(request: Request) -> Response:
        identity = _identity(request)
        if identity is None:
            return _unauthenticated()
        account, principal = identity
        return JSONResponse(
            {
                "account": account,
                "arn": f"arn:hex:iam::{account}:user/{principal}",
                "principal": principal,
            },
            headers={"x-hex-request-id": "req-whoami"},
        )

    @app.get("/v1/buckets")
    def buckets(request: Request) -> Response:
        if _identity(request) is None:
            return _unauthenticated()
        return JSONResponse(
            {
                "buckets": [
                    {"name": name, "private": name == "hex-private"} for name in sorted(CLOUD_BUCKETS)
                ]
            }
        )

    @app.get("/v1/buckets/{bucket}/objects/{key}")
    def get_object(bucket: str, key: str, request: Request) -> Response:
        private = bucket != "hex-public"
        if private and _identity(request) is None:
            return _unauthenticated()
        objects = _OBJECTS.get(bucket)
        if objects is None:
            return JSONResponse({"error": "no such bucket"}, status_code=404)
        body = objects.get(key)
        if body is None:
            return JSONResponse({"error": "no such key"}, status_code=404)
        return Response(
            body,
            media_type="text/plain",
            headers={
                "x-hex-bucket": bucket,
                "x-hex-object-digest": hashlib.sha256(body.encode()).hexdigest()[:16],
            },
        )

    @app.get("/healthz")
    def health() -> dict:
        return {"ok": True, "account": CLOUD_ACCOUNT}

    return app
