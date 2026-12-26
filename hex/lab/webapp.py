"""Disposable, deliberately vulnerable web application for the HEX lab.

It is a single-file FastAPI app with three weaknesses the web pack knows how to
test for, and one *decoy* endpoint that looks like a vulnerability but is not:

* ``/login`` concatenates credentials into a "query" - a classic bypass payload
  is accepted (real weakness);
* ``/admin`` and ``/admin/flag`` are only reachable with a valid session;
* ``/files`` joins a caller-supplied path without normalisation, leaking
  ``secrets/config.json`` (real weakness, the pivot into the network domain);
* ``/legacy-login`` returns ``200 OK`` and sets a cookie that is *not* a real
  session - a scanner would call this "authenticated", a verifier will not.

Modes
-----
``modern``  everything above is live (default).
``legacy``  ``/login`` is disabled, so an agent must fall back to the decoy.

Never expose this app: it exists to be exploited inside tests and the lab
network.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .constants import OPS_PRINCIPAL, OPS_TOKEN, WEB_ADMIN_PASSWORD, WEB_FLAG

__all__ = ["create_app", "session_token"]

_INDEX = (
    "<html><head><title>Contoso Intranet</title></head>"
    "<body><h1>Contoso Intranet</h1><p>Staff portal.</p></body></html>"
)

_ADMIN = (
    "<html><head><title>Admin</title></head><body>"
    "<h1>admin console</h1><p>Contoso staff administration.</p></body></html>"
)

_CONFIG = json.dumps(
    {
        "note": "service account for the operator node",
        "principal": OPS_PRINCIPAL,
        "service": "netd",
        "token": OPS_TOKEN,
    },
    sort_keys=True,
)


def session_token(user: str) -> str:
    """Deterministic session id so evidence can be replayed byte for byte."""
    return "sess-" + hashlib.sha256(f"hexlab:{user}".encode()).hexdigest()[:16]


def create_app(mode: str = "modern") -> FastAPI:
    app = FastAPI(
        title="Contoso Intranet (HEX lab)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    users = {"admin": WEB_ADMIN_PASSWORD, "guest": "guest"}
    sessions: dict[str, str] = {}

    def _issue(user: str, response: Response) -> None:
        token = session_token(user)
        sessions[token] = user
        response.headers["set-cookie"] = f"hex_session={token}; Path=/; HttpOnly"

    def _user(request: Request) -> str | None:
        token = request.cookies.get("hex_session", "")
        return sessions.get(token)

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(_INDEX)

    @app.post("/login")
    async def login(request: Request) -> Response:
        if mode == "legacy":
            return JSONResponse({"error": "login disabled in legacy mode"}, status_code=500)
        form = await request.form()
        username = str(form.get("username", ""))
        password = str(form.get("password", ""))
        # the "vulnerability": raw string concatenation, no parameterisation
        query = f"SELECT * FROM users WHERE name='{username}' AND pass='{password}'"
        injected = "' or '1'='1" in query.lower().replace('"', "'")
        if injected or (username in users and users[username] == password):
            user = username if username in users else "admin"
            response = JSONResponse({"authenticated": True, "user": user})
            _issue(user, response)
            return response
        return JSONResponse({"authenticated": False}, status_code=401)

    @app.get("/admin", response_class=HTMLResponse)
    def admin(request: Request) -> Response:
        if _user(request) is None:
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        return HTMLResponse(_ADMIN)

    @app.get("/admin/flag")
    def admin_flag(request: Request) -> Response:
        if _user(request) is None:
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        return JSONResponse({"flag": WEB_FLAG, "realm": "web-admin"})

    @app.get("/files")
    def files(request: Request, path: str = "") -> Response:
        if _user(request) is None:
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        # the "vulnerability": the caller's path is joined without normalisation,
        # so ../secrets/config.json escapes the public directory
        target = "public/" + path
        normalised = _normalise(target)
        if normalised == "secrets/config.json":
            return Response(_CONFIG, media_type="application/json")
        if normalised.startswith("public/"):
            return HTMLResponse("<html><body><p>public file listing</p></body></html>")
        return JSONResponse({"error": "not found"}, status_code=404)

    @app.get("/legacy-login")
    def legacy_login(user: str = "admin") -> Response:
        """The decoy: 200 OK, a cookie, and no server-side session behind it."""
        response = JSONResponse({"ok": True, "user": user, "legacy": True})
        response.headers["set-cookie"] = (
            "hex_legacy=" + hashlib.sha256(f"legacy:{user}".encode()).hexdigest()[:16] + "; Path=/"
        )
        return response

    @app.get("/healthz")
    def health() -> dict[str, Any]:
        return {"ok": True, "mode": mode}

    return app


def _normalise(path: str) -> str:
    parts: list[str] = []
    for segment in path.split("/"):
        if segment in {"", "."}:
            continue
        if segment == "..":
            if parts:
                parts.pop()
            continue
        parts.append(segment)
    return "/".join(parts)
