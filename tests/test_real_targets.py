"""Pentesting something that is *not* the lab.

Every other test in the suite runs against `hex.lab`, which is convenient and
also exactly the wrong kind of evidence for the claim "this can pentest real
targets".  This module stands up a plain HTTP server and a plain TLS server -
no HEX code on either side, no `/login`, no `HEXNETD`, no flags - and asks the
packs to find what is wrong with them.

What is asserted is the honest part: the findings that come out are the ones a
human can check by hand from the captured evidence (missing security headers, a
cookie without Secure/HttpOnly/SameSite, a self-signed certificate, a service
that greets), and the ones a real server does not exhibit are not invented.
"""

from __future__ import annotations

import http.server
import socket
import ssl
import subprocess
import threading

import pytest

from hex.kernel.policy import policy_for_targets
from hex.report import pentest_report
from hex.runtime import Runtime

PAGE = (
    "<html><head><title>A perfectly ordinary intranet</title></head>"
    "<body><h1>hello</h1></body></html>"
)


def _handler(cookie: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802 - http.server API
            body = PAGE.encode()
            self.send_response(200)
            self.send_header("content-type", "text/html; charset=utf-8")
            self.send_header("content-length", str(len(body)))
            self.send_header("set-cookie", cookie)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # keep test output clean
            return

    return Handler


def _serve(cookie: str, *, tls_ctx: ssl.SSLContext | None = None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(cookie))
    if tls_ctx is not None:
        server.socket = tls_ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _self_signed(tmp_path):
    """A certificate nobody signed - the point of the TLS finding."""
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    try:
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "2",
                "-subj", "/CN=intranet.invalid",
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):  # pragma: no cover - env dependent
        pytest.skip("openssl is not available to mint a self-signed certificate")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    return context


@pytest.fixture(scope="module")
def plain_web():
    cookie = "sid=plainvalue; Path=/"
    httpd, thread = _serve(cookie)
    yield f"http://127.0.0.1:{httpd.server_address[1]}/"
    httpd.shutdown()
    thread.join(timeout=5)


@pytest.fixture(scope="module")
def tls_web(tmp_path_factory):
    context = _self_signed(tmp_path_factory.mktemp("tls"))
    port = _free_port()
    # the TLS wrapper needs a live listener, so bind explicitly rather than port 0
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), _handler("sid=tlsvalue; Path=/"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"https://127.0.0.1:{port}/"
    server.shutdown()
    thread.join(timeout=5)


def _explore(targets, *, workers: int, accounts=(), run_id="run_real"):
    policy = policy_for_targets(targets, accounts=accounts)
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id=run_id)
    facts = [agent.registry.make("web", "target", url) for url in targets]
    return agent.explore(facts, workers=workers), policy


def _proven(result) -> dict[str, str]:
    return {f.fact: f.verifier_id for f in result.findings if f.verdict == "proven"}


def test_finds_real_header_and_cookie_weaknesses(plain_web):
    result, policy = _explore([plain_web], workers=4)
    proven = _proven(result)

    headers = [fact for fact in proven if fact.startswith("web:missing_headers")]
    assert headers, f"no header finding against a bare http.server: {sorted(proven)}"
    assert "content-security-policy" in headers[0]

    cookies = [fact for fact in proven if fact.startswith("web:insecure_cookie")]
    assert cookies, f"no cookie finding against a bare http.server: {sorted(proven)}"
    assert "secure" in cookies[0] and "httponly" in cookies[0]

    # a bare http.server has nothing to log in to: those claims must be refused,
    # not fabricated
    assert not [f for f in proven if "authenticated_session" in f or "admin_flag" in f]

    integrity = result.integrity()
    assert integrity["evidence_chain_ok"] and integrity["audit_chain_ok"]
    assert result.llm.get("model_calls", 0) == 0


def test_does_not_invent_findings_a_server_does_not_have(plain_web):
    result, _policy = _explore([plain_web], workers=2, run_id="run_real_neg")
    for finding in result.findings:
        if finding.verdict != "proven":
            continue
        # every proven claim must be re-derivable from its own evidence
        assert finding.checks and all(c["passed"] for c in finding.checks), finding.fact
    assert not [f for f in result.proven if f.fact.startswith("web:tls_")]


def test_tls_audit_finds_a_self_signed_certificate(tls_web):
    result, policy = _explore([tls_web], workers=3, run_id="run_real_tls")
    proven = _proven(result)

    certs = [fact for fact in proven if fact.startswith("web:tls_certificate")]
    assert certs, f"no certificate finding on a TLS endpoint: {sorted(proven)}"
    assert "intranet.invalid" in certs[0]

    weak = [fact for fact in proven if fact.startswith("web:tls_weak")]
    assert weak, f"self-signed endpoint was not reported as weak: {sorted(proven)}"
    assert "certificate-self-signed" in weak[0]

    # HSTS *is* expected over TLS, so its absence is a finding here and only here
    headers = [fact for fact in proven if fact.startswith("web:missing_headers")]
    assert headers and "strict-transport-security" in headers[0]

    text = pentest_report(
        result, scope=policy.scope.model_dump(mode="json"), workers=3, command="hex pentest"
    )
    assert "certificate-self-signed" in text
    assert "## Findings" in text
    assert result.integrity()["evidence_chain_ok"]


def test_tls_claims_are_replayable(tls_web):
    """Replay is what separates a scan report from a guess."""
    result, _policy = _explore([tls_web], workers=1, run_id="run_real_replay")
    tls_evidence = [e for e in result.evidence if e.kind == "tls_handshake"]
    assert tls_evidence, "no TLS evidence was captured"
    for evidence in tls_evidence:
        assert evidence.replay.get("kind") == "tls"
        assert evidence.response.get("sha256"), "certificate digest missing from evidence"
        assert evidence.verifier


def test_generic_banner_grab_works_on_an_http_port(plain_web):
    """`network.banner` sends nothing, so a chatty HTTP server answers it."""
    host, port = plain_web.removeprefix("http://").rstrip("/").split(":")
    policy = policy_for_targets([f"{host}:{port}"])
    runtime = Runtime(policy=policy)
    agent = runtime.agent(policy=policy, run_id="run_banner")
    facts = [agent.registry.make("network", "target", host, port)]
    result = agent.explore(facts, workers=2)

    # the greeting may or may not arrive depending on how fast the server hangs
    # up; what matters is that the action either proves it with evidence or
    # refuses - never that it proves something it did not capture
    for finding in result.proven:
        assert finding.evidence_id and finding.checks
    assert result.integrity()["evidence_chain_ok"]


def test_out_of_scope_server_is_never_contacted(plain_web, tls_web):
    """Scope is derived from the targets named, and re-checked per action."""
    result, policy = _explore([plain_web], workers=4, run_id="run_real_scope")
    for finding in result.proven:
        assert plain_web.rstrip("/") in finding.fact
    for entry in result.audit:
        if entry.decision == "deny" and entry.kind == "step":
            assert entry.rule_id.startswith(("scope.", "policy.", "budget."))
    # and the derived policy does not include the TLS server that was not named
    tls_host = tls_web.split("//")[1].split("/")[0]
    assert tls_host not in policy.scope.hosts or tls_web.rstrip("/") not in policy.scope.urls
