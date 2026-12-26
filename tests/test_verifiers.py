"""The verifier registry: proof requires code, facts and replay."""

from __future__ import annotations

import pytest

from hex.kernel.evidence import Evidence, normalise_http
from hex.kernel.verifiers import (
    Check,
    ReplayContext,
    Verdict,
    Verification,
    VerifierRegistry,
    decide,
    observed_args,
)


class FakeAdapter:
    """Replays by echoing the recorded normalised response."""

    pack_id = "fake"

    def __init__(self, response: dict | None = None, request: dict | None = None) -> None:
        self.response = response
        self.request = request
        self.calls = 0

    def replay(self, spec):
        self.calls += 1
        return {
            "request": self.request if self.request is not None else dict(spec.get("request", {})),
            "response": self.response or {},
        }


def evidence(**overrides) -> Evidence:
    base = dict(
        run_id="run_a",
        seq=0,
        step_index=0,
        plan_node="n1",
        pack="fake",
        domain="web",
        action_id="web.recon",
        verifier="fake.proven",
        kind="http_exchange",
        request={"method": "GET", "url": "http://127.0.0.1/"},
        response=normalise_http(status=200, body="ok"),
        replay={"kind": "http", "method": "GET", "url": "http://127.0.0.1/"},
        observed_facts=('{"a":["http://127.0.0.1/","ok"],"d":"web","p":"http_service"}',),
        captured_at="2026-01-01T00:00:00Z",
        nonce="n",
        predecessor=None,
    )
    base.update(overrides)
    return Evidence(**base)


def registry_with(fn, *, verifier_id="fake.proven", kinds=("http_exchange",)) -> VerifierRegistry:
    registry = VerifierRegistry()
    registry.add(
        __import__("hex.kernel.verifiers", fromlist=["VerifierSpec"]).VerifierSpec(
            id=verifier_id, version="1", kinds=tuple(kinds), fn=fn
        )
    )
    return registry


def test_unknown_verifier_is_inconclusive():
    registry = VerifierRegistry()
    ev = evidence()
    ctx = ReplayContext(ev, FakeAdapter(ev.response, ev.request))
    result = registry.verify(ev, ctx)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no registered verifier" in result.reason


def test_verifier_crash_is_inconclusive():
    def boom(ev, ctx):
        raise RuntimeError("kaboom")

    ev = evidence()
    registry = registry_with(boom)
    result = registry.verify(ev, ReplayContext(ev, FakeAdapter(ev.response, ev.request)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "crashed" in result.reason


def test_wrong_evidence_kind_is_inconclusive():
    def fn(ev, ctx):
        raise AssertionError("must not be called")

    ev = evidence(kind="tcp_session")
    registry = registry_with(fn)
    result = registry.verify(ev, ReplayContext(ev, FakeAdapter()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not handle evidence kind" in result.reason


def test_proof_without_replay_is_downgraded():
    def fn(ev, ctx):
        return Verification(
            verdict=Verdict.PROVEN,
            verifier_id="fake.proven",
            verifier_version="1",
            checks=(Check("semantics", True),),
            reason="looks good",
            evidence_hash=ev.hash,
        )

    ev = evidence()
    adapter = FakeAdapter(response=normalise_http(status=500, body="different"))
    result = registry_with(fn).verify(ev, ReplayContext(ev, adapter), require_replay=True)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "replay" in result.reason


def test_proof_with_replay_is_accepted():
    def fn(ev, ctx):
        ctx.replay_original()
        return Verification(
            verdict=Verdict.PROVEN,
            verifier_id="fake.proven",
            verifier_version="1",
            checks=(Check("semantics", True),),
            reason="ok",
            evidence_hash=ev.hash,
        )

    ev = evidence()
    adapter = FakeAdapter(response=ev.response, request=ev.request)
    result = registry_with(fn).verify(ev, ReplayContext(ev, adapter))
    assert result.verdict is Verdict.PROVEN
    assert adapter.calls == 1


def test_proof_without_facts_is_inconclusive():
    def fn(ev, ctx):
        ctx.replay_original()
        return Verification(
            verdict=Verdict.PROVEN,
            verifier_id="fake.proven",
            verifier_version="1",
            checks=(Check("semantics", True),),
            reason="ok",
            evidence_hash=ev.hash,
        )

    ev = evidence(observed_facts=())
    result = registry_with(fn).verify(ev, ReplayContext(ev, FakeAdapter(ev.response, ev.request)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no fact" in result.reason


def test_replay_can_be_switched_off_by_policy():
    def fn(ev, ctx):
        return Verification(
            verdict=Verdict.PROVEN,
            verifier_id="fake.proven",
            verifier_version="1",
            checks=(Check("semantics", True),),
            reason="ok",
            evidence_hash=ev.hash,
        )

    ev = evidence()
    result = registry_with(fn).verify(ev, ReplayContext(ev, FakeAdapter()), require_replay=False)
    assert result.verdict is Verdict.PROVEN


def test_decide_maps_failures_to_refuted():
    checks = [Check("status_200", False, "status 401"), Check("replay", False, "n/a")]
    result = decide(
        checks,
        verifier_id="x",
        verifier_version="1",
        evidence=evidence(),
        success="ok",
        refuted="claim unsupported",
        replayed=False,
    )
    assert result.verdict is Verdict.REFUTED
    assert "status_200" in result.reason


def test_decide_treats_replay_only_failure_as_inconclusive():
    checks = [Check("status_200", True, ""), Check("replay", False, "differs")]
    result = decide(
        checks,
        verifier_id="x",
        verifier_version="1",
        evidence=evidence(),
        success="ok",
        refuted="bad",
        replayed=False,
    )
    assert result.verdict is Verdict.INCONCLUSIVE


def test_observed_args_decodes_facts():
    ev = evidence()
    assert observed_args(ev, "web:http_service") == ["http://127.0.0.1/", "ok"]
    assert observed_args(ev, "web:nothing") is None


def test_duplicate_verifier_registration_is_refused():
    registry = VerifierRegistry()
    registry.add(
        __import__("hex.kernel.verifiers", fromlist=["VerifierSpec"]).VerifierSpec(
            id="x", version="1", kinds=("http_exchange",), fn=lambda ev, ctx: None
        )
    )
    with pytest.raises(ValueError):
        registry.add(
            __import__("hex.kernel.verifiers", fromlist=["VerifierSpec"]).VerifierSpec(
                id="x", version="2", kinds=("http_exchange",), fn=lambda ev, ctx: None
            )
        )
