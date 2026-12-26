"""Evidence: hashing, chaining, tamper detection, redaction."""

from __future__ import annotations

import json

from hex.kernel.evidence import (
    Evidence,
    canonical_json,
    chain_fingerprint,
    digest,
    normalise_http,
    redact,
    verify_chain,
)


def make_evidence(**overrides) -> Evidence:
    base = dict(
        run_id="run_a",
        seq=0,
        step_index=0,
        plan_node="n1",
        pack="web",
        domain="web",
        action_id="web.recon",
        verifier="web.recon.proven",
        kind="http_exchange",
        request={"method": "GET", "url": "http://127.0.0.1:8080/"},
        response=normalise_http(status=200, headers={"content-type": "text/html"}, body="<title>x</title>"),
        replay={"kind": "http", "method": "GET", "url": "http://127.0.0.1:8080/"},
        observed_facts=('{"a":["http://127.0.0.1:8080/","x"],"d":"web","p":"http_service"}',),
        captured_at="2026-01-01T00:00:00.000000Z",
        nonce="deadbeef",
        predecessor=None,
    )
    base.update(overrides)
    return Evidence(**base)


def test_canonical_json_is_order_independent():
    assert canonical_json({"b": 1, "a": 2}) == canonical_json({"a": 2, "b": 1})


def test_hash_is_stable_for_the_same_interaction():
    first, second = make_evidence(), make_evidence()
    assert first.hash == second.hash
    assert first.evidence_id == second.evidence_id


def test_hash_ignores_the_run_id_but_the_id_does_not():
    a = make_evidence(run_id="run_a")
    b = make_evidence(run_id="run_b")
    assert a.hash == b.hash, "the hash identifies the interaction"
    assert a.evidence_id != b.evidence_id, "the id is scoped to the run"


def test_changing_the_response_changes_the_hash():
    a = make_evidence()
    b = make_evidence(response=normalise_http(status=500, body="boom"))
    assert a.hash != b.hash


def test_evidence_integrity_detects_tampering_after_reload():
    original = make_evidence()
    stored = original.to_dict()
    stored["response"]["status"] = 500  # tamper with the stored payload
    reloaded = Evidence(
        run_id=stored["run_id"],
        seq=stored["seq"],
        step_index=stored["step_index"],
        plan_node=stored["plan_node"],
        pack=stored["pack"],
        domain=stored["domain"],
        action_id=stored["action_id"],
        verifier=stored["verifier"],
        kind=stored["kind"],
        request=stored["request"],
        response=stored["response"],
        replay=stored["replay"],
        observed_facts=tuple(stored["observed_facts"]),
        captured_at=stored["captured_at"],
        nonce=stored["nonce"],
        predecessor=stored["predecessor"],
        sha256=stored["hash"],
    )
    assert not reloaded.integrity_ok()


def test_chain_links_and_verifies():
    first = make_evidence(seq=0)
    second = make_evidence(seq=1, predecessor=first.hash)
    third = make_evidence(seq=2, predecessor=second.hash, action_id="web.admin_flag")
    assert verify_chain([first, second, third]) == []
    assert chain_fingerprint([first, second, third]) == chain_fingerprint([third, second, first])


def test_broken_chain_is_reported():
    first = make_evidence(seq=0)
    second = make_evidence(seq=1, predecessor="not-the-previous-hash")
    problems = verify_chain([first, second])
    assert any("broken chain" in p for p in problems)


def test_sequence_gap_is_reported():
    first = make_evidence(seq=0)
    third = make_evidence(seq=2, predecessor=first.hash)
    problems = verify_chain([first, third])
    assert any("seq gap" in p for p in problems)


def test_redaction_masks_credentials():
    payload = {"cookie": "hex_session=sess-abcdef123456", "nested": {"secret": "HEX-OPS-TOKEN-7f3a1c9e"}}
    masked = redact(payload)
    assert masked["cookie"] != payload["cookie"]
    assert masked["nested"]["secret"] != payload["nested"]["secret"]
    assert "TOKEN" not in json.dumps(masked)


def test_redaction_leaves_harmless_fields_alone():
    payload = {"url": "http://127.0.0.1:8080/", "status": 200}
    assert redact(payload) == payload


def test_normalise_http_keeps_only_selected_headers():
    response = normalise_http(
        status=200,
        headers={"content-type": "text/html", "x-trace": "secret-ish", "server": "uvicorn"},
        body="hello",
    )
    assert set(response["headers"]) == {"content-type", "server"}
    assert response["body_digest"] == digest("hello")
    assert response["body_len"] == 5


def test_long_bodies_are_excerpted_deterministically():
    body = "x" * 2000
    first = normalise_http(status=200, body=body)
    second = normalise_http(status=200, body=body)
    assert first == second
    assert first["body_digest"] == digest(body)
    assert "elided" in first["body_excerpt"]


def test_payload_contains_no_run_id():
    assert "run_id" not in make_evidence().payload()
