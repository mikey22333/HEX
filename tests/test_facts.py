"""Typed facts, patterns and unification."""

from __future__ import annotations

import pytest

from hex.kernel.facts import (
    ArgSpec,
    FactRegistry,
    FactType,
    FactTypeError,
    decode_fact,
    encode_fact,
    unify_fact,
    unify_patterns,
)


@pytest.fixture
def registry() -> FactRegistry:
    return FactRegistry(
        [
            FactType("web", "target", (ArgSpec("url", "url"),)),
            FactType(
                "web",
                "http_service",
                (ArgSpec("url", "url"), ArgSpec("title", "text")),
                severity="low",
            ),
            FactType(
                "identity", "credential", (ArgSpec("principal", "principal"), ArgSpec("secret", "secret"))
            ),
        ]
    )


def test_named_arguments_are_reordered(registry):
    pattern = registry.parse_pattern("web:http_service(title=Home, url=http://127.0.0.1:8080/)")
    assert pattern.args == ("http://127.0.0.1:8080/", "Home")


def test_named_arguments_must_be_complete(registry):
    with pytest.raises(FactTypeError):
        registry.parse_pattern("web:http_service(url=http://127.0.0.1:8080/)")


def test_mixed_named_and_positional_is_rejected(registry):
    with pytest.raises(FactTypeError):
        registry.parse_pattern("web:http_service(http://127.0.0.1/, title=Home)")


@pytest.mark.parametrize(
    "text",
    [
        "web:target(url=ftp://example.test/)",  # wrong scheme
        "web:target(url=http://) ",  # no host
        "web:target(not a url)",
        "web:unknown(url=http://example.test/)",  # unregistered predicate
        "web:target(url=http://example.test/, extra=x)",  # wrong arity
    ],
)
def test_invalid_facts_are_rejected(registry, text):
    with pytest.raises(FactTypeError):
        registry.parse(text)


def test_fact_arguments_are_canonicalised(registry):
    fact = registry.parse("identity:credential(principal=OPS, secret=abc12345)")
    assert fact.args == ("OPS", "abc12345")


def test_unsafe_text_is_rejected(registry):
    with pytest.raises(FactTypeError):
        registry.parse("web:http_service(url=http://127.0.0.1/, title=a\nb)")


def test_unify_binds_variables(registry):
    pattern = registry.parse_pattern("web:http_service(url=$u, title=$t)")
    fact = registry.parse("web:http_service(url=http://127.0.0.1/, title=Home)")
    subst = unify_fact(pattern, fact)
    assert subst == {"$u": "http://127.0.0.1/", "$t": "Home"}


def test_unify_rejects_mismatch(registry):
    pattern = registry.parse_pattern("web:http_service(url=$u, title=Home)")
    fact = registry.parse("web:http_service(url=http://127.0.0.1/, title=Other)")
    assert unify_fact(pattern, fact) is None


def test_unify_patterns_links_variables(registry):
    left = registry.parse_pattern("identity:credential(principal=$a, secret=$b)")
    right = registry.parse_pattern("identity:credential(principal=ops, secret=$c)")
    subst = unify_patterns(left, right)
    assert subst is not None
    assert subst["$a"] == "ops"


def test_no_cyclic_substitution():
    # build a deliberately silly cycle by unifying twice
    with pytest.raises(FactTypeError):
        # a self-cycle cannot be created through unification, but walk() guards
        from hex.kernel.facts import walk

        walk({"$p": "$q", "$q": "$p"}, "$p")


def test_encode_decode_roundtrip(registry):
    fact = registry.parse("identity:credential(principal=ops, secret=HEX-OPS-TOKEN-7f3a1c9e)")
    encoded = encode_fact(fact)
    assert isinstance(encoded, str) and encoded.startswith("{")
    assert decode_fact(encoded) == fact


def test_decode_rejects_junk():
    assert decode_fact("not json") is None
    assert decode_fact('{"d": "web"}') is None


def test_registry_rejects_duplicate_types():
    registry = FactRegistry([FactType("web", "target", (ArgSpec("url", "url"),))])
    with pytest.raises(FactTypeError):
        registry.register(FactType("web", "target", (ArgSpec("host", "host"),)))


def test_fact_rendering_round_trips(registry):
    fact = registry.parse("web:http_service(url=http://127.0.0.1/, title=Home)")
    assert fact.render(registry) == "web:http_service(url=http://127.0.0.1/, title=Home)"
    assert registry.parse(fact.render(registry)) == fact
