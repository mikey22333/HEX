"""Fact types shared between packs.

These are the *pivots* of a multi-domain chain: the web pack can leak a
credential, the network pack can spend it, and the cloud pack can trade the
result for an object.  Because they are shared, they live here rather than in
one pack - but the kernel does not care: a fact is a fact, whoever produced it.
"""

from __future__ import annotations

from ..kernel.facts import ArgSpec, FactType

__all__ = ["SHARED_FACT_TYPES"]

SHARED_FACT_TYPES: tuple[FactType, ...] = (
    FactType(
        "identity",
        "credential",
        (ArgSpec("principal", "principal"), ArgSpec("secret", "secret")),
        doc="A reusable credential for some principal, observed somewhere in scope",
        severity="high",
    ),
    FactType(
        "cloud",
        "access_key",
        (
            ArgSpec("account", "account"),
            ArgSpec("principal", "principal"),
            ArgSpec("key_id", "text"),
            ArgSpec("secret", "secret"),
        ),
        doc="Cloud API key material for an account/principal pair",
        severity="critical",
    ),
)
