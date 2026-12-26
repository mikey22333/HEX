"""Capability-pack registry for the built-in packs.

``builtin_packs()`` is the whole story of "add a domain without touching the
kernel": new packs are appended here (or loaded from a path at run time) and the
kernel discovers their facts, actions and verifiers from the manifest.
"""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import sys
from pathlib import Path
from types import ModuleType
from typing import Sequence

from ..kernel.actions import ActionLibrary
from ..kernel.errors import PackError
from ..kernel.facts import FactRegistry
from ..kernel.verifiers import VerifierRegistry
from .base import (
    API_VERSION,
    ActionResult,
    Adapter,
    CapabilityPack,
    LoadedPack,
    Manifest,
    PackContext,
    PackRegistry,
)
from .cloud import CloudPack
from .common import SHARED_FACT_TYPES
from .network import NetworkPack
from .web import WebPack

__all__ = [
    "API_VERSION",
    "ActionResult",
    "Adapter",
    "CapabilityPack",
    "LoadedPack",
    "Manifest",
    "PackContext",
    "PackRegistry",
    "SHARED_FACT_TYPES",
    "WebPack",
    "NetworkPack",
    "CloudPack",
    "builtin_packs",
    "load_pack_from_path",
    "build_registries",
]


def builtin_packs() -> list[CapabilityPack]:
    """The packs that ship with HEX (ordered for deterministic loading)."""
    return [CloudPack(), NetworkPack(), WebPack()]


def build_registries() -> tuple[FactRegistry, VerifierRegistry, ActionLibrary]:
    facts = FactRegistry()
    facts.extend(SHARED_FACT_TYPES)
    verifiers = VerifierRegistry()
    library = ActionLibrary(registry=facts)
    return facts, verifiers, library


def load_pack_from_path(path: str | Path) -> CapabilityPack:
    """Import an out-of-tree pack module.

    The module must expose ``register() -> CapabilityPack`` (or a single
    ``CapabilityPack`` subclass).  External packs get the same validation as the
    built-ins - including the "every action needs a verifier" rule.
    """
    file = Path(path).expanduser().resolve()
    if not file.exists():
        raise PackError(f"pack path does not exist: {file}")
    name = f"hex_external_pack_{file.stem}"
    spec = importlib.util.spec_from_file_location(name, file)
    if spec is None or spec.loader is None:
        raise PackError(f"cannot import pack: {file}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return _pack_from_module(module)


def _pack_from_module(module: ModuleType) -> CapabilityPack:
    factory = getattr(module, "register", None)
    if callable(factory):
        pack = factory()
        if not isinstance(pack, CapabilityPack):
            raise PackError(f"{module.__name__}.register() did not return a CapabilityPack")
        return pack
    for _, obj in inspect.getmembers(module, inspect.isclass):
        if issubclass(obj, CapabilityPack) and obj is not CapabilityPack:
            return obj()
    raise PackError(f"{module.__name__} exposes no CapabilityPack")


def load_all(
    registry: PackRegistry,
    packs: Sequence[CapabilityPack],
    ctx: PackContext,
) -> list[LoadedPack]:
    return [registry.load(pack, ctx) for pack in packs]
