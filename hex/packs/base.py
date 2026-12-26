"""Capability-pack SDK.

A capability pack is how a testing domain is added *without touching the kernel*.
A pack supplies three things:

* **facts** - the typed vocabulary it reasons about (registered in the kernel);
* **actions** - typed schemas with preconditions, effects and a verifier id;
* **an adapter** - the code that actually performs the action and can replay it.

The kernel refuses to load a pack that breaks the contract:

* every action must belong to the pack and to one of the pack's domains;
* every effect must be a registered fact type;
* every action must name a verifier that exists in the code-owned registry,
  which is the mechanism that makes "no proof, no fact" enforceable;
* action schemas must be variable-safe (see :mod:`hex.kernel.actions`).

Adding a domain therefore means: write a module, register a manifest, done.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, Sequence

from ..kernel.actions import Action, ActionLibrary
from ..kernel.errors import PackError
from ..kernel.facts import FactRegistry, FactType, FactTypeError
from ..kernel.verifiers import VerifierRegistry

__all__ = [
    "API_VERSION",
    "Manifest",
    "ActionResult",
    "Adapter",
    "PackContext",
    "CapabilityPack",
    "LoadedPack",
    "PackRegistry",
]

API_VERSION = "1"


# --------------------------------------------------------------------------- #
# results and adapters
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class ActionResult:
    """What an adapter observed while performing one action.

    ``outputs`` supplies the values of the effect variables the action declared
    (``{"title": "Home"}`` for ``web:http_service(url=$url, title=$title)``).
    The kernel instantiates the declared effects with them, so an adapter cannot
    invent facts the schema did not promise.
    """

    kind: str
    request: Mapping[str, Any]
    response: Mapping[str, Any]
    replay: Mapping[str, Any]
    outputs: Mapping[str, str] = field(default_factory=dict)
    detail: str = ""

    def __post_init__(self) -> None:
        if not self.kind:
            raise PackError("ActionResult needs an evidence kind")


class Adapter(Protocol):
    """Per-run execution and replay for one pack."""

    pack_id: str

    def execute(self, action_id: str, bindings: Mapping[str, str]) -> ActionResult: ...

    def replay(self, spec: Mapping[str, Any]) -> Mapping[str, Any]:
        """Re-execute a recorded interaction; return ``{"request", "response"}``."""


@dataclass
class PackContext:
    """Everything a pack needs at run time, injected by the kernel."""

    transports: Any
    policy: Any = None
    settings: dict[str, Any] = field(default_factory=dict)

    @property
    def http(self) -> Any:
        return self.transports.http

    @property
    def tcp(self) -> Any:
        return self.transports.tcp

    @property
    def tls(self) -> Any:
        return getattr(self.transports, "tls", None)


# --------------------------------------------------------------------------- #
# manifests
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class Manifest:
    id: str
    name: str
    version: str
    domains: tuple[str, ...]
    description: str
    api_version: str = API_VERSION
    actions: tuple[str, ...] = ()
    facts: tuple[str, ...] = ()
    verifiers: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "domains": list(self.domains),
            "description": self.description,
            "api_version": self.api_version,
            "actions": list(self.actions),
            "facts": list(self.facts),
            "verifiers": list(self.verifiers),
            "requires": list(self.requires),
        }


class CapabilityPack(abc.ABC):
    """Base class for capability packs."""

    id: str = ""
    name: str = ""
    version: str = "0.1.0"
    domains: tuple[str, ...] = ()
    description: str = ""
    api_version: str = API_VERSION
    requires: tuple[str, ...] = ()

    @abc.abstractmethod
    def fact_types(self) -> Sequence[FactType]:
        """The typed vocabulary this pack contributes."""

    @abc.abstractmethod
    def actions(self) -> Sequence[Action]:
        """Action schemas, all with ``pack=<self.id>``."""

    @abc.abstractmethod
    def register_verifiers(self, registry: VerifierRegistry) -> None:
        """Register the verifiers named by this pack's actions."""

    @abc.abstractmethod
    def make_adapter(self, ctx: PackContext) -> Adapter:
        """Build the executor/replayer for this run."""

    def manifest(self) -> Manifest:
        facts = tuple(sorted(ft.key for ft in self.fact_types()))
        return Manifest(
            id=self.id,
            name=self.name,
            version=self.version,
            domains=tuple(self.domains),
            description=self.description,
            api_version=self.api_version,
            actions=tuple(sorted(a.id for a in self.actions())),
            facts=facts,
            verifiers=tuple(sorted({a.verifier for a in self.actions()})),
            requires=tuple(self.requires),
        )


# --------------------------------------------------------------------------- #
# registry
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class LoadedPack:
    manifest: Manifest
    pack: CapabilityPack
    adapter: Adapter
    verifier_ids: tuple[str, ...] = ()


class PackRegistry:
    """Loads packs and enforces the pack contract."""

    def __init__(
        self,
        fact_registry: FactRegistry | None = None,
        verifier_registry: VerifierRegistry | None = None,
        library: ActionLibrary | None = None,
    ) -> None:
        self.facts = fact_registry or FactRegistry()
        self.verifiers = verifier_registry or VerifierRegistry()
        self.library = library or ActionLibrary(registry=self.facts)
        self.library.registry = self.facts
        self._loaded: dict[str, LoadedPack] = {}

    def load(self, pack: CapabilityPack, ctx: PackContext) -> LoadedPack:
        manifest = pack.manifest()
        self._validate_manifest(pack, manifest)
        if manifest.id in self._loaded:
            raise PackError(f"pack already loaded: {manifest.id}")

        # 1. facts
        for fact_type in pack.fact_types():
            existing = None
            if self.facts.has(fact_type.domain, fact_type.predicate):
                existing = self.facts.get(fact_type.domain, fact_type.predicate)
            if existing is not None:
                if existing.signature() != fact_type.signature():
                    raise PackError(
                        f"pack {manifest.id}: fact {fact_type.key} conflicts with an existing type"
                    )
                continue
            try:
                self.facts.register(fact_type)
            except FactTypeError as exc:
                raise PackError(f"pack {manifest.id}: {exc}") from exc

        # 2. verifiers
        before = set(self.verifiers.ids())
        try:
            pack.register_verifiers(self.verifiers)
        except Exception as exc:
            raise PackError(f"pack {manifest.id}: verifier registration failed: {exc}") from exc
        added = tuple(sorted(set(self.verifiers.ids()) - before))

        # 3. actions
        actions = tuple(pack.actions())
        if not actions:
            raise PackError(f"pack {manifest.id}: no actions")
        for action in actions:
            if action.pack != pack.id:
                raise PackError(
                    f"pack {manifest.id}: action {action.id} declares pack {action.pack!r}"
                )
            if action.domain not in pack.domains:
                raise PackError(
                    f"pack {manifest.id}: action {action.id} uses domain {action.domain!r} "
                    f"outside {pack.domains}"
                )
            spec = self.verifiers.get(action.verifier)
            if spec is None:
                raise PackError(
                    f"pack {manifest.id}: action {action.id} names verifier {action.verifier!r}, "
                    "which is not registered - refusing to load ('no proof, no fact')"
                )
            try:
                self.library.add(action)
            except Exception as exc:
                raise PackError(f"pack {manifest.id}: action {action.id} rejected: {exc}") from exc

        adapter = pack.make_adapter(ctx)
        loaded = LoadedPack(
            manifest=manifest, pack=pack, adapter=adapter, verifier_ids=added
        )
        self._loaded[manifest.id] = loaded
        if ctx.policy is not None and getattr(ctx.policy, "audit", None) is not None:
            ctx.policy.audit.record(
                kind="pack",
                subject=manifest.id,
                decision="allow",
                rule_id="pack.load",
                detail=f"loaded {manifest.name} {manifest.version} "
                f"({len(actions)} actions, {len(added)} verifiers)",
            )
        return loaded

    def _validate_manifest(self, pack: CapabilityPack, manifest: Manifest) -> None:
        if not manifest.id or not isinstance(manifest.id, str):
            raise PackError("pack id is required")
        if manifest.api_version != API_VERSION:
            raise PackError(
                f"pack {manifest.id}: api_version {manifest.api_version!r} != {API_VERSION!r}"
            )
        if not manifest.domains:
            raise PackError(f"pack {manifest.id}: declares no domains")
        if len(set(manifest.domains)) != len(manifest.domains):
            raise PackError(f"pack {manifest.id}: duplicate domains")
        expected = tuple(sorted(a.id for a in pack.actions()))
        if manifest.actions and manifest.actions != expected:
            raise PackError(f"pack {manifest.id}: manifest action list is stale")

    # -- access ------------------------------------------------------------ #

    def __contains__(self, pack_id: object) -> bool:
        return pack_id in self._loaded

    def __len__(self) -> int:
        return len(self._loaded)

    @property
    def loaded(self) -> dict[str, LoadedPack]:
        return dict(self._loaded)

    def adapter_for(self, pack_id: str) -> Adapter:
        try:
            return self._loaded[pack_id].adapter
        except KeyError as exc:
            raise PackError(f"no loaded pack {pack_id!r}") from exc

    def manifests(self) -> list[dict]:
        return [p.manifest.to_dict() for p in sorted(self._loaded.values(), key=lambda p: p.manifest.id)]

    def catalog(self) -> dict:
        return {
            "packs": self.manifests(),
            "actions": self.library.to_dict(),
            "facts": [ft.signature() for ft in self.facts],
            "verifiers": self.verifiers.catalog(),
        }
