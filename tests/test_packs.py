"""The capability-pack contract: what the kernel refuses to load."""

from __future__ import annotations

import dataclasses
import textwrap

import pytest

from hex.kernel.actions import Action, Risk
from hex.kernel.errors import PackError
from hex.kernel.facts import ArgSpec, FactPattern, FactType
from hex.kernel.transport import HttpClient, TcpClient, Transports
from hex.kernel.verifiers import Check, Verdict, Verification, VerifierRegistry
from hex.packs import (
    CloudPack,
    NetworkPack,
    WebPack,
    build_registries,
    builtin_packs,
    load_pack_from_path,
)
from hex.packs.base import ActionResult, CapabilityPack, PackContext, PackRegistry


def make_ctx() -> PackContext:
    return PackContext(transports=Transports(http=HttpClient(), tcp=TcpClient()))


class MinimalPack(CapabilityPack):
    id = "demo"
    name = "Demo"
    version = "0.0.1"
    domains = ("demo",)
    description = "a tiny pack used to test the loader"

    def __init__(self, *, verifier_name: str = "demo.proven", register_verifier: bool = True):
        self._verifier_name = verifier_name
        self._register = register_verifier

    def fact_types(self):
        return (
            FactType("demo", "seed", (ArgSpec("name", "text"),), severity="info"),
            FactType("demo", "thing", (ArgSpec("name", "text"),), severity="high"),
        )

    def actions(self):
        return (
            Action(
                id="demo.observe",
                domain="demo",
                pack=self.id,
                summary="observe a thing",
                preconditions=(FactPattern("demo", "seed", ("$name",)),),
                effects=(FactPattern("demo", "thing", ("$name",)),),
                params=(ArgSpec("name", "text"),),
                verifier=self._verifier_name,
                risk=Risk.LOW,
                cost=1.0,
            ),
        )

    def register_verifiers(self, registry: VerifierRegistry) -> None:
        if not self._register:
            return

        @registry.register("demo.proven", version="1", kinds=["demo_call"])
        def _verify(evidence, ctx):
            return Verification(
                verdict=Verdict.PROVEN,
                verifier_id="demo.proven",
                verifier_version="1",
                checks=(Check("ok", True),),
                reason="demo",
                evidence_hash=evidence.hash,
            )

    def make_adapter(self, ctx):
        class Adapter:
            pack_id = "demo"

            def execute(self, action_id, bindings) -> ActionResult:
                name = bindings["name"]
                return ActionResult(
                    kind="demo_call",
                    request={"name": name},
                    response={"ok": True},
                    replay={"kind": "demo", "targets": [], "name": name},
                    outputs={},
                )

            def replay(self, spec):
                return {"request": {"name": spec["name"]}, "response": {"ok": True}}

        return Adapter()


def fresh_registry() -> PackRegistry:
    facts, verifiers, library = build_registries()
    return PackRegistry(facts, verifiers, library)


def test_builtin_packs_load_and_expose_manifests():
    registry = fresh_registry()
    for pack in builtin_packs():
        registry.load(pack, make_ctx())
    manifests = {m["id"]: m for m in registry.manifests()}
    assert set(manifests) == {"web", "network", "cloud"}
    assert "web.session.proven" in manifests["web"]["verifiers"]
    assert all(m["api_version"] == "1" for m in manifests.values())


def test_action_without_a_registered_verifier_is_refused():
    registry = fresh_registry()
    with pytest.raises(PackError, match="no proof, no fact"):
        registry.load(MinimalPack(verifier_name="demo.missing"), make_ctx())


def test_pack_that_does_not_register_its_verifier_is_refused():
    registry = fresh_registry()
    with pytest.raises(PackError, match="not registered"):
        registry.load(MinimalPack(register_verifier=False), make_ctx())


def test_action_from_another_pack_is_refused():
    class WrongPack(MinimalPack):
        def actions(self):
            action = super().actions()[0]
            return (dataclasses.replace(action, pack="other"),)

    registry = fresh_registry()
    with pytest.raises(PackError, match="declares pack"):
        registry.load(WrongPack(), make_ctx())


def test_action_domain_outside_the_manifest_is_refused():
    class WrongDomain(MinimalPack):
        def actions(self):
            action = super().actions()[0]
            return (dataclasses.replace(action, domain="web"),)

    registry = fresh_registry()
    with pytest.raises(PackError, match="outside"):
        registry.load(WrongDomain(), make_ctx())


def test_wrong_api_version_is_refused():
    class OldPack(MinimalPack):
        api_version = "0"

    registry = fresh_registry()
    with pytest.raises(PackError, match="api_version"):
        registry.load(OldPack(), make_ctx())


def test_conflicting_fact_type_is_refused():
    class ClashingPack(MinimalPack):
        def fact_types(self):
            return (FactType("web", "target", (ArgSpec("port", "port"),)),)

    registry = fresh_registry()
    registry.load(WebPack(), make_ctx())
    with pytest.raises(PackError, match="conflicts"):
        registry.load(ClashingPack(), make_ctx())


def test_minimal_pack_loads_and_registers_everything():
    registry = fresh_registry()
    loaded = registry.load(MinimalPack(), make_ctx())
    assert loaded.adapter.pack_id == "demo"
    assert "demo.observe" in registry.library
    assert "demo.proven" in registry.verifiers
    assert registry.facts.has("demo", "thing")


def test_duplicate_pack_id_is_refused():
    registry = fresh_registry()
    registry.load(MinimalPack(), make_ctx())
    with pytest.raises(PackError, match="already loaded"):
        registry.load(MinimalPack(), make_ctx())


def test_external_pack_module_can_be_loaded_from_a_path(tmp_path):
    module = tmp_path / "my_pack.py"
    module.write_text(
        textwrap.dedent(
            '''
            from hex.kernel.actions import Action, Risk
            from hex.kernel.facts import ArgSpec, FactPattern, FactType
            from hex.kernel.verifiers import Check, Verification, Verdict
            from hex.packs.base import ActionResult, CapabilityPack

            class NotePack(CapabilityPack):
                id = "notes"
                name = "Notes"
                version = "0.1.0"
                domains = ("notes",)
                description = "external pack loaded from a file path"

                def fact_types(self):
                    return (
                        FactType("notes", "seed", (ArgSpec("name", "text"),)),
                        FactType("notes", "read", (ArgSpec("name", "text"),), severity="medium"),
                    )

                def actions(self):
                    return (
                        Action(
                            id="notes.read",
                            domain="notes",
                            pack=self.id,
                            summary="read a note",
                            preconditions=(FactPattern("notes", "seed", ("$name",)),),
                            effects=(FactPattern("notes", "read", ("$name",)),),
                            params=(ArgSpec("name", "text"),),
                            verifier="notes.read.proven",
                            risk=Risk.LOW,
                        ),
                    )

                def register_verifiers(self, registry):
                    @registry.register("notes.read.proven", version="1", kinds=["notes_call"])
                    def _verify(evidence, ctx):
                        return Verification(
                            verdict=Verdict.PROVEN,
                            verifier_id="notes.read.proven",
                            verifier_version="1",
                            checks=(Check("ok", True),),
                            reason="note read",
                            evidence_hash=evidence.hash,
                        )

                def make_adapter(self, ctx):
                    class Adapter:
                        pack_id = "notes"
                        def execute(self, action_id, bindings):
                            return ActionResult(
                                kind="notes_call",
                                request={}, response={}, replay={"kind": "notes", "targets": []},
                            )
                        def replay(self, spec):
                            return {}
                    return Adapter()

            def register():
                return NotePack()
            '''
        ),
        encoding="utf-8",
    )
    pack = load_pack_from_path(module)
    registry = fresh_registry()
    loaded = registry.load(pack, make_ctx())
    assert loaded.manifest.id == "notes"
    assert "notes.read" in registry.library


def test_external_pack_without_a_pack_class_is_reported(tmp_path):
    module = tmp_path / "empty_pack.py"
    module.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(PackError):
        load_pack_from_path(module)


def test_catalog_reports_every_packs_surface():
    registry = fresh_registry()
    registry.load(CloudPack(), make_ctx())
    registry.load(NetworkPack(), make_ctx())
    registry.load(WebPack(), make_ctx())
    catalog = registry.catalog()
    assert len(catalog["actions"]) == 16
    assert {v["id"] for v in catalog["verifiers"]} >= {
        "web.session.proven",
        "web.tls.proven",
        "web.tls.weak.proven",
        "web.cookies.proven",
        "network.config.proven",
        "network.banner.proven",
        "cloud.object.proven",
    }
    assert any(f.startswith("web:insecure_cookie") for f in catalog["facts"])
    assert any(f.startswith("web:http_service") for f in catalog["facts"])
