"""The two graphs: what is out there, and why we believe what we believe.

ARTEX's best idea is architectural: keep a global *asset* graph (what exists in
the estate) separate from a per-task *exploration* graph (which direction came
from which fact, and what it produced), and link them with anchors.  This module
implements that idea, with two differences that matter for a proof-first design:

* the asset graph is derived **by the program** from *proven* facts, using the
  fact's declared argument kinds - agents never write nodes, so dedup keys,
  parent/child relations and coverage cannot be polluted by a model;
* the exploration graph records verdicts, not opinions: an intent node's status
  is what the verifier decided, and a `proves` edge to the goal exists only when
  the evidence replayed.

Nothing here talks to the network or to a model.  `build_run_graph` is a pure
function of a finished :class:`~hex.kernel.engine.RunResult`, so the same run
always produces the same graph (and the same JSON), which is what lets the
dashboard, the CLI and the tests agree.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit

__all__ = [
    "Asset",
    "AssetGraph",
    "ExplorationGraph",
    "LineageNode",
    "RunGraph",
    "build_run_graph",
    "asset_key",
    "render_dot",
]

#: Asset kinds, ordered from the outside in (ARTEX uses the same shape).
ASSET_KINDS = (
    "root_domain",
    "subdomain",
    "ip",
    "service",
    "app",
    "endpoint",
    "bucket",
    "identity",
    "account",
)

_ROOT_TLDS = {"com", "net", "org", "io", "dev", "app", "internal", "local", "test", "example"}


def asset_key(kind: str, value: str) -> str:
    """Stable, program-computed identity for an asset (dedup key)."""
    return f"{kind}:{value.lower()}"


@dataclass(frozen=True, slots=True)
class Asset:
    key: str
    kind: str
    value: str
    parent: str = ""
    attributes: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "kind": self.kind,
            "value": self.value,
            "parent": self.parent,
            "attributes": dict(self.attributes),
        }


class AssetGraph:
    """The estate as the kernel saw it.  Nodes are added by the program only."""

    def __init__(self) -> None:
        self._assets: dict[str, Asset] = {}
        self._edges: set[tuple[str, str, str]] = set()

    # -- construction ------------------------------------------------------ #

    def add(self, kind: str, value: str, *, parent: str = "", **attributes: str) -> str:
        if kind not in ASSET_KINDS:  # pragma: no cover - guard
            raise ValueError(f"unknown asset kind {kind!r}")
        key = asset_key(kind, value)
        existing = self._assets.get(key)
        merged = dict(existing.attributes) if existing else {}
        merged.update({k: str(v) for k, v in attributes.items() if v not in (None, "")})
        self._assets[key] = Asset(
            key=key,
            kind=kind,
            value=value,
            parent=parent or (existing.parent if existing else ""),
            attributes=tuple(sorted(merged.items())),
        )
        if parent:
            self._edges.add((parent, key, "contains"))
        if existing and existing.parent and not parent:
            self._edges.add((existing.parent, key, "contains"))
        return key

    def contains(self, parent: str, child: str, relation: str = "contains") -> None:
        if parent and child:
            self._edges.add((parent, child, relation))

    # -- derivation from typed facts --------------------------------------- #

    def ingest_fact(self, fact: Any, kinds: Sequence[str]) -> tuple[str, ...]:
        """Derive assets from one fact, using its declared argument kinds.

        The mapping is generic (``url`` -> endpoint/app/service/ip, ``principal``
        -> identity, ...), so a new pack's facts land in the graph without the
        kernel learning anything about the new domain.
        """
        keys: list[str] = []
        by_kind: dict[str, str] = {}
        for value, kind in zip(fact.args, kinds):
            handled = self._ingest_value(kind, value, by_kind)
            keys.extend(handled)
        # a host and a port in the same fact describe one service
        host = by_kind.get("host") or by_kind.get("address")
        port = by_kind.get("port")
        if host and port:
            keys.append(self._service(host, port))
        return tuple(dict.fromkeys(keys))

    def _ingest_value(self, kind: str, value: str, by_kind: dict[str, str]) -> list[str]:
        value = value.strip()
        if not value:
            return []
        if kind == "url":
            key = self._url(value)
            by_kind["url"] = value
            return [key] if key else []
        if kind == "host":
            by_kind["host"] = value
            return [self._host(value)]
        if kind == "port":
            by_kind["port"] = value
            return []
        if kind == "account":
            return [self.add("account", value)]
        if kind == "bucket":
            return [self.add("bucket", value)]
        if kind == "principal":
            return [self.add("identity", value)]
        if kind == "key":
            # an object key is an attribute of the bucket it lives in, not a node
            return []
        if kind == "path":
            return []
        return []

    # -- builders ---------------------------------------------------------- #

    def _host(self, host: str) -> str:
        host = host.lower().strip(".")
        if _is_ipv4(host):
            return self.add("ip", host)
        labels = host.split(".")
        if len(labels) >= 3:
            root = self.add("root_domain", ".".join(labels[-2:]))
            return self.add("subdomain", host, parent=root)
        if len(labels) == 2 and labels[-1] not in _ROOT_TLDS:
            return self.add("root_domain", host)
        return self.add("root_domain", host)

    def _url(self, url: str) -> str:
        try:
            parts = urlsplit(url)
        except ValueError:  # pragma: no cover - defensive
            return ""
        host = (parts.hostname or "").lower()
        if not host:
            return ""
        host_key = self._host(host)
        port = str(parts.port or (443 if parts.scheme == "https" else 80))
        service = self._service(host, port)
        self.contains(host_key, service)
        app = self.add(
            "app", f"{parts.scheme}://{host}:{port}", parent=service, scheme=parts.scheme, host=host
        )
        endpoint = self.add(
            "endpoint",
            f"{parts.scheme}://{host}:{port}{parts.path or '/'}",
            parent=app,
            path=parts.path or "/",
        )
        return endpoint

    def _service(self, host: str, port: str) -> str:
        host_key = self._host(host)
        service = self.add("service", f"{host}:{port}", parent=host_key, port=str(port))
        return service

    # -- views ------------------------------------------------------------- #

    def __len__(self) -> int:
        return len(self._assets)

    @property
    def assets(self) -> tuple[Asset, ...]:
        return tuple(sorted(self._assets.values(), key=lambda a: (a.kind, a.value)))

    def get(self, key: str) -> Asset | None:
        return self._assets.get(key)

    def of_kind(self, kind: str) -> tuple[Asset, ...]:
        return tuple(a for a in self.assets if a.kind == kind)

    @property
    def edges(self) -> tuple[dict, ...]:
        return tuple(
            {"source": s, "target": t, "relation": r}
            for s, t, r in sorted(self._edges)
            if s in self._assets and t in self._assets
        )

    def to_dict(self) -> dict:
        return {
            "counts": {kind: len(self.of_kind(kind)) for kind in ASSET_KINDS},
            "assets": [a.to_dict() for a in self.assets],
            "edges": list(self.edges),
        }


# --------------------------------------------------------------------------- #
# exploration graph
# --------------------------------------------------------------------------- #

NODE_KINDS = ("goal", "intent", "fact", "finding", "hint")
RELATIONS = ("spawns", "derived_from", "yields", "proves", "refutes", "suggests")


@dataclass(slots=True)
class LineageNode:
    id: str
    kind: str
    label: str
    status: str = ""
    iteration: int = 0
    payload: dict = field(default_factory=dict)
    assets: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "status": self.status,
            "iteration": self.iteration,
            "assets": list(self.assets),
            "payload": self.payload,
        }


class ExplorationGraph:
    """Why the run went the way it did: intent -> fact -> finding -> goal."""

    def __init__(self) -> None:
        self._nodes: dict[str, LineageNode] = {}
        self._edges: list[tuple[str, str, str]] = []
        self._anchors: dict[str, set[str]] = {}

    def add_node(
        self,
        node_id: str,
        kind: str,
        label: str,
        *,
        status: str = "",
        iteration: int = 0,
        payload: dict | None = None,
    ) -> str:
        if kind not in NODE_KINDS:  # pragma: no cover - guard
            raise ValueError(f"unknown node kind {kind!r}")
        self._nodes[node_id] = LineageNode(
            id=node_id,
            kind=kind,
            label=label,
            status=status,
            iteration=iteration,
            payload=dict(payload or {}),
        )
        return node_id

    def anchor(self, node_id: str, assets: Iterable[str]) -> None:
        keys = {a for a in assets if a}
        if not keys:
            return
        node = self._nodes.get(node_id)
        if node is None:
            return
        buckets = self._anchors.setdefault(node_id, set())
        buckets.update(keys)
        node.assets = tuple(sorted(buckets))

    def relate(self, source: str, target: str, relation: str) -> None:
        if relation not in RELATIONS:  # pragma: no cover - guard
            raise ValueError(f"unknown relation {relation!r}")
        if source in self._nodes and target in self._nodes:
            edge = (source, target, relation)
            if edge not in self._edges:
                self._edges.append(edge)

    # -- views ------------------------------------------------------------- #

    def __len__(self) -> int:
        return len(self._nodes)

    @property
    def nodes(self) -> tuple[LineageNode, ...]:
        return tuple(self._nodes[k] for k in sorted(self._nodes))

    def of_kind(self, kind: str) -> tuple[LineageNode, ...]:
        return tuple(n for n in self.nodes if n.kind == kind)

    @property
    def edges(self) -> tuple[dict, ...]:
        return tuple(
            {"source": s, "target": t, "relation": r} for s, t, r in self._edges
        )

    @property
    def anchors(self) -> dict[str, list[str]]:
        return {node: sorted(assets) for node, assets in sorted(self._anchors.items())}

    def to_dict(self) -> dict:
        return {
            "counts": {kind: len(self.of_kind(kind)) for kind in NODE_KINDS},
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": list(self.edges),
            "anchors": self.anchors,
        }


# --------------------------------------------------------------------------- #
# run graph
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class RunGraph:
    assets: AssetGraph
    exploration: ExplorationGraph
    run_id: str = ""
    goal: str = ""
    status: str = ""

    def coverage(self) -> list[dict]:
        """Which assets did this run actually touch, and with how many intents?"""
        touched: dict[str, set[str]] = {}
        for node_id, assets in self.exploration.anchors.items():
            node = next((n for n in self.exploration.nodes if n.id == node_id), None)
            if node is None or node.kind not in {"fact", "finding"}:
                continue
            for asset in assets:
                touched.setdefault(asset, set()).add(node_id)
        rows = []
        for asset in self.assets.assets:
            hits = sorted(touched.get(asset.key, set()))
            rows.append(
                {
                    "key": asset.key,
                    "kind": asset.kind,
                    "value": asset.value,
                    "tested": bool(hits),
                    "evidence_nodes": len(hits),
                }
            )
        return rows

    def to_dict(self) -> dict:
        coverage = self.coverage()
        return {
            "run_id": self.run_id,
            "goal": self.goal,
            "status": self.status,
            "assets": self.assets.to_dict(),
            "exploration": self.exploration.to_dict(),
            "coverage": coverage,
            "coverage_summary": {
                "assets": len(coverage),
                "tested": sum(1 for c in coverage if c["tested"]),
                "untested": sum(1 for c in coverage if not c["tested"]),
            },
        }

    def to_dot(self) -> str:
        """Graphviz source: assets on the left, lineage on the right, anchors dashed."""
        lines = [
            "digraph hex {",
            '  rankdir=LR; node [shape=box, fontname="Helvetica", fontsize=9];',
            '  subgraph cluster_assets {',
            '    label="assets (derived from proven facts)";',
            '    style=dashed; color="#888888";',
        ]
        for asset in self.assets.assets:
            lines.append(
                f'    "{asset.key}" [label="{asset.kind}\\n{_esc(asset.value)}", '
                f'fillcolor="#eef4ff", style=filled];'
            )
        lines.append("  }")
        lines.append('  subgraph cluster_exploration {')
        lines.append('    label="exploration (verdicts, not opinions)"; style=dashed; color="#888888";')
        palette = {
            "goal": ("#fff3cd", "doubleoctagon"),
            "intent": ("#e2e3e5", "box"),
            "fact": ("#d4edda", "note"),
            "finding": ("#f8d7da", "component"),
            "hint": ("#ffe8a1", "plaintext"),
        }
        for node in self.exploration.nodes:
            fill, shape = palette.get(node.kind, ("#ffffff", "box"))
            label = _esc(f"{node.kind}: {node.label}\\n[{node.status}]")
            lines.append(
                f'    "n_{node.id}" [label="{label}", shape={shape}, '
                f'fillcolor="{fill}", style=filled];'
            )
        lines.append("  }")
        for edge in self.exploration.edges:
            style = "dashed" if edge["relation"] == "suggests" else "solid"
            lines.append(
                f'  "n_{edge["source"]}" -> "n_{edge["target"]}" '
                f'[label="{edge["relation"]}", style={style}];'
            )
        for node_id, assets in self.exploration.anchors.items():
            for asset in assets:
                lines.append(f'  "n_{node_id}" -> "{asset}" [style=dotted, arrowhead=none];')
        lines.append("}")
        return "\n".join(lines)


def _esc(text: str) -> str:
    return (
        str(text)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", " ")
    )


def _is_ipv4(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


# --------------------------------------------------------------------------- #
# builder
# --------------------------------------------------------------------------- #


def build_run_graph(result: Any, *, kinds_of: Any = None) -> RunGraph:
    """Turn a finished run into the two graphs.

    ``kinds_of`` is an optional ``(domain, predicate) -> tuple[str, ...]``
    resolver (the fact registry provides one).  Without it, argument kinds are
    inferred from the fact's argument names, which keeps the dashboards working
    for stored runs whose registry is not at hand.
    """
    assets = AssetGraph()
    exploration = ExplorationGraph()
    goal_node = exploration.add_node(
        "goal",
        "goal",
        result.objective.goal.render(),
        status=result.status,
        payload={
            "reason": result.reason,
            "proven": len(result.proven),
            "refuted": len(result.refuted),
            "steps": len(result.steps),
        },
    )

    evidence_assets: dict[str, tuple[str, ...]] = {}
    for finding in result.findings:
        kinds = _kinds_for(finding.fact_dict, kinds_of)
        keys = assets.ingest_fact(_fact_proxy(finding.fact_dict), kinds)
        evidence_assets[finding.finding_id] = keys

    intents: dict[str, str] = {}
    for ordinal, step in enumerate(result.steps):
        intent = exploration.add_node(
            f"intent_{ordinal}",
            "intent",
            f"{step.action_id} ({step.domain})",
            status=step.verdict or step.status,
            payload={
                "plan_index": step.index,
                "ordinal": ordinal,
                "pack": step.pack,
                "risk": step.risk,
                "cost": step.cost,
                "reason": step.reason,
                "verifier": step.verifier,
                "evidence_id": step.evidence_id,
            },
        )
        intents[step.evidence_id] = intent
        exploration.relate(goal_node, intent, "spawns")

    for ordinal, finding in enumerate(result.findings):
        intent = intents.get(finding.evidence_id)
        anchored = evidence_assets.get(finding.finding_id, ())
        if intent is None:
            # evidence without a recorded step (e.g. a verifier-only capture)
            intent = exploration.add_node(
                f"intent_evidence_{ordinal}",
                "intent",
                finding.action_id or "unknown action",
                status=finding.verdict,
            )
            exploration.relate(goal_node, intent, "spawns")
        exploration.anchor(intent, anchored)
        fact_node = exploration.add_node(
            f"fact_{ordinal}",
            "fact",
            finding.fact,
            status=finding.verdict,
            payload={
                "severity": finding.severity,
                "verifier": finding.verifier_id,
                "evidence_id": finding.evidence_id,
                "reason": finding.reason,
            },
        )
        exploration.relate(intent, fact_node, "yields")
        exploration.relate(fact_node, intent, "derived_from")
        exploration.anchor(fact_node, anchored)

        if finding.verdict == "proven":
            claim = exploration.add_node(
                f"finding_{ordinal}",
                "finding",
                finding.title or finding.fact,
                status=finding.severity,
                payload={"severity": finding.severity, "checks": finding.checks},
            )
            exploration.relate(fact_node, claim, "yields")
            exploration.relate(claim, goal_node, "proves")
            exploration.anchor(claim, anchored)
        elif finding.verdict == "refuted":
            hint = exploration.add_node(
                f"hint_{ordinal}",
                "hint",
                f"retire {finding.action_id} for this target",
                status="applied",
                payload={"reason": finding.reason},
            )
            exploration.relate(fact_node, hint, "suggests")
            exploration.relate(hint, goal_node, "suggests")

    return RunGraph(
        assets=assets,
        exploration=exploration,
        run_id=getattr(result, "run_id", ""),
        goal=result.objective.goal.render(),
        status=result.status,
    )


class _FactProxy:
    """Minimal view of a fact dict that `AssetGraph.ingest_fact` needs."""

    __slots__ = ("args", "domain", "predicate")

    def __init__(self, data: dict) -> None:
        self.domain = data.get("domain", "")
        self.predicate = data.get("predicate", "")
        self.args = tuple(str(a) for a in data.get("args", ()))


def _fact_proxy(data: dict) -> _FactProxy:
    return _FactProxy(data)


def _kinds_for(fact_dict: dict, kinds_of: Any) -> tuple[str, ...]:
    """Argument kinds, from the registry when available, else inferred."""
    if kinds_of is not None:
        try:
            return tuple(kinds_of(fact_dict["domain"], fact_dict["predicate"]))
        except Exception:  # pragma: no cover - unknown predicate in an old run
            pass
    return infer_kinds(fact_dict.get("domain", ""), fact_dict.get("predicate", ""),
                       tuple(fact_dict.get("args", ())))


#: fallback: names/shapes that are unambiguous on their own
_INFERRED = {
    ("web", "target"): ("url",),
    ("web", "http_service"): ("url", "text"),
    ("web", "authenticated_session"): ("url", "principal"),
    ("web", "session_guess"): ("url", "principal"),
    ("web", "file_read"): ("url", "path"),
    ("web", "admin_flag"): ("url", "text"),
    ("network", "target"): ("host", "port"),
    ("network", "service"): ("host", "port", "text"),
    ("network", "session"): ("host", "port", "principal"),
    ("cloud", "endpoint"): ("url", "account"),
    ("cloud", "access_key"): ("account", "principal", "text"),
    ("cloud", "principal_verified"): ("account", "principal"),
    ("cloud", "object_read"): ("bucket", "key", "text"),
    ("cloud", "bucket_list"): ("account", "text"),
    ("identity", "credential"): ("principal", "secret"),
}


def infer_kinds(domain: str, predicate: str, args: Sequence[str]) -> tuple[str, ...]:
    known = _INFERRED.get((domain, predicate))
    if known is not None and len(known) == len(args):
        return known
    guesses: list[str] = []
    for value in args:
        if value.startswith("http://") or value.startswith("https://"):
            guesses.append("url")
        elif _is_ipv4(value):
            guesses.append("host")
        elif value.isdigit():
            guesses.append("port")
        else:
            guesses.append("text")
    return tuple(guesses)


def render_dot(graph: dict, label: str = "") -> str:
    """Graphviz source for a *stored* graph dict (no registry, no rebuild)."""
    lines = ["digraph hex {", '  rankdir=LR; node [shape=box, fontname="Helvetica", fontsize=9];']
    if label:
        lines.append(f'  label="{_esc(label)}";')
    lines.append("  subgraph cluster_assets {")
    lines.append('    label="assets"; style=dashed; color="#888888";')
    for asset in graph.get("assets", {}).get("assets", []):
        lines.append(
            f'    "a_{_esc(asset["key"])}" [label="{_esc(asset["kind"])}\\n'
            f'{_esc(asset["value"])}", style=filled, fillcolor="#eef4ff"];'
        )
    lines.append("  }")
    for edge in graph.get("assets", {}).get("edges", []):
        lines.append(f'  "a_{_esc(edge["source"])}" -> "a_{_esc(edge["target"])}";')
    lines.append("  subgraph cluster_nodes {")
    lines.append('    label="exploration"; style=dashed; color="#888888";')
    for node in graph.get("exploration", {}).get("nodes", []):
        label_text = f'{node["kind"]}: {node["label"]}\\n[{node["status"]}]'
        lines.append(
            f'    "n_{_esc(node["id"])}" [label="{_esc(label_text)}", shape=note, '
            'style=filled, fillcolor="#f6f8fa"];'
        )
    lines.append("  }")
    for edge in graph.get("exploration", {}).get("edges", []):
        lines.append(
            f'  "n_{_esc(edge["source"])}" -> "n_{_esc(edge["target"])}" '
            f'[label="{_esc(edge["relation"])}"];'
        )
    for node_id, assets in (graph.get("exploration", {}).get("anchors") or {}).items():
        for asset in assets:
            lines.append(f'  "n_{_esc(node_id)}" -> "a_{_esc(asset)}" [style=dotted, arrowhead=none];')
    lines.append("}")
    return "\n".join(lines)
