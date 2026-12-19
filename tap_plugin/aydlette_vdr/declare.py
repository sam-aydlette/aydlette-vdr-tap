"""Declarations and declared flows from TAP dimensions (REQ-IRV-1, REQ-PAI-3, REQ-PAI-5). Pure: no Django, no TAP import.

The canonical inventory is the grid, so a component's exposure intent, data classification, criticality and agency scope
are dimensions on its own node, whatever plugin wrote the node. The `declarations` collector reads them and writes one
`aydlette_vdr__declaration` per node that carries any of them, pointing at that node, so the rest of the method reads
declarations as it always has. A declared flow comes from each computing_core application flow: one per sender and
receiver, carrying the data classes the flow's own dimensions state.

Which dimension holds which field is the run configuration's: `keys` names the dimension for a field, `values` maps a
provider's values onto the method's. Unmapped, the plugin's own dimensions are read (`DEFAULT_KEYS`). A value that is not
one of the method's is dropped and named in the declaration's note, never guessed at, so the field reads as not declared
(G5 for intent and data, critical and many agencies for tier and scope).

Who classified the data and who judged criticality are not read from dimensions: they are published as not recorded.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

SOURCE = "aydlette_vdr.dimensions"
DECLARATION = "aydlette_vdr__declaration"
FLOW = "aydlette_vdr__declared_flow"
DIMS = {"fedramp.rule": "vdr"}
BATCH_SOURCE = "plugins.aydlette_vdr.collectors.declarations"

EXPOSURE = ("public-edge", "public-backed", "internal")
DATA = ("public", "internal", "pii", "cui")
TIERS = ("critical", "high", "moderate", "low")
SCOPES = ("none", "one", "many")

#: The fields a dimension can declare, and the plugin's own dimension for each.
DEFAULT_KEYS: dict[str, str] = {
    "exposure_intent": "aydlette.exposure_intent",
    "exposure_rationale": "aydlette.exposure_rationale",
    "data": "aydlette.data",
    "criticality": "aydlette.criticality",
    "agency_scope": "aydlette.agency_scope",
    "metadata_reason": "aydlette.metadata_reason",
}
FIELDS = tuple(DEFAULT_KEYS)
#: The fields whose presence makes a node a declared component. A rationale or a metadata reason alone declares nothing.
DECLARING = ("exposure_intent", "data", "criticality", "agency_scope")
_ALLOWED: dict[str, tuple[str, ...]] = {
    "exposure_intent": EXPOSURE,
    "data": DATA,
    "criticality": TIERS,
    "agency_scope": SCOPES,
}


@dataclass(frozen=True)
class Node:
    """A grid node and its dimensions, by dimension name."""

    entity_id: str
    entity_type: str
    name: str
    dimensions: Mapping[str, str]


@dataclass(frozen=True)
class Flow:
    """A computing_core application flow: its dimensions, and the nodes that send into it and receive from it."""

    entity_id: str
    name: str
    dimensions: Mapping[str, str]
    senders: tuple[str, ...] = ()
    receivers: tuple[str, ...] = ()


@dataclass(frozen=True)
class DimensionMap:
    """Which dimension holds each field, and the provider's values for a field, each to the method's."""

    keys: Mapping[str, str] = field(default_factory=lambda: dict(DEFAULT_KEYS))
    values: Mapping[str, Mapping[str, str]] = field(default_factory=dict)

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any] | None) -> DimensionMap:
        """The mapping a run configuration states. A field it does not name is read from the plugin's own dimension."""
        given = settings or {}
        keys = {**DEFAULT_KEYS, **dict(given.get("keys") or {})}
        values = {f: dict(v) for f, v in (given.get("values") or {}).items()}
        return cls(keys=keys, values=values)

    def read(self, dims: Mapping[str, str], fld: str) -> tuple[str | None, list[str]]:
        """The field's value on a node, through the mapping, and a note when it was read through it."""
        key = self.keys[fld]
        raw = dims.get(key)
        if raw is None or raw == "":
            return None, []
        mapped = self.values.get(fld, {})
        if fld == "data":
            items = [i.strip() for i in raw.split(",") if i.strip()]
            out = [mapped.get(i, mapped.get(i.lower(), i)) for i in items]
            notes = [f"{key}={i} read as {o}" for i, o in zip(items, out, strict=True) if o != i]
            return ",".join(out), notes
        value = mapped.get(raw, mapped.get(raw.lower()))
        if value is not None and value != raw:
            return value, [f"{key}={raw} read as {value}"]
        return raw, []


def _parse(value: str | None, fld: str, key: str) -> tuple[Any, list[str]]:
    """A field's value checked against the method's vocabulary. An unknown value is dropped and named."""
    if value is None:
        return ([] if fld == "data" else None), []
    if fld == "data":
        items = [i.strip().lower() for i in value.split(",") if i.strip()]
        bad = [i for i in items if i not in DATA]
        good = sorted({i for i in items if i in DATA}, key=DATA.index)
        return good, [f"{key}: {b} is not one of {', '.join(DATA)}; dropped" for b in bad]
    allowed = _ALLOWED.get(fld)
    if allowed is None:
        return value, []
    if value.lower() in allowed:
        return value.lower(), []
    return None, [f"{key}: {value} is not one of {', '.join(allowed)}; not declared"]


def declaration_fields(node: Node, mapping: DimensionMap) -> tuple[dict[str, Any], list[str], list[str]] | None:
    """The declaration a node's dimensions make, its notes (what was read through the mapping) and its problems (values
    dropped), or None when no declaring dimension is on it."""
    read: dict[str, str | None] = {}
    notes: list[str] = []
    for fld in FIELDS:
        value, through = mapping.read(node.dimensions, fld)
        read[fld] = value
        notes += through
    if all(read[f] is None for f in DECLARING):
        return None
    out: dict[str, Any] = {}
    problems: list[str] = []
    for fld in DECLARING:
        out[fld], dropped = _parse(read[fld], fld, mapping.keys[fld])
        problems += dropped
    out["exposure_rationale"] = read["exposure_rationale"]
    return out, notes, problems


def build_document(
    nodes: list[Node],
    flows: list[Flow],
    mapping: DimensionMap | None = None,
    earlier_declarations: Mapping[str, str] | None = None,
    earlier_flows: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, int]]:
    """The GRIFT batch and the run's counts.

    `earlier_declarations` and `earlier_flows` map the keys of the declarations and declared flows an earlier run wrote
    to their entity ids: one this run does not write again is deleted, so a dimension someone removed stops declaring.
    """
    mapping = mapping or DimensionMap()
    out_nodes: list[dict[str, Any]] = []
    out_edges: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()

    def edge(from_key: dict[str, Any], to_id: str, etype: str) -> None:
        out_edges.append({
            "entity": {"ref": f"e{len(out_edges)}", "entity_type": "edge", "name": etype, "dimensions": dict(DIMS)},
            "edge": {"from_key": from_key, "to_entity_id": to_id, "edge_type": etype, "properties": {}},
        })  # fmt: skip

    for node in sorted(nodes, key=lambda n: n.entity_id):
        made = declaration_fields(node, mapping)
        if made is None:
            continue
        fields, notes, problems = made
        key = {"source": SOURCE, "declaration_key": node.entity_id}
        label = node.name or node.entity_id
        out_nodes.append({
            "entity": {"ref": f"d{len(out_nodes)}", "entity_type": DECLARATION, "dimensions": dict(DIMS),
                       "name": f"Declaration {label}"[:255]},
            "node": {**key, **fields, "classified_by": None, "criticality_judged_by": None,
                     "note": "; ".join([f"From TAP dimensions on {node.entity_type} {label}."] + problems + notes)},
        })  # fmt: skip
        edge({"entity_type": DECLARATION, "key": key}, node.entity_id, "DECLARES_COMPONENT__aydlette_vdr")
        counts["declarations"] += 1
        counts["declarations_with_problems"] += bool(problems)

    for flow in sorted(flows, key=lambda f: f.entity_id):
        raw, _ = mapping.read(flow.dimensions, "data")
        carries, problems = _parse(raw, "data", mapping.keys["data"])
        reason, _ = mapping.read(flow.dimensions, "metadata_reason")
        if not flow.senders or not flow.receivers:
            counts["flows_without_ends"] += 1
            continue
        for snd in sorted(flow.senders):
            for rcv in sorted(flow.receivers):
                key = {"source": SOURCE, "flow_key": f"{flow.entity_id}:{snd}>{rcv}"}
                out_nodes.append({
                    "entity": {"ref": f"f{len(out_nodes)}", "entity_type": FLOW, "dimensions": dict(DIMS),
                               "name": f"Flow {flow.name or flow.entity_id}"[:255]},
                    "node": {**key, "carries": carries, "metadata_reason": None if carries else reason},
                })  # fmt: skip
                fk = {"entity_type": FLOW, "key": key}
                edge(fk, snd, "FLOW_SOURCE__aydlette_vdr")
                edge(fk, rcv, "FLOW_TARGET__aydlette_vdr")
                counts["declared_flows"] += 1
        counts["flows_with_problems"] += bool(problems)

    declared = {n["node"]["declaration_key"] for n in out_nodes if n["entity"]["entity_type"] == DECLARATION}
    flowed = {n["node"]["flow_key"] for n in out_nodes if n["entity"]["entity_type"] == FLOW}
    retired = [
        {"entity_id": eid, "entity_type": DECLARATION, "reason": "the node no longer carries declaring dimensions"}
        for key, eid in sorted((earlier_declarations or {}).items())
        if key not in declared
    ] + [
        {"entity_id": eid, "entity_type": FLOW, "reason": "the application flow or one of its ends is gone"}
        for key, eid in sorted((earlier_flows or {}).items())
        if key not in flowed
    ]
    counts["declarations_retired"] = sum(1 for r in retired if r["entity_type"] == DECLARATION)
    counts["flows_retired"] = sum(1 for r in retired if r["entity_type"] == FLOW)

    title = f"Declarations from dimensions ({counts['declarations']} declarations, {counts['declared_flows']} flows)"
    batch: dict[str, Any] = {
        "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
        "batch_node": {
            "source": BATCH_SOURCE,
            "name": title,
            "description": "Component declarations read from the dimensions on grid nodes, and declared flows read from "
            "computing_core application flows. No network.",
            "description_json": {"format": "tap.aydlette_vdr.declarations-v0", "data": dict(counts)},
        },
        "nodes": out_nodes,
        "edges": out_edges,
    }
    if retired:
        batch["deletes"] = {"on_missing": "ignore", "on_tombstoned": "ignore", "edges": [], "nodes": retired}
    return {"metadata": {}, "_reserved": {}, "batches": [batch]}, dict(counts)
