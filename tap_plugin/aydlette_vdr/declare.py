"""Declarations and declared flows from TAP dimensions (REQ-IRV-1, REQ-PAI-3, REQ-PAI-5). Pure: no Django, no TAP import.

The canonical inventory is the grid, so a component's exposure intent, data classification, criticality and agency scope
are dimensions on its own node, whatever plugin wrote the node. The `declarations` collector reads them and writes one
`aydlette_vdr__declaration` per node that carries any of them, pointing at that node, so the rest of the method reads
declarations as it always has. A declared flow comes from each computing_core application flow: one per sender and
receiver, carrying the data classes the flow's own dimensions state.

Which dimensions hold which field, and how their values map onto the method's, is the governed profile's
`classification` (`method/profile.py`). A value the profile does not map, or that is not the method's, is dropped and named
in the declaration's note, never guessed at. Data classes from several dimensions add up; a single-valued field that two
dimensions state differently is not declared and is named. A field left undeclared reads as the worst case (G5 for intent
and data, critical and many agencies for tier and scope). Each value read through a map is named in the note too.

Who classified the data and who judged criticality are not read from dimensions: they are published as not recorded.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .method.profile import DATA_FLAGS, DECLARED_FIELDS

SOURCE = "aydlette_vdr.dimensions"
DECLARATION = "aydlette_vdr__declaration"
FLOW = "aydlette_vdr__declared_flow"
DIMS = {"fedramp.rule": "vdr"}
BATCH_SOURCE = "plugins.aydlette_vdr.collectors.declarations"

#: The fields whose presence makes a node a declared component. A rationale or a metadata reason alone declares nothing.
DECLARING = ("exposure_intent", "data", "criticality", "agency_scope")

#: A profile's classification: field to dimension name to null (read as stated) or the provider's values to the method's.
Classification = Mapping[str, Mapping[str, Mapping[str, str] | None]]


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
class Read:
    """One field as a node's dimensions state it: whether any of its dimensions is on the node, the method's values read
    from them, what was read through a map, and what was dropped."""

    stated: bool
    values: tuple[str, ...]
    notes: tuple[str, ...]
    problems: tuple[str, ...]


def dimension_names(classification: Classification, fields: tuple[str, ...] = tuple(DECLARED_FIELDS)) -> list[str]:
    """Every dimension the classification reads for the fields, in order, once each."""
    return list(dict.fromkeys(dim for fld in fields for dim in classification.get(fld, {})))


def read_field(dims: Mapping[str, str], fld: str, classification: Classification) -> Read:
    """A field's values on a node through the classification. Data takes comma-separated values from each dimension."""
    allowed = DECLARED_FIELDS[fld]
    stated = False
    values: list[str] = []
    notes: list[str] = []
    problems: list[str] = []
    for dim, mapping in classification.get(fld, {}).items():
        raw = dims.get(dim)
        if raw is None or not raw.strip():
            continue
        stated = True
        items = [i.strip() for i in raw.split(",") if i.strip()] if fld == "data" else [raw.strip()]
        for item in items:
            if allowed is None:
                values.append(item)
            elif mapping is None:
                if item in allowed:
                    values.append(item)
                else:
                    problems.append(f"{dim}={item} is not one of {', '.join(allowed)}; dropped")
            elif item in mapping:
                values.append(mapping[item])
                notes.append(f"{dim}={item} read as {mapping[item]}")
            else:
                problems.append(f"{dim}={item} is not in the profile's classification; dropped")
    return Read(stated, tuple(dict.fromkeys(values)), tuple(notes), tuple(problems))


def _one(read: Read, fld: str) -> tuple[str | None, list[str]]:
    """A single-valued field: its value, or None and a problem when its dimensions disagree."""
    if len(read.values) > 1:
        return None, [f"{fld}: the dimensions state {' and '.join(read.values)}; not declared"]
    return (read.values[0] if read.values else None), []


def declaration_fields(
    node: Node, classification: Classification
) -> tuple[dict[str, Any], list[str], list[str]] | None:
    """The declaration a node's dimensions make, its notes (what was read through a map) and its problems (values
    dropped, fields in disagreement), or None when no declaring dimension is on it."""
    reads = {fld: read_field(node.dimensions, fld, classification) for fld in DECLARED_FIELDS}
    if not any(reads[f].stated for f in DECLARING):
        return None
    notes = [n for r in reads.values() for n in r.notes]
    problems = [p for r in reads.values() for p in r.problems]
    out: dict[str, Any] = {"data": sorted(reads["data"].values, key=DATA_FLAGS.index)}
    for fld in ("exposure_intent", "criticality", "agency_scope", "exposure_rationale"):
        out[fld], disagree = _one(reads[fld], fld)
        problems += disagree
    return out, notes, problems


def build_document(
    nodes: list[Node],
    flows: list[Flow],
    classification: Classification,
    profile: str,
    earlier_declarations: Mapping[str, str] | None = None,
    earlier_flows: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, int]]:
    """The GRIFT batch and the run's counts. `profile` names the profile and version the classification came from; each
    declaration's note records it.

    `earlier_declarations` and `earlier_flows` map the keys of the declarations and declared flows an earlier run wrote
    to their entity ids: one this run does not write again is deleted, so a dimension someone removed stops declaring.
    """
    out_nodes: list[dict[str, Any]] = []
    out_edges: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()

    def edge(from_key: dict[str, Any], to_id: str, etype: str) -> None:
        out_edges.append({
            "entity": {"ref": f"e{len(out_edges)}", "entity_type": "edge", "name": etype, "dimensions": dict(DIMS)},
            "edge": {"from_key": from_key, "to_entity_id": to_id, "edge_type": etype, "properties": {}},
        })  # fmt: skip

    for node in sorted(nodes, key=lambda n: n.entity_id):
        made = declaration_fields(node, classification)
        if made is None:
            continue
        fields, notes, problems = made
        key = {"source": SOURCE, "declaration_key": node.entity_id}
        label = node.name or node.entity_id
        out_nodes.append({
            "entity": {"ref": f"d{len(out_nodes)}", "entity_type": DECLARATION, "dimensions": dict(DIMS),
                       "name": f"Declaration {label}"[:255]},
            "node": {**key, **fields, "classified_by": None, "criticality_judged_by": None,
                     "note": "; ".join([f"From TAP dimensions on {node.entity_type} {label}, read with profile {profile}."]
                                     + problems + notes)},
        })  # fmt: skip
        edge({"entity_type": DECLARATION, "key": key}, node.entity_id, "DECLARES_COMPONENT__aydlette_vdr")
        counts["declarations"] += 1
        counts["declarations_with_problems"] += bool(problems)

    for flow in sorted(flows, key=lambda f: f.entity_id):
        data = read_field(flow.dimensions, "data", classification)
        carries = sorted(data.values, key=DATA_FLAGS.index)
        reason, _ = _one(read_field(flow.dimensions, "metadata_reason", classification), "metadata_reason")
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
        counts["flows_with_problems"] += bool(data.problems)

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
