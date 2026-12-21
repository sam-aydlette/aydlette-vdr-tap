"""aydlette_vdr's results on fedramp_20x_vdr's grid: evaluations of scheme `aydlette` for PAIN, and analysis records for
reachability and exploitability. Pure: rows in, a GRIFT batch out.

fedramp_20x_vdr (0.6.0 and later) keeps one `vdr_evaluation` per exposure per scheme, carrying a method's PAIN only.
Whether an exposure is internet-reachable and likely exploitable are analysis records (`network_reachability`,
`likely_exploitability`): conclusions any analyzer writes about an exposure, resolved to one answer each for every reader,
with no record read as reachable and likely exploitable. An exposure is one finding on one component in one container
under one owner, kept by fedramp_20x_vdr's own `vdr_exposures` collector for every open finding that concerns a
vulnerability.

What is written, per open exposure of a rated finding (several CVEs on one finding combine to the worst, and every
exposure of one finding carries the finding's answer):

* An evaluation: `pain`, `evaluator` `aydlette_vdr` (what `apps.py` registers), the bases of IRV, LEV and PAIN with the
  governed profile and its digest in `rationale`, and the run configuration that produced it. `evaluated_at` is the
  finding's first evaluation, carried forward (REQ-DLN-1), or the time the exposure last opened if that is later, so the
  deadline FedRAMP's report counts from it does not move each run. PAIN is backed (`CITES_INPUT`, factor `pain`, to the
  finding's basis node) when it is a level and the reachability it was computed with rests on evidence: the finding is
  reachable, or its unreachability is backed (below). A PAIN lowered by an unbacked "not reachable" is not handed over.
* A `likely_exploitable` record of analyzer `aydlette_vdr` for every rated exposure: LEV false rests on a prediction below
  the governed theta or a decided check record, LEV true is the worst case. It supersedes fedramp_20x_vdr's KEV/EPSS
  fallback for that exposure.
* A `network_reachability` record only where reachability rests on evidence. `reachable = false` only when
  reconciliation backs it: the component is declared internal, Figure 6 finds it consistent, a fresh observation found no
  path, and G4, G5 and G7 pass. `reachable = true` only where an observer saw a path (an undeclared exposure, or what the
  observers saw on an undeclared component). A fail-safe IRV, a declared exposure no observer confirmed, and a narrowing
  or deflection write no record: no record already reads as reachable, and a `true` from this method would outvote
  another analyzer's evidence that it is not.

Each record carries its proof: `analysis` holds the method's basis, the profile and its digest and the run
configuration, and the record cites the finding's basis node and, for reachability, the evidence node holding the
observers' results (`CITES_ANALYSIS_EVIDENCE`). Each exposure that gets no reachability record is listed with the reason
(`unanalyzed`), so the run's own record tells "not analyzed on evidence" apart from "not looked at".

A finding this method rates for the first time also gets a `finding_facts` node of source `aydlette_vdr` that records
its first evaluation. It is written once and never rewritten. A rated finding with no open exposure gets nothing on
fedramp_20x_vdr's side and is counted (`no_exposure`).

What no longer holds is withdrawn: a record this method wrote earlier and does not write again is deleted, and an
evaluation whose PAIN is no longer backed carries a delete of its earlier `CITES_INPUT`.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from .method.evaluate import NOTHING_DECLARED
from .method.reconcile import ComponentState, perimeter_backed

SCHEME = "aydlette"
SOURCE = "aydlette_vdr"
ANALYZER = "aydlette_vdr"
EVALUATION = "fedramp_20x_vdr__vdr_evaluation"
REACHABILITY = "fedramp_20x_vdr__network_reachability"
EXPLOITABILITY = "fedramp_20x_vdr__likely_exploitability"
EVIDENCE = "compliance_core__compliance_evidence"
EVALUATOR = "aydlette_vdr"  # what apps.py registers for the scheme; PAIN counts only under this exact value
EXPOSURE = "fedramp_20x_vdr__vdr_exposure"
FINDING = "compliance_core__compliance_finding"
FACTS = "aydlette_vdr__finding_facts"
DESCRIBES = "DESCRIBES_FINDING__aydlette_vdr"
EVALUATES = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
CITES_INPUT = "CITES_INPUT__fedramp_20x_vdr"
ANALYZES = "ANALYZES_EXPOSURE__fedramp_20x_vdr"
CITES_ANALYSIS = "CITES_ANALYSIS_EVIDENCE__fedramp_20x_vdr"
DIMS = {"fedramp.rule": "vdr", "vdr.scheme": SCHEME}
RECORD_DIMS = {"fedramp.rule": "vdr"}
#: The exposure's natural key, which an evaluation copies verbatim before its scheme.
KEY_FIELDS = ("finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref")
LEVELS = ("N0", "N1", "N2", "N3", "N4", "N5")
#: The IRV bases that rest on an observed path from the internet.
OBSERVED_PATH = ("undeclared exposure (G4)", f"{NOTHING_DECLARED}: observed ")


def backs_unreachable(row: dict[str, Any], state: ComponentState | None) -> bool:
    """Whether reconciliation supports "not reachable" for this row's component.

    Stricter than the method's own answer on purpose. Inside this method "declared internal" is enough to lower
    reachability, because its gates are published beside the rating. Another reader sees only the record and its
    evidence, not those gates, so "not reachable" is handed over only when the observers agree with it."""
    return not row["irv"] and row["irv_basis"] == "declared internal" and perimeter_backed(state)


def observed_path(row: dict[str, Any]) -> bool:
    """Whether the row's reachability rests on a path an observer saw."""
    basis = str(row["irv_basis"])
    return bool(row["irv"]) and (basis == OBSERVED_PATH[0] or basis.startswith(OBSERVED_PATH[1]))


def record_key(profile_id: str, exposure_key: Mapping[str, str]) -> str:
    """An analysis record's `analyzer_key`: the profile, then the exposure's key fields. Records are grid-wide while a
    profile is an offering's, so each profile states its own, and the resolution takes the worse where they differ."""
    return "|".join([profile_id, *(str(exposure_key[f]) for f in KEY_FIELDS)])


def _evidence_text(state: ComponentState, reachable: bool) -> str:
    lines = (
        [f"Observed reachable; Figure 6 cell {state.cell}."]
        if reachable
        else [f"Declared internal; Figure 6 cell {state.cell}; no fresh observation found a path from the internet."]
    )
    for e in state.evidence:
        lines.append(
            f"- {e['observer']} at {e['observed_at']}: path_found={e['path_found']}, fresh={e['fresh']}, "
            f"allowlisted={e['allowlisted']}; {e['evidence']}"
        )
    return "\n".join(lines)


def evaluated_at(first_evaluated: str, opened_at: str | None) -> str:
    """When this method evaluated an exposure: its finding's first evaluation, carried forward so the deadline FedRAMP's
    report counts from it does not move with every run, but never before the exposure was last opened, since an
    evaluation made before that backs nothing in fedramp_20x_vdr."""
    first = datetime.fromisoformat(first_evaluated)
    if opened_at:
        opened = datetime.fromisoformat(str(opened_at))
        if opened > first:
            return opened.isoformat()
    return first.isoformat()


def build_evaluations(
    rows: list[dict[str, Any]],
    states: dict[str, ComponentState],
    profile_block: dict[str, Any],
    now: datetime,
    exposures: list[dict[str, Any]],
    names: dict[str, str] | None = None,
    run_configuration: Mapping[str, Any] | None = None,
    earlier_records: Mapping[tuple[str, str], str] | None = None,
) -> tuple[dict[str, Any], dict[str, int], list[dict[str, Any]]]:
    """The batch, its counts, and every exposure left with no reachability record and why.

    `exposures` is fedramp_20x_vdr's `open_exposure_rows()`: each open exposure's key fields and its `finding_id`.
    `run_configuration` is the configuration's `id` and `version`, named on each evaluation and record.
    `earlier_records` maps `(entity_type, analyzer_key)` of the records this analyzer wrote earlier with this profile to
    their entity ids: one this run does not write again is deleted."""
    by_finding: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_finding[r["finding_id"]].append(r)
    exposures_of: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for x in exposures:
        if x.get("finding_id"):
            exposures_of[str(x["finding_id"])].append(x)
    profile = (
        f"Profile {profile_block['profile_id']} {profile_block['version']}, sha256 {str(profile_block['sha256'])[:12]}."
    )
    produced_by = {
        "method": ANALYZER,
        "profile": {k: profile_block[k] for k in ("profile_id", "version", "sha256")},
        "run_configuration": dict(run_configuration) if run_configuration else None,
    }
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    evidence_keys: dict[str, dict[str, Any]] = {}
    withdrawn: list[dict[str, Any]] = []
    written: set[tuple[str, str]] = set()
    unanalyzed: list[dict[str, Any]] = []
    counts = {
        "evaluations": 0,
        "backed_pain": 0,
        "reachable_records": 0,
        "unreachable_records": 0,
        "unanalyzed_reachability": 0,
        "lev_records": 0,
        "irv": 0,
        "lev": 0,
        "no_exposure": 0,
        "first_evaluations": 0,
    }
    basis_written: set[str] = set()

    def edge(etype: str, frm: dict[str, Any], to: dict[str, Any], properties: dict[str, Any] | None = None) -> None:
        edges.append({
            "entity": {"ref": f"e{len(edges)}", "entity_type": "edge", "name": etype, "dimensions": dict(RECORD_DIMS)},
            "edge": {**frm, **to, "edge_type": etype, "properties": properties or {}},
        })  # fmt: skip

    def record(etype: str, flag: str, value: bool, analyzer_key: str, label: str, analysis: dict[str, Any],
               exposure_key: dict[str, str], cites: list[dict[str, Any]]) -> None:  # fmt: skip
        key = {"analyzer": ANALYZER, "analyzer_key": analyzer_key}
        nodes.append({
            "entity": {"ref": f"r{len(nodes)}", "entity_type": etype, "dimensions": dict(RECORD_DIMS),
                       "name": label[:255]},
            "node": {**key, flag: value, "analysis": analysis, "analyzed_at": now.isoformat()},
        })  # fmt: skip
        ref = {"from_key": {"entity_type": etype, "key": key}}
        edge(ANALYZES, ref, {"to_key": {"entity_type": EXPOSURE, "key": exposure_key}})
        for ekey in cites:
            edge(CITES_ANALYSIS, ref, {"to_key": {"entity_type": EVIDENCE, "key": ekey}})
        written.add((etype, analyzer_key))

    for fid, rs in sorted(by_finding.items()):
        # The first evaluation, recorded once and never rewritten (REQ-DLN-1). A row carries `now` as its first
        # evaluation when none was recorded; this run is then the first, and a facts node of this plugin's records it.
        first_evaluated = min(str(r["first_evaluated_at"]) for r in rs)
        if first_evaluated == now.isoformat():
            fkey = {
                "source": SOURCE,
                "facts_key": f"first-evaluation:{rs[0]['finding_source']}:{rs[0]['source_key']}"[:512],
            }
            nodes.append({
                "entity": {"ref": f"x{len(nodes)}", "entity_type": FACTS, "dimensions": {"fedramp.rule": "vdr"},
                           "name": f"First evaluation {rs[0]['source_key']}"[:255]},
                "node": {**fkey, "first_evaluated_at": first_evaluated},
            })  # fmt: skip
            edge(DESCRIBES, {"from_key": {"entity_type": FACTS, "key": fkey}},
                 {"to_key": {"entity_type": FINDING, "key": {"source": rs[0]["finding_source"],
                                                              "source_key": rs[0]["source_key"]}}})  # fmt: skip
            counts["first_evaluations"] += 1
        held = exposures_of.get(fid, [])
        if not held:
            counts["no_exposure"] += 1
            continue
        irv, lev = any(r["irv"] for r in rs), any(r["lev"] for r in rs)
        order = ("N0", *LEVELS)  # N0 is the method's own lowest level; a false positive is not rated
        pain = max((r["pain"] for r in rs if r["pain"]), key=order.index, default="not rated")
        first = rs[0]
        bases = [
            {"vuln_id": r.get("vuln_id"), "irv": r["irv"], "irv_basis": r["irv_basis"], "lev": r["lev"],
             "lev_basis": r["lev_basis"], "pain": r["pain"], "band": r["band"], "band_basis": r["band_basis"],
             "criticality": r["criticality"], "classification_basis": r["classification_basis"]}
            for r in rs
        ]  # fmt: skip
        rationale = (
            f"PAIN {pain}. {profile} "
            + " ".join(
                f"[{b['vuln_id'] or 'no CVE'}] IRV {b['irv']}: {b['irv_basis']}. LEV {b['lev']}: "
                f"{b['lev_basis']}. PAIN {b['pain'] or 'not rated'}: band {b['band']} ({b['band_basis']}), "
                f"criticality {b['criticality']} ({b['classification_basis']})."
                for b in bases
            )  # fmt: skip
        )
        # A group (one finding per component, REQ-IRV-6) is backed only when every member's reconciliation backs it.
        cids = sorted({str(r["component_id"]) for r in rs if r.get("component_id")})
        backed = (
            not irv
            and bool(cids)
            and all(r.get("component_id") and str(r["component_id"]) in states for r in rs)
            and all(backs_unreachable(r, states[str(r["component_id"])]) for r in rs)
        )
        observed = irv and any(observed_path(r) for r in rs)
        bkey = {"source": SOURCE, "source_key": f"basis:{first['finding_source']}:{first['source_key']}"[:512]}
        if fid not in basis_written:
            basis_written.add(fid)
            nodes.append({
                "entity": {"ref": f"x{len(nodes)}", "entity_type": EVIDENCE, "dimensions": {"fedramp.rule": "vdr"},
                           "name": f"Rating basis {first['source_key']}"[:255]},
                "node": {**bkey, "name": f"Rating basis {first['source_key']}"[:255], "kind": "other",
                         "description": rationale},
            })  # fmt: skip
        # The evidence about each component's perimeter, shared by every exposure on it, when a record rests on it.
        perimeter: list[dict[str, Any]] = []
        if backed or observed:
            for cid in cids:
                if cid not in states:
                    continue
                ekey = {"source": SOURCE, "source_key": f"reconcile:{cid}"}
                perimeter.append(ekey)
                if cid not in evidence_keys:
                    evidence_keys[cid] = ekey
                    title = "Observed reachable" if observed else "No internet path"
                    label = f"{title}: {(names or {}).get(cid) or cid}"[:255]
                    nodes.append({
                        "entity": {"ref": f"x{len(nodes)}", "entity_type": EVIDENCE,
                                   "dimensions": {"fedramp.rule": "vdr"}, "name": label},
                        "node": {**ekey, "name": label, "kind": "scanner_output",
                                 "description": _evidence_text(states[cid], observed)},
                    })  # fmt: skip
        for x in held:
            exposure_key = {f: str(x[f]) for f in KEY_FIELDS}
            key = {**exposure_key, "scheme": SCHEME}
            analyzer_key = record_key(profile_block["profile_id"], exposure_key)
            node: dict[str, Any] = {
                **key, "pain": pain if pain in LEVELS else None, "evaluator": EVALUATOR,
                "evaluated_at": evaluated_at(first_evaluated, x.get("opened_at")), "rationale": rationale,
            }  # fmt: skip
            if run_configuration:
                node["run_configuration_id"] = str(run_configuration["id"])
                node["run_configuration_version"] = run_configuration["version"]
            nodes.append({
                "entity": {"ref": f"v{len(nodes)}", "entity_type": EVALUATION, "dimensions": dict(DIMS),
                           "name": f"aydlette evaluation {first['source_key']}"[:255]},
                "node": node,
            })  # fmt: skip
            ev_ref = {"from_key": {"entity_type": EVALUATION, "key": key}}
            edge(EVALUATES, ev_ref, {"to_key": {"entity_type": EXPOSURE, "key": exposure_key}})
            counts["evaluations"] += 1
            counts["irv"] += irv
            counts["lev"] += lev
            if pain in LEVELS and (irv or backed):
                edge(CITES_INPUT, ev_ref, {"to_key": {"entity_type": EVIDENCE, "key": bkey}}, {"factors": ["pain"]})
                counts["backed_pain"] += 1
            else:
                # An earlier run may have backed this PAIN. Named by key, so nothing is read here; where no such
                # citation exists the delete matches nothing and is ignored.
                withdrawn.append({
                    "edge_type": CITES_INPUT, "from": ev_ref["from_key"], "to": {"entity_type": EVIDENCE, "key": bkey},
                    "reason": "PAIN is not a level computed on reachability that rests on evidence",
                })  # fmt: skip

            analysis = {**produced_by, "finding": first["source_key"], "bases": bases}
            record(EXPLOITABILITY, "likely_exploitable", lev, analyzer_key,
                   f"aydlette LEV {lev} {first['source_key']}", {**analysis, "likely_exploitable": lev},
                   exposure_key, [bkey])  # fmt: skip
            counts["lev_records"] += 1
            if backed or observed:
                record(REACHABILITY, "reachable", observed, analyzer_key,
                       f"aydlette {'reachable' if observed else 'not reachable'} {first['source_key']}",
                       {**analysis, "reachable": observed}, exposure_key, [bkey, *perimeter])  # fmt: skip
                counts["reachable_records" if observed else "unreachable_records"] += 1
            else:
                irv_bases = sorted({str(r["irv_basis"]) for r in rs})
                reason = (
                    f"reachable on {'; '.join(irv_bases)}, not on a path an observer saw"
                    if irv
                    else f"not reachable on {'; '.join(irv_bases)}, which reconciliation does not back"
                )
                unanalyzed.append({"exposure_id": str(x.get("exposure_id") or ""), "finding": first["source_key"],
                                   "irv": irv, "reason": reason})  # fmt: skip
                counts["unanalyzed_reachability"] += 1

    retired = [
        {"entity_id": eid, "entity_type": etype, "reason": "this method no longer states it"}
        for (etype, akey), eid in sorted((earlier_records or {}).items())
        if (etype, akey) not in written
    ]
    counts["records_retired"] = len(retired)
    title = (
        f"aydlette_vdr evaluations ({counts['evaluations']} exposures, {counts['reachable_records']} reachable and "
        f"{counts['unreachable_records']} not reachable on evidence)"
    )
    doc: dict[str, Any] = {"metadata": {}, "_reserved": {}, "batches": [{
        "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
        "batch_node": {"source": "plugins.aydlette_vdr.collectors.vdr_evaluations", "name": title,
                       "description": "This method's PAIN as fedramp_20x_vdr evaluations of scheme aydlette, and its "
                                      "reachability and exploitability as analysis records of analyzer aydlette_vdr, "
                                      "each citing its basis; reachability only where it rests on evidence."},
        "nodes": nodes, "edges": edges}]}  # fmt: skip
    if withdrawn or retired:
        doc["batches"][0]["deletes"] = {"on_missing": "ignore", "on_tombstoned": "ignore", "nodes": retired,
                                        "edges": withdrawn}  # fmt: skip
    return doc, counts, unanalyzed
