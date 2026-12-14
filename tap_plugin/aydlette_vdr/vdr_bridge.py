"""aydlette_vdr's results as fedramp_20x_vdr evaluations (scheme `aydlette`). Pure: rows in, a GRIFT batch out.

fedramp_20x_vdr keeps one `vdr_evaluation` per exposure per scheme. An exposure is one finding on one component in one
container under one owner, kept by fedramp_20x_vdr's own `vdr_exposures` collector for every open finding that concerns a
vulnerability. Writing this method's results there puts them on the same grid as any other method that reads
evaluations by scheme.

What is written, per open exposure of a rated finding (several CVEs on one finding combine to the worst, and every
exposure of one finding carries the finding's answer):

* `internet_reachable`, `likely_exploitable` and `pain`, this method's IRV, LEV and PAIN, with the bases of all three
  and the governed profile with its digest in `rationale`.
* `evaluator` is `aydlette_vdr`, the evaluator this plugin registers for the scheme (`apps.py`).
* `evaluated_at` is the finding's first evaluation, carried forward (REQ-DLN-1), or the time the exposure last opened if
  that is later. It is never the run's time, so the deadline FedRAMP's report counts from it does not move each run.

A finding this method rates for the first time also gets a `finding_facts` node of source `aydlette_vdr` that records
its first evaluation. It is written once and never rewritten.

A rated finding with no open exposure gets no evaluation and is counted (`no_exposure`): a finding that names no
vulnerability has none, and neither does one the exposure collector has not reached yet.

What is backed, and so counted by FedRAMP's report as the provider's determination (Sam, 2026-12-13: a rating with a
recorded basis is presented as decided; a default stays the worst case):

* `likely_exploitable`, always. LEV false rests on a prediction below the governed theta or a decided check record, LEV
  true is the worst case; either way the basis is in the finding's basis node.
* `pain`, when it is a level and the reachability it was computed with is itself backed: the finding is reachable, or
  its unreachability is backed (below). A PAIN lowered by an unbacked "not reachable" is not handed over.
* `internet_reachable = false`, only when reconciliation supports it. The component is declared internal, Figure 6
  finds it consistent, a fresh observation found no path, and G4, G5 and G7 pass. The evaluation cites an evidence node
  holding the observers' results. A narrowing or deflection lowers this method's IRV but is not handed over.

PAIN and LEV cite one basis node per finding (`basis:<source>:<key>`) holding each CVE's bases, the profile and its
digest, through `CITES_INPUT` with the factors it backs. The scheme is registered with `accepts_evidence=False`: a
person's evidence backs nothing on this method's evaluations.

A backing that no longer holds is withdrawn. An evaluation written without it carries a delete of the citation an earlier
run may have left, so a component whose reconciliation stops supporting "not reachable" stops being read as backed on
the next run.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime
from typing import Any

from .method.reconcile import ComponentState, perimeter_backed

SCHEME = "aydlette"
SOURCE = "aydlette_vdr"
EVALUATION = "fedramp_20x_vdr__vdr_evaluation"
EVIDENCE = "compliance_core__compliance_evidence"
EVALUATOR = "aydlette_vdr"  # what apps.py registers for the scheme; a factor counts only under this exact value
EXPOSURE = "fedramp_20x_vdr__vdr_exposure"
FINDING = "compliance_core__compliance_finding"
FACTS = "aydlette_vdr__finding_facts"
DESCRIBES = "DESCRIBES_FINDING__aydlette_vdr"
EVALUATES = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
CITES_INPUT = "CITES_INPUT__fedramp_20x_vdr"
DIMS = {"fedramp.rule": "vdr", "vdr.scheme": SCHEME}
#: The exposure's natural key, which an evaluation copies verbatim before its scheme.
KEY_FIELDS = ("finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref")
LEVELS = ("N0", "N1", "N2", "N3", "N4", "N5")


def backs_unreachable(row: dict[str, Any], state: ComponentState | None) -> bool:
    """Whether reconciliation supports `internet_reachable = false` for this row's component.

    Stricter than the method's own answer on purpose. Inside this method "declared internal" is enough to lower
    reachability, because its gates are published beside the rating. Another method reading the grid sees only the
    value and its evidence, not those gates, so a value is handed over as backed only when the observers agree with
    it."""
    return not row["irv"] and row["irv_basis"] == "declared internal" and perimeter_backed(state)


def _evidence_text(state: ComponentState) -> str:
    lines = [f"Declared internal; Figure 6 cell {state.cell}; no fresh observation found a path from the internet."]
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
) -> tuple[dict[str, Any], dict[str, int]]:
    """`exposures` is fedramp_20x_vdr's `open_exposure_rows()`: each open exposure's key fields and its `finding_id`."""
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
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    evidence_keys: dict[str, dict[str, Any]] = {}
    withdrawn: list[dict[str, Any]] = []
    counts = {
        "evaluations": 0,
        "backed_unreachable": 0,
        "backed_lev": 0,
        "backed_pain": 0,
        "irv": 0,
        "lev": 0,
        "no_exposure": 0,
        "first_evaluations": 0,
    }
    basis_written: set[str] = set()

    def edge(etype: str, frm: dict[str, Any], to: dict[str, Any], properties: dict[str, Any] | None = None) -> None:
        edges.append({
            "entity": {"ref": f"e{len(edges)}", "entity_type": "edge", "name": etype, "dimensions": dict(DIMS)},
            "edge": {**frm, **to, "edge_type": etype, "properties": properties or {}},
        })  # fmt: skip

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
        rationale = (
            f"PAIN {pain}. {profile} "
            + " ".join(
                f"[{r.get('vuln_id') or 'no CVE'}] IRV {r['irv']}: {r['irv_basis']}. LEV {r['lev']}: "
                f"{r['lev_basis']}. PAIN {r['pain'] or 'not rated'}: band {r['band']} ({r['band_basis']}), "
                f"criticality {r['criticality']} ({r['classification_basis']})."
                for r in rs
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
        for x in held:
            exposure_key = {f: str(x[f]) for f in KEY_FIELDS}
            key = {**exposure_key, "scheme": SCHEME}
            nodes.append({
                "entity": {"ref": f"v{len(nodes)}", "entity_type": EVALUATION, "dimensions": dict(DIMS),
                           "name": f"aydlette evaluation {first['source_key']}"[:255]},
                "node": {**key, "likely_exploitable": lev, "internet_reachable": irv,
                         "pain": pain if pain in LEVELS else None,
                         "evaluator": EVALUATOR, "evaluated_at": evaluated_at(first_evaluated, x.get("opened_at")),
                         "rationale": rationale},
            })  # fmt: skip
            ev_ref = {"from_key": {"entity_type": EVALUATION, "key": key}}
            edge(EVALUATES, ev_ref, {"to_key": {"entity_type": EXPOSURE, "key": exposure_key}})
            counts["evaluations"] += 1
            counts["irv"] += irv
            counts["lev"] += lev
            # PAIN and LEV, backed by the finding's basis node: LEV always, PAIN when a level computed on backed
            # reachability (the finding is reachable, or its unreachability is backed).
            factors = ["likely_exploitable"] + (["pain"] if pain in LEVELS and (irv or backed) else [])
            bkey = {"source": SOURCE, "source_key": f"basis:{first['finding_source']}:{first['source_key']}"[:512]}
            if fid not in basis_written:
                basis_written.add(fid)
                nodes.append({
                    "entity": {"ref": f"x{len(nodes)}", "entity_type": EVIDENCE, "dimensions": {"fedramp.rule": "vdr"},
                               "name": f"Rating basis {first['source_key']}"[:255]},
                    "node": {**bkey, "name": f"Rating basis {first['source_key']}"[:255], "kind": "other",
                             "description": rationale},
                })  # fmt: skip
            edge(CITES_INPUT, ev_ref, {"to_key": {"entity_type": EVIDENCE, "key": bkey}}, {"factors": factors})
            counts["backed_lev"] += 1
            counts["backed_pain"] += "pain" in factors
            if not backed:
                for cid in cids:
                    # An earlier run may have backed this evaluation. Named by key, so nothing is read here; where no
                    # such citation exists the delete matches nothing and is ignored.
                    withdrawn.append({
                        "edge_type": CITES_INPUT, "from": ev_ref["from_key"],
                        "to": {"entity_type": EVIDENCE, "key": {"source": SOURCE, "source_key": f"reconcile:{cid}"}},
                        "reason": "reconciliation does not back internet_reachable = false for this component",
                    })  # fmt: skip
                continue
            # One evidence node per component, shared by every exposure on it: the evidence is about the component's
            # perimeter, not about any one finding, so a rerun refreshes it once and each evaluation's citation follows.
            for cid in cids:
                state = states[cid]
                ekey = {"source": SOURCE, "source_key": f"reconcile:{cid}"}
                if cid not in evidence_keys:
                    evidence_keys[cid] = ekey
                    nodes.append({
                        "entity": {"ref": f"x{len(nodes)}", "entity_type": EVIDENCE,
                                   "dimensions": {"fedramp.rule": "vdr"},
                                   "name": f"No internet path: {(names or {}).get(cid) or cid}"[:255]},
                        "node": {**ekey, "name": f"No internet path: {(names or {}).get(cid) or cid}"[:255],
                                 "kind": "scanner_output", "description": _evidence_text(state)},
                    })  # fmt: skip
                edge(CITES_INPUT, ev_ref, {"to_key": {"entity_type": EVIDENCE, "key": ekey}},
                     {"factors": ["internet_reachable"]})  # fmt: skip
            counts["backed_unreachable"] += 1

    title = f"aydlette_vdr evaluations ({counts['evaluations']} exposures, {counts['backed_unreachable']} backed)"
    doc: dict[str, Any] = {"metadata": {}, "_reserved": {}, "batches": [{
        "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
        "batch_node": {"source": "plugins.aydlette_vdr.collectors.vdr_evaluations", "name": title,
                       "description": "This method's IRV, LEV and PAIN as fedramp_20x_vdr evaluations of scheme "
                                      "aydlette, each backed by its basis; unreachability backed only by "
                                      "reconciliation evidence."},
        "nodes": nodes, "edges": edges}]}  # fmt: skip
    if withdrawn:
        doc["batches"][0]["deletes"] = {"on_missing": "ignore", "on_tombstoned": "ignore", "nodes": [],
                                        "edges": withdrawn}  # fmt: skip
    return doc, counts
