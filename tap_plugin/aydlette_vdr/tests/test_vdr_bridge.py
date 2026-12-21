"""aydlette_vdr results on fedramp_20x_vdr's grid: PAIN evaluations and analysis records, what is written, what is
backed, and what the run says it left out."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tap_plugin.aydlette_vdr import vdr_bridge as vb
from tap_plugin.aydlette_vdr.method.reconcile import ComponentState

NOW = datetime(2026, 11, 18, tzinfo=UTC)
PROFILE = {"profile_id": "p", "version": "1", "sha256": "ab" * 32}


RECORDED = "2026-11-01T00:00:00+00:00"  # a first evaluation an earlier run recorded


def row(fid="f1", cid="c1", irv=False, basis="declared internal", lev=False, pain="N2", vuln=None, first=RECORDED):
    return {"finding_id": fid, "first_evaluated_at": first, "finding_source": "scan", "source_key": f"k-{fid}", "component_id": cid, "irv": irv,
            "irv_basis": basis, "lev": lev, "lev_basis": "below theta", "pain": pain, "band": "high", "band_basis": "CVSS base score 7.5", "criticality": "high", "classification_basis": "declared high",
            "vuln_id": vuln}  # fmt: skip


def state(cell="consistent", path=False, intent="internal", g4=(), g5=(), g7=()):
    return ComponentState(component="c1", intent=intent, observed_path=path, cell=cell, publicly_exposed=False,
                          suggested_intent="internal", g4=list(g4), g5=list(g5), g7=list(g7), queue=[],
                          inherited_data=(), evidence=[{"observer": "outside-in", "observed_at": "t", "path_found": False,
                                                        "fresh": True, "allowlisted": False, "evidence": "probe"}])  # fmt: skip


def exposure(fid="f1", container=""):
    return {"exposure_id": f"x-{fid}-{container}", "finding_id": fid, "finding_source": "scan",
            "finding_source_key": f"k-{fid}", "component_ref": "", "owner_kind": "none", "owner_ref": "",
            "container_ref": container}  # fmt: skip


def kinds(doc, etype):
    b = doc["batches"][0]
    return [n for n in b["nodes"] if n["entity"]["entity_type"] == etype] + [
        e for e in b["edges"] if e["edge"]["edge_type"] == etype]  # fmt: skip


def build(rows, states, exposures, **kw):
    """The batch and its counts; the unanalyzed list is checked where it matters."""
    doc, counts, _ = vb.build_evaluations(rows, states, PROFILE, NOW, exposures, **kw)
    return doc, counts


def reachability(doc):
    """`reachable` of each network_reachability record, by analyzer_key."""
    return {n["node"]["analyzer_key"]: n["node"]["reachable"] for n in kinds(doc, vb.REACHABILITY)}


def exploitability(doc):
    return {n["node"]["analyzer_key"]: n["node"]["likely_exploitable"] for n in kinds(doc, vb.EXPLOITABILITY)}


def cited(doc, etype):
    """The evidence keys each record of `etype` cites, by analyzer_key."""
    out: dict[str, list[str]] = {}
    for e in kinds(doc, vb.CITES_ANALYSIS):
        if e["edge"]["from_key"]["entity_type"] == etype:
            out.setdefault(e["edge"]["from_key"]["key"]["analyzer_key"], []).append(
                e["edge"]["to_key"]["key"]["source_key"]
            )
    return out


def reconcile(doc):
    return [n for n in kinds(doc, vb.EVIDENCE) if n["node"]["source_key"].startswith("reconcile:")]


def pain_backed(doc):
    return [c for c in kinds(doc, vb.CITES_INPUT) if c["edge"]["properties"] == {"factors": ["pain"]}]


KEY = "p|scan|k-f1||none||"  # the analyzer_key of exposure() under profile p


@pytest.mark.spec("req-aydlette-vdr-bridge-1")
def test_reconciled_internal_component_is_handed_over_as_not_reachable_with_evidence():
    doc, counts = build([row()], {"c1": state()}, [exposure()], run_configuration={"id": "rc-1", "version": 3})
    (ev,) = kinds(doc, vb.EVALUATION)
    assert ev["node"]["pain"] == "N2" and "PAIN N2" in ev["node"]["rationale"]
    assert "internet_reachable" not in ev["node"] and "likely_exploitable" not in ev["node"]  # PAIN only (0.6.0)
    assert ev["node"]["scheme"] == "aydlette" and ev["entity"]["dimensions"]["vdr.scheme"] == "aydlette"
    # The evaluator is the registered one, exactly: fedramp_20x_vdr counts PAIN only under it.
    assert ev["node"]["evaluator"] == vb.EVALUATOR == "aydlette_vdr" and "Profile p 1" in ev["node"]["rationale"]
    assert (ev["node"]["run_configuration_id"], ev["node"]["run_configuration_version"]) == ("rc-1", 3)
    (evaluates,) = kinds(doc, vb.EVALUATES)
    assert evaluates["edge"]["to_key"] == {"entity_type": vb.EXPOSURE, "key": {f: exposure()[f] for f in vb.KEY_FIELDS}}
    assert {**evaluates["edge"]["to_key"]["key"], "scheme": "aydlette"} == evaluates["edge"]["from_key"]["key"]
    assert len(pain_backed(doc)) == 1  # PAIN on backed reachability
    assert reachability(doc) == {KEY: False}
    (rec,) = kinds(doc, vb.REACHABILITY)
    assert rec["node"]["analyzer"] == "aydlette_vdr" and rec["node"]["analyzed_at"] == NOW.isoformat()
    proof = rec["node"]["analysis"]
    assert proof["profile"] == {"profile_id": "p", "version": "1", "sha256": "ab" * 32}
    assert (
        proof["run_configuration"] == {"id": "rc-1", "version": 3}
        and proof["bases"][0]["irv_basis"] == "declared internal"
    )
    assert sorted(cited(doc, vb.REACHABILITY)[KEY]) == ["basis:scan:k-f1", "reconcile:c1"]
    (analyzes,) = [e for e in kinds(doc, vb.ANALYZES) if e["edge"]["from_key"]["entity_type"] == vb.REACHABILITY]
    assert analyzes["edge"]["to_key"] == evaluates["edge"]["to_key"]
    (evidence,) = reconcile(doc)
    assert evidence["node"]["source_key"] == "reconcile:c1" and "Declared internal" in evidence["node"]["description"]
    assert counts["unreachable_records"] == 1 and counts["unanalyzed_reachability"] == 0


@pytest.mark.spec("req-aydlette-vdr-bridge-2")
def test_no_reachability_record_without_clean_reconciliation_and_the_run_says_why():
    for st in (state(g7=["stale"]), state(cell="unobserved", path=None), state(g5=["conflict"]), None):
        doc, counts, unanalyzed = vb.build_evaluations([row()], {"c1": st} if st else {}, PROFILE, NOW, [exposure()])
        assert reachability(doc) == {} and counts["unreachable_records"] == 0
        assert unanalyzed == [{"exposure_id": "x-f1-", "finding": "k-f1", "irv": False,
                               "reason": "not reachable on declared internal, which reconciliation does not back"}]  # fmt: skip
        assert exploitability(doc) == {KEY: False}  # LEV is handed over regardless


@pytest.mark.spec("req-aydlette-vdr-bridge-3")
def test_a_disposition_lowers_reachability_and_pain_here_but_is_not_handed_over():
    doc, counts, unanalyzed = vb.build_evaluations([row(basis="deflection d1")], {"c1": state()}, PROFILE, NOW,
                                                   [exposure()])  # fmt: skip
    assert reachability(doc) == {} and not pain_backed(doc)  # PAIN computed on unbacked reachability is not backed
    assert exploitability(doc) == {KEY: False}
    assert unanalyzed[0]["reason"] == "not reachable on deflection d1, which reconciliation does not back"
    assert (counts["lev_records"], counts["backed_pain"]) == (1, 0)


@pytest.mark.spec("req-aydlette-vdr-bridge-8")
def test_pain_and_lev_are_handed_over_with_the_findings_basis():
    # Reachable: PAIN backed and LEV recorded, both citing one basis node per finding naming the profile and the bases.
    rows = [row("f1", irv=True, basis="declared public-backed", lev=True, pain="N4")]
    doc, counts = build(rows, {}, [exposure("f1", "a"), exposure("f1", "b")])
    assert len(pain_backed(doc)) == 2
    (basis,) = [n for n in kinds(doc, vb.EVIDENCE) if n["node"]["source_key"] == "basis:scan:k-f1"]
    assert "Profile p 1" in basis["node"]["description"] and "LEV True: below theta" in basis["node"]["description"]
    assert all(e["node"]["pain"] == "N4" for e in kinds(doc, vb.EVALUATION))
    assert set(exploitability(doc).values()) == {True} and all(v == ["basis:scan:k-f1"]
                                                                  for v in cited(doc, vb.EXPLOITABILITY).values())  # fmt: skip
    assert (counts["backed_pain"], counts["lev_records"]) == (2, 2)
    # Declared internal but G7 fails: unreachability unbacked, so the PAIN computed on it is not handed over.
    doc, counts = build([row()], {"c1": state(g7=["stale"])}, [exposure()])
    assert not pain_backed(doc) and counts["backed_pain"] == 0
    # Not rated (a false positive): no PAIN stored or backed.
    doc, _ = build([row(irv=True, basis="x", pain=None)], {}, [exposure()])
    assert kinds(doc, vb.EVALUATION)[0]["node"]["pain"] is None and not pain_backed(doc)


@pytest.mark.spec("req-aydlette-vdr-bridge-4")
def test_several_cves_on_one_finding_combine_to_the_worst():
    rows = [row(vuln="a", pain="N2"), row(vuln="b", irv=True, basis="declared public-edge", lev=True, pain="N4")]
    doc, counts = build(rows, {"c1": state()}, [exposure()])
    (ev,) = kinds(doc, vb.EVALUATION)
    assert "PAIN N4" in ev["node"]["rationale"] and exploitability(doc) == {KEY: True}
    assert reachability(doc) == {}  # declared public-edge, no observed path: the worst case stands without a record
    assert counts == {"evaluations": 1, "backed_pain": 1, "reachable_records": 0, "unreachable_records": 0,
                      "unanalyzed_reachability": 1, "lev_records": 1, "irv": 1, "lev": 1, "no_exposure": 0,
                      "first_evaluations": 0, "records_retired": 0}  # fmt: skip


@pytest.mark.spec("req-aydlette-vdr-bridge-5")
def test_one_evidence_node_per_component():
    doc, counts = build([row("f1"), row("f2")], {"c1": state()}, [exposure("f1"), exposure("f2")])
    assert len(reconcile(doc)) == 1 and counts["unreachable_records"] == 2


@pytest.mark.spec("req-aydlette-vdr-bridge-6")
def test_one_evaluation_and_one_record_each_per_open_exposure_and_none_without_one():
    # f1 runs in two containers: two exposures, each with the finding's answer. f2 has no exposure.
    held = [exposure("f1", "c-a"), exposure("f1", "c-b")]
    doc, counts = build([row("f1"), row("f2")], {"c1": state()}, held)
    written = kinds(doc, vb.EVALUATION)
    assert sorted(e["node"]["container_ref"] for e in written) == ["c-a", "c-b"]
    assert {e["node"]["finding_source_key"] for e in written} == {"k-f1"}
    assert sorted(reachability(doc)) == ["p|scan|k-f1||none||c-a", "p|scan|k-f1||none||c-b"]
    assert len(exploitability(doc)) == 2 and len(reconcile(doc)) == 1
    assert (counts["evaluations"], counts["unreachable_records"], counts["no_exposure"]) == (2, 2, 1)


@pytest.mark.spec("req-aydlette-vdr-bridge-7")
def test_what_no_longer_holds_is_withdrawn():
    # f1 is backed. f2's component still reads "not reachable", but G7 now fails: no reachability record is written
    # for it, the one an earlier run wrote is deleted, and so is its earlier PAIN citation.
    rows = [row("f1", cid="c1"), row("f2", cid="c2")]
    earlier = {(vb.REACHABILITY, "p|scan|k-f2||none||"): "r-2", (vb.REACHABILITY, KEY): "r-1"}
    doc, counts = build(rows, {"c1": state(), "c2": state(g7=["stale"])}, [exposure("f1"), exposure("f2")],
                        earlier_records=earlier)  # fmt: skip
    deletes = doc["batches"][0]["deletes"]
    assert deletes["on_missing"] == "ignore"
    assert [(n["entity_type"], n["entity_id"]) for n in deletes["nodes"]] == [(vb.REACHABILITY, "r-2")]
    (gone,) = deletes["edges"]
    assert gone["edge_type"] == vb.CITES_INPUT and gone["from"]["key"]["finding_source_key"] == "k-f2"
    assert gone["to"] == {
        "entity_type": vb.EVIDENCE,
        "key": {"source": "aydlette_vdr", "source_key": "basis:scan:k-f2"},
    }
    assert counts["records_retired"] == 1
    # With everything still stated and backed there is nothing to withdraw.
    doc, _ = build([row("f1")], {"c1": state()}, [exposure("f1")], earlier_records={(vb.REACHABILITY, KEY): "r-1"})
    assert "deletes" not in doc["batches"][0]


@pytest.mark.spec("req-aydlette-vdr-bridge-9")
def test_reachable_is_handed_over_only_on_an_observed_path():
    observed = [row(irv=True, basis="undeclared exposure (G4)"), row("f2", irv=True,
                basis="nothing declared: observed public-edge")]  # fmt: skip
    seen = state(cell="contradicted", path=True, g4=["undeclared"])
    doc, counts, unanalyzed = vb.build_evaluations(observed, {"c1": seen}, PROFILE, NOW, [exposure(), exposure("f2")])
    assert set(reachability(doc).values()) == {True} and counts["reachable_records"] == 2 and unanalyzed == []
    (evidence,) = reconcile(doc)
    assert evidence["node"]["description"].startswith("Observed reachable")
    # Fail-safe and declared exposure: reachable here, but no record, and the run says why.
    for basis in ("unresolved (fail-safe)", "no exposure_intent (G5)", "declared public-edge"):
        doc, counts, unanalyzed = vb.build_evaluations([row(irv=True, basis=basis)], {}, PROFILE, NOW, [exposure()])
        assert reachability(doc) == {}
        assert unanalyzed[0]["reason"] == f"reachable on {basis}, not on a path an observer saw"


@pytest.mark.spec("req-aydlette-vdr-bridge-10")
def test_each_profile_states_its_own_records():
    other = {**PROFILE, "profile_id": "q"}
    doc, _, _ = vb.build_evaluations([row()], {"c1": state()}, other, NOW, [exposure()],
                                     earlier_records={(vb.REACHABILITY, "q|scan|k-f1||none||"): "r-q"})  # fmt: skip
    assert reachability(doc) == {"q|scan|k-f1||none||": False}
    assert "deletes" not in doc["batches"][0]  # profile p's records are not this run's to delete


@pytest.mark.spec("req-aydlette-vdr-clock-7")
def test_the_first_evaluation_is_recorded_once_and_carried_into_evaluated_at():
    # No first evaluation recorded: this run is the first. A facts node records it, against the finding's own key, and
    # the evaluation is dated by it.
    doc, counts = build([row(first=NOW.isoformat())], {"c1": state()}, [exposure()])
    (facts,) = [n for n in doc["batches"][0]["nodes"] if n["entity"]["entity_type"] == vb.FACTS]
    assert facts["node"] == {"source": "aydlette_vdr", "facts_key": "first-evaluation:scan:k-f1",
                             "first_evaluated_at": NOW.isoformat()}  # fmt: skip
    (describes,) = kinds(doc, vb.DESCRIBES)
    assert describes["edge"]["to_key"] == {"entity_type": vb.FINDING, "key": {"source": "scan", "source_key": "k-f1"}}
    assert counts["first_evaluations"] == 1
    assert kinds(doc, vb.EVALUATION)[0]["node"]["evaluated_at"] == NOW.isoformat()
    # Recorded earlier: nothing new is written, and the evaluation keeps the recorded time, not this run's (C10).
    doc, counts = build([row()], {"c1": state()}, [exposure()])
    assert counts["first_evaluations"] == 0 and not kinds(doc, vb.FACTS)
    assert kinds(doc, vb.EVALUATION)[0]["node"]["evaluated_at"] == RECORDED


@pytest.mark.spec("req-aydlette-vdr-clock-7")
def test_an_exposure_opened_after_the_first_evaluation_is_evaluated_from_its_opening():
    # fedramp_20x_vdr counts an evaluation only if it is dated at or after the exposure last opened.
    reopened = {**exposure(), "opened_at": "2026-11-10T00:00:00+00:00"}
    doc, _ = build([row()], {"c1": state()}, [reopened])
    assert kinds(doc, vb.EVALUATION)[0]["node"]["evaluated_at"] == "2026-11-10T00:00:00+00:00"


@pytest.mark.spec("req-aydlette-vdr-irv-8")
def test_a_group_is_backed_only_when_every_member_is():
    rows = [row(cid="c1"), row(cid="c2")]
    both = {"c1": state(), "c2": state()}
    doc, counts = build(rows, both, [exposure()])
    assert counts["unreachable_records"] == 1 and len(reconcile(doc)) == 2
    doc, counts = build(rows, {**both, "c2": state(g7=["stale"])}, [exposure()])
    assert counts["unreachable_records"] == 0 and reachability(doc) == {} and not pain_backed(doc)
