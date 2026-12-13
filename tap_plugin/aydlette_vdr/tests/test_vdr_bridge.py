"""aydlette_vdr results as fedramp_20x_vdr evaluations: what is written, and what is backed."""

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


@pytest.mark.spec("req-aydlette-vdr-bridge-1")
def test_reconciled_internal_component_backs_unreachable_with_evidence():
    doc, counts = vb.build_evaluations([row()], {"c1": state()}, PROFILE, NOW, [exposure()])
    (ev,) = kinds(doc, vb.EVALUATION)
    assert (
        ev["node"]["internet_reachable"] is False
        and ev["node"]["pain"] is None
        and "PAIN N2" in ev["node"]["rationale"]
    )
    assert ev["node"]["scheme"] == "aydlette" and ev["entity"]["dimensions"]["vdr.scheme"] == "aydlette"
    # The evaluator is the registered one, exactly: fedramp_20x_vdr counts a factor only under it.
    assert ev["node"]["evaluator"] == vb.EVALUATOR == "aydlette_vdr" and "Profile p 1" in ev["node"]["rationale"]
    (evaluates,) = kinds(doc, vb.EVALUATES)
    assert evaluates["edge"]["to_key"] == {"entity_type": vb.EXPOSURE, "key": {f: exposure()[f] for f in vb.KEY_FIELDS}}
    assert {**evaluates["edge"]["to_key"]["key"], "scheme": "aydlette"} == evaluates["edge"]["from_key"]["key"]
    (cites,) = kinds(doc, vb.CITES_INPUT)
    assert cites["edge"]["properties"] == {"factors": ["internet_reachable"]}
    (evidence,) = kinds(doc, vb.EVIDENCE)
    assert cites["edge"]["to_key"]["key"] == {"source": "aydlette_vdr", "source_key": "reconcile:c1"}
    assert evidence["node"]["source_key"] == "reconcile:c1"
    assert counts["backed_unreachable"] == 1


@pytest.mark.spec("req-aydlette-vdr-bridge-2")
def test_nothing_is_backed_without_clean_reconciliation():
    for st in (state(g7=["stale"]), state(cell="unobserved", path=None), state(g5=["conflict"]), None):
        doc, counts = vb.build_evaluations([row()], {"c1": st} if st else {}, PROFILE, NOW, [exposure()])
        assert counts["backed_unreachable"] == 0 and not kinds(doc, vb.CITES_INPUT)
        assert kinds(doc, vb.EVALUATION)[0]["node"]["internet_reachable"] is False  # recorded, not backed


@pytest.mark.spec("req-aydlette-vdr-bridge-3")
def test_dispositions_and_lev_are_recorded_but_never_backed():
    doc, _ = vb.build_evaluations([row(basis="deflection d1")], {"c1": state()}, PROFILE, NOW, [exposure()])
    assert not kinds(doc, vb.CITES_INPUT)
    assert kinds(doc, vb.EVALUATION)[0]["node"]["likely_exploitable"] is False


@pytest.mark.spec("req-aydlette-vdr-bridge-4")
def test_several_cves_on_one_finding_combine_to_the_worst():
    rows = [row(vuln="a", pain="N2"), row(vuln="b", irv=True, basis="declared public-edge", lev=True, pain="N4")]
    doc, counts = vb.build_evaluations(rows, {"c1": state()}, PROFILE, NOW, [exposure()])
    (ev,) = kinds(doc, vb.EVALUATION)
    assert (
        ev["node"]["internet_reachable"] and ev["node"]["likely_exploitable"] and "PAIN N4" in ev["node"]["rationale"]
    )
    assert counts == {"evaluations": 1, "backed_unreachable": 0, "irv": 1, "lev": 1, "no_exposure": 0,
                      "first_evaluations": 0}  # fmt: skip


@pytest.mark.spec("req-aydlette-vdr-bridge-5")
def test_one_evidence_node_per_component():
    doc, counts = vb.build_evaluations(
        [row("f1"), row("f2")], {"c1": state()}, PROFILE, NOW, [exposure("f1"), exposure("f2")]
    )
    assert len(kinds(doc, vb.EVIDENCE)) == 1 and counts["backed_unreachable"] == 2


@pytest.mark.spec("req-aydlette-vdr-bridge-6")
def test_one_evaluation_per_open_exposure_and_none_without_one():
    # f1 runs in two containers: two exposures, two evaluations with the finding's answer. f2 has no exposure.
    held = [exposure("f1", "c-a"), exposure("f1", "c-b")]
    doc, counts = vb.build_evaluations([row("f1"), row("f2")], {"c1": state()}, PROFILE, NOW, held)
    written = kinds(doc, vb.EVALUATION)
    assert sorted(e["node"]["container_ref"] for e in written) == ["c-a", "c-b"]
    assert {e["node"]["finding_source_key"] for e in written} == {"k-f1"}
    assert len(kinds(doc, vb.CITES_INPUT)) == 2 and len(kinds(doc, vb.EVIDENCE)) == 1
    assert counts == {"evaluations": 2, "backed_unreachable": 2, "irv": 0, "lev": 0, "no_exposure": 1,
                      "first_evaluations": 0}  # fmt: skip


@pytest.mark.spec("req-aydlette-vdr-bridge-7")
def test_an_evaluation_written_unbacked_withdraws_an_earlier_citation():
    # f1 is backed. f2's component still reads "not reachable", but G7 now fails: its evaluation is written unbacked
    # and deletes the citation a run before the gate failed would have left.
    rows = [row("f1", cid="c1"), row("f2", cid="c2")]
    doc, counts = vb.build_evaluations(
        rows, {"c1": state(), "c2": state(g7=["stale"])}, PROFILE, NOW, [exposure("f1"), exposure("f2")]
    )
    assert counts["backed_unreachable"] == 1 and len(kinds(doc, vb.CITES_INPUT)) == 1
    deletes = doc["batches"][0]["deletes"]
    assert (deletes["on_missing"], deletes["nodes"]) == ("ignore", [])
    (gone,) = deletes["edges"]
    assert gone["edge_type"] == vb.CITES_INPUT and gone["from"]["key"]["finding_source_key"] == "k-f2"
    assert gone["to"] == {"entity_type": vb.EVIDENCE, "key": {"source": "aydlette_vdr", "source_key": "reconcile:c2"}}
    # With every evaluation backed there is nothing to withdraw.
    doc, _ = vb.build_evaluations([row("f1")], {"c1": state()}, PROFILE, NOW, [exposure("f1")])
    assert "deletes" not in doc["batches"][0]


@pytest.mark.spec("req-aydlette-vdr-clock-7")
def test_the_first_evaluation_is_recorded_once_and_carried_into_evaluated_at():
    # No first evaluation recorded: this run is the first. A facts node records it, against the finding's own key, and
    # the evaluation is dated by it.
    doc, counts = vb.build_evaluations([row(first=NOW.isoformat())], {"c1": state()}, PROFILE, NOW, [exposure()])
    (facts,) = [n for n in doc["batches"][0]["nodes"] if n["entity"]["entity_type"] == vb.FACTS]
    assert facts["node"] == {"source": "aydlette_vdr", "facts_key": "first-evaluation:scan:k-f1",
                             "first_evaluated_at": NOW.isoformat()}  # fmt: skip
    (describes,) = kinds(doc, vb.DESCRIBES)
    assert describes["edge"]["to_key"] == {"entity_type": vb.FINDING, "key": {"source": "scan", "source_key": "k-f1"}}
    assert counts["first_evaluations"] == 1
    assert kinds(doc, vb.EVALUATION)[0]["node"]["evaluated_at"] == NOW.isoformat()
    # Recorded earlier: nothing new is written, and the evaluation keeps the recorded time, not this run's (C10).
    doc, counts = vb.build_evaluations([row()], {"c1": state()}, PROFILE, NOW, [exposure()])
    assert counts["first_evaluations"] == 0 and not kinds(doc, vb.FACTS)
    assert kinds(doc, vb.EVALUATION)[0]["node"]["evaluated_at"] == RECORDED


@pytest.mark.spec("req-aydlette-vdr-clock-7")
def test_an_exposure_opened_after_the_first_evaluation_is_evaluated_from_its_opening():
    # fedramp_20x_vdr counts an evaluation only if it is dated at or after the exposure last opened.
    reopened = {**exposure(), "opened_at": "2026-11-10T00:00:00+00:00"}
    doc, _ = vb.build_evaluations([row()], {"c1": state()}, PROFILE, NOW, [reopened])
    assert kinds(doc, vb.EVALUATION)[0]["node"]["evaluated_at"] == "2026-11-10T00:00:00+00:00"


@pytest.mark.spec("req-aydlette-vdr-irv-8")
def test_a_group_is_backed_only_when_every_member_is():
    rows = [row(cid="c1"), row(cid="c2")]
    both = {"c1": state(), "c2": state()}
    doc, counts = vb.build_evaluations(rows, both, PROFILE, NOW, [exposure()])
    assert counts["backed_unreachable"] == 1 and len(kinds(doc, vb.CITES_INPUT)) == 2
    doc, counts = vb.build_evaluations(rows, {**both, "c2": state(g7=["stale"])}, PROFILE, NOW, [exposure()])
    assert counts["backed_unreachable"] == 0 and not kinds(doc, vb.CITES_INPUT)
    assert len(doc["batches"][0]["deletes"]["edges"]) == 2  # each member's earlier citation is withdrawn
