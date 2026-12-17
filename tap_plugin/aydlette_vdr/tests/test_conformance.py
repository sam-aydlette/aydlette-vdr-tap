"""Appendix B conformance tests that the method decides on its own (no observer, no build), run on the pure core.

Each test is named for its row in Appendix B of "Vulnerability Evidence as a Product" (samaydlette.com, 2026-10-23). Tests
that need an observer, a signed build or a live system (T2, T3, T17, T20, T27, T42, T51, T52, T72 to T74, among others) are
not here: they are the pipeline's, not the method's. Timeframes are the Class C VDR-TFR-PVR cells; the method reads
whatever the pinned rules say, so the numbers only make the tests concrete.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest

from tap_plugin.aydlette_vdr.method import profile as prof
from tap_plugin.aydlette_vdr.method.evaluate import (
    NO_CHECK_RECORD,
    PRECONDITION_UNRESOLVED,
    Chain,
    CheckRecord,
    Declaration,
    Disposition,
    Finding,
    evaluate,
    feed_status,
)

LEVELS = ("N1", "N2", "N3", "N4", "N5")
NOW = datetime(2026, 11, 18, 12, tzinfo=UTC)
TODAY = NOW.date()
CLASS_C = {  # (pain, column) -> hours
    ("N5", "lev_irv"): 48, ("N5", "lev_nirv"): 96, ("N5", "nlev"): 384,
    ("N4", "lev_irv"): 96, ("N4", "lev_nirv"): 192, ("N4", "nlev"): 1536,
    ("N3", "lev_irv"): 384, ("N3", "lev_nirv"): 768, ("N3", "nlev"): 3072,
    ("N2", "lev_irv"): 1152, ("N2", "lev_nirv"): 3072, ("N2", "nlev"): 4608,
}  # fmt: skip
MAX_OVERDUE = 192 * 24
BASE = {"profile_id": "test", "version": "1", "theta": 0.10, "theta_rationale": "test value"}
NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOCAL_AVAIL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
AVAIL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"  # the HTTP/2 flood scenario: availability only


def P(**over):  # noqa: N802
    return prof.validate({**BASE, **over}, LEVELS)


def ev(
    finding=None, decls=(), disps=(), profile=None, now=NOW, check_record=None, chain=None, feed_gaps=(), window=None,
    observed=None,
):  # fmt: skip
    return evaluate(
        finding or Finding("f", first_detected_at=NOW - timedelta(days=1)),
        list(decls),
        list(disps),
        profile or P(),
        now=now,
        timeframe_hours=lambda p, c: CLASS_C.get((p, c)),
        max_overdue_hours=MAX_OVERDUE,
        top_level="N5",
        check_record=check_record,
        chain=chain,
        feed_gaps=feed_gaps,
        evaluation_window_hours=window,
        observed=observed,
    )


def D(intent="public-edge", data=("internal",), **kw):  # noqa: N802
    return Declaration("comp", exposure_intent=intent, data=tuple(data), **kw)


def F(**kw):  # noqa: N802
    kw.setdefault("first_detected_at", NOW - timedelta(days=1))
    return Finding("f", **kw)


def disp(kind, **kw):
    kw.setdefault("review_by", TODAY + timedelta(days=30))
    kw.setdefault("decided_by", "owner")
    kw.setdefault("decided_on", TODAY - timedelta(days=1))
    return Disposition(f"d-{kind}", kind, reason="r", **kw)


# ---------------------------------------------------------------------------------------------------- reachability, G4/G5
@pytest.mark.spec("req-aydlette-vdr-reconcile-1")
def test_t1_declared_internal_with_observed_path_fails_g4_and_is_irv():
    e = ev(F(), [D("internal", undeclared_exposure=True)])
    assert e.gates["G4"] and e.irv


@pytest.mark.spec("req-aydlette-vdr-reconcile-4")
def test_t4_public_backed_is_irv_and_no_gate_fails():
    e = ev(F(cvss_vector=LOCAL_AVAIL, prediction=0.0), [D("public-backed")])
    assert e.irv and not e.gates["G5"] and not e.gates["G4"]


@pytest.mark.spec("req-aydlette-vdr-declarations-1")
def test_t6_no_exposure_intent_fails_g5():
    e = ev(F(), [D(None)])
    assert e.gates["G5"] and e.irv


@pytest.mark.spec("req-aydlette-vdr-irv-1", "req-aydlette-vdr-irv-2")
def test_t7_t38_unresolved_is_irv_fail_safe_and_queued():
    e = ev(F(cvss_vector=AVAIL), [])
    assert e.irv and not e.resolved
    assert e.criticality == "critical" and e.agency_scope == "many"
    assert [q["kind"] for q in e.queue] == ["unresolved"]


@pytest.mark.spec("req-aydlette-vdr-irv-9")
def test_nothing_declared_reads_the_observers_for_reachability_and_nothing_else():
    quiet = ev(F(cvss_vector=AVAIL), [], observed="internal")
    assert not quiet.irv and quiet.irv_basis == "nothing declared: no path observed"
    # The declaration is still owed: unresolved, queued, and everything no observer can see stays the worst case.
    assert not quiet.resolved and [q["kind"] for q in quiet.queue] == ["unresolved"]
    assert quiet.criticality == "critical" and quiet.agency_scope == "many"
    for seen in ("public-edge", "public-backed"):
        e = ev(F(cvss_vector=AVAIL), [], observed=seen)
        assert e.irv and e.irv_basis == f"nothing declared: observed {seen}" and not e.resolved
    # No fresh answer is the fail-safe, as before, and a declaration is never overridden by what was observed.
    assert ev(F(cvss_vector=AVAIL), []).irv_basis == "unresolved (fail-safe)"
    declared = ev(F(cvss_vector=AVAIL), [D("public-edge")], observed="internal")
    assert declared.irv and declared.irv_basis == "declared public-edge"


@pytest.mark.spec("req-aydlette-vdr-irv-10", "req-aydlette-vdr-irv-11")
def test_t90_t91_an_undeclared_component_is_rated_by_observation_queued_and_fails_no_gate():
    seen = ev(F(cvss_vector=AVAIL), [], observed="public-edge")  # T90: an observer found a path
    assert seen.irv and seen.irv_basis == "nothing declared: observed public-edge"
    clear = ev(F(cvss_vector=AVAIL), [], observed="internal")  # T91: both observers cover it and find none
    assert not clear.irv
    for e in (seen, clear):
        assert [q["kind"] for q in e.queue] == ["unresolved"] and not (e.gates["G4"] or e.gates["G5"])


@pytest.mark.spec("req-aydlette-vdr-sources-1")
def test_t32_non_machine_finding_is_nirv():
    assert not ev(F(non_machine=True), [D()]).irv


@pytest.mark.spec("req-aydlette-vdr-irv-3")
def test_t40_narrowing_makes_a_public_finding_nirv():
    assert not ev(F(), [D()], [disp("narrowing")]).irv


def narrowed(finding, senders=(), **basis):
    e = evaluate(finding, [D()], [disp("narrowing", **basis)], P(), now=NOW, timeframe_hours=lambda p, c: None,
                 max_overdue_hours=None, top_level="N5", exposing_senders=tuple(senders))  # fmt: skip
    return e, [q["kind"] for q in e.queue]


@pytest.mark.spec("req-aydlette-vdr-irv-4")
def test_t40_a_narrowing_holds_across_rebuilds_and_is_void_when_its_package_changes():
    basis = {"basis_version": "2.1", "basis_senders": ("cdn",)}
    same, queue = narrowed(F(deployed_version="2.1"), ["cdn"], **basis)  # a new build of the same package
    assert not same.irv and queue == []
    moved, queue = narrowed(F(deployed_version="2.2"), ["cdn"], **basis)
    assert moved.irv and queue == ["disposition-changed"] and "2.2" in moved.dispositions[0]["state"]


@pytest.mark.spec("req-aydlette-vdr-irv-13")
def test_a_new_public_sender_voids_a_narrowing_or_deflection_and_no_other_flow_change_does():
    basis = {"basis_version": "2.1", "basis_senders": ("cdn", "api")}
    fewer, queue = narrowed(F(deployed_version="2.1"), ["cdn"], **basis)  # a sender went away
    assert not fewer.irv and queue == []
    more, queue = narrowed(F(deployed_version="2.1"), ["cdn", "api", "partner-feed"], **basis)
    assert more.irv and queue == ["disposition-changed"] and "partner-feed" in more.dispositions[0]["state"]
    deflected = evaluate(F(), [D()], [disp("deflection", tested=True, basis_senders=("cdn",))], P(), now=NOW,
                         timeframe_hours=lambda p, c: None, max_overdue_hours=None, top_level="N5",
                         exposing_senders=("cdn", "partner-feed"))  # fmt: skip
    assert deflected.irv
    # A mitigation rests on its re-test, not on the senders: it holds while the test passes.
    held = evaluate(F(), [D()], [disp("fully_mitigated", control_id="waf", tested=True)], P(), now=NOW,
                    timeframe_hours=lambda p, c: None, max_overdue_hours=None, top_level="N5",
                    exposing_senders=("partner-feed",))  # fmt: skip
    assert held.group == "fully_mitigated" and held.queue == []


@pytest.mark.spec("req-aydlette-vdr-irv-14")
def test_a_decision_with_no_recorded_basis_holds_and_is_queued_to_re_confirm():
    e, queue = narrowed(F(deployed_version="2.2"), ["partner-feed"])  # nothing to compare with: nothing contradicts it
    assert not e.irv and queue == ["re-confirm"]
    assert e.dispositions[0]["basis_version"] == "not recorded" and e.dispositions[0]["basis_senders"] == "not recorded"
    unknown, queue = narrowed(F(), [], basis_version="2.1", basis_senders=())  # the deployed version is not known
    assert not unknown.irv and queue == ["re-confirm"]


@pytest.mark.spec("req-aydlette-vdr-irv-5")
def test_deflection_counts_only_when_tested():
    assert ev(F(), [D()], [disp("deflection")]).irv
    assert not ev(F(), [D()], [disp("deflection", tested=True)]).irv


@pytest.mark.spec("req-aydlette-vdr-declarations-2")
def test_t43_exposure_intent_without_data_class_fails_g5():
    e = ev(F(), [D(data=())])
    assert e.gates["G5"] and "fail-safe data" in e.classification_basis and e.criticality == "critical"


@pytest.mark.spec("req-aydlette-vdr-declarations-3")
def test_t44_no_agency_scope_is_many_agencies():
    assert ev(F(), [D(agency_scope=None)]).agency_scope == "many"


@pytest.mark.spec("req-aydlette-vdr-declarations-4")
def test_t54_missing_classifier_is_published_as_not_recorded():
    e = ev(F(), [D(data=("cui",))])
    assert e.declared_by["classified_by"] == "not recorded" and e.criticality == "critical"


@pytest.mark.spec("req-aydlette-vdr-declarations-5")
def test_t63_public_backed_is_irv():
    assert ev(F(), [D("public-backed")]).irv


@pytest.mark.spec("req-aydlette-vdr-declarations-6")
def test_merge_takes_most_exposed_and_most_sensitive():
    a = Declaration("a", exposure_intent="internal", data=("public",), criticality="low", agency_scope="none")
    b = Declaration("b", exposure_intent="public-edge", data=("internal",), criticality="high", agency_scope="one")
    e = ev(F(cvss_vector=NET), [a, b])
    assert e.irv and e.criticality == "high" and e.agency_scope == "one"
    c = Declaration("c", exposure_intent="internal", data=("pii",), criticality="low", agency_scope="one")
    assert ev(F(), [a, c]).criticality == "critical"  # the PII floor survives the merge


# ------------------------------------------------------------------------------------------------------------------ LEV
@pytest.mark.spec("req-aydlette-vdr-lev-1")
def test_t8_floor_beats_a_low_prediction():
    e = ev(F(cvss_vector=NET, prediction=0.01), [D()])
    assert e.lev and e.lev_basis.startswith("floor")


@pytest.mark.spec("req-aydlette-vdr-lev-2")
def test_t9_nirv_no_score_medium_severity_is_lev():
    e = ev(F(scanner_severity="MEDIUM"), [D("internal")])
    assert e.lev and e.lev_basis.startswith("no prediction")


@pytest.mark.spec("req-aydlette-vdr-lev-3")
def test_prediction_below_theta_off_the_floor_is_nlev():
    e = ev(F(cvss_vector=LOCAL_AVAIL, prediction=0.05), [D()])
    assert not e.lev and e.column == "nlev"


@pytest.mark.spec("req-aydlette-vdr-lev-5")
def test_t28_override_lapses_at_review_by():
    f = F(cvss_vector=LOCAL_AVAIL)
    assert not ev(f, [D()], [disp("lev_override")]).lev
    lapsed = ev(f, [D()], [disp("lev_override", review_by=TODAY - timedelta(days=1))])
    assert lapsed.lev and any(q["kind"] == "disposition-lapsed" for q in lapsed.queue)


@pytest.mark.spec("req-aydlette-vdr-lev-6")
def test_override_never_clears_kev_or_the_floor():
    assert ev(F(kev=True), [D()], [disp("lev_override")]).lev
    assert ev(F(cvss_vector=NET), [D()], [disp("lev_override")]).lev


@pytest.mark.spec("req-aydlette-vdr-lev-4")
def test_unknown_access_on_a_reachable_finding_is_lev():
    assert ev(F(prediction=0.0), [D()]).lev_basis.startswith("floor: access unknown")


# ------------------------------------------------------------------------------------------ When the flaw is a setting
def setting(**kw):
    """A configuration finding: its vulnerability record is a check, so it has no score, catalog entry or vector."""
    return F(check_id="chk:S3.9", **kw)


def record(precondition, **kw):
    kw.setdefault("decided_by", "system owner")
    kw.setdefault("decided_on", TODAY - timedelta(days=1))
    kw.setdefault("review_by", TODAY + timedelta(days=180))
    return CheckRecord("chk:S3.9", precondition, **kw)


@pytest.mark.spec("req-aydlette-vdr-lev-17")
def test_t75_a_credential_setting_with_no_lev_holder_is_nlev_and_publishes_its_record():
    e = ev(setting(), [D("internal")], check_record=record("credential"), chain=Chain(("role",), {}))
    assert not e.lev and e.column == "nlev"
    assert e.check["record"]["precondition"] == "credential" and e.check["record"]["in_force"]
    assert e.check["record"]["decided_on"] == (TODAY - timedelta(days=1)).isoformat()
    assert e.check["checked"] == ["role"] and e.check["met_by"] is None


@pytest.mark.spec("req-aydlette-vdr-lev-19")
def test_t77_a_check_with_no_record_is_lev():
    e = ev(setting(), [D("internal")], chain=Chain((), {}))
    assert e.lev and e.lev_basis == NO_CHECK_RECORD and e.check["record"] == "not recorded"
    proposal = record("credential", decided_by=None, decided_on=None)  # a proposal is not in force
    assert ev(setting(), [D("internal")], check_record=proposal, chain=Chain((), {})).lev_basis == NO_CHECK_RECORD


@pytest.mark.spec("req-aydlette-vdr-lev-20")
def test_t78_a_check_record_lapses_at_review_by():
    live = ev(setting(), [D("internal")], check_record=record("account"), chain=Chain(("user",), {}))
    lapsed = ev(setting(), [D("internal")], check_record=record("account", review_by=TODAY - timedelta(days=1)),
                chain=Chain(("user",), {}))  # fmt: skip
    assert not live.lev
    assert lapsed.lev and lapsed.lev_basis == NO_CHECK_RECORD and not lapsed.check["record"]["in_force"]


@pytest.mark.spec("req-aydlette-vdr-lev-21")
def test_t79_a_network_setting_on_a_reachable_component_is_the_floor_and_no_override_clears_it():
    e = ev(setting(), [D("public-backed")], [disp("lev_override")], check_record=record("network"),
           chain=Chain((), {}))  # fmt: skip
    assert e.irv and e.lev and e.lev_basis.startswith("floor")
    # Below the floor the override applies, as in Figure 7.
    below = ev(setting(), [D("internal")], [disp("lev_override")], check_record=record("credential"),
               chain=Chain(("role",), {"role": ("other",)}))  # fmt: skip
    assert not below.lev and below.lev_basis.startswith("override")


@pytest.mark.spec("req-aydlette-vdr-lev-23")
def test_t81_holders_that_cannot_be_resolved_are_lev():
    e = ev(setting(), [D("internal")], check_record=record("credential"), chain=Chain(None, {}))
    assert e.lev and e.lev_basis == PRECONDITION_UNRESOLVED


@pytest.mark.spec("req-aydlette-vdr-lev-25")
def test_t83_observed_exploitation_of_a_setting_is_lev():
    e = ev(setting(exploitation_observed=True), [D("internal")], check_record=record("credential"),
           chain=Chain(("role",), {}))  # fmt: skip
    assert e.lev and e.lev_basis == "exploitation observed"


@pytest.mark.spec("req-aydlette-vdr-lev-26")
def test_a_setting_publishes_the_finding_that_met_its_precondition():
    e = ev(setting(), [D("internal")], check_record=record("credential"),
           chain=Chain(("role", "user"), {"user": ("f-user",)}))  # fmt: skip
    assert e.lev and e.check["met_by"] == {"component": "user", "finding": "f-user"}
    assert e.check["checked"] == ["role", "user"] and "f-user" in e.lev_basis
    # A finding never meets its own precondition.
    assert not ev(setting(), [D("internal")], check_record=record("credential"),
                  chain=Chain(("role",), {"role": ("f",)})).lev  # fmt: skip


OVERLAY = {"ssvc_overlay": {"automatable_floor": True, "poc_check": True}}


@pytest.mark.spec("req-aydlette-vdr-lev-10")
def test_t55_overlay_automatable_irv_no_privileges_is_lev():
    v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"  # user interaction: off Figure 7's floor
    e = ev(
        F(cvss_vector=v, ssvc_automatable="yes", ssvc_exploitation="none", prediction=0.01), [D()], profile=P(**OVERLAY)
    )
    assert e.lev


@pytest.mark.spec("req-aydlette-vdr-lev-11")
def test_t56_overlay_not_automatable_is_nlev():
    e = ev(
        F(cvss_vector=NET, ssvc_automatable="no", ssvc_exploitation="none", prediction=0.01),
        [D()],
        profile=P(**OVERLAY),
    )
    assert not e.lev


@pytest.mark.spec("req-aydlette-vdr-lev-12")
def test_t57_overlay_poc_automatable_is_lev_even_nirv():
    e = ev(F(cvss_vector=LOCAL_AVAIL, ssvc_automatable="yes", ssvc_exploitation="poc", prediction=0.01), [D("internal")],
           profile=P(**OVERLAY))  # fmt: skip
    assert e.lev and "proof of concept" in e.lev_basis


@pytest.mark.spec("req-aydlette-vdr-lev-14")
def test_t59_overlay_pentest_finding_needing_a_login_with_a_poc_is_lev():
    """A penetration test finding has no vector: the tester records its access (network, a login, no user interaction),
    a proof of concept and Automatable. The floor does not apply (it needs privileges); the proof-of-concept check does."""
    f = F(access=(True, True, False), ssvc_exploitation="poc", ssvc_automatable="yes", prediction=0.01)
    e = ev(f, [D("public-edge")], profile=P(**OVERLAY))
    assert e.lev and "proof of concept" in e.lev_basis


@pytest.mark.spec("req-aydlette-vdr-lev-13")
def test_t58_overlay_no_recorded_exploitation_skips_the_poc_check():
    e = ev(F(cvss_vector=LOCAL_AVAIL, ssvc_automatable="yes", prediction=0.01), [D("internal")], profile=P(**OVERLAY))
    assert not e.lev


@pytest.mark.spec("req-aydlette-vdr-governance-2")
def test_t68_half_an_overlay_fails_the_build():
    with pytest.raises(prof.ProfileError):
        P(ssvc_overlay={"automatable_floor": True, "poc_check": False})


# --------------------------------------------------------------------------------------------------------------- impact
@pytest.mark.spec("req-aydlette-vdr-pain-8")
def test_scenario_http2_flood_docs_site_n1_filing_api_n4():
    """The paper's scenario: a 7.5 availability flaw on a low-criticality docs site and on a filing API holding CUI."""
    docs = Declaration("docs", exposure_intent="public-edge", data=("public",), criticality="low", agency_scope="many")
    api = Declaration("api", exposure_intent="public-edge", data=("cui",), criticality="high", agency_scope="many")
    assert ev(F(cvss_vector=AVAIL, cvss_score=7.5), [docs]).pain == "N1"
    e = ev(F(cvss_vector=AVAIL, cvss_score=7.5), [api])
    assert e.pain == "N4" and e.pain_values["initial"] == "high" and e.criticality == "critical"


@pytest.mark.spec("req-aydlette-vdr-pain-2")
def test_t48_availability_only_on_cui_declared_low_is_rated_critical():
    e = ev(F(cvss_vector=AVAIL, cvss_score=7.5), [D(data=("cui",), criticality="low")])
    assert e.criticality == "critical" and e.pain_values["initial"] == "high"
    assert "PII or CUI makes it critical" in e.classification_basis


@pytest.mark.spec("req-aydlette-vdr-pain-3")
def test_t61_critical_score_on_moderate_internal_one_agency_is_medium_n2():
    e = ev(F(cvss_vector=NET, cvss_score=9.8), [D(data=("internal",), criticality="moderate", agency_scope="one")])
    assert e.band == "critical" and e.pain_values["initial"] == "medium" and e.pain == "N2"


@pytest.mark.spec("req-aydlette-vdr-pain-4")
def test_t62_no_score_and_no_severity_is_the_critical_band():
    e = ev(F(cvss_vector=NET), [D()])
    assert e.band == "critical" and e.band_basis.startswith("no base score")


@pytest.mark.spec("req-aydlette-vdr-pain-5")
def test_no_score_takes_the_published_severity_fallback():
    e = ev(F(scanner_severity="MEDIUM"), [D(criticality="critical", agency_scope="one")])
    assert (e.band, e.band_basis, e.pain) == ("medium", "severity fallback (medium)", "N2")


@pytest.mark.spec("req-aydlette-vdr-pain-6")
def test_severity_fallback_goes_through_the_classification_so_the_fail_safe_holds():
    """The fallback sets the band, not the rating: an unresolved finding stays critical and many agencies."""
    e = ev(F(scanner_severity="MEDIUM"), [])
    assert e.criticality == "critical" and e.agency_scope == "many" and e.pain == "N2"


@pytest.mark.spec("req-aydlette-vdr-pain-6")
def test_a_fallback_straight_to_the_scale_is_refused():
    """It would skip the criticality tier and the fail-safe (REQ-PAI-6, -7)."""
    with pytest.raises(prof.ProfileError):
        P(severity_fallback={"mode": "scale", "map": {"medium": "N2"}})


@pytest.mark.spec("req-aydlette-vdr-pain-10")
def test_each_tier_below_critical_moves_the_band_down_one_step():
    bands = {9.8: "critical", 8.0: "high", 5.0: "medium", 2.0: "low"}
    expected = {
        "critical": ["critical", "high", "medium", "low"],
        "high": ["high", "medium", "low", "low"],
        "moderate": ["medium", "low", "low", "low"],
        "low": ["low", "low", "low", "low"],
    }
    for score, band in bands.items():
        for tier, row in expected.items():
            e = ev(F(cvss_score=score), [D(criticality=tier, agency_scope="many")])
            assert e.band == band and e.pain_values["initial"] == row[["critical", "high", "medium", "low"].index(band)]


@pytest.mark.spec("req-aydlette-vdr-pain-11")
def test_t84_a_component_serving_no_agency_is_n0_with_no_deadline():
    e = ev(F(cvss_vector=NET, cvss_score=9.8), [D(criticality="critical", agency_scope="none")])
    assert e.pain == "N0" and e.due_at is None


@pytest.mark.spec("req-aydlette-vdr-pain-12")
def test_t85_no_declared_criticality_is_rated_critical():
    e = ev(F(cvss_score=8.0), [D(agency_scope="one")])
    assert e.criticality == "critical" and "read as critical (T85)" in e.classification_basis and e.pain == "N3"


@pytest.mark.spec("req-aydlette-vdr-pain-13")
def test_t86_a_false_positive_is_not_rated():
    e = ev(F(cvss_vector=NET, cvss_score=9.8), [D()], [disp("false_positive")])
    assert e.pain is None and e.group == "false_positive" and e.due_at is None and not e.gates["G2"]


# ------------------------------------------------------------------------------------------------- dispositions, clock
@pytest.mark.spec("req-aydlette-vdr-dispositions-3", "req-aydlette-vdr-pain-1")
def test_t15_t23_fully_mitigated_is_n0_never_a_false_positive():
    e = ev(F(cvss_vector=NET), [D()], [disp("fully_mitigated", control_id="flag:feature-x", tested=True)])
    assert e.pain == "N0" and not e.lev and e.group == "fully_mitigated" and e.due_at is None


@pytest.mark.spec("req-aydlette-vdr-dispositions-4")
def test_mitigation_without_a_control_is_not_in_force():
    e = ev(F(cvss_vector=NET), [D()], [disp("fully_mitigated")])
    assert e.pain != "N0" and e.dispositions[0]["state"].startswith("a mitigation names no control")


@pytest.mark.spec("req-aydlette-vdr-dispositions-1")
def test_t12_t13_vendor_dependency_lapses_when_fixable_or_unknown():
    old = F(cvss_vector=NET, first_detected_at=NOW - timedelta(days=30))
    for state in ("available", None):
        e = ev(Finding("f", first_detected_at=old.first_detected_at, cvss_vector=NET, fix_state=state), [D()],
               [disp("vendor_dependency")])  # fmt: skip
        assert not e.dispositions[0]["in_force"] and e.gates["G3"]
    held = ev(Finding("f", first_detected_at=old.first_detected_at, cvss_vector=NET, fix_state="none_planned"), [D()],
              [disp("vendor_dependency")])  # fmt: skip
    assert held.dispositions[0]["in_force"] and not held.gates["G3"]


@pytest.mark.spec("req-aydlette-vdr-dispositions-2")
def test_t16_past_review_by_is_absent_and_queued():
    e = ev(F(), [D()], [disp("risk_accepted", review_by=TODAY - timedelta(days=1))])
    assert not e.dispositions[0]["in_force"] and e.queue[0]["kind"] == "disposition-lapsed"


@pytest.mark.spec("req-aydlette-vdr-dispositions-5")
def test_t69_t70_vex_false_positive_needs_the_deployed_version_and_a_live_statement():
    from tap_plugin.aydlette_vdr.method.evaluate import VexStatement

    f = F(deployed_version="2.2", vuln_id="CVE-1")

    def fp(statement):
        return ev(f, [D()], [disp("false_positive", vex_ref="vendor:s1", vex=statement)])

    holds = VexStatement("vendor:s1", "not_affected", ("2.1", "2.2"), "CVE-1")
    assert fp(holds).group == "false_positive"
    assert fp(VexStatement("vendor:s1", "not_affected", ("2.1",), "CVE-1")).group == "open"  # T69: not this version
    assert fp(VexStatement("vendor:s1", "affected", ("2.2",), "CVE-1")).group == "open"  # T70: changed
    assert fp(None).group == "open"  # T70: withdrawn, the statement is gone from the grid
    assert fp(VexStatement("vendor:s1", "not_affected", ("2.2",), "CVE-2")).group == "open"  # another vulnerability
    gone = fp(None).dispositions[0]
    assert not gone["in_force"] and "not on the grid" in gone["state"], gone


@pytest.mark.spec("req-aydlette-vdr-gates-1")
def test_t10_kev_past_catalog_due_date_fails_g1_even_when_protected():
    f = F(kev=True, kev_due_date=TODAY - timedelta(days=1))
    assert ev(f, [D()], [disp("mitigated", control_id="waf-1", pain_after="N2")]).gates["G1"]


@pytest.mark.spec("req-aydlette-vdr-gates-3")
def test_t11_past_timeframe_without_disposition_fails_g3():
    e = ev(F(cvss_vector=NET, cvss_score=8.0, first_detected_at=NOW - timedelta(days=5)), [D()])  # N4 lev_irv: 96 h
    assert e.pain == "N4" and e.state == "overdue" and e.gates["G3"]


@pytest.mark.spec("req-aydlette-vdr-clock-1")
def test_t14_past_max_overdue_is_reported_accepted():
    e = ev(F(first_detected_at=NOW - timedelta(days=200)), [D()])
    assert e.state.startswith("accepted")


@pytest.mark.spec("req-aydlette-vdr-dispositions-14")
@pytest.mark.parametrize("kind", ["risk_accepted", "operational_requirement"])
def test_an_accepted_finding_is_its_own_group_with_its_rating_and_no_deadline(kind):
    late = F(cvss_vector=NET, first_detected_at=NOW - timedelta(days=30))
    undecided = ev(late, [D()])
    assert (undecided.group, undecided.state) == ("open", "overdue") and undecided.gates["G3"]
    accepted = ev(late, [D()], [disp(kind, decided_by="Owner", decided_on=TODAY, review_by=TODAY + timedelta(days=90))])
    assert (accepted.group, accepted.state, accepted.due_at) == ("accepted", "accepted", None)
    assert accepted.pain == undecided.pain and not accepted.gates["G3"]  # still rated; nothing left to miss
    # A lapsed acceptance is absent: the finding is open and overdue again.
    lapsed = ev(late, [D()], [disp(kind, decided_by="Owner", decided_on=TODAY - timedelta(days=9),
                                    review_by=TODAY - timedelta(days=1))])  # fmt: skip
    assert (lapsed.group, lapsed.state) == ("open", "overdue") and lapsed.gates["G3"]
    # A false positive in force still wins: the scanner was wrong, so there is nothing to accept.
    both = ev(late, [D()], [disp("false_positive", decided_by="Owner", decided_on=TODAY, review_by=TODAY + timedelta(days=90)),
                             disp(kind, decided_by="Owner", decided_on=TODAY, review_by=TODAY + timedelta(days=90))])  # fmt: skip
    assert both.group == "false_positive"


@pytest.mark.spec("req-aydlette-vdr-clock-2")
def test_t34_verified_mitigation_starts_a_new_clock_first_evaluation_unchanged():
    start = NOW - timedelta(days=10)
    confirmed = disp(
        "mitigated", control_id="waf-1", pain_after="N2", decided_on=TODAY - timedelta(days=2), tested=True
    )
    e = ev(F(cvss_vector=NET, first_evaluated_at=start), [D()], [confirmed])
    assert (
        e.pain == "N2"
        and e.clock_basis == "verified mitigation"
        and e.accept_by == start + timedelta(hours=MAX_OVERDUE)
    )


@pytest.mark.spec("req-aydlette-vdr-clock-3")
def test_t35_evaluation_change_without_mitigation_keeps_the_clock_start():
    start = NOW - timedelta(days=10)
    e = ev(F(cvss_vector=LOCAL_AVAIL, prediction=0.0, first_evaluated_at=start), [D()])
    assert e.clock_start == start and e.column == "nlev"


@pytest.mark.spec("req-aydlette-vdr-clock-5")
def test_kev_due_date_caps_the_deadline():
    f = F(cvss_vector=LOCAL_AVAIL, kev=True, kev_due_date=TODAY + timedelta(days=1), first_detected_at=NOW)
    e = ev(f, [D("internal")])
    assert e.due_at.date() == TODAY + timedelta(days=1)


@pytest.mark.spec("req-aydlette-vdr-gates-2")
def test_g2_top_rated_reachable_likely_exploitable_without_disposition():
    e = ev(F(cvss_vector=NET, cvss_score=9.8), [D(data=("pii",), agency_scope="many")])
    assert e.pain == "N5" and e.gates["G2"]


# ----------------------------------------------------------------------------------------------------- governed profile
@pytest.mark.spec("req-aydlette-vdr-governance-1")
def test_t18_missing_or_invalid_profile_fails():
    with pytest.raises(prof.ProfileError):
        prof.validate(None, LEVELS)
    with pytest.raises(prof.ProfileError):
        prof.validate({**BASE, "theta": None}, LEVELS)  # theta has no default (REQ-LEV-2)
    with pytest.raises(prof.ProfileError):
        prof.validate({**BASE, "theta_rationale": ""}, LEVELS)


@pytest.mark.spec("req-aydlette-vdr-rules-1")
def test_t19_a_new_rules_level_fails_until_the_mapping_covers_it():
    with pytest.raises(prof.ProfileError, match="N6"):
        prof.validate(BASE, (*LEVELS, "N6"))


@pytest.mark.spec("req-aydlette-vdr-pain-7")
def test_the_global_defaults_have_no_deviations():
    assert prof.deviations(P()) == []
    initial = {t: dict(row) for t, row in prof.GLOBAL_DEFAULTS["initial"].items()}
    initial["low"]["critical"] = "medium"
    assert prof.deviations(P(initial=initial)) == ["initial.low.critical"]


@pytest.mark.spec("req-aydlette-vdr-governance-3")
def test_profile_digest_is_stable():
    assert prof.digest({"b": 1, "a": 2}) == prof.digest({"a": 2, "b": 1})


@pytest.mark.spec("req-aydlette-vdr-lev-7")
def test_prediction_feed_is_recorded_or_not_recorded():
    e = ev(F(prediction=0.2, prediction_date=date(2026, 11, 18)), [D()])
    assert e.prediction["feed_date"] == "2026-11-18" and e.prediction["model"] == "not recorded"


@pytest.mark.spec("req-aydlette-vdr-dispositions-11")
@pytest.mark.parametrize("kind", ["lev_override", "risk_accepted", "false_positive", "fully_mitigated", "mitigated"])
@pytest.mark.parametrize("missing", ["reason", "decided_by", "decided_on"])
def test_a_disposition_missing_who_when_or_why_is_not_in_force(kind, missing):
    extra = {"control_id": "ctl-1", "pain_after": "N1"} if "mitigated" in kind else {}
    d = disp(kind, **extra)
    d = Disposition(d.disposition_id, d.kind, **{**{f: getattr(d, f) for f in (
        "reason", "decided_by", "decided_on", "review_by", "control_id", "pain_after")}, missing: None})  # fmt: skip
    e = ev(F(), [D()], [d])
    assert not e.dispositions[0]["in_force"] and e.dispositions[0][missing] == "not recorded"
    assert [q["kind"] for q in e.queue] == ["disposition-incomplete"] and missing in e.queue[0]["why"]


@pytest.mark.spec("req-aydlette-vdr-dispositions-11")
def test_an_override_with_only_review_by_leaves_the_finding_lev():
    # The reviewer's case: N4 (8.8, critical, many agencies), public-edge, prediction 0.9. LEV 96 h.
    f = F(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", cvss_score=8.8, prediction=0.9)
    bare = Disposition("d", "lev_override", review_by=TODAY + timedelta(days=365))
    e = ev(f, [D(criticality="critical", agency_scope="many")], [bare])
    assert e.lev and e.pain == "N4" and e.due_at - e.clock_start == timedelta(hours=96)
    full = ev(f, [D(criticality="critical", agency_scope="many")], [disp("lev_override")])
    assert not full.lev and full.due_at - full.clock_start == timedelta(
        hours=1536
    )  # the same override, recorded in full (REQ-LEV-4)


@pytest.mark.spec("req-aydlette-vdr-dispositions-12")
def test_a_decision_dated_after_today_is_not_in_force():
    future = disp("mitigated", control_id="ctl-1", pain_after="N1", decided_on=TODAY + timedelta(days=1))
    e = ev(F(), [D()], [future])
    assert not e.dispositions[0]["in_force"] and e.queue[0]["kind"] == "disposition-incomplete"
    assert e.pain == "N5" and e.clock_start == NOW - timedelta(days=1)


@pytest.mark.spec("req-aydlette-vdr-governance-5")
def test_a_change_to_the_defaults_changes_the_digest(monkeypatch):
    document = {**BASE, "profile_id": "p"}
    document_only, before = prof.digest(document), prof.digest(prof.merged(document))
    raised = {**prof.GLOBAL_DEFAULTS["scale"], "low": {"none": "N0", "one": "N2", "many": "N2"}}
    monkeypatch.setitem(prof.GLOBAL_DEFAULTS, "scale", raised)
    assert prof.digest(document) == document_only  # the document alone cannot see the change
    assert prof.digest(prof.merged(document)) != before


@pytest.mark.spec("req-aydlette-vdr-clock-8")
def test_a_finding_with_no_detection_time_gets_its_clock_from_this_evaluation():
    e = ev(Finding("f", cvss_vector=NET, cvss_score=8.0), [D()])  # N4 lev_irv: 96 h
    assert e.clock_start == NOW and e.first_evaluated_at == NOW and e.due_at == NOW + timedelta(hours=96)
    assert e.clock_basis.startswith("first evaluation (this one")


@pytest.mark.spec("req-aydlette-vdr-clock-8")
def test_the_clock_starts_at_the_earlier_of_detection_and_the_first_evaluation():
    detected, evaluated = NOW - timedelta(days=3), NOW - timedelta(days=1)
    late = ev(F(first_detected_at=detected, first_evaluated_at=evaluated), [D()])
    assert late.clock_start == detected and late.first_evaluated_at == evaluated  # an evaluation never extends it
    early = ev(F(first_detected_at=evaluated, first_evaluated_at=detected), [D()])
    assert early.clock_start == detected and early.clock_basis == "first evaluation"


@pytest.mark.spec("req-aydlette-vdr-dispositions-13")
@pytest.mark.parametrize("kind", ["fully_mitigated", "mitigated"])
def test_an_unconfirmed_mitigation_lowers_nothing_and_starts_no_clock(kind):
    start = NOW - timedelta(days=10)
    unconfirmed = disp(kind, control_id="waf-1", pain_after="N2", decided_on=TODAY - timedelta(days=2))
    e = ev(F(cvss_vector=NET, first_evaluated_at=start), [D()], [unconfirmed])
    unmitigated = ev(F(cvss_vector=NET, first_evaluated_at=start), [D()])
    assert not e.dispositions[0]["in_force"] and e.group == "open" and e.pain == unmitigated.pain
    assert e.clock_start == start and e.clock_basis != "verified mitigation"
    assert [q["kind"] for q in e.queue] == ["mitigation-unverified"] and "waf-1" in e.queue[0]["why"]


@pytest.mark.spec("req-aydlette-vdr-gates-7")
def test_t52_a_stale_or_missing_feed_fails_g7_for_every_finding():
    gaps = ("prediction feed stale: newest date 2026-11-01, older than 48 h",)
    for decl in (D(), D(intent="internal")):
        assert ev(F(), [decl], feed_gaps=gaps).gates["G7"]
    assert not ev(F(), [D()]).gates["G7"]  # fresh observations, current feeds


@pytest.mark.spec("req-aydlette-vdr-gates-7")
def test_feed_status_reads_the_newest_date_and_the_kev_catalog():
    fresh, stale = TODAY - timedelta(days=1), TODAY - timedelta(days=5)
    gaps, block = feed_status([(stale, False, "2026.11.01"), (fresh, None, None)], NOW, 48)
    assert gaps == () and block["prediction_newest"] == fresh.isoformat()
    assert block["kev_catalog_versions"] == ["2026.11.01"]
    gaps, _ = feed_status([(stale, False, "v")], NOW, 48)
    assert gaps and gaps[0].startswith("prediction feed stale")
    gaps, block = feed_status([(None, None, None)], NOW, 48)
    assert [g.split(":")[0] for g in gaps] == ["prediction feed missing", "KEV catalog not read"]
    assert block["kev_catalog_versions"] == ["not recorded"]
    assert feed_status([], NOW, 48)[0] == ()  # no advisory needs no feed


@pytest.mark.spec("req-aydlette-vdr-rules-4")
def test_an_evaluation_after_the_window_is_published_late_and_moves_no_deadline():
    on_time = ev(F(first_detected_at=NOW - timedelta(hours=100)), [D()], window=120)
    late = ev(F(first_detected_at=NOW - timedelta(hours=130)), [D()], window=120)
    assert on_time.evaluation_window["late"] is False and late.evaluation_window["late"] is True
    assert late.clock_start == NOW - timedelta(hours=130)  # the deadline still counts from detection
    assert ev(Finding("f"), [D()], window=120).evaluation_window["late"] is False
    assert ev(F(), [D()]).evaluation_window["late"] is None  # no class, no window read
