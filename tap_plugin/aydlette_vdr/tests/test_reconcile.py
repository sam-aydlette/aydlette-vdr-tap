"""Appendix B conformance tests for reconciliation (Figure 6, flows, observer coverage), on the pure core."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from tap_plugin.aydlette_vdr.method.evaluate import Declaration
from tap_plugin.aydlette_vdr.method.reconcile import (
    NETWORK,
    Flow,
    Observation,
    access,
    exposing_senders,
    observed_intents,
    perimeter_backed,
    reconcile,
    upstream,
)

NOW = datetime(2026, 11, 18, 12, tzinfo=UTC)


def D(cid, intent, data=("internal",)):  # noqa: N802
    return Declaration(cid, exposure_intent=intent, data=tuple(data))


def path(target, found, observer="inside-out", age_h=1, allowlisted=None):
    return Observation(f"{observer}:{target}", observer, "internet-path", target, found, NOW - timedelta(hours=age_h),
                       allowlisted=allowlisted)  # fmt: skip


def flow_seen(src, dst, observer="telemetry"):
    return Observation(f"{observer}:{src}>{dst}", observer, "flow", dst, True, NOW - timedelta(hours=1), source=src)


def run(decls, obs=(), flows=()):
    return reconcile({d.component_id: d for d in decls}, list(obs), list(flows), now=NOW)


@pytest.mark.spec("req-aydlette-vdr-reconcile-1", "req-aydlette-vdr-reconcile-6")
def test_t1_t27_internal_with_observed_path_is_undeclared_exposure():
    st = run([D("db", "internal")], [path("db", True)])["db"]
    assert st.cell == "undeclared-exposure" and st.g4


@pytest.mark.spec("req-aydlette-vdr-reconcile-2")
def test_t2_outside_in_probe_reaching_an_internal_component_fails_g4():
    st = run([D("db", "internal")], [path("db", False), path("db", True, "outside-in")])["db"]
    assert st.cell == "undeclared-exposure" and st.g4


@pytest.mark.spec("req-aydlette-vdr-reconcile-3")
def test_t3_public_edge_with_no_path_is_over_declared_and_queued():
    st = run([D("web", "public-edge")], [path("web", False), path("web", False, "outside-in")])["web"]
    assert st.cell == "over-declared" and st.queue[0]["kind"] == "over-declared" and not st.g4


@pytest.mark.spec("req-aydlette-vdr-reconcile-4")
def test_t4_public_backed_with_declared_public_flow_is_consistent():
    decls = [D("fn", "public-edge"), D("db", "public-backed")]
    st = run(decls, [path("db", False), path("fn", True), path("fn", True, "outside-in")],
             [Flow("f1", "fn", "db", carries=("internal",))])  # fmt: skip
    assert st["db"].cell == "consistent" and not st["db"].g5 and not st["db"].g4


@pytest.mark.spec("req-aydlette-vdr-reconcile-15")
def test_public_backed_without_a_public_flow_is_over_declared():
    assert run([D("db", "public-backed")], [path("db", False)])["db"].cell == "over-declared"


@pytest.mark.spec("req-aydlette-vdr-reconcile-5")
def test_t5_declared_public_flow_into_internal_fails_g5():
    st = run([D("fn", "public-edge"), D("db", "internal")], [path("db", False)],
             [Flow("f1", "fn", "db", carries=("internal",))])  # fmt: skip
    assert st["db"].g5


@pytest.mark.spec("req-aydlette-vdr-reconcile-7")
def test_t39_observed_public_flow_into_internal_is_undeclared_exposure():
    st = run([D("fn", "public-edge"), D("db", "internal")], [path("db", False), flow_seen("fn", "db")])
    assert st["db"].cell == "undeclared-exposure" and st["db"].g4


@pytest.mark.spec("req-aydlette-vdr-reconcile-19")
@pytest.mark.parametrize("sender", [[], [D("lb", "internal")]], ids=["undeclared", "declared-internal"])
def test_a_flow_from_a_sender_observed_to_be_public_fails_the_gate(sender):
    decls, seen = [D("web", "internal"), *sender], flow_seen("lb", "web", "inside-out")
    declared = [Flow("f1", "lb", "web", carries=("internal",))]
    undeclared = run(decls, [path("web", False), path("lb", True), seen])["web"]
    assert undeclared.cell == "undeclared-exposure" and undeclared.g4 and not perimeter_backed(undeclared)
    # Declaring the flow answers the G4 failure but not the contradiction.
    stated = run(decls, [path("web", False), path("lb", True), seen], declared)["web"]
    assert stated.g5 and not perimeter_backed(stated)
    for lb in (path("lb", False), path("lb", True, age_h=30)):
        st = run(decls, [path("web", False), lb, seen])["web"]
        assert not st.g4 and [q["kind"] for q in st.queue] == ["undeclared-flow"]


@pytest.mark.spec("req-aydlette-vdr-reconcile-8")
def test_other_undeclared_flow_is_queued():
    st = run([D("a", "internal"), D("b", "internal")], [path("b", False), flow_seen("a", "b")])
    assert any(q["kind"] == "undeclared-flow" for q in st["b"].queue) and not st["b"].g4


@pytest.mark.spec("req-aydlette-vdr-reconcile-10")
def test_t45_flow_carrying_pii_into_unflagged_component_fails_g5():
    st = run([D("a", "internal", ("pii",)), D("b", "internal")], [path("b", False)],
             [Flow("f", "a", "b", carries=("pii",))])  # fmt: skip
    assert any("carries pii" in g for g in st["b"].g5)


@pytest.mark.spec("req-aydlette-vdr-reconcile-11")
def test_t46_metadata_only_flow_with_reason_is_accepted():
    st = run([D("a", "internal", ("pii",)), D("b", "internal")], [path("b", False)],
             [Flow("f", "a", "b", metadata_reason="scanner agent: host names and package versions only")])  # fmt: skip
    assert not st["b"].g5


@pytest.mark.spec("req-aydlette-vdr-reconcile-11")
def test_metadata_only_flow_without_reason_fails_g5():
    st = run([D("a", "internal"), D("b", "internal")], [path("b", False)], [Flow("f", "a", "b")])
    assert st["b"].g5


@pytest.mark.spec("req-aydlette-vdr-reconcile-12")
def test_t47_telemetry_flow_from_pii_component_is_queued_and_inherits_pii():
    st = run([D("a", "internal", ("pii",)), D("b", "internal")], [path("b", False), flow_seen("a", "b")])["b"]
    assert st.inherited_data == ("pii",) and any(q["kind"] == "undeclared-flow" for q in st.queue)


@pytest.mark.spec("req-aydlette-vdr-reconcile-13")
def test_stale_or_missing_inside_out_observation_fails_g7():
    assert run([D("a", "internal")])["a"].g7
    st = run([D("a", "internal")], [path("a", False, age_h=30)])["a"]
    assert st.g7 and st.cell == "unobserved"


@pytest.mark.spec("req-aydlette-vdr-reconcile-13")
def test_public_edge_needs_an_outside_in_observation():
    st = run([D("web", "public-edge")], [path("web", True)])["web"]
    assert any("outside-in" in g for g in st.g7)


@pytest.mark.spec("req-aydlette-vdr-reconcile-9")
def test_t42_allowlisted_probe_is_recorded():
    st = run([D("web", "public-edge")], [path("web", True), path("web", True, "outside-in", allowlisted=True)])["web"]
    assert any(e["allowlisted"] for e in st.evidence)


@pytest.mark.spec("req-aydlette-vdr-declarations-5")
def test_t63_public_backed_is_not_publicly_exposed():
    decls = [D("fn", "public-edge"), D("db", "public-backed")]
    st = run(decls, [path("db", False)], [Flow("f", "fn", "db", carries=("internal",))])
    assert not st["db"].publicly_exposed and st["fn"].publicly_exposed


@pytest.mark.spec("req-aydlette-vdr-reconcile-16")
def test_suggested_intent_never_replaces_the_declaration():
    st = run([Declaration("x", data=("internal",))], [path("x", True)])["x"]
    assert st.cell == "undeclared" and st.intent is None and st.suggested_intent == "public-edge"


@pytest.mark.spec("req-aydlette-vdr-reconcile-16")
def test_suggests_public_backed_for_a_component_fed_by_a_reachable_one():
    st = run([Declaration("fn", data=("public",)), Declaration("db", data=("internal",))],
             [path("fn", True), path("db", False), flow_seen("fn", "db", "inside-out")])  # fmt: skip
    assert st["db"].suggested_intent == "public-backed"


@pytest.mark.spec("req-aydlette-vdr-reconcile-14")
def test_public_backed_with_a_direct_path_is_undeclared_exposure():
    """Figure 6: a backed component has no direct path. One reachable around its front is drift (G4)."""
    st = run([D("fn", "public-edge"), D("api", "public-backed")], [path("api", True)])["api"]
    assert st.cell == "undeclared-exposure" and st.g4


# ------------------------------------------------------------------------------------------- criticality along access
def tiered(cid, tier, judged_by=None):
    return Declaration(cid, exposure_intent="internal", data=("internal",), criticality=tier,
                       criticality_judged_by=judged_by)  # fmt: skip


def holds(holder, target, age_h=1):
    return Observation(f"access:{holder}>{target}", "inside-out", "access", target, True, NOW - timedelta(hours=age_h),
                       source=holder)  # fmt: skip


def rated(decls, obs, cid, score=8.0):
    """Evaluate a finding on `cid` with the declaration reconciliation hands over, as the Search does."""
    from dataclasses import replace

    from tap_plugin.aydlette_vdr.method import profile as prof
    from tap_plugin.aydlette_vdr.method.evaluate import Finding, evaluate

    st = run(decls, obs)[cid]
    decl = replace({d.component_id: d for d in decls}[cid], inherited_tier=st.inherited_tier,
                   inherited_from=st.inherited_from)  # fmt: skip
    profile = prof.validate({"profile_id": "t", "version": "1", "theta": 0.1, "theta_rationale": "t"},
                            ("N1", "N2", "N3", "N4", "N5"))  # fmt: skip
    e = evaluate(Finding("f", cvss_score=score, first_detected_at=NOW), [decl], [], profile, now=NOW,
                 timeframe_hours=lambda p, c: None, max_overdue_hours=None, top_level="N5")  # fmt: skip
    return st, e


@pytest.mark.spec("req-aydlette-vdr-pain-14")
def test_t87_a_role_a_critical_function_uses_keeps_its_own_tier():
    """Being acted on raises nothing: the role can act on nothing more critical."""
    st, e = rated([tiered("fn", "critical"), tiered("role", "low")], [holds("fn", "role")], "role")
    assert st.queue == [] and st.inherited_tier is None and e.criticality == "low"


@pytest.mark.spec("req-aydlette-vdr-pain-15")
def test_t88_a_judged_tier_never_sits_below_what_the_component_can_act_on():
    decls = [tiered("job", "low", judged_by="system owner"), tiered("role", "critical")]
    st, e = rated(decls, [holds("job", "role")], "job")
    assert e.criticality == "critical" and "role" in e.classification_basis and "REQ-PAI-8" in e.classification_basis
    assert st.queue == []  # judged: raised, and nothing left for a person to decide


@pytest.mark.spec("req-aydlette-vdr-pain-16")
def test_t89_a_build_job_holding_a_critical_role_is_rated_critical():
    st, e = rated([tiered("job", "low"), tiered("role", "critical")], [holds("job", "role")], "job")
    assert [q["kind"] for q in st.queue] == ["inherited-criticality"]
    assert e.criticality == "critical" and "role" in e.classification_basis


@pytest.mark.spec("req-aydlette-vdr-pain-18")
def test_criticality_follows_reach_through_every_step_and_only_fresh_declared_access_counts():
    """A job that holds a role that holds a critical pool is as critical as the pool, also through a holder nothing
    declares. A target with no declaration has no tier to give, a stale observation gives none, and a cycle ends."""
    decls = [tiered("job", "low"), tiered("role", "low"), tiered("pool", "critical")]
    st = run(decls, [holds("job", "role"), holds("role", "pool")])
    assert (st["job"].inherited_tier, st["job"].inherited_from) == ("critical", ("pool",))
    assert st["role"].inherited_tier == "critical" and st["pool"].inherited_tier is None
    through = run([tiered("job", "low"), tiered("pool", "critical")], [holds("job", "ghost"), holds("ghost", "pool")])
    assert through["job"].inherited_from == ("pool",)
    assert run([tiered("job", "low")], [holds("job", "ghost")])["job"].inherited_tier is None
    assert run([tiered("job", "low"), tiered("pool", "critical")], [holds("job", "pool", age_h=48)])["job"].queue == []
    loop = run([tiered("a", "low"), tiered("b", "high")], [holds("a", "b"), holds("b", "a")])
    assert loop["a"].inherited_tier == "high" and loop["b"].inherited_tier is None


@pytest.mark.spec("req-aydlette-vdr-reconcile-17")
def test_an_observation_dated_after_now_is_not_fresh():
    future = path("db", False, age_h=-2)  # stamped two hours after the evaluation instant
    st = run([D("db", "internal")], [future])["db"]
    assert st.observed_path is None and st.g7 and not perimeter_backed(st)
    assert st.evidence[0]["fresh"] is False
    assert perimeter_backed(run([D("db", "internal")], [path("db", False)])["db"])  # the same answer, dated in the past


@pytest.mark.spec("req-aydlette-vdr-reconcile-17")
def test_an_evaluation_in_the_past_ignores_later_evidence():
    later = Observation("inside-out:db", "inside-out", "internet-path", "db", False, NOW + timedelta(days=30))
    assert not perimeter_backed(run([D("db", "internal")], [later])["db"])
    held = Observation("o:a", "inside-out", "access", "db", True, NOW + timedelta(days=30), source="fn")
    assert access([held], [], now=NOW).identities is None


@pytest.mark.spec("req-aydlette-vdr-lev-27")
def test_senders_nobody_can_name_are_unresolved():
    def senders(obs=(), flows=()):
        return upstream(access(list(obs), list(flows), now=NOW), NETWORK, ("db",))

    assert senders() is None  # no declared flow and no flow observation
    assert senders([flow_seen("fn", "db")]) == ("fn",)
    assert senders(flows=[Flow("f1", "fn", "db", carries=("internal",))]) == ("fn",)
    looked = Observation("telemetry:db", "telemetry", "flow", "db", False, NOW - timedelta(hours=1))
    assert senders([looked]) == ()  # the observer looked and found no sender
    stale = Observation("telemetry:db", "telemetry", "flow", "db", False, NOW - timedelta(hours=48))
    assert senders([stale]) is None


@pytest.mark.spec("req-aydlette-vdr-reconcile-18", "req-aydlette-vdr-irv-10", "req-aydlette-vdr-irv-11")
def test_the_observers_answer_for_a_component_nothing_declares():
    decls = {"cdn": D("cdn", "public-edge")}
    obs = [
        path("open", True, "outside-in"),  # T90: any fresh observer that found a path
        path("covered", False), path("covered", False, "outside-in"),  # T91: both observers cover it and find none
        path("quiet", False),  # one observer's silence does not show there is no way in
        path("probed", False, "outside-in"),
        path("origin", False), flow_seen("cdn", "origin"),  # no direct path, fed by a public component
        path("stale", False, age_h=30), path("stale", False, "outside-in"),  # one of the two is older than the window
        path("cdn", True),  # declared: its own reconciliation speaks for it
    ]  # fmt: skip
    targets = ["open", "covered", "quiet", "probed", "origin", "stale", "silent", "cdn"]
    got = observed_intents(targets, decls, obs, [], now=NOW)
    assert got == {"open": "public-edge", "covered": "internal", "origin": "public-backed"}
    # A declared flow from a reachable sender feeds it the same way, and a tighter window drops an older answer.
    fed = observed_intents(["db"], decls, [path("db", False)], [Flow("f", "cdn", "db", ("internal",))], now=NOW)
    assert fed == {"db": "public-backed"}
    both = [path("covered", False, age_h=3), path("covered", False, "outside-in")]
    assert observed_intents(["covered"], {}, both, [], now=NOW, freshness_hours=2) == {}


@pytest.mark.spec("req-aydlette-vdr-irv-12")
def test_only_a_sender_that_could_bring_an_internet_payload_is_an_exposing_sender():
    decls = {d.component_id: d for d in (D("db", "public-backed"), D("cdn", "public-edge"), D("job", "internal"),
                                         D("drift", "internal"))}  # fmt: skip
    flows = [Flow("f1", "cdn", "db", ("internal",)), Flow("f2", "job", "db", ("internal",))]
    obs = [flow_seen("ghost", "db"), flow_seen("drift", "db"), path("drift", True), flow_seen("cdn", "other")]
    # Declared public, undeclared, and declared internal but reached by an observer; never the internal job.
    assert exposing_senders(["db"], decls, obs, flows, now=NOW) == ("cdn", "drift", "ghost")
    assert exposing_senders(["db"], decls, [], flows[1:], now=NOW) == ()
