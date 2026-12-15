"""A register of check records as the method's check records: the pure rules, then one run on a grid."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tap_plugin.aydlette_vdr import check_register as cr
from tap_plugin.aydlette_vdr.registers import RegisterError, fetch_register, field

NOW = datetime(2026, 12, 15, 12, tzinfo=UTC)


def rec(check_id="S3.8", precondition="credential", **over: Any) -> dict[str, Any]:
    return {"check_id": check_id, "precondition": precondition, "rationale": "Because.", "decided_by": "Owner",
            "decided_on": "2026-12-15", "review_by": "2027-12-15", **over}  # fmt: skip


def built(register, known, **kw):
    doc, counts = cr.build_check_records(register, known, **kw)
    return {n["node"]["check_id"]: n["node"] for n in doc["batches"][0]["nodes"]}, counts


@pytest.mark.spec("req-aydlette-vdr-lev-28")
def test_a_register_record_becomes_a_check_record_as_decided_and_nothing_is_filled_in():
    nodes, counts = built({"records": [rec(), rec("S3.9", decided_by=None), rec("X.1")]}, ["S3.8", "S3.9"],
                          origin="https://example.test/checks.json")  # fmt: skip
    assert sorted(nodes) == ["S3.8", "S3.9"]  # X.1 names no check on the grid
    one = nodes["S3.8"]
    assert (one["precondition"], one["decided_by"], one["decided_on"], one["review_by"]) == (
        "credential", "Owner", "2026-12-15", "2027-12-15")  # fmt: skip
    assert one["rationale"] == "Because. (register: https://example.test/checks.json)" and one["source"] == cr.SOURCE
    assert nodes["S3.9"]["decided_by"] is None  # a proposal stays one: the method reads no record in force
    assert counts == {"records": 3, "written": 2, "decided": 1, "proposals": 1, "reach_nothing": 1,
                      "returned_to_proposal": 0}  # fmt: skip


@pytest.mark.spec("req-aydlette-vdr-lev-29")
def test_settings_fit_a_providers_own_shape_field_names_and_check_ids():
    # An object keyed by check id, the reason under the provider's own name, bare ids, and one id no prefix reaches.
    register = {"records": {
        "S3.8": {"precondition": "credential", "justification": "Why.", "decided_by": "Owner",
                 "decided_on": "2026-12-15", "review_by": "2027-12-15"},
        "ext-access": {"precondition": "account", "justification": "Why."},
    }}  # fmt: skip
    known = ["scanner-a:S3.8", "scanner-b:S3.8", "analyzer:ExternalAccess"]
    nodes, counts = built(register, known, id_prefixes=["scanner-a:", "scanner-b:", "scanner-c:"],
                          id_aliases={"ext-access": ["analyzer:ExternalAccess"]},
                          field_names={"rationale": "justification"})  # fmt: skip
    assert sorted(nodes) == ["analyzer:ExternalAccess", "scanner-a:S3.8", "scanner-b:S3.8"]
    assert (
        nodes["scanner-a:S3.8"]["rationale"] == "Why." and nodes["analyzer:ExternalAccess"]["precondition"] == "account"
    )
    assert counts["written"] == 3 and counts["reach_nothing"] == 0
    # With no settings the ids must already be the grid's, and the reason is read from `rationale`.
    nodes, counts = built(register, known)
    assert nodes == {} and counts["reach_nothing"] == 2
    assert cr.grid_ids("S3.8", ["a:", ""], {"S3.8": ["z:1"]}) == ["z:1", "a:S3.8", "S3.8"]
    assert field({"applies_to": {"check_ids": ["x"]}}, "checks", {"checks": "applies_to.check_ids"}) == ["x"]


@pytest.mark.spec("req-aydlette-vdr-lev-30")
def test_a_record_the_register_drops_goes_back_to_a_proposal():
    nodes, counts = built({"records": [rec()]}, ["S3.8", "S3.9"], earlier=["S3.8", "S3.9"])
    assert nodes["S3.8"]["decided_by"] == "Owner"
    assert nodes["S3.9"] == {
        "check_id": "S3.9",
        "decided_by": None,
        "decided_on": None,
        "review_by": None,
        "source": None,
    }
    assert counts["returned_to_proposal"] == 1


@pytest.mark.spec("req-aydlette-vdr-lev-31")
@pytest.mark.parametrize(
    "register",
    [[], {"records": "S3.8"}, {"records": ["S3.8"]}, {"records": [{"precondition": "network"}]},
     {"records": [rec(), rec()]}, {"records": [rec(precondition="physical")]}, {"records": [rec(decided_on="today")]},
     {"records": [rec(decided_by=7)]}],
)  # fmt: skip
def test_a_register_that_cannot_be_read_is_refused(register):
    with pytest.raises(RegisterError):
        cr.build_check_records(register, ["S3.8"])


@pytest.mark.spec("req-aydlette-vdr-lev-31")
def test_two_records_reaching_one_check_and_a_url_that_is_not_https_are_refused():
    with pytest.raises(RegisterError, match="both reach"):
        cr.build_check_records({"records": [rec("a"), rec("b")]}, ["x"], id_aliases={"a": ["x"], "b": ["x"]})
    for url in ("http://example.test/checks.json", "file:///etc/passwd"):
        with pytest.raises(RegisterError):
            fetch_register(url)


@pytest.mark.spec("req-aydlette-vdr-lev-32")
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_register_decides_a_seeded_proposal_on_a_grid_and_dropping_it_undoes_that():
    """A credential setting whose check has only a proposal is LEV (no record in force). The register's record decides
    it through the collector's own loader, over the proposal, and the finding is NLEV. Dropped from the register, the
    record is a proposal again and the finding is LEV."""
    from django.apps import apps
    from tap_plugins.seeding import seed_plugin

    from tap_grid.grift import grift_import
    from tap_grid.grift.upgrade import build_header
    from tap_grid.models import Entity
    from tap_grid.services import create_edge, create_node

    from tap_plugin.aydlette_vdr.collectors.check_records.collector import load_grid
    from tap_plugin.aydlette_vdr.models import CheckRecord
    from tap_plugin.aydlette_vdr.searches.pain import evaluate_rows

    for slug in ("fedramp_20x_vdr", "aydlette_vdr"):
        for outcome in seed_plugin(apps.get_app_config(slug), actor=None, exclude=("run_configuration",)):
            assert outcome.read_error is None and outcome.result.success, (slug, outcome)

    def node(etype: str, payload: dict[str, Any], **kw: Any) -> Entity:
        made = create_node(etype, payload, **kw)
        assert made.success, (etype, made.errors)
        return Entity.objects.get(pk=made.entity_id)

    host = node(
        "computing_core__host", {"name": "role", "stable_id": "role"}, dimensions={"tap.computing.host_type": "assert"}
    )
    decl = node("aydlette_vdr__declaration", {"source": "fixture", "declaration_key": "role", "exposure_intent": "internal",
                                              "data": ["internal"], "agency_scope": "one"})  # fmt: skip
    create_edge(decl, host, "DECLARES_COMPONENT__aydlette_vdr", {})
    finding = node("compliance_core__compliance_finding", {
        "source": "fixture", "source_key": "role|scanner:KMS.1", "name": "KMS.1 on role", "status": "open",
        "first_detected_at": (NOW - timedelta(days=1)).isoformat()})  # fmt: skip
    create_edge(host, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core", {})
    vuln = node("compliance_core__compliance_vulnerability", {"vuln_id": "scanner:KMS.1"})
    create_edge(finding, vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core", {})
    nobody = node("aydlette_vdr__observation", {
        "source": "fixture", "observation_key": "role|access|None", "observer": "inside-out", "kind": "access",
        "path_found": False, "observed_at": (NOW - timedelta(hours=1)).isoformat(), "method": "fixture",
        "evidence": "fixture: nobody holds access to role"})  # fmt: skip
    create_edge(nobody, host, "OBSERVES_COMPONENT__aydlette_vdr", {})
    # A proposal someone seeded, with no source: not the reader's.
    node(
        "aydlette_vdr__check_record",
        {"check_id": "scanner:KMS.1", "precondition": "credential", "rationale": "PROPOSAL"},
    )

    def run(register: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
        doc, counts = cr.build_check_records(register, **load_grid(), id_prefixes=["scanner:"])
        if doc["batches"][0]["nodes"]:
            doc["metadata"] = build_header(doc)
            result = grift_import(doc)
            assert result.success, result.errors
        (row,) = evaluate_rows({"profile_id": "aydlette-starter", "now": NOW.isoformat()}, deadlines=False)[0]
        return row, counts

    row, counts = run({"records": []})
    assert row["lev"] and "no check record in force" in row["lev_basis"] and counts["returned_to_proposal"] == 0
    row, counts = run({"records": [rec("KMS.1")]})
    assert not row["lev"] and counts["decided"] == 1
    assert CheckRecord.objects.get(check_id="scanner:KMS.1").source == cr.SOURCE
    row, counts = run({"records": []})
    assert row["lev"] and "no check record in force" in row["lev_basis"] and counts["returned_to_proposal"] == 1
    kept = CheckRecord.objects.get(check_id="scanner:KMS.1")
    assert (kept.decided_by, kept.source, kept.precondition) == (None, None, "credential")  # a proposal to decide again
