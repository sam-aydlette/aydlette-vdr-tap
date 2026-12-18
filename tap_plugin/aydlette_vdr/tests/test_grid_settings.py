"""When the flaw is a setting, on a grid: configuration findings whose precondition is checked against other findings.

The chain needs the grid. Holders come from `access` observations, senders from declared flows, and whether one of them
is LEV comes from evaluating its own findings in the same run, so these run through the Search. The cases each turn on one
fact: whether something upstream is LEV, whether the holders are known, and whether two findings wait on each other.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

NOW = datetime(2026, 11, 18, 12, tzinfo=UTC)
SOURCE = "settings-fixture"


class Grid:
    """A few hosts as components, each declared, with configuration findings and the check records they read."""

    def __init__(self) -> None:
        import tap_plugin.fedramp_20x_vdr as vdr_pkg

        from tap_grid.grift import grift_import

        from .. import models as _models  # noqa: F401

        pkg = Path(__file__).resolve().parents[1]
        for path in (Path(vdr_pkg.__file__).parent / "grift" / "dimension.grift.json",
                     Path(vdr_pkg.__file__).parent / "grift" / "timeframes.grift.json",
                     pkg / "grift" / "profiles.grift.json"):  # fmt: skip
            result = grift_import(json.loads(path.read_text(encoding="utf-8")))
            assert result.success, (path.name, result.errors)
        self.ids: dict[str, str] = {}
        self.vulns: dict[str, str] = {}

    def node(self, etype: str, payload: dict[str, Any], **kw: Any) -> str:
        from tap_grid.services import create_node

        made = create_node(etype, payload, **kw)
        assert made.success, (etype, made.errors)
        return str(made.entity_id)

    def edge(self, a: str, b: str, etype: str) -> None:
        from tap_grid.models import Entity
        from tap_grid.services import create_edge

        create_edge(Entity.objects.get(pk=a), Entity.objects.get(pk=b), etype, {})

    def component(self, name: str, intent: str = "internal", **declared: Any) -> str:
        cid = self.node("computing_core__host", {"name": name, "stable_id": name},
                        dimensions={"tap.computing.host_type": "assert"})  # fmt: skip
        d = self.node("aydlette_vdr__declaration", {"source": SOURCE, "declaration_key": name, "exposure_intent": intent,
                                                    "data": ["internal"], "agency_scope": "one", **declared})  # fmt: skip
        self.edge(d, cid, "DECLARES_COMPONENT__aydlette_vdr")
        self.ids[name] = cid
        return cid

    def record(self, check: str, precondition: str) -> None:
        self.node("aydlette_vdr__check_record", {
            "check_id": check, "precondition": precondition, "rationale": "fixture", "decided_by": "system owner",
            "decided_on": (NOW - timedelta(days=1)).date().isoformat(),
            "review_by": (NOW + timedelta(days=180)).date().isoformat()})  # fmt: skip

    def finding(self, on: str, check: str) -> str:
        fid = self.node("compliance_core__compliance_finding", {
            "source": SOURCE, "source_key": f"{on}|{check}", "name": f"{check} on {on}", "status": "open",
            "first_detected_at": (NOW - timedelta(days=1)).isoformat()})  # fmt: skip
        self.edge(self.ids[on], fid, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        if check not in self.vulns:
            self.vulns[check] = self.node("compliance_core__compliance_vulnerability", {"vuln_id": check})
        self.edge(fid, self.vulns[check], "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        self.ids[f"{on}|{check}"] = fid
        return fid

    def holds(self, holder: str | None, target: str) -> None:
        """An inside-out access observation: `holder` holds access to `target`, or, with None, nobody does."""
        o = self.node("aydlette_vdr__observation", {
            "source": SOURCE, "observation_key": f"{target}|access|{holder}", "observer": "inside-out", "kind": "access",
            "path_found": holder is not None, "observed_at": (NOW - timedelta(hours=1)).isoformat(),
            "method": "fixture", "evidence": f"fixture: {holder or 'nobody'} holds access to {target}"})  # fmt: skip
        self.edge(o, self.ids[target], "OBSERVES_COMPONENT__aydlette_vdr")
        if holder is not None:
            self.edge(o, self.ids[holder], "OBSERVES_SENDER__aydlette_vdr")

    def flow(self, sender: str, receiver: str) -> None:
        f = self.node("aydlette_vdr__declared_flow", {"source": SOURCE, "flow_key": f"{sender}>{receiver}",
                                                      "carries": ["internal"]})  # fmt: skip
        self.edge(f, self.ids[sender], "FLOW_SOURCE__aydlette_vdr")
        self.edge(f, self.ids[receiver], "FLOW_TARGET__aydlette_vdr")

    def rows(self) -> dict[str, dict[str, Any]]:
        from tap_plugin.aydlette_vdr.searches.pain import aydlette_pain

        out = aydlette_pain(
            None, {"fedramp_class": "c", "profile_id": "aydlette-starter", "now": NOW.isoformat()}, db_alias="default"
        )  # type: ignore[arg-type]
        by_id = {v: k for k, v in self.ids.items()}
        return {by_id[r["finding_id"]]: r for r in out["rows"]}


@pytest.fixture
def g() -> Grid:
    grid = Grid()
    # A public function with a setting an attacker can use by reaching it: LEV by the floor.
    grid.component("fn", "public-edge")
    grid.record("chk:OPEN.1", "network")
    grid.record("chk:KMS.1", "credential")
    grid.record("chk:LOG.1", "network")
    return grid


@pytest.mark.spec("req-aydlette-vdr-lev-18", "req-aydlette-vdr-lev-26")
def test_t76_a_lev_holder_makes_a_credential_setting_lev_and_the_row_names_it(g: Grid):
    g.component("role")
    g.finding("fn", "chk:OPEN.1")
    g.finding("role", "chk:KMS.1")
    g.holds("fn", "role")  # the function runs as the role
    rows = g.rows()
    assert rows["fn|chk:OPEN.1"]["lev"] and rows["fn|chk:OPEN.1"]["lev_basis"].startswith("floor")
    kms = rows["role|chk:KMS.1"]
    assert kms["lev"] and kms["check"]["met_by"] == {"component": g.ids["fn"], "finding": g.ids["fn|chk:OPEN.1"]}
    assert kms["check"]["checked"] == [g.ids["fn"]] and kms["check"]["record"]["precondition"] == "credential"


@pytest.mark.spec("req-aydlette-vdr-lev-17")
def test_t75_with_the_holder_clean_the_same_setting_is_nlev(g: Grid):
    g.component("role")
    g.finding("role", "chk:KMS.1")
    g.holds("fn", "role")  # the function holds the role, but has no open LEV finding
    kms = g.rows()["role|chk:KMS.1"]
    assert not kms["lev"] and kms["column"] == "nlev" and kms["check"]["met_by"] is None


@pytest.mark.spec("req-aydlette-vdr-lev-22")
def test_t80_a_network_setting_inside_follows_its_senders(g: Grid):
    g.component("db")
    g.flow("fn", "db")
    g.finding("db", "chk:LOG.1")
    assert not g.rows()["db|chk:LOG.1"]["lev"]  # the sender has no LEV finding
    g.finding("fn", "chk:OPEN.1")
    log = g.rows()["db|chk:LOG.1"]
    assert log["lev"] and log["check"]["met_by"]["component"] == g.ids["fn"]


@pytest.mark.spec("req-aydlette-vdr-lev-23")
def test_t81_holders_the_observers_never_reported_are_lev(g: Grid):
    g.component("role")
    g.finding("role", "chk:KMS.1")  # no access observation covers the role
    kms = g.rows()["role|chk:KMS.1"]
    assert kms["lev"] and kms["lev_basis"] == "precondition cannot be resolved (fail-safe)"
    g.holds(None, "role")  # the observer looked and found no holder
    assert not g.rows()["role|chk:KMS.1"]["lev"]


@pytest.mark.spec("req-aydlette-vdr-lev-24")
def test_t82_settings_that_meet_each_others_precondition_only_in_a_cycle_are_nlev(g: Grid):
    g.component("a")
    g.component("b")
    g.finding("a", "chk:KMS.1")
    g.finding("b", "chk:KMS.1")
    g.holds("b", "a")
    g.holds("a", "b")
    rows = g.rows()
    assert not rows["a|chk:KMS.1"]["lev"] and not rows["b|chk:KMS.1"]["lev"]  # each assumes what the other would give


@pytest.mark.spec("req-aydlette-vdr-lev-24")
def test_t82_a_cycle_with_a_foothold_behind_it_is_lev(g: Grid):
    g.component("a")
    g.component("b")
    g.finding("a", "chk:KMS.1")
    g.finding("b", "chk:KMS.1")
    g.holds("b", "a")
    g.holds("a", "b")
    g.holds("fn", "a")
    g.finding("fn", "chk:OPEN.1")  # the floor: LEV for a reason of its own
    rows = g.rows()
    assert rows["fn|chk:OPEN.1"]["lev_basis"].startswith("floor")
    assert rows["a|chk:KMS.1"]["lev"] and rows["b|chk:KMS.1"]["lev"]  # a through fn, b through a


@pytest.mark.spec("req-aydlette-vdr-lev-18")
def test_an_undeclared_holder_with_a_lev_finding_makes_a_credential_setting_lev(g: Grid):
    g.component("role")
    g.ids["ghost"] = g.node("computing_core__host", {"name": "ghost", "stable_id": "ghost"},
                            dimensions={"tap.computing.host_type": "assert"})  # fmt: skip
    g.finding("role", "chk:KMS.1")
    g.holds("ghost", "role")  # a function nobody declared runs as the role
    assert not g.rows()["role|chk:KMS.1"]["lev"]  # the holder has no open finding
    g.finding("ghost", "chk:OPEN.1")  # undeclared: unresolved, so IRV, so LEV by the floor
    kms = g.rows()["role|chk:KMS.1"]
    assert kms["lev"] and kms["check"]["met_by"] == {"component": g.ids["ghost"], "finding": g.ids["ghost|chk:OPEN.1"]}


@pytest.mark.spec("req-aydlette-vdr-irv-9")
def test_a_finding_on_an_undeclared_host_is_rated_on_what_the_observers_saw(g: Grid):
    g.ids["ghost"] = g.node("computing_core__host", {"name": "ghost", "stable_id": "ghost"},
                            dimensions={"tap.computing.host_type": "assert"})  # fmt: skip
    g.finding("ghost", "chk:OPEN.1")
    assert g.rows()["ghost|chk:OPEN.1"]["irv_basis"] == "unresolved (fail-safe)"  # nobody looked

    def looked(key: str, found: bool, age_h: int, observer: str = "inside-out") -> None:
        seen = g.node("aydlette_vdr__observation", {
            "source": "fixture", "observation_key": key, "observer": observer, "kind": "internet-path",
            "path_found": found, "observed_at": (NOW - timedelta(hours=age_h)).isoformat(), "method": "fixture",
            "evidence": "fixture"})  # fmt: skip
        g.edge(seen, g.ids["ghost"], "OBSERVES_COMPONENT__aydlette_vdr")

    looked("ghost|stale", False, 30)
    assert g.rows()["ghost|chk:OPEN.1"]["irv_basis"] == "unresolved (fail-safe)"  # an old answer is no answer
    looked("ghost|fresh", False, 1)
    assert g.rows()["ghost|chk:OPEN.1"]["irv_basis"] == "unresolved (fail-safe)"  # one observer's silence is not enough
    looked("ghost|probe", False, 1, "outside-in")  # both observers cover it and find no path (T91)
    row = g.rows()["ghost|chk:OPEN.1"]
    assert (row["irv"], row["irv_basis"], row["resolved"]) == (False, "nothing declared: no path observed", False)
    assert row["criticality"] == "critical" and "unresolved" in {q["kind"] for q in row["queue"]}
    looked("ghost|path", True, 1)  # a bad input changes the result
    row = g.rows()["ghost|chk:OPEN.1"]
    assert (row["irv"], row["irv_basis"]) == (True, "nothing declared: observed public-edge")


@pytest.mark.spec("req-aydlette-vdr-pain-17")
def test_criticality_follows_reach_through_the_search():
    """REQ-PAI-8 on the grid: a job that can act on a critical function is rated critical, judged or not, and is
    queued only while no one has judged it; a role the function uses keeps its own tier."""
    from tap_plugin.aydlette_vdr.searches.pain import aydlette_reconcile

    grid = Grid()
    grid.component("fn", "public-edge", criticality="critical")
    grid.component("role", criticality="low")
    grid.component("job", criticality="low")
    grid.component("vault", criticality="low", criticality_judged_by="system owner")
    grid.record("chk:KMS.1", "credential")
    for name in ("role", "job", "vault"):
        grid.finding(name, "chk:KMS.1")
    grid.holds("fn", "role")
    grid.holds("job", "fn")
    grid.holds("vault", "fn")
    rows = grid.rows()
    assert rows["role|chk:KMS.1"]["criticality"] == "low"
    for name in ("job", "vault"):
        row = rows[f"{name}|chk:KMS.1"]
        assert row["criticality"] == "critical" and grid.ids["fn"] in row["classification_basis"]
    rec = {
        x["component"]: x
        for x in aydlette_reconcile(
            None, {"profile_id": "aydlette-starter", "now": NOW.isoformat()}, db_alias="default"
        )["rows"]
    }  # type: ignore[arg-type]
    assert [q["kind"] for q in rec[grid.ids["job"]]["queue"]] == ["inherited-criticality"]
    assert rec[grid.ids["vault"]]["queue"] == [] and rec[grid.ids["role"]]["queue"] == []


@pytest.mark.spec("req-aydlette-vdr-irv-8")
def test_a_finding_on_two_components_is_one_finding_per_component_evaluated_at_the_most_exposed(g: Grid):
    from tap_plugin.aydlette_vdr.searches.pain import aydlette_pain

    g.component("role")
    fid = g.finding("role", "chk:LOG.1")
    g.edge(g.ids["fn"], fid, "CARRIES_COMPLIANCE_FINDING__compliance_core")  # the public function carries it too
    out = aydlette_pain(
        None, {"fedramp_class": "c", "profile_id": "aydlette-starter", "now": NOW.isoformat()}, db_alias="default"
    )  # type: ignore[arg-type]
    rows = [r for r in out["rows"] if r["finding_id"] == fid]
    assert sorted(r["component_id"] for r in rows) == sorted([g.ids["fn"], g.ids["role"]])
    assert all(r["component_group"] == sorted([g.ids["fn"], g.ids["role"]]) for r in rows)
    assert all(r["irv"] for r in rows)  # the group takes its most exposed member, the public function
    assert all("+" not in str(r["component_id"]) for r in out["rows"])


@pytest.mark.spec("req-aydlette-vdr-dispositions-5")
def test_a_vex_false_positive_follows_its_statement_on_the_grid(g: Grid):
    from tap_grid.services import delete_node, patch_node

    cve = "CVE-2026-0001"
    fid = g.finding("fn", cve)
    facts = g.node(
        "aydlette_vdr__finding_facts", {"source": SOURCE, "facts_key": f"fn|{cve}", "deployed_version": "2.2"}
    )
    g.edge(facts, fid, "DESCRIBES_FINDING__aydlette_vdr")
    statement = g.node("aydlette_vdr__vex_statement", {
        "source": "vendor-vex", "statement_key": "doc-1#s1", "vuln_id": cve, "product": "pkg:example/lib",
        "versions": ["2.1", "2.2"], "status": "not_affected", "justification": "vulnerable_code_not_present"})  # fmt: skip
    d = g.node("aydlette_vdr__disposition", {
        "source": SOURCE, "disposition_key": "fp-1", "kind": "false_positive", "reason": "the supplier's VEX statement",
        "decided_by": "system owner", "decided_on": (NOW - timedelta(days=1)).date().isoformat(),
        "review_by": (NOW + timedelta(days=90)).date().isoformat(),
        "vex_source": "vendor-vex", "vex_statement_key": "doc-1#s1"})  # fmt: skip
    g.edge(d, fid, "DISPOSES_FINDING__aydlette_vdr")
    key = f"fn|{cve}"

    def disposition() -> dict[str, Any]:
        (rec,) = g.rows()[key]["dispositions"]
        return rec

    first = disposition()
    assert first["in_force"], first
    assert g.rows()[key]["group"] == "false_positive"
    assert patch_node(statement, {"status": "affected"}).success  # the supplier changes it
    assert not disposition()["in_force"] and "now says affected" in disposition()["state"]
    assert patch_node(statement, {"status": "not_affected", "versions": ["2.1"]}).success  # no longer this version
    assert not disposition()["in_force"] and "not the deployed version" in disposition()["state"]
    assert delete_node(statement).success  # withdrawn
    assert not disposition()["in_force"] and "not on the grid" in disposition()["state"]
    assert g.rows()[key]["group"] != "false_positive"


@pytest.mark.spec("req-aydlette-vdr-irv-13")
def test_a_narrowing_on_the_grid_holds_until_its_version_or_its_public_senders_change(g: Grid):
    from tap_grid.services import patch_node

    cve = "CVE-2026-0002"
    fid = g.finding("fn", cve)
    facts = g.node(
        "aydlette_vdr__finding_facts", {"source": SOURCE, "facts_key": f"fn|{cve}", "deployed_version": "2.2"}
    )
    g.edge(facts, fid, "DESCRIBES_FINDING__aydlette_vdr")
    d = g.node("aydlette_vdr__disposition", {
        "source": SOURCE, "disposition_key": "narrow-1", "kind": "narrowing", "reason": "the path needs a header the "
        "edge strips", "decided_by": "system owner", "decided_on": (NOW - timedelta(days=1)).date().isoformat(),
        "review_by": (NOW + timedelta(days=90)).date().isoformat(),
        "basis_version": "2.2", "basis_senders": []})  # fmt: skip
    g.edge(d, fid, "DISPOSES_FINDING__aydlette_vdr")
    key = f"fn|{cve}"

    def row() -> tuple[dict[str, Any], dict[str, Any], list[str]]:
        r = g.rows()[key]
        (rec,) = r["dispositions"]
        return r, rec, [q["kind"] for q in r["queue"]]

    r, rec, queue = row()
    assert rec["in_force"] and not r["irv"] and "re-confirm" not in queue
    assert rec["basis_version"] == "2.2" and rec["basis_senders"] == []
    g.component("batch")  # an internal sender changes nothing
    g.flow("batch", "fn")
    r, rec, queue = row()
    assert rec["in_force"] and not r["irv"] and "disposition-changed" not in queue
    cdn = g.component("cdn", "public-edge")  # a public sender the decision never saw
    g.flow("cdn", "fn")
    r, rec, queue = row()
    assert not rec["in_force"] and cdn in rec["state"] and r["irv"] and "disposition-changed" in queue
    assert patch_node(d, {"basis_senders": [cdn]}).success  # re-assessed with that sender recorded
    r, rec, queue = row()
    assert rec["in_force"] and not r["irv"] and "disposition-changed" not in queue
    assert patch_node(facts, {"deployed_version": "2.3"}).success  # the package itself changed
    r, rec, queue = row()
    assert not rec["in_force"] and "2.3" in rec["state"] and r["irv"] and "disposition-changed" in queue


@pytest.mark.spec("req-aydlette-vdr-searches-3")
def test_the_output_names_every_id_it_cites_and_carries_each_components_evidence(g: Grid):
    from tap_plugin.aydlette_vdr.searches.pain import aydlette_pain, cited_ids

    g.component("vault", "internal", classified_by="data owner")
    g.holds("fn", "vault")
    g.finding("vault", "chk:KMS.1")
    g.finding("fn", "chk:OPEN.1")
    out = aydlette_pain(
        None, {"fedramp_class": "c", "profile_id": "aydlette-starter", "now": NOW.isoformat()}, db_alias="default"
    )  # type: ignore[arg-type]
    info = out["info"]
    # Every grid id the rows or the component evidence cite is named, with its type, so no reader needs the grid.
    cited = cited_ids([out["rows"], info["components"]])
    assert cited and set(info["names"]) == cited
    assert info["names"][g.ids["vault"]] == {"name": "vault", "entity_type": "computing_core__host",
                                             "natural_key": info["names"][g.ids["vault"]]["natural_key"]}  # fmt: skip
    assert all(n["entity_type"] for n in info["names"].values())
    # Each component a row is on carries what was declared about it and every observation of it.
    vault = info["components"][g.ids["vault"]]
    assert vault["declared"]["exposure_intent"] == "internal" and vault["declared"]["classified_by"] == "data owner"
    assert vault["declared"]["data"] == ["internal"] and vault["cell"]
    (held,) = vault["observations"]
    assert (held["kind"], held["sender"], held["evidence"]) == (
        "access",
        g.ids["fn"],
        "fixture: fixture: fn holds access to vault",
    )
    assert set(info["components"]) == {r["component_id"] for r in out["rows"]}


@pytest.mark.spec("req-aydlette-vdr-coverage-10")
def test_coverage_gives_a_register_to_fill_in_for_every_check_with_no_record_in_force(g: Grid):
    from tap_plugin.aydlette_vdr.check_register import records
    from tap_plugin.aydlette_vdr.searches.coverage import aydlette_coverage

    g.node("aydlette_vdr__check_record", {"check_id": "chk:PROP.1", "precondition": "credential",
                                          "rationale": "PROPOSAL, NOT IN FORCE until decided_by, decided_on and "
                                                       "review_by are filled in. seeded proposal"})  # fmt: skip
    for check in ("chk:OPEN.1", "chk:PROP.1", "chk:NEW.1"):
        g.finding("fn", check)
    out = aydlette_coverage(None, {"profile_id": "aydlette-starter", "now": NOW.isoformat()}, db_alias="default")  # type: ignore[arg-type]
    template = out["info"]["check_register_template"]
    # The decided check is left out; the proposal carries its precondition and reason, without the label that marks it a
    # proposal; the new check carries none.
    assert template == {"records": [
        {"check_id": "chk:NEW.1", "precondition": None, "rationale": None, "decided_by": None, "decided_on": None,
         "review_by": None},
        {"check_id": "chk:PROP.1", "precondition": "credential", "rationale": "seeded proposal", "decided_by": None,
         "decided_on": None, "review_by": None},
    ]}  # fmt: skip
    # The check_records collector reads it as it stands, and every record is still a proposal: nothing is decided for
    # anyone.
    assert [r["decided_by"] for r in records(template)] == [None, None]
