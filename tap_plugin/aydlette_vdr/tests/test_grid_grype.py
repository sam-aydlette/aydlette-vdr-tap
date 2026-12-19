"""The method on a real scanner plugin's findings: grype's own reader, planner and document builder, on grype's own
recorded output.

The other scanner tests translate a vendor export themselves (`scanner_grid.py`). This one writes nothing a scanner
would write: grype (unified-systems-com/grype-tap) reads the packages on the grid, plans its findings from a recorded
native Grype document (`log4j.grype-0.120.1.trimmed.json`, which grype ships with its tests), and submits its own
GRIFT batch. Only the step that runs the Grype binary is replaced by that recording. Everything after it is the code
that ships: fedramp_20x_vdr's reach, reconciliation, the evaluation and the Searches.

The scenario: two hosts that install the recording's packages.

| Host | Installs | Declared | Observed |
|---|---|---|---|
| `edge01` | log4j-core 2.14.1 | public-edge, public data | a path, inside-out and outside-in |
| `batch01` | PyJWT 2.13.0 | internal, PII, one agency | no path |

Grype keys a finding by advisory and package, with no host (fedramp_20x_vdr's reach fans it out to every host that
installs the package), and writes the advisory's KEV entry and EPSS score from its own database. It writes no CVSS
vector and no severity the method can read, so impact takes the worst case until another feed fills the record.
"""

from __future__ import annotations

import importlib
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("tap_plugin.grype.plan", reason="needs grype installed beside aydlette_vdr")

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

RECORDING = "log4j.grype-0.120.1.trimmed.json"
GRYPE_VERSION = "0.120.1"
NOW = datetime.fromisoformat("2026-10-15T12:00:00+00:00")  # the day after the recording's EPSS date: the feed is fresh
SOURCE = "grype-grid-fixture"
LOG4SHELL = "GHSA-jfh8-c2jp-5v3q"  # CVE-2021-44228, in KEV
PACKAGES = {
    "edge01": ("maven", "log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
    "batch01": ("pypi", "PyJWT", "2.13.0", "pkg:pypi/pyjwt@2.13.0"),
}
INPUTS = {"fedramp_class": "c", "profile_id": "aydlette-starter", "now": NOW.isoformat()}


def _grype(module: str) -> Any:
    """A grype module, loaded at run time: grype is an optional collaborator of this test, not a dependency."""
    return importlib.import_module(f"tap_plugin.grype.{module}")


def build_grid() -> dict[str, str]:
    """Seed the rules, the starter profile and grype's scanner node; create the hosts, their packages, declarations and
    observations. Returns entity ids by host name."""
    import tap_plugin.fedramp_20x_vdr as vdr_pkg
    from django.apps import apps
    from tap_plugins.seeding import seed_plugin

    from tap_grid.grift import grift_import
    from tap_grid.models import Entity
    from tap_grid.services import create_edge, create_node

    pkg = Path(__file__).resolve().parents[1]
    for path in (Path(vdr_pkg.__file__).parent / "grift" / "dimension.grift.json",
                 Path(vdr_pkg.__file__).parent / "grift" / "timeframes.grift.json",
                 pkg / "grift" / "profiles.grift.json"):  # fmt: skip
        result = grift_import(json.loads(path.read_text(encoding="utf-8")))
        assert result.success, (path.name, result.errors)
    (outcome,) = seed_plugin(apps.get_app_config("grype"), actor=None, bundle_name="scanner")
    assert outcome.read_error is None and outcome.result.success, outcome

    def node(etype: str, payload: dict[str, Any], **kw: Any) -> str:
        made = create_node(etype, payload, **kw)
        assert made.success, (etype, made.errors)
        return str(made.entity_id)

    def edge(a: str, b: str, etype: str) -> None:
        create_edge(Entity.objects.get(pk=a), Entity.objects.get(pk=b), etype, {})

    ids: dict[str, str] = {}
    for host, (ecosystem, name, version, purl) in PACKAGES.items():
        ids[host] = node("computing_core__host", {"name": host, "stable_id": host},
                         dimensions={"tap.computing.host_type": "assert"})  # fmt: skip
        package = node(
            "computing_core__package",
            {"ecosystem": ecosystem, "distro": "none", "name": name, "version": version, "purl": purl},
        )
        edge(ids[host], package, "INSTALLS_PACKAGE__computing_core")
    for host, fields in (
        ("edge01", {"exposure_intent": "public-edge", "data": ["public"], "agency_scope": "many"}),
        ("batch01", {"exposure_intent": "internal", "data": ["pii"], "agency_scope": "one"}),
    ):
        d = node("aydlette_vdr__declaration", {"source": SOURCE, "declaration_key": host, "classified_by": "data owner",
                                               "criticality_judged_by": "system owner",
                                               "exposure_rationale": f"Fixture: {host}.", **fields})  # fmt: skip
        edge(d, ids[host], "DECLARES_COMPONENT__aydlette_vdr")
    seen = (NOW - timedelta(hours=1)).isoformat()
    for host, observer, found in (("edge01", "inside-out", True), ("edge01", "outside-in", True),
                                  ("batch01", "inside-out", False), ("batch01", "outside-in", False)):  # fmt: skip
        o = node("aydlette_vdr__observation", {
            "source": SOURCE, "observation_key": f"{host}|{observer}|internet-path", "observer": observer,
            "kind": "internet-path", "path_found": found, "observed_at": seen,
            "allowlisted": False if observer == "outside-in" else None, "method": "fixture",
            "evidence": f"fixture {observer} observation of {host}"})  # fmt: skip
        edge(o, ids[host], "OBSERVES_COMPONENT__aydlette_vdr")
    return ids


def scan() -> Any:
    """grype's own run, minus the binary: read the targets, plan from the recording, build and submit the batch as the
    collector actor. Returns grype's plan."""
    plan, document, output, reader = (_grype(m) for m in ("plan", "document", "output", "reader"))
    from tap_auth.actors import COLLECTOR, acting_as, get_builtin_actor

    from tap_grid.grift import grift_import

    text = (Path(plan.__file__).parent / "tests" / "fixtures" / RECORDING).read_text(encoding="utf-8")
    rows = reader.read_targets()
    targets = [t for t, _ in rows]
    results = [plan.DocumentResult("os:none", tuple(t.target.id for t in targets),
                                   output.parse_document(text, expected_version=GRYPE_VERSION))]  # fmt: skip
    findings, vulnerabilities = reader.read_existing_findings(), reader.read_existing_vulnerabilities()
    planned = plan.plan_scan(targets=targets, results=results, existing_findings=findings,
                             existing_vulnerabilities=vulnerabilities, run_key="grype-grid-run",
                             observed_at=NOW - timedelta(hours=2), tool_version=GRYPE_VERSION)  # fmt: skip
    scanner_id = reader.read_scanner_id()
    assert scanner_id, "grype's scanner seed did not land"
    ctx = document.Context(scanner_id=scanner_id, field_names=reader.field_names(),
                           known_ids=reader.known_ids(targets, findings, vulnerabilities),
                           existing_nodes=reader.read_nodes(planned))  # fmt: skip
    batch = document.build_document(planned, ctx)
    with acting_as(get_builtin_actor(COLLECTOR)):
        result = grift_import(batch)
    assert result.success, result.errors
    return planned


@pytest.fixture
def grid() -> dict[str, Any]:
    ids: dict[str, Any] = dict(build_grid())
    ids["_plan"] = scan()
    return ids


def rows() -> list[dict[str, Any]]:
    from tap_plugin.aydlette_vdr.searches.pain import aydlette_pain

    return aydlette_pain(None, INPUTS, db_alias="default")["rows"]  # type: ignore[arg-type]


def by_host(grid: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    hosts = {grid[h]: h for h in PACKAGES}
    out: dict[str, list[dict[str, Any]]] = {h: [] for h in PACKAGES}
    for r in rows():
        out[hosts[r["component_id"]]].append(r)
    return out


@pytest.mark.spec("req-aydlette-vdr-grid-15")
def test_every_finding_grype_writes_is_rated_on_the_host_that_installs_its_package(grid):
    planned = grid["_plan"]
    r = by_host(grid)
    # Every finding grype minted from the recording is rated once, on the one host that installs its package, through
    # fedramp_20x_vdr's reach: grype names no host.
    assert len(r["edge01"]) + len(r["batch01"]) == len(planned.mint_findings) == 21
    assert {x["finding"].split(" in ")[1] for x in r["edge01"]} == {"log4j-core 2.14.1"}
    assert {x["finding"].split(" in ")[1] for x in r["batch01"]} == {"PyJWT 2.13.0"}
    assert all(x["finding_source"] == "grype" and x["resolved"] and x["resolved_via"] == "reach"
               for x in r["edge01"] + r["batch01"])  # fmt: skip
    # The KEV entry and EPSS score grype writes from its own database decide LEV.
    log4shell = next(x for x in r["edge01"] if x["vuln_id"] == "CVE-2021-44228")
    assert (log4shell["lev"], log4shell["lev_basis"], log4shell["column"]) == (True, "known exploited (KEV)", "lev_irv")
    assert log4shell["prediction"]["feed_date"] == "2026-10-14" and log4shell["feed_gaps"] == []
    # On the backed internal host, every PyJWT finding is not reachable and, at grype's low EPSS, not likely
    # exploitable: the evidence moves all thirteen out of the urgent column.
    assert all(not x["irv"] and x["irv_basis"] == "declared internal" for x in r["batch01"])
    assert all(not x["lev"] and x["lev_basis"].startswith("prediction ") for x in r["batch01"])
    assert {x["column"] for x in r["batch01"]} == {"nlev"} and not any(any(x["gates"].values()) for x in r["batch01"])


@pytest.mark.spec("req-aydlette-vdr-grid-16")
def test_what_grype_does_not_write_takes_the_worst_case(grid):
    r = by_host(grid)
    every = r["edge01"] + r["batch01"]
    # No CVSS vector and no severity the method reads: the severity band is the worst case, named as such.
    assert all(x["vector_source"] is None and x["band"] == "critical" for x in every)
    assert {x["band_basis"] for x in every} == {"no base score and no mapped severity (REQ-PAI-7)"}
    # No detection time: the clock starts at the first evaluation, and the basis says why.
    assert all(x["clock_start"] == NOW.isoformat() for x in every)
    assert {x["clock_basis"] for x in every} == {"first evaluation (this one: none recorded, no detection time)"}
    # An advisory with no KEV entry and no access data on the public host stays LEV on the floor.
    floor = [x for x in r["edge01"] if x["vuln_id"] not in ("CVE-2021-44228", "CVE-2021-45046")]
    assert floor and all(x["lev"] and x["lev_basis"].startswith("floor:") for x in floor)
