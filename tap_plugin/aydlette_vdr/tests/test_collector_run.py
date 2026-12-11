"""The evaluations collector runs through core's run path (`run_collection`) and closes complete.

The other tests call the builders the collector calls. These run the collector itself, so a change to the collector
contract (TAP 0.6.4 moved reporting onto the run context, `run(self, ctx)`) fails here and not first in a live run.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tap.pytest_harness import isolated_registry
from tap_cares.models import Collector
from tap_cares.registry import collector_registry, reconcile_collector_nodes, register_collector
from tap_cares.services import run_collection
from tap_cares.tests.fakes import seed_test_configurations
from tap_grid.grift import grift_import
from tap_plugin.aydlette_vdr.collectors.vdr_evaluations.collector import VdrEvaluationsCollector

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture(autouse=True)
def isolate_collector_registry() -> Iterator[None]:
    with isolated_registry(collector_registry):
        yield


def run() -> Any:
    register_collector(
        key="vdr-evaluations-run",
        cls=VdrEvaluationsCollector,
        scope="tap_plugin.aydlette_vdr.tests",
        name="VDR evaluations run fixture",
        description="fixture",
    )
    reconcile_collector_nodes()
    seed_test_configurations()  # its one not-configurable run configuration, as the plugin seed ships it
    job = run_collection(Collector.objects.get(collector_registry="tap_plugin.aydlette_vdr.tests:vdr-evaluations-run"))
    job.refresh_from_db()
    assert (job.status, job.conclusion) == ("complete", "complete"), job.report
    return job


def test_on_an_empty_grid_the_run_closes_complete_with_nothing_to_do():
    # What boot seeds before this collector runs: fedramp_20x_vdr's dimension and timeframes, and this plugin's governed
    # profiles. Without a profile the run fails closed (REQ-GOV-1), as cve_grid.build_grid seeds them too.
    import tap_plugin.fedramp_20x_vdr as vdr_pkg

    for path in (
        Path(vdr_pkg.__file__).parent / "grift" / "dimension.grift.json",
        Path(vdr_pkg.__file__).parent / "grift" / "timeframes.grift.json",
        Path(__file__).resolve().parents[1] / "grift" / "profiles.grift.json",
    ):
        result = grift_import(json.loads(path.read_text(encoding="utf-8")))
        assert result.success, (path.name, result.errors)
    assert run().report["summary"] == "No open findings: nothing to evaluate."


def test_on_the_cve_grid_the_run_submits_evaluations(tmp_path: Path):
    # The CVE grid needs vuln_mosaic to rate its findings; see cve_grid.py.
    pytest.importorskip(
        "tap_plugin.vuln_mosaic.collectors.refresh.gridwrite", reason="needs vuln_mosaic installed beside aydlette_vdr"
    )
    from tap_plugin.aydlette_vdr.tests import cve_grid as g

    g.build_grid()
    g.enrich(tmp_path / "vuln-mosaic-home")
    g.mint_exposures()
    summary = run().report["summary"]
    assert "exposures evaluated (scheme aydlette)" in summary and not summary.startswith("0 "), summary
