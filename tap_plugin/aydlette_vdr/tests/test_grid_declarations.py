"""The declarations collector on a grid: dimensions on nodes become declarations, application flows become declared
flows, a provider's own dimensions count through the profile's classification, what is no longer given is deleted, and an
evaluation with a profile that classifies differently is warned.

The builder is tested on pure data in `test_declare.py`. These run the collector through core's run path
(`run_collection`), so they check the reads (dimensions by name, application flows and their ends) and the write.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tap.pytest_harness import isolated_registry
from tap_cares.models import Collector
from tap_cares.registry import collector_registry, reconcile_collector_nodes, register_collector
from tap_cares.services import run_collection
from tap_grid.grift import grift_import
from tap_plugin.aydlette_vdr.collectors.declarations.collector import (
    REGISTRY_KEY,
    DeclarationsCollector,
    classification_drift,
)
from tap_plugin.aydlette_vdr.declare import SOURCE
from tap_plugin.aydlette_vdr.searches.pain import load_profile

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

KEY = REGISTRY_KEY  # the real key: an evaluation finds the grid's classification by it
PKG = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def isolate_collector_registry() -> Iterator[None]:
    with isolated_registry(collector_registry):
        yield


def seed_dimensions(*extra: str) -> None:
    """This plugin's declaration dimensions and shipped profiles, and any provider dimension a test names (open, any
    value)."""
    for bundle in ("dimension.grift.json", "profiles.grift.json"):
        result = grift_import(json.loads((PKG / "grift" / bundle).read_text(encoding="utf-8")))
        assert result.success, (bundle, result.errors)
    if not extra:
        return
    nodes = [
        {"entity": {"entity_id": str(uuid.uuid7()), "entity_type": "dimension", "name": name,
                    "dimensions": {"tap.meta": "dimension"}},
         "node": {"name": name, "description": "a provider's own dimension, for the test"}}
        for name in extra
    ]  # fmt: skip
    doc = {"metadata": {"grift_version": "1", "spine_version": 2, "type_versions": {"batch": 2, "dimension": 1}},
           "_reserved": {}, "batches": [{
               "batch_entity": {"entity_id": str(uuid.uuid7()), "entity_type": "batch", "name": "provider dimensions",
                                "dimensions": {}},
               "batch_node": {"source": "tests.provider-dimensions", "name": "provider dimensions"},
               "nodes": nodes, "edges": []}]}  # fmt: skip
    result = grift_import(doc)
    assert result.success, result.errors


def node(etype: str, payload: dict[str, Any], dimensions: dict[str, str] | None = None) -> str:
    from tap_grid.services import create_node

    made = create_node(etype, payload, dimensions=dimensions)
    assert made.success, (etype, made.errors)
    return str(made.entity_id)


def edge(a: str, b: str, etype: str) -> None:
    from tap_grid.models import Entity
    from tap_grid.services import create_edge

    create_edge(Entity.objects.get(pk=a), Entity.objects.get(pk=b), etype, {})


def host(name: str, dimensions: dict[str, str] | None = None) -> str:
    return node("computing_core__host", {"name": name, "stable_id": name},
                {"tap.computing.host_type": "assert", **(dimensions or {})})  # fmt: skip


def run(profile_id: str = "aydlette-starter") -> Any:
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.services.run_configuration import create_run_configuration

    if not Collector.objects.filter(collector_registry=KEY).exists():
        register_collector(key="declarations", cls=DeclarationsCollector, scope="aydlette_vdr",
                           name="Declarations run fixture", description="fixture")  # fmt: skip
        reconcile_collector_nodes()
        with acting_as(get_builtin_actor(BOOTLOADER)):
            create_run_configuration(component=KEY, name="declarations", settings={"profile_id": profile_id})
    job = run_collection(Collector.objects.get(collector_registry=KEY))
    job.refresh_from_db()
    assert (job.status, job.conclusion) == ("complete", "complete"), job.report
    return job


def declared() -> dict[str, Any]:
    """This collector's live declarations, by the entity id of the node each declares."""
    from tap_grid.gryphon import read_scope
    from tap_plugin.aydlette_vdr.models import ComponentDeclaration

    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, ComponentDeclaration, db_alias="default")
    return {d.declaration_key: d for d in rel.filter(source=SOURCE)}


def declared_flows() -> dict[str, Any]:
    from tap_grid.gryphon import read_scope
    from tap_plugin.aydlette_vdr.models import DeclaredFlow

    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, DeclaredFlow, db_alias="default")
    return {f.flow_key: f for f in rel.filter(source=SOURCE)}


def declares(declaration_key: str) -> set[str]:
    from tap_grid.gryphon import read_scope

    d = declared()[declaration_key]
    rel = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default").filter(
        edge_type="DECLARES_COMPONENT__aydlette_vdr", from_entity_id=d.entity_id
    )
    return {str(t) for t in rel.values_list("to_entity_id", flat=True)}


@pytest.mark.spec("req-aydlette-vdr-declarations-8")
@pytest.mark.spec("req-aydlette-vdr-declarations-11")
def test_dimensions_and_application_flows_become_declarations_and_declared_flows():
    seed_dimensions()
    api = host(
        "api", {"aydlette.exposure_intent": "public-backed", "aydlette.data": "pii", "aydlette.agency_scope": "many"}
    )
    db = host(
        "db", {"aydlette.exposure_intent": "internal", "aydlette.data": "pii,cui", "aydlette.criticality": "high"}
    )
    stray = host("stray")
    flow = node("computing_core__application_flow", {"name": "orders"}, {"aydlette.data": "pii"})
    edge(api, flow, "APPLICATION_FLOW_SOURCE__computing_core")
    edge(flow, db, "APPLICATION_FLOW_DESTINATION__computing_core")

    run()

    got = declared()
    assert set(got) == {api, db}  # stray carries no declaring dimension: left to the observers
    assert (got[db].exposure_intent, got[db].data, got[db].criticality) == ("internal", ["pii", "cui"], "high")
    assert got[db].classified_by is None
    assert declares(db) == {db}
    assert stray not in got
    f = declared_flows()[f"{flow}:{api}>{db}"]
    assert f.carries == ["pii"]


@pytest.mark.spec("req-aydlette-vdr-declarations-9")
@pytest.mark.spec("req-aydlette-vdr-declarations-10")
def test_the_shipped_dataclass_profile_reads_tap_dataclass_dimensions():
    seed_dimensions("dataclass.customer", "dataclass.infra")
    gunicorn = host("gunicorn", {"aydlette.exposure_intent": "public-backed"})
    customer = host("customer computer")
    postgres = host("postgres")
    tap_web = host("tap-web")
    logs = host("log sink", {"dataclass.customer": "logs", "dataclass.infra": "logs"})
    odd = host("odd", {"dataclass.customer": "backups"})
    customer_data = node("computing_core__application_flow", {"name": "customer data"}, {"dataclass.customer": "data"})
    database = node("computing_core__application_flow", {"name": "database"}, {"dataclass.customer": "sanitized"})
    edge(customer, customer_data, "APPLICATION_FLOW_SOURCE__computing_core")
    edge(customer_data, gunicorn, "APPLICATION_FLOW_DESTINATION__computing_core")
    edge(tap_web, database, "APPLICATION_FLOW_SOURCE__computing_core")
    edge(database, postgres, "APPLICATION_FLOW_DESTINATION__computing_core")

    run("aydlette-tap-dataclass")

    got = declared()
    assert set(got) == {gunicorn, logs, odd}
    assert got[logs].data == ["internal", "cui"]  # customer logs are CUI, infra logs internal: they add up
    assert "dataclass.customer=logs read as cui" in got[logs].note
    assert "read with profile aydlette-tap-dataclass 0.1.0" in got[logs].note
    assert got[odd].data == []  # not passed through: fails G5
    assert "dataclass.customer=backups is not in the profile's classification; dropped" in got[odd].note
    assert got[gunicorn].exposure_intent == "public-backed"  # exposure stays on the plugin's own dimension
    flows = declared_flows()
    assert flows[f"{customer_data}:{customer}>{gunicorn}"].carries == ["cui"]
    assert flows[f"{database}:{tap_web}>{postgres}"].carries == ["internal"]


@pytest.mark.spec("req-aydlette-vdr-declarations-12")
def test_a_dimension_someone_removes_stops_declaring_on_the_next_run():
    from tap_grid.dimension_names import storage_key
    from tap_grid.models import Entity

    seed_dimensions()
    db = host("db", {"aydlette.exposure_intent": "internal", "aydlette.data": "internal"})
    run()
    assert set(declared()) == {db}

    # Someone removes the two dimensions from the node.
    row = Entity.objects.get(pk=db)
    drop = {storage_key("aydlette.exposure_intent"), storage_key("aydlette.data")}
    row.dimensions = {k: v for k, v in row.dimensions.items() if k not in drop}
    row.save(update_fields=["dimensions"])
    run()
    assert declared() == {}


def test_a_dimension_the_profile_names_missing_from_the_grid_is_named_in_the_summary():
    seed_dimensions()
    job = run("aydlette-tap-dataclass")
    assert "no dimension named dataclass.customer on the grid" in job.report["summary"]


@pytest.mark.spec("req-aydlette-vdr-declarations-14")
def test_an_evaluation_with_a_profile_that_classifies_differently_is_warned():
    seed_dimensions("dataclass.customer", "dataclass.infra")
    run("aydlette-tap-dataclass")
    starter, _ = load_profile("aydlette-starter", db_alias="default")
    drift = classification_drift("aydlette-starter", starter)
    assert drift is not None and "classifies data differently from 'aydlette-tap-dataclass'" in drift
    same, _ = load_profile("aydlette-tap-dataclass", db_alias="default")
    assert classification_drift("aydlette-tap-dataclass", same) is None

    # The evaluations collector's run report carries the warning.
    import tap_plugin.fedramp_20x_vdr as vdr_pkg
    from tap_auth.actors import BOOTLOADER, acting_as, get_builtin_actor
    from tap_cares.services.run_configuration import create_run_configuration
    from tap_plugin.aydlette_vdr.collectors.vdr_evaluations.collector import VdrEvaluationsCollector

    for bundle in ("dimension.grift.json", "timeframes.grift.json"):
        path = Path(vdr_pkg.__file__).parent / "grift" / bundle
        assert grift_import(json.loads(path.read_text(encoding="utf-8"))).success, bundle
    register_collector(key="vdr-evaluations-run", cls=VdrEvaluationsCollector, scope="tap_plugin.aydlette_vdr.tests",
                       name="VDR evaluations run fixture", description="fixture")  # fmt: skip
    reconcile_collector_nodes()
    evaluations = "tap_plugin.aydlette_vdr.tests:vdr-evaluations-run"
    with acting_as(get_builtin_actor(BOOTLOADER)):
        create_run_configuration(component=evaluations, name="evaluations", settings={"profile_id": "aydlette-starter"})
    job = run_collection(Collector.objects.get(collector_registry=evaluations))
    job.refresh_from_db()
    assert job.status == "complete", job.report
    assert "CLASSIFICATION_DRIFT" in json.dumps(job.report), job.report
