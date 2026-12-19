"""Declarations and declared flows from TAP dimensions (`declare.py`), on pure data. The grid test is
`test_grid_declarations.py`."""

from __future__ import annotations

import pytest

from tap_plugin.aydlette_vdr.declare import DECLARATION, FLOW, SOURCE, DimensionMap, Flow, Node, build_document

OWN = {
    "aydlette.exposure_intent": "internal",
    "aydlette.exposure_rationale": "Reached only from the API tier.",
    "aydlette.data": "pii,cui",
    "aydlette.criticality": "high",
    "aydlette.agency_scope": "one",
}


def declarations(doc: dict) -> dict[str, dict]:
    return {
        n["node"]["declaration_key"]: n["node"]
        for n in doc["batches"][0]["nodes"]
        if n["entity"]["entity_type"] == DECLARATION
    }


def flows(doc: dict) -> dict[str, dict]:
    return {n["node"]["flow_key"]: n["node"] for n in doc["batches"][0]["nodes"] if n["entity"]["entity_type"] == FLOW}


def edges(doc: dict, etype: str) -> list[tuple[str, str]]:
    return [
        (e["edge"]["from_key"]["key"].get("declaration_key") or e["edge"]["from_key"]["key"]["flow_key"],
         e["edge"]["to_entity_id"])
        for e in doc["batches"][0]["edges"]
        if e["edge"]["edge_type"] == etype
    ]  # fmt: skip


@pytest.mark.spec("req-aydlette-vdr-declarations-8")
def test_a_nodes_own_dimensions_declare_it():
    doc, counts = build_document([Node("db-1", "aws_core__aws_rds_instance", "orders-db", OWN)], [])
    d = declarations(doc)["db-1"]
    assert d["source"] == SOURCE
    assert (d["exposure_intent"], d["data"], d["criticality"], d["agency_scope"]) == ("internal", ["pii", "cui"],
                                                                                        "high", "one")  # fmt: skip
    assert d["exposure_rationale"] == "Reached only from the API tier."
    assert edges(doc, "DECLARES_COMPONENT__aydlette_vdr") == [("db-1", "db-1")]
    assert counts["declarations"] == 1


@pytest.mark.spec("req-aydlette-vdr-declarations-8")
def test_who_decided_is_published_as_not_recorded():
    # Dimensions say what was declared, not who decided it: the method publishes a missing decider as not recorded (T54).
    d = declarations(build_document([Node("db-1", "x", "db", OWN)], [])[0])["db-1"]
    assert (d["classified_by"], d["criticality_judged_by"]) == (None, None)


@pytest.mark.spec("req-aydlette-vdr-declarations-9")
def test_a_providers_own_dimensions_and_values_count_through_the_mapping():
    mapping = DimensionMap.from_settings({
        "keys": {"data": "dataclass.customer", "exposure_intent": "net.exposure"},
        "values": {"data": {"data": "pii", "logs": "internal"}, "exposure_intent": {"Edge": "public-edge"}},
    })  # fmt: skip
    node = Node("web-1", "aws_core__aws_alb", "ALB", {"dataclass.customer": "data,logs", "net.exposure": "Edge"})
    d = declarations(build_document([node], [], mapping)[0])["web-1"]
    assert (d["exposure_intent"], d["data"]) == ("public-edge", ["internal", "pii"])
    assert "dataclass.customer=data read as pii" in d["note"]
    assert "net.exposure=Edge read as public-edge" in d["note"]


@pytest.mark.spec("req-aydlette-vdr-declarations-9")
def test_a_field_the_mapping_does_not_name_is_read_from_the_plugins_own_dimension():
    mapping = DimensionMap.from_settings({"keys": {"data": "dataclass.customer"}})
    node = Node("n", "x", "n", {"dataclass.customer": "pii", "aydlette.exposure_intent": "public-backed"})
    d = declarations(build_document([node], [], mapping)[0])["n"]
    assert (d["exposure_intent"], d["data"]) == ("public-backed", ["pii"])


@pytest.mark.spec("req-aydlette-vdr-declarations-10")
def test_a_value_that_is_not_the_methods_is_dropped_and_named_never_guessed():
    node = Node("n", "x", "n", {"aydlette.exposure_intent": "dmz", "aydlette.data": "pii,secret",
                                "aydlette.criticality": "urgent"})  # fmt: skip
    doc, counts = build_document([node], [])
    d = declarations(doc)["n"]
    assert d["exposure_intent"] is None  # not declared: G5
    assert d["data"] == ["pii"]
    assert d["criticality"] is None  # read as critical
    assert "aydlette.exposure_intent: dmz is not one of public-edge, public-backed, internal; not declared" in d["note"]
    assert "aydlette.data: secret is not one of public, internal, pii, cui; dropped" in d["note"]
    assert counts["declarations_with_problems"] == 1


@pytest.mark.spec("req-aydlette-vdr-declarations-10")
def test_a_node_with_no_declaring_dimension_is_not_declared():
    # A rationale alone declares nothing; the node is left to the observers (REQ-IRV-1).
    doc, counts = build_document([Node("n", "x", "n", {"aydlette.exposure_rationale": "why", "dcom": "design"})], [])
    assert declarations(doc) == {}
    assert counts.get("declarations", 0) == 0


@pytest.mark.spec("req-aydlette-vdr-declarations-11")
def test_an_application_flow_declares_a_flow_from_each_sender_to_each_receiver():
    flow = Flow("f-1", "orders", {"aydlette.data": "pii"}, senders=("api-a", "api-b"), receivers=("db-1",))
    doc, counts = build_document([], [flow])
    got = flows(doc)
    assert set(got) == {"f-1:api-a>db-1", "f-1:api-b>db-1"}
    assert all(f["carries"] == ["pii"] and f["metadata_reason"] is None for f in got.values())
    assert sorted(edges(doc, "FLOW_SOURCE__aydlette_vdr")) == [("f-1:api-a>db-1", "api-a"), ("f-1:api-b>db-1", "api-b")]
    assert sorted(edges(doc, "FLOW_TARGET__aydlette_vdr")) == [("f-1:api-a>db-1", "db-1"), ("f-1:api-b>db-1", "db-1")]
    assert counts["declared_flows"] == 2


@pytest.mark.spec("req-aydlette-vdr-declarations-11")
def test_a_flow_that_carries_nothing_takes_its_metadata_reason_and_one_without_ends_is_counted():
    meta = Flow("f-1", "health", {"aydlette.metadata_reason": "status codes only"}, senders=("a",), receivers=("b",))
    loose = Flow("f-2", "half", {"aydlette.data": "pii"}, senders=("a",))
    doc, counts = build_document([], [meta, loose])
    assert flows(doc) == {"f-1:a>b": {"source": SOURCE, "flow_key": "f-1:a>b", "carries": [],
                                     "metadata_reason": "status codes only"}}  # fmt: skip
    assert counts["flows_without_ends"] == 1


@pytest.mark.spec("req-aydlette-vdr-declarations-12")
def test_a_declaration_or_flow_no_longer_given_is_deleted():
    doc, counts = build_document(
        [Node("kept", "x", "k", OWN)],
        [],
        earlier_declarations={"kept": "e-1", "gone": "e-2"},
        earlier_flows={"f-9:a>b": "e-3"},
    )
    deleted = {(n["entity_type"], n["entity_id"]) for n in doc["batches"][0]["deletes"]["nodes"]}
    assert deleted == {(DECLARATION, "e-2"), (FLOW, "e-3")}
    assert (counts["declarations_retired"], counts["flows_retired"]) == (1, 1)


def test_nothing_to_delete_writes_no_deletes():
    doc, _ = build_document([Node("n", "x", "n", OWN)], [], earlier_declarations={"n": "e-1"})
    assert "deletes" not in doc["batches"][0]
