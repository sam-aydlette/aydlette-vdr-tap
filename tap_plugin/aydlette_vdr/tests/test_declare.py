"""Declarations and declared flows from TAP dimensions (`declare.py`), on pure data. The grid test is
`test_grid_declarations.py`."""

from __future__ import annotations

import pytest

from tap_plugin.aydlette_vdr.declare import DECLARATION, FLOW, SOURCE, Flow, Node
from tap_plugin.aydlette_vdr.declare import build_document as build
from tap_plugin.aydlette_vdr.method import profile as prof

#: The default classification: the plugin's own aydlette.* dimensions, values as stated.
OWN_DIMENSIONS = prof.GLOBAL_DEFAULTS["classification"]
#: The classification aydlette-tap-dataclass ships, for TAP's dataclass vocabulary.
DATACLASS = prof.merged({"classification": {"data": {
    "dataclass.customer": {"data": "cui", "creds": "cui", "logs": "cui", "sanitized": "internal"},
    "dataclass.infra": {"code": "internal", "secrets": "internal", "logs": "internal", "admin": "internal"},
}}})["classification"]  # fmt: skip


def build_document(nodes, flows, classification=OWN_DIMENSIONS, **kw):
    return build(nodes, flows, classification, "test 0.0.0", **kw)


def profile(**document):
    return {"profile_id": "p", "version": "1", "theta": 0.1, "theta_rationale": "test", **document}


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
def test_the_profiles_classification_reads_a_providers_own_dimensions_and_values():
    node = Node("gw", "computing_core__program", "gunicorn",
                {"dataclass.customer": "data", "dataclass.infra": "code", "aydlette.exposure_intent": "public-edge"})  # fmt: skip
    d = declarations(build_document([node], [], DATACLASS)[0])["gw"]
    assert (d["exposure_intent"], d["data"]) == ("public-edge", ["internal", "cui"])  # data classes add up
    assert "dataclass.customer=data read as cui" in d["note"]
    assert "dataclass.infra=code read as internal" in d["note"]
    assert "read with profile test 0.0.0" in d["note"]


@pytest.mark.spec("req-aydlette-vdr-declarations-9")
def test_a_field_the_profile_does_not_name_is_read_from_the_plugins_own_dimension():
    node = Node("n", "x", "n", {"dataclass.customer": "sanitized", "aydlette.exposure_intent": "public-backed"})
    d = declarations(build_document([node], [], DATACLASS)[0])["n"]
    assert (d["exposure_intent"], d["data"]) == ("public-backed", ["internal"])


@pytest.mark.spec("req-aydlette-vdr-declarations-9")
def test_a_field_the_profile_names_no_longer_reads_the_plugins_own_dimension():
    # The profile names data's dimensions, so aydlette.data is not one of them: one way to state a field.
    d = declarations(build_document([Node("n", "x", "n", {"aydlette.data": "pii", "dataclass.infra": "admin"})], [],
                                    DATACLASS)[0])["n"]  # fmt: skip
    assert d["data"] == ["internal"]


@pytest.mark.spec("req-aydlette-vdr-declarations-10")
def test_a_value_that_is_not_the_methods_is_dropped_and_named_never_guessed():
    node = Node("n", "x", "n", {"aydlette.exposure_intent": "dmz", "aydlette.data": "pii,secret",
                                "aydlette.criticality": "urgent"})  # fmt: skip
    doc, counts = build_document([node], [])
    d = declarations(doc)["n"]
    assert d["exposure_intent"] is None  # not declared: G5
    assert d["data"] == ["pii"]
    assert d["criticality"] is None  # read as critical
    assert "aydlette.exposure_intent=dmz is not one of public-edge, public-backed, internal; dropped" in d["note"]
    assert "aydlette.data=secret is not one of public, internal, pii, cui; dropped" in d["note"]
    assert counts["declarations_with_problems"] == 1


@pytest.mark.spec("req-aydlette-vdr-declarations-10")
def test_a_value_the_profile_does_not_map_is_dropped_and_named_never_passed_through():
    # "cui" is the method's word, but dataclass.customer's values are read only through the profile's map.
    node = Node("n", "x", "n", {"dataclass.customer": "cui,logs", "dataclass.infra": "backups"})
    d = declarations(build_document([node], [], DATACLASS)[0])["n"]
    assert d["data"] == ["cui"]  # from logs
    assert "dataclass.customer=cui is not in the profile's classification; dropped" in d["note"]
    assert "dataclass.infra=backups is not in the profile's classification; dropped" in d["note"]


@pytest.mark.spec("req-aydlette-vdr-declarations-10")
def test_a_single_valued_field_its_dimensions_disagree_on_is_not_declared():
    classification = prof.merged({"classification": {"criticality": {"aydlette.criticality": None, "tier": None}}})
    node = Node("n", "x", "n", {"aydlette.criticality": "low", "tier": "high", "aydlette.data": "internal"})
    doc, counts = build_document([node], [], classification["classification"])
    d = declarations(doc)["n"]
    assert d["criticality"] is None  # read as critical
    assert "criticality: the dimensions state low and high; not declared" in d["note"]
    assert counts["declarations_with_problems"] == 1


@pytest.mark.spec("req-aydlette-vdr-declarations-13")
def test_a_profile_mapping_onto_anything_but_the_methods_vocabulary_is_refused():
    bad = [
        ({"data": {"dataclass.customer": {"data": "secret"}}}, "dataclass.customer=data maps to 'secret'"),
        ({"owner": {"team": None}}, "classification.owner is not a declaration field"),
        ({"exposure_rationale": {"why": {"a": "b"}}}, "exposure_rationale is free text"),
        ({"data": {}}, "classification.data must name at least one dimension"),
        ({"data": {"dataclass.customer": {}}}, "takes null or a map"),
    ]
    for classification, message in bad:
        with pytest.raises(prof.ProfileError, match=message):
            prof.validate(profile(classification=classification), ("N1", "N2", "N3", "N4", "N5"))
    ok = prof.validate(profile(classification=DATACLASS), ("N1", "N2", "N3", "N4", "N5"))
    assert ok["classification"]["criticality"] == {"aydlette.criticality": None}


@pytest.mark.spec("req-aydlette-vdr-declarations-13")
def test_a_profiles_classification_is_published_as_a_deviation_by_field():
    assert prof.deviations(profile(classification={"data": DATACLASS["data"]})) == ["classification.data"]
    assert prof.deviations(profile()) == []


@pytest.mark.spec("req-aydlette-vdr-declarations-10")
def test_a_node_with_no_declaring_dimension_is_not_declared():
    # A rationale alone declares nothing; the node is left to the observers (REQ-IRV-1).
    doc, counts = build_document([Node("n", "x", "n", {"aydlette.exposure_rationale": "why", "dcom": "design"})], [])
    assert declarations(doc) == {}
    assert counts.get("declarations", 0) == 0


@pytest.mark.spec("req-aydlette-vdr-declarations-11")
def test_an_application_flow_declares_a_flow_from_each_sender_to_each_receiver():
    flow = Flow("f-1", "orders", {"dataclass.customer": "data"}, senders=("api-a", "api-b"), receivers=("db-1",))
    doc, counts = build_document([], [flow], DATACLASS)
    got = flows(doc)
    assert set(got) == {"f-1:api-a>db-1", "f-1:api-b>db-1"}
    assert all(f["carries"] == ["cui"] and f["metadata_reason"] is None for f in got.values())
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
