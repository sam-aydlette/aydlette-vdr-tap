"""The shipped Search nodes match the runners' schemas and keys."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from tap_plugin.aydlette_vdr.searches.schema import SEARCHES

PKG = Path(__file__).resolve().parents[1]


def shipped() -> dict[str, dict]:
    doc = json.loads((PKG / "grift" / "searches.grift.json").read_text())
    return {n["node"]["definition"]["runner_key"].split(":")[1]: n["node"] for n in doc["batches"][0]["nodes"]}


@pytest.mark.spec("req-aydlette-vdr-searches-1")
def test_every_runner_ships_a_search_node_with_its_schema():
    nodes = shipped()
    assert set(nodes) == set(SEARCHES)
    for key, (name, _desc, schema) in SEARCHES.items():
        assert nodes[key]["input_schema"] == schema and nodes[key]["name"] == name


@pytest.mark.spec("req-aydlette-vdr-searches-2")
def test_runner_keys_are_declared_in_the_manifest():
    manifest = tomllib.loads((PKG / "tap-plugin.toml").read_text())
    assert set(manifest["searches"]) == set(SEARCHES)
    for node in shipped().values():
        module, _, runner = node["definition"]["runner_key"].partition(":")
        assert manifest["searches"][runner].startswith(module + ".")


@pytest.mark.spec("req-aydlette-vdr-clock-7")
def test_several_facts_nodes_merge_with_the_earliest_first_evaluation():
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from tap_plugin.aydlette_vdr.searches.pain import FACT_FIELDS, merge_facts

    def facts(source, **kw):
        return SimpleNamespace(**{**dict.fromkeys(FACT_FIELDS), "source": source, "facts_key": "k", **kw})

    scanner = facts("scanner", scanner_severity="high", first_evaluated_at=datetime(2026, 11, 3, tzinfo=UTC))
    ours = facts("aydlette_vdr", first_evaluated_at=datetime(2026, 11, 1, tzinfo=UTC), non_machine=False)
    merged = merge_facts([scanner, ours])
    assert merged.scanner_severity == "high" and merged.first_evaluated_at == datetime(2026, 11, 1, tzinfo=UTC)
    assert merged.non_machine is False and merged.exploitation_observed is False
