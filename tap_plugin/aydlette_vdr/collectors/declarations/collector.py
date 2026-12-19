"""The declarations collector: component declarations and declared flows from the dimensions on grid nodes.

A derived collector. Its input is the grid: every live node carrying one of the configured declaration dimensions, and
every computing_core application flow with its senders and receivers. It calls nothing outside TAP and needs no
credential. What it writes, and how a provider's own dimensions and values map onto the method's, is in `declare.py`.

Configurable, with optional settings `keys` and `values` (the mapping); settings `{}` read the plugin's own dimensions.
It reads the whole grid in one run, so a grid holds exactly one configuration of it: with more than one it refuses to
run, since each run would delete the declarations the other wrote. Run it before `vdr_evaluations`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from tap_cares.collectors import CollectorBase

from tap_grid.dimension_names import storage_key, view
from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope

from ...declare import DECLARING, FIELDS, SOURCE, DimensionMap, Flow, Node, build_document

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

#: The registry key the collector runs under.
REGISTRY_KEY = "aydlette_vdr:declarations"
APPLICATION_FLOW = "computing_core__application_flow"
FLOW_SOURCE = "APPLICATION_FLOW_SOURCE__computing_core"
FLOW_DESTINATION = "APPLICATION_FLOW_DESTINATION__computing_core"
_NAME: dict[str, Any] = {"type": "string", "minLength": 1, "maxLength": 255}
CONFIG_SCHEMA: dict[str, Any] = {
    "$id": "https://github.com/sam-aydlette/aydlette-vdr-tap/schemas/declarations.config.v1.json",
    "title": "aydlette_vdr declarations from dimensions",
    "description": "Which dimension holds each declaration field, and the provider's values for a field. Empty: the "
    'plugin\'s own dimensions (README, "Declarations"). One configuration per grid.',
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "keys": {
            "type": "object",
            "title": "Dimension keys",
            "description": "Field to the dimension that holds it, e.g. data: dataclass.customer.",
            "propertyNames": {"enum": list(FIELDS)},
            "additionalProperties": _NAME,
        },
        "values": {
            "type": "object",
            "title": "Dimension values",
            "description": "Field to a map of the provider's values to the method's, e.g. data: {data: pii}. A value "
            "not in the map is read as it stands.",
            "propertyNames": {"enum": list(FIELDS)},
            "additionalProperties": {"type": "object", "additionalProperties": _NAME},
        },
    },
}
_SITE_STARTED = "a1e6"
_SITE_DONE = "a1e7"
_SITE_NOTHING = "a1e8"


def _live_keys(mapping: DimensionMap) -> tuple[dict[str, str], list[str]]:
    """The storage key of each mapped dimension that exists on the grid, and a warning for each that does not."""
    found: dict[str, str] = {}
    missing: list[str] = []
    for fld in FIELDS:
        name = mapping.keys[fld]
        try:
            found[name] = str(storage_key(name))
        except LookupError:
            missing.append(f"{fld}: no dimension named {name} on the grid")
    return found, missing


def load_nodes(mapping: DimensionMap, *, db_alias: str = "default") -> tuple[list[Node], list[Flow], list[str]]:
    """Every live node carrying a declaring dimension, every application flow with its ends, and warnings."""
    from ...models import ComponentDeclaration, DeclaredFlow

    scope = read_scope.DEFAULT_SCOPE
    keys, missing = _live_keys(mapping)
    declaring = [keys[mapping.keys[f]] for f in DECLARING if mapping.keys[f] in keys]
    own = (ComponentDeclaration.ENTITY_TYPE, DeclaredFlow.ENTITY_TYPE, "dimension", APPLICATION_FLOW)
    nodes = [
        Node(entity_id=str(pk), entity_type=etype, name=name or "", dimensions=view(dims))
        for pk, etype, name, dims in read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(dimensions__has_any_keys=declaring)
        .exclude(entity_type__in=own)
        .values_list("pk", "entity_type", "name", "dimensions")
    ] if declaring else []  # fmt: skip
    flow_rows = {
        str(pk): (name or "", view(dims))
        for pk, name, dims in read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(entity_type=APPLICATION_FLOW)
        .values_list("pk", "name", "dimensions")
    }
    senders: dict[str, list[str]] = {f: [] for f in flow_rows}
    receivers: dict[str, list[str]] = {f: [] for f in flow_rows}
    rel = read_scope.edge_relation(scope, db_alias=db_alias).filter(edge_type__in=(FLOW_SOURCE, FLOW_DESTINATION))
    for etype, a, b in rel.values_list("edge_type", "from_entity_id", "to_entity_id"):
        if etype == FLOW_SOURCE and str(b) in senders:
            senders[str(b)].append(str(a))
        elif etype == FLOW_DESTINATION and str(a) in receivers:
            receivers[str(a)].append(str(b))
    flows = [
        Flow(entity_id=fid, name=name, dimensions=dims, senders=tuple(senders[fid]), receivers=tuple(receivers[fid]))
        for fid, (name, dims) in flow_rows.items()
    ]
    return nodes, flows, missing


def load_earlier(*, db_alias: str = "default") -> tuple[dict[str, str], dict[str, str]]:
    """The declarations and declared flows this collector wrote earlier and that are still live, by key."""
    from ...models import ComponentDeclaration, DeclaredFlow

    scope = read_scope.DEFAULT_SCOPE
    decls = dict(
        read_scope.node_relation(scope, ComponentDeclaration, db_alias=db_alias)
        .filter(source=SOURCE)
        .values_list("declaration_key", "entity_id")
    )
    flows = dict(
        read_scope.node_relation(scope, DeclaredFlow, db_alias=db_alias)
        .filter(source=SOURCE)
        .values_list("flow_key", "entity_id")
    )
    return {k: str(v) for k, v in decls.items()}, {k: str(v) for k, v in flows.items()}


def count_configurations(collector_entity_id: Any, *, db_alias: str = "default") -> int:
    """How many live run configurations the collector node has."""
    from tap_cares.models import RunConfiguration

    scope = read_scope.DEFAULT_SCOPE
    configured = read_scope.edge_relation(scope, db_alias=db_alias).filter(
        edge_type="CONFIGURES", to_entity_id=collector_entity_id
    )
    return int(
        read_scope.node_relation(scope, RunConfiguration, db_alias=db_alias)
        .filter(entity_id__in=configured.values("from_entity_id"))
        .count()
    )


class ConfigurationsRefused(Exception):
    """The collector has more than one configuration, so it does not run: each run would delete the other's
    declarations."""


class DeclarationsCollector(CollectorBase):
    """Turns the dimensions on grid nodes into the method's component declarations and declared flows."""

    # Configurable, no secret: the operator's one configuration maps the provider's dimensions, or is empty.
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 1
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = CONFIG_SCHEMA
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        # A derived run: it reads the grid, not a source system, so it declares no scopes (req-tap-cares-run-conclusion-2).
        report.declare_no_scopes()
        configured = count_configurations(self.config.collector_entity_id)
        if configured > 1:
            raise ConfigurationsRefused(
                f"the declarations collector has {configured} configurations and runs with exactly one: each run would "
                "delete the declarations the other wrote. Delete all but one."
            )
        report.info(_SITE_STARTED, "RUN_STARTED", "Reading declaration dimensions and application flows.")
        ctx.declare_no_surfaces()
        mapping = DimensionMap.from_settings(self.config.settings)
        nodes, flows, missing = load_nodes(mapping)
        earlier_declarations, earlier_flows = load_earlier()
        doc, counts = build_document(
            nodes, flows, mapping, earlier_declarations=earlier_declarations, earlier_flows=earlier_flows
        )
        summary = (
            f"{counts.get('declarations', 0)} declarations from dimensions "
            f"({counts.get('declarations_with_problems', 0)} with values that are not the method's, dropped); "
            f"{counts.get('declared_flows', 0)} declared flows from application flows "
            f"({counts.get('flows_without_ends', 0)} flows missing a sender or receiver); "
            f"{counts.get('declarations_retired', 0)} declarations and {counts.get('flows_retired', 0)} flows no longer "
            "given, deleted." + (f" Not on the grid: {'; '.join(missing)}." if missing else "")
        )
        report.set_summary(summary)
        batch = doc["batches"][0]
        if not batch["nodes"] and not batch.get("deletes"):
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary, message_data={**counts, "missing": missing})
            return
        doc["metadata"] = build_header(doc)  # the versions this grid is at; the builder is pure and states none
        ctx.submit_grift(doc)
        report.info(_SITE_DONE, "BATCH_SUBMITTED", summary, message_data={**counts, "missing": missing})
