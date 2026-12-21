"""The declarations collector: component declarations and declared flows from the dimensions on grid nodes.

A derived collector. Its input is the grid: every live node carrying one of the configured declaration dimensions, and
every computing_core application flow with its senders and receivers. It calls nothing outside TAP and needs no
credential. What it writes is in `declare.py`.

Configurable, with one required setting, `profile_id`: the governed profile whose `classification` says which dimensions
hold each field and how their values map onto the method's. Dimensions are the grid's, not an offering's, so that profile's
classification is the grid's: `vdr_evaluations` warns when it runs with a profile whose classification differs. The
collector reads the whole grid in one run, so a grid holds exactly one configuration of it: with more than one it refuses
to run, since each run would delete the declarations the other wrote. Run it before `vdr_evaluations`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from tap_cares.collectors import CollectorBase

from tap_grid.dimension_names import storage_key, view
from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope

from ...declare import DECLARING, SOURCE, Classification, Flow, Node, build_document, dimension_names
from ...method.profile import ProfileError
from ...searches.pain import load_profile

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

#: The registry key the collector runs under.
REGISTRY_KEY = "aydlette_vdr:declarations"
APPLICATION_FLOW = "computing_core__application_flow"
FLOW_SOURCE = "APPLICATION_FLOW_SOURCE__computing_core"
FLOW_DESTINATION = "APPLICATION_FLOW_DESTINATION__computing_core"
CONFIG_SCHEMA: dict[str, Any] = {
    "$id": "https://github.com/sam-aydlette/aydlette-vdr-tap/schemas/declarations.config.v1.json",
    "title": "aydlette_vdr declarations from dimensions",
    "description": "Which governed profile's classification reads the grid's dimensions. One configuration per grid.",
    "type": "object",
    "additionalProperties": False,
    "required": ["profile_id"],
    "properties": {
        "profile_id": {
            "type": "string",
            "minLength": 1,
            "title": "Governed profile",
            "description": "The profile_id of an aydlette_vdr profile on the grid: aydlette-starter reads the plugin's "
            "own aydlette.* dimensions, aydlette-tap-dataclass reads TAP's dataclass dimensions, or the provider's own "
            'copy (README, "Onboarding: your classification").',
        },
    },
}
_SITE_STARTED = "a1e6"
_SITE_DONE = "a1e7"
_SITE_NOTHING = "a1e8"


def _live_keys(classification: Classification) -> tuple[dict[str, str], list[str]]:
    """The storage key of each dimension the classification reads that exists on the grid, and a warning for each that
    does not."""
    found: dict[str, str] = {}
    missing: list[str] = []
    for name in dimension_names(classification):
        try:
            found[name] = str(storage_key(name))
        except LookupError:
            missing.append(f"no dimension named {name} on the grid")
    return found, missing


def load_nodes(
    classification: Classification, *, db_alias: str = "default"
) -> tuple[list[Node], list[Flow], list[str]]:
    """Every live node carrying a declaring dimension, every application flow with its ends, and warnings."""
    from ...models import ComponentDeclaration, DeclaredFlow

    scope = read_scope.DEFAULT_SCOPE
    keys, missing = _live_keys(classification)
    declaring = [keys[n] for n in dimension_names(classification, DECLARING) if n in keys]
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


def _configurations(collector_entity_id: Any, *, db_alias: str = "default") -> Any:
    """The live run configurations of a collector node."""
    from tap_cares.models import RunConfiguration

    scope = read_scope.DEFAULT_SCOPE
    configured = read_scope.edge_relation(scope, db_alias=db_alias).filter(
        edge_type="CONFIGURES", to_entity_id=collector_entity_id
    )
    return read_scope.node_relation(scope, RunConfiguration, db_alias=db_alias).filter(
        entity_id__in=configured.values("from_entity_id")
    )


def count_configurations(collector_entity_id: Any, *, db_alias: str = "default") -> int:
    """How many live run configurations the collector node has."""
    return int(_configurations(collector_entity_id, db_alias=db_alias).count())


def classification_drift(profile_id: str, merged: dict[str, Any], *, db_alias: str = "default") -> str | None:
    """Why an evaluation with this profile reads declarations made with a different classification, or None.

    The grid's classification is the one the declarations collector's single configuration names. With no declarations
    collector, or not exactly one configuration of it, there is nothing to compare."""
    from tap_cares.models import Collector

    collectors = read_scope.node_relation(read_scope.DEFAULT_SCOPE, Collector, db_alias=db_alias).filter(
        collector_registry=REGISTRY_KEY
    )
    settings = [
        s
        for c in collectors.values_list("entity_id", flat=True)
        for s in _configurations(c, db_alias=db_alias).values_list("settings", flat=True)
    ]
    if len(settings) != 1 or not (settings[0] or {}).get("profile_id") or settings[0]["profile_id"] == profile_id:
        return None
    grid_id = settings[0]["profile_id"]
    try:
        grid, _ = load_profile(grid_id, db_alias=db_alias)
    except ProfileError as exc:
        return f"the declarations collector's profile {grid_id!r} does not load: {exc}"
    differ = sorted(f for f in set(grid["classification"]) | set(merged["classification"])
                    if grid["classification"].get(f) != merged["classification"].get(f))  # fmt: skip
    if not differ:
        return None
    return (
        f"profile {profile_id!r} classifies {', '.join(differ)} differently from {grid_id!r}, the profile the "
        "declarations were read with. Declarations are the grid's: this evaluation reads them as written."
    )


class ConfigurationsRefused(Exception):
    """The collector has more than one configuration, so it does not run: each run would delete the other's
    declarations."""


class DeclarationsCollector(CollectorBase):
    """Turns the dimensions on grid nodes into the method's component declarations and declared flows."""

    # Configurable, no secret: the operator's one configuration names the governed profile.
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
        profile_id = self.config.settings["profile_id"]  # required by the schema
        report.info(_SITE_STARTED, "RUN_STARTED", f"Reading declaration dimensions with profile {profile_id}.")
        ctx.declare_no_surfaces()
        merged, block = load_profile(profile_id, db_alias="default")
        classification = merged["classification"]
        nodes, flows, missing = load_nodes(classification)
        earlier_declarations, earlier_flows = load_earlier()
        doc, counts = build_document(
            nodes,
            flows,
            classification,
            f"{block['profile_id']} {block['version']}",
            earlier_declarations=earlier_declarations,
            earlier_flows=earlier_flows,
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
