"""Write this method's results on fedramp_20x_vdr's grid (vdr_bridge.py): evaluations of scheme `aydlette` for PAIN, and
analysis records of analyzer `aydlette_vdr` for reachability and exploitability.

Runs the same evaluation as the `aydlette-pain` Search, over every declaration and finding on the grid, without a FedRAMP
class (IRV, LEV and PAIN do not depend on it). The governed profile is the run configuration's `profile_id`, which the
operator sets (a boot record's `configurations` entry, the editor or the API): TAP versions and audits it, and each
offering can have its own. A run whose configuration names no profile, or one not on the grid, fails (REQ-GOV-1). The
declarations it reads were made with the declarations collector's profile; when this run's profile classifies the
dimensions differently, it warns and names the fields (`classification_drift`). Its analysis records are keyed by
profile, so each profile replaces only its own. The run's record lists every exposure it left with no reachability
record, and why. Run it after the observers and after fedramp_20x_vdr's `vdr_exposures` collector: an evaluation is of
an exposure, and a finding with no open exposure gets none.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, ClassVar

from tap_cares.collectors import CollectorBase

from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope
from tap_grid.models import Entity
from tap_plugin.fedramp_20x_vdr.exposures import open_exposure_rows

from ...method.reconcile import ComponentState
from ...searches.pain import evaluate_rows, load_profile
from ...vdr_bridge import ANALYZER, build_evaluations
from ..declarations.collector import classification_drift

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

#: The run configuration's schema: the governed profile, required (REQ-GOV-1).
CONFIG_SCHEMA: dict[str, Any] = {
    "$id": "https://github.com/sam-aydlette/aydlette-vdr-tap/schemas/vdr-evaluations.config.v1.json",
    "title": "aydlette_vdr evaluations",
    "description": "Which governed profile this method evaluates with.",
    "type": "object",
    "additionalProperties": False,
    "required": ["profile_id"],
    "properties": {
        "profile_id": {
            "type": "string",
            "minLength": 1,
            "title": "Governed profile",
            "description": "The profile_id of an aydlette_vdr profile on the grid, e.g. aydlette-starter or the "
            "provider's own copy of it.",
        },
    },
}
_SITE_STARTED = "a1e0"
_SITE_DONE = "a1e1"
_SITE_NOTHING = "a1e2"
_SITE_DRIFT = "a1e9"


def earlier_records(profile_id: str, *, db_alias: str = "default") -> dict[tuple[str, str], str]:
    """The live analysis records this analyzer wrote earlier with this profile, by `(entity_type, analyzer_key)`."""
    from tap_plugin.fedramp_20x_vdr.models.likely_exploitability import LikelyExploitability
    from tap_plugin.fedramp_20x_vdr.models.network_reachability import NetworkReachability

    out: dict[tuple[str, str], str] = {}
    for model in (NetworkReachability, LikelyExploitability):
        rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, model, db_alias=db_alias).filter(
            analyzer=ANALYZER, analyzer_key__startswith=f"{profile_id}|"
        )
        for akey, eid in rel.values_list("analyzer_key", "entity_id"):
            out[(model.ENTITY_TYPE, str(akey))] = str(eid)
    return out


def run_record(block: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    """What this run evaluated with (REQ-PUB-5): the profile, the rules and feeds it read, and how many findings it
    rated. TAP's job record holds the rest: run id, start, end, conclusion, and the plugin's release, commit and source
    hash (req-tap-cares-collector-version)."""
    return {
        "profile": block["profile"],
        "rules": block["rules"],
        "feeds": block["feeds"],
        "rated_rows": len(rows),
        "findings": len({r["finding_id"] for r in rows}),
    }


class VdrEvaluationsCollector(CollectorBase):
    """Turns aydlette_vdr's evaluation into fedramp_20x_vdr evaluations, scheme `aydlette`."""

    # Configurable: the governed profile, no secret. A configurable collector's configurations are the operator's
    # (req-tap-cares-runconfig-seed-guard-2), never this plugin's seed.
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 1
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = CONFIG_SCHEMA
    # One run at a time: overlapping runs would race the same grid writes.
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        # A derived run: it reads the grid, not an account, surface or stream of a source system, so it declares no
        # scopes (req-tap-cares-run-conclusion-2).
        report.declare_no_scopes()
        profile_id = self.config.settings["profile_id"]  # required by the schema
        report.info(_SITE_STARTED, "RUN_STARTED", f"Evaluating with profile {profile_id}.")
        ctx.declare_no_surfaces()
        drift = classification_drift(profile_id, load_profile(profile_id, db_alias="default")[0])
        if drift:
            report.warn(_SITE_DRIFT, "CLASSIFICATION_DRIFT", drift)
        now = datetime.now(UTC)
        states: dict[str, ComponentState] = {}
        rows, block = evaluate_rows(
            {"profile_id": profile_id, "now": now.isoformat()}, deadlines=False, states_sink=states
        )
        record = run_record(block, rows)
        names = {str(k): v for k, v in Entity.objects.filter(pk__in=sorted(states)).values_list("pk", "name")}
        configuration = {"id": str(self.config.run_configuration_entity_id),
                         "version": self.config.run_configuration_version}  # fmt: skip
        doc, counts, unanalyzed = build_evaluations(
            rows, states, block["profile"], now, open_exposure_rows(), names,
            run_configuration=configuration, earlier_records=earlier_records(profile_id),
        )  # fmt: skip
        # The run's own proof: what it wrote, and every exposure it left with no reachability record and why.
        proof = {**counts, "run": record, "run_configuration": configuration, "without_reachability_record": unanalyzed}
        batch = doc["batches"][0]
        if not batch["nodes"] and not batch.get("deletes"):
            summary = (
                "No open findings: nothing to evaluate."
                if not rows
                else f"No open exposures for {counts['no_exposure']} rated findings: nothing to evaluate. Run "
                "fedramp_20x_vdr:vdr_exposures first."
            )
            report.set_summary(summary)
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary, message_data=proof)
            return
        doc["metadata"] = build_header(doc)  # the versions this grid is at; the builder is pure and states none
        ctx.submit_grift(doc)
        summary = (
            f"{counts['evaluations']} exposures evaluated (scheme aydlette): {counts['irv']} IRV, {counts['lev']} LEV; "
            f"PAIN handed over with its basis for {counts['backed_pain']}; {counts['lev_records']} exploitability "
            f"records; reachability records for {counts['reachable_records']} reachable and "
            f"{counts['unreachable_records']} not reachable on evidence, none for {counts['unanalyzed_reachability']} "
            f"(listed with the reason in this run's record); {counts['records_retired']} records no longer stated, "
            f"deleted; {counts['no_exposure']} rated findings have no open exposure; "
            f"{counts['first_evaluations']} first evaluations recorded."
        )
        report.set_summary(summary)
        report.info(_SITE_DONE, "BATCH_SUBMITTED", summary, message_data=proof)
