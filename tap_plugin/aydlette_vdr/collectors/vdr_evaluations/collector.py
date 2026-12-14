"""Write this method's results as fedramp_20x_vdr evaluations of scheme `aydlette` (vdr_bridge.py).

Runs the same evaluation as the `aydlette-pain` Search, over every declaration and finding on the grid, without a FedRAMP
class (IRV, LEV and PAIN do not depend on it). The governed profile is the run configuration's `profile_id`, which the
operator sets (a boot record's `configurations` entry, the editor or the API): TAP versions and audits it, and each
offering can have its own. A run whose configuration names no profile, or one not on the grid, fails (REQ-GOV-1). Run it
after the observers and after fedramp_20x_vdr's `vdr_exposures` collector: an evaluation is
of an exposure, and a finding with no open exposure gets none.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, ClassVar

from tap_cares.collectors import CollectorBase

from tap_grid.grift.upgrade import build_header
from tap_grid.models import Entity
from tap_plugin.fedramp_20x_vdr.exposures import open_exposure_rows

from ...method.reconcile import ComponentState
from ...searches.pain import evaluate_rows
from ...vdr_bridge import build_evaluations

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
        now = datetime.now(UTC)
        states: dict[str, ComponentState] = {}
        rows, block = evaluate_rows(
            {"profile_id": profile_id, "now": now.isoformat()}, deadlines=False, states_sink=states
        )
        record = run_record(block, rows)
        if not rows:
            summary = "No open findings: nothing to evaluate."
            report.set_summary(summary)
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary, message_data={"run": record})
            return
        names = {str(k): v for k, v in Entity.objects.filter(pk__in=sorted(states)).values_list("pk", "name")}
        doc, counts = build_evaluations(rows, states, block["profile"], now, open_exposure_rows(), names)
        if not counts["evaluations"] and not counts["first_evaluations"]:
            summary = (
                f"No open exposures for {counts['no_exposure']} rated findings: nothing to evaluate. Run "
                "fedramp_20x_vdr:vdr_exposures first."
            )
            report.set_summary(summary)
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary, message_data={**counts, "run": record})
            return
        doc["metadata"] = build_header(doc)  # the versions this grid is at; the builder is pure and states none
        ctx.submit_grift(doc)
        summary = (
            f"{counts['evaluations']} exposures evaluated (scheme aydlette): {counts['irv']} IRV, {counts['lev']} LEV; "
            f"PAIN handed over with its basis for {counts['backed_pain']}, LEV for {counts['backed_lev']}; "
            f"{counts['backed_unreachable']} not internet-reachable with reconciliation evidence; "
            f"{counts['no_exposure']} rated findings have no open exposure; "
            f"{counts['first_evaluations']} first evaluations recorded."
        )
        report.set_summary(summary)
        report.info(_SITE_DONE, "BATCH_SUBMITTED", summary, message_data={**counts, "run": record})
