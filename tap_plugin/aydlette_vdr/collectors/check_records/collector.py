"""The check-record reader: a provider's register of check records, as the method's check records (REQ-LEV-10).

Its input is one JSON document fetched over HTTPS and the checks on the grid. It needs no credential. The format, and the
settings that fit it to a provider's own names and check ids, are in `check_register.py`. A register that cannot be
fetched or read fails the run and changes nothing. Run it before `vdr_evaluations`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from tap_cares.collectors import CollectorBase
from tap_plugin.compliance_core.models.compliance_vulnerability import ComplianceVulnerability

from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope

from ...check_register import FIELDS, SOURCE, build_check_records
from ...method.coverage import is_advisory
from ...registers import fetch_register

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

CONFIG_SCHEMA: dict[str, Any] = {
    "$id": "https://github.com/sam-aydlette/aydlette-vdr-tap/schemas/check-records.config.v1.json",
    "title": "aydlette_vdr check-record register",
    "description": "Where a provider publishes its decided check records, and how its names map to the grid's.",
    "type": "object",
    "additionalProperties": False,
    "required": ["register_url"],
    "properties": {
        "register_url": {
            "type": "string",
            "pattern": "^https://",
            "title": "Register URL",
            "description": "The HTTPS URL of the register's JSON.",
        },
        "id_prefixes": {
            "type": "array",
            "items": {"type": "string", "maxLength": 128},
            "maxItems": 32,
            "title": "Check id prefixes",
            "description": "What to put in front of a register's check id to get a grid vuln_id, e.g. "
            "aws-securityhub:. Omitted: the register's ids are already the grid's.",
        },
        "id_aliases": {
            "type": "object",
            "additionalProperties": {"type": "array", "items": {"type": "string", "maxLength": 512}, "maxItems": 32},
            "title": "Check id aliases",
            "description": "For a check no prefix reaches: the register's id, and the grid vuln_ids it stands for.",
        },
        "field_names": {
            "type": "object",
            "additionalProperties": False,
            "properties": {f: {"type": "string", "minLength": 1, "maxLength": 128} for f in FIELDS},
            "title": "Field names",
            "description": "The register's own name for a field, where it differs, e.g. rationale: justification.",
        },
    },
}
_SITE_STARTED = "a1e3"
_SITE_DONE = "a1e4"
_SITE_NOTHING = "a1e5"


def load_grid(*, db_alias: str = "default") -> dict[str, Any]:
    """The checks on the grid (every vulnerability record that is not an advisory) and the records this reader owns."""
    from ...models import CheckRecord

    scope = read_scope.DEFAULT_SCOPE
    known = [
        v
        for v in read_scope.node_relation(scope, ComplianceVulnerability, db_alias=db_alias).values_list(
            "vuln_id", flat=True
        )
        if v and not is_advisory(v)
    ]
    earlier = list(
        read_scope.node_relation(scope, CheckRecord, db_alias=db_alias)
        .filter(source=SOURCE)
        .values_list("check_id", flat=True)
    )
    return {"known": known, "earlier": earlier}


class CheckRecordsCollector(CollectorBase):
    """Turns a provider's register of check records into the method's check records."""

    # Configurable: where the register is and how its names map, no secret. Its configurations are the operator's.
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 1
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = CONFIG_SCHEMA
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        report.declare_no_scopes()
        settings = self.config.settings
        url = settings["register_url"]  # required by the schema
        report.info(_SITE_STARTED, "RUN_STARTED", f"Reading the check-record register at {url}.")
        ctx.declare_no_surfaces()
        register = fetch_register(url)
        doc, counts = build_check_records(
            register,
            **load_grid(),
            id_prefixes=settings.get("id_prefixes") or ("",),
            id_aliases=settings.get("id_aliases") or {},
            field_names=settings.get("field_names") or {},
            origin=url,
        )
        summary = (
            f"{counts['records']} check records in the register; {counts['written']} written for checks on the grid "
            f"({counts['decided']} decided, {counts['proposals']} proposals); {counts['reach_nothing']} reach no check "
            f"here; {counts['returned_to_proposal']} earlier records returned to proposals."
        )
        report.set_summary(summary)
        if not doc["batches"][0]["nodes"]:
            report.info(_SITE_NOTHING, "NOTHING_TO_DO", summary, message_data=counts)
            return
        doc["metadata"] = build_header(doc)
        ctx.submit_grift(doc)
        report.info(_SITE_DONE, "BATCH_SUBMITTED", summary, message_data=counts)
