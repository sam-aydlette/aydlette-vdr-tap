"""VEX statement: a supplier's statement about whether a product version is affected by a vulnerability (REQ-DSP-5)."""

from typing import Any, ClassVar

from django.db import models

from tap_grid.models import BaseModel

from . import _common as c

#: The statuses OpenVEX and CSAF VEX share. Only `not_affected` keeps a false positive in force.
STATUSES = ("not_affected", "affected", "fixed", "under_investigation")


class VexStatement(BaseModel):
    """One statement, as an adapter reads it from a supplier's VEX document (OpenVEX, CSAF or another format): the core
    reads only these fields, so it stays format- and vendor-neutral. A false positive that cites a statement
    (`Disposition.vex_source` and `vex_statement_key`) is in force only while the statement is on the grid, says
    `not_affected`, is about the finding's vulnerability and covers the deployed version. A changed statement is a new
    version of this node, and a withdrawn one is deleted: either way the next build re-reads it (REQ-DSP-5, T69, T70).
    """

    ENTITY_TYPE: ClassVar[str] = "aydlette_vdr__vex_statement"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("source", "statement_key")
    ENTITY_NAME: ClassVar[str] = "VEX Statement"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "A supplier's VEX statement: the vulnerability, the product versions it covers, and whether they are affected."
    )
    ENTITY_ICON: ClassVar[str] = "statement"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = c.DIMENSIONS
    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "source": {"type": "string", "minLength": 1, "maxLength": 128},
        "statement_key": {"type": "string", "minLength": 1, "maxLength": 512},
        "vuln_id": c.OPT_STR,
        "product": c.OPT_STR,
        "versions": {"type": "array", "items": {"type": "string", "minLength": 1}, "uniqueItems": True},
        "status": c.enum(*STATUSES, nullable=False),
        "justification": c.OPT_STR,
        "document_url": c.OPT_STR,
        "last_updated": c.OPT_DATETIME,
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = c.validation(FIELD_CRUD_SCHEMA)
    CREATE_REQUIRED: ClassVar[list[str]] = ["source", "statement_key", "status"]

    source = c.key(128, "Who supplied the statement (the adapter that read it). Half of the identity.")
    statement_key = c.key(512, "The statement's id within its source (document id and statement). Other half.")
    vuln_id = c.opt_char(128, "The vulnerability the statement is about, e.g. a CVE id.")
    product = c.opt_char(512, "The product the statement is about (a purl or the supplier's product id).")
    versions = models.JSONField(blank=True, default=list, help_text="The product versions the statement covers.")
    status = c.key(32, "not_affected, affected, fixed or under_investigation.")
    justification = c.opt_char(2000, "The supplier's justification for not_affected.")
    document_url = c.opt_char(2000, "Where the VEX document was read.")
    last_updated = c.opt_datetime("When the supplier last changed the statement.")

    class Meta(BaseModel.Meta):
        db_table = "aydlette_vdr__vex_statement"

    def get_name(self) -> str:
        return f"VEX {self.vuln_id or '?'} {self.status} {self.statement_key}"

    def __str__(self) -> str:
        return self.get_name()
