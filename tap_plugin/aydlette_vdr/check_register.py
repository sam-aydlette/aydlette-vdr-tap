"""A register of check records as the method's check records (REQ-LEV-10). Pure: the register in, a GRIFT batch out.

The register is one JSON document. Its `records` are a list of records, each naming its check, or an object keyed by
check id:

    {"records": [{"check_id": "S3.8", "precondition": "credential", "rationale": "…",
                  "decided_by": "…", "decided_on": "2026-12-15", "review_by": "2027-12-15"}]}

| Field | Meaning |
|---|---|
| `check_id` | the check, as the provider names it (the key, when `records` is an object) |
| `precondition` | `network`, `credential` or `account`; absent: none decided |
| `vector` | optional: a complete CVSS vector for a check that carries none |
| `rationale` | why |
| `decided_by`, `decided_on`, `review_by` | who decided, when, and when it lapses |

A provider's names for these fields, and how its check ids become the grid's, are settings, not code:

* `field_names` maps a field above to the register's own name for it (`{"rationale": "justification"}`).
* `id_prefixes` lists what to put in front of a register's check id to get a grid `vuln_id`. The default is one empty
  prefix: the ids are already the grid's. `["aws-securityhub:", "aws-guardduty:"]` reads `S3.8` as either.
* `id_aliases` names the grid ids for a check no prefix reaches (`{"ext-access": ["aws-access-analyzer:ExternalAccess"]}`).

A record is written for each grid id it reaches that names a vulnerability record on the grid; a record that reaches none
is counted and not written. Nothing is filled in: a record with no `decided_by` is written without one and is a proposal.
A record an earlier run wrote and the register no longer holds goes back to a proposal: its decision is cleared, so its
findings read as "no record in force" again. Two register records that reach the same grid id are refused.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from .registers import RegisterError, field

CHECK_RECORD = "aydlette_vdr__check_record"
SOURCE = "aydlette_vdr:check_records"
BATCH_SOURCE = "plugins.aydlette_vdr.collectors.check_records"
PRECONDITIONS = ("network", "credential", "account")
FIELDS = ("check_id", "precondition", "vector", "rationale", "decided_by", "decided_on", "review_by")
DIMS = {"fedramp.rule": "vdr"}
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def records(register: Any, field_names: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """The register's records in the method's field names, or `RegisterError` naming the first thing wrong."""
    raw = register.get("records") if isinstance(register, dict) else None
    if isinstance(raw, dict):
        raw = [{**v, "check_id": k} if isinstance(v, dict) else v for k, v in raw.items()]
        names: Mapping[str, str] = {k: v for k, v in (field_names or {}).items() if k != "check_id"}
    elif isinstance(raw, list):
        names = field_names or {}
    else:
        raise RegisterError("the register is not an object with records (a list, or an object keyed by check id)")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in raw:
        if not isinstance(r, dict):
            raise RegisterError("a record is not an object")
        rec = {f: field(r, f, names) for f in FIELDS}
        cid = rec["check_id"]
        if not isinstance(cid, str) or not cid.strip():
            raise RegisterError("a record has no check id")
        if cid in seen:
            raise RegisterError(f"check {cid} appears twice")
        seen.add(cid)
        if rec["precondition"] is not None and rec["precondition"] not in PRECONDITIONS:
            raise RegisterError(f"{cid}: precondition is not one of {', '.join(PRECONDITIONS)}")
        for f in ("vector", "rationale", "decided_by"):
            if rec[f] is not None and not isinstance(rec[f], str):
                raise RegisterError(f"{cid}: {f} is not text")
        for f in ("decided_on", "review_by"):
            if rec[f] is not None and not (isinstance(rec[f], str) and _DATE.match(rec[f])):
                raise RegisterError(f"{cid}: {f} is not a date")
        out.append(rec)
    return out


def grid_ids(check_id: str, prefixes: Iterable[str], aliases: Mapping[str, Iterable[str]]) -> list[str]:
    """Every grid `vuln_id` a register's check id may stand for: its aliases, then each prefix in front of it."""
    out = [str(a) for a in aliases.get(check_id, ())] + [f"{p}{check_id}" for p in prefixes]
    return list(dict.fromkeys(out))


def build_check_records(
    register: Any,
    known: Iterable[str],
    *,
    earlier: Iterable[str] = (),
    id_prefixes: Iterable[str] = ("",),
    id_aliases: Mapping[str, Iterable[str]] | None = None,
    field_names: Mapping[str, str] | None = None,
    origin: str = "",
) -> tuple[dict[str, Any], dict[str, int]]:
    """The GRIFT batch and the run's counts.

    `known` are the `vuln_id`s of the vulnerability records on the grid. `earlier` are the check ids of the records an
    earlier run of this reader wrote and still owns."""
    known, prefixes = set(known), list(id_prefixes)
    counts = {"records": 0, "written": 0, "decided": 0, "proposals": 0, "reach_nothing": 0, "returned_to_proposal": 0}
    nodes: list[dict[str, Any]] = []
    written: dict[str, str] = {}

    def node(grid_id: str, body: dict[str, Any]) -> None:
        nodes.append({
            "entity": {"ref": f"c{len(nodes)}", "entity_type": CHECK_RECORD, "name": f"Check record {grid_id}"[:255],
                       "dimensions": dict(DIMS)},
            "node": {"check_id": grid_id, **body},
        })  # fmt: skip

    for r in sorted(records(register, field_names), key=lambda r: r["check_id"]):
        counts["records"] += 1
        reached = [g for g in grid_ids(r["check_id"], prefixes, id_aliases or {}) if g in known]
        if not reached:
            counts["reach_nothing"] += 1
            continue
        rationale = " ".join(p for p in (r["rationale"] or "", f"(register: {origin})" if origin else "") if p)
        for g in reached:
            if g in written:
                raise RegisterError(f"checks {written[g]} and {r['check_id']} both reach {g}")
            written[g] = r["check_id"]
            node(g, {"precondition": r["precondition"], "vector": r["vector"] or "", "rationale": rationale[:2000] or None,
                     "decided_by": r["decided_by"] or None, "decided_on": r["decided_on"], "review_by": r["review_by"],
                     "source": SOURCE})  # fmt: skip
            counts["written"] += 1
            counts["decided" if r["decided_by"] and r["decided_on"] else "proposals"] += 1
    for g in sorted(set(earlier) - set(written)):
        # No longer in the register: the decision is withdrawn. The precondition and reason stay as a proposal to decide.
        node(g, {"decided_by": None, "decided_on": None, "review_by": None, "source": None})
        counts["returned_to_proposal"] += 1
    title = f"aydlette_vdr check records ({counts['written']} written, {counts['returned_to_proposal']} withdrawn)"
    doc: dict[str, Any] = {
        "metadata": {},
        "_reserved": {},
        "batches": [
            {
                "batch_entity": {
                    "entity_id": str(uuid.uuid4()),
                    "entity_type": "batch",
                    "name": title,
                    "dimensions": {},
                },
                "batch_node": {
                    "source": BATCH_SOURCE,
                    "name": title,
                    "description": "A register's check records, written for the checks on the grid they reach.",
                    "description_json": {
                        "format": "tap.aydlette_vdr.check-records-v0",
                        "data": {**counts, "origin": origin},
                    },
                },
                "nodes": nodes,
                "edges": [],
            }
        ],
    }
    return doc, counts
