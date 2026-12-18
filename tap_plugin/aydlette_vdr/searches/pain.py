"""The method's Searches, as `module` Search runners.

`aydlette-pain` evaluates every open compliance finding, with or without a vulnerability record (REQ-SRC-1: one finding
stream, so configuration and DAST findings are evaluated too), and returns one row per finding and vulnerability with every
decision's value and basis. `aydlette-summary` returns the counts, the gates, the decision queue and the profile block every
output carries (REQ-GOV-1, REQ-PAI-4, REQ-RUL-2). Both read through `read_scope` with the caller's `db_alias` and write
nothing.

A finding resolves to a component by the grid's own edges, the shared identifier (REQ-IRV-6): the declarations on the nodes
that carry it (`CARRIES_COMPLIANCE_FINDING`), else, for a package finding, the declarations on its owner, container and
programs as `fedramp_20x_vdr`'s reach names them. Several declarations merge to the most exposed and most sensitive. No
declaration is unresolved: the fail-safe classification, queued, and IRV unless the fresh observations of its
carriers show no path, in which case the basis says nothing is declared.

A configuration finding (its vulnerability record is a check, not an advisory) takes LEV from its check record and the
precondition chain (REQ-LEV-9 to -11). Whether a precondition is met depends on other findings' LEV, so the chain is
settled from footholds: no finding starts as met by another, so the first round leaves LEV only the findings that are
LEV for a reason of their own, and each later round adds those a LEV finding now reaches. Findings that meet each
other's precondition only in a cycle are never reached, so with no foothold behind them they are NLEV.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding
from tap_plugin.compliance_core.models.compliance_vulnerability import ComplianceVulnerability
from tap_plugin.fedramp_20x_vdr.deadlines import acceptance_hours, deadline_hours, evaluation_hours
from tap_plugin.fedramp_20x_vdr.levels import LEVELS
from tap_plugin.fedramp_20x_vdr.models.vdr_timeframe import VdrTimeframe
from tap_plugin.fedramp_20x_vdr.searches.reach import reach_rows

from tap_grid.gryphon import read_scope
from tap_grid.models import Search

from ..method import evaluate as m
from ..method import profile as prof
from ..method import reconcile as rc
from ..method.coverage import is_advisory
from ..models import (
    CheckRecord,
    ComponentDeclaration,
    DeclaredFlow,
    Disposition,
    FindingFacts,
    Observation,
    Profile,
    VexStatement,
)
from .schema import INPUT_SCHEMA, RECONCILE_INPUT_SCHEMA

CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
CARRIES = "CARRIES_COMPLIANCE_FINDING__compliance_core"
DECLARES = "DECLARES_COMPONENT__aydlette_vdr"
DESCRIBES = "DESCRIBES_FINDING__aydlette_vdr"
DISPOSES = "DISPOSES_FINDING__aydlette_vdr"
OBSERVES = "OBSERVES_COMPONENT__aydlette_vdr"
OBSERVES_SENDER = "OBSERVES_SENDER__aydlette_vdr"
FLOW_SOURCE = "FLOW_SOURCE__aydlette_vdr"
FLOW_TARGET = "FLOW_TARGET__aydlette_vdr"


def _as_of(raw: str | None) -> datetime:
    """The evaluation time: the `now` input (ISO 8601; a naive time is UTC), or the current time."""
    if not raw:
        return datetime.now(UTC)
    try:
        when = datetime.fromisoformat(raw)
    except ValueError:
        raise ValueError(f"now must be an ISO 8601 date-time, such as 2026-11-18T12:00:00Z; got {raw!r}") from None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _inputs(inputs: dict[str, Any], schema: dict[str, Any] = INPUT_SCHEMA) -> dict[str, Any]:
    props = schema["properties"]
    unknown = sorted(set(inputs) - set(props))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    p = {k: s["default"] for k, s in props.items() if "default" in s}
    p.update({k: v for k, v in inputs.items() if v is not None})
    if "fedramp_class" in schema["required"] and p.get("fedramp_class") not in ("a", "b", "c", "d"):
        raise ValueError("fedramp_class is required: one of a, b, c, d")
    if "profile_id" in schema["required"] and not p.get("profile_id"):
        raise ValueError("profile_id is required: the governed profile to evaluate with (REQ-GOV-1, T18)")
    return p


def load_profile(profile_id: str, *, db_alias: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The validated profile and its published block. A missing or invalid profile fails (REQ-GOV-1, T18)."""
    row = (
        read_scope.node_relation(read_scope.DEFAULT_SCOPE, Profile, db_alias=db_alias)
        .filter(profile_id=profile_id)
        .first()
    )
    if row is None:
        raise prof.ProfileError(f"no governed profile {profile_id!r} (REQ-GOV-1, T18)")
    document = {**(row.document or {}), "profile_id": row.profile_id, "version": row.version}
    merged = prof.validate(document, LEVELS)
    block = {
        "profile_id": row.profile_id,
        "version": row.version,
        "sha256": prof.digest(merged),
        "combining": merged["combining"],
        "theta": merged["theta"],
        "theta_rationale": merged["theta_rationale"],
        "ssvc_overlay": bool(merged["ssvc_overlay"]["automatable_floor"]),
        "severity_fallback": merged["severity_fallback"]["mode"],
        "deviations": prof.deviations(document),
    }
    return merged, block


def rules_block(*, db_alias: str) -> dict[str, Any]:
    """Where the timeframes came from (REQ-RUL-2): fedramp_20x_vdr's seeded rows and the date they were read."""
    rows = read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrTimeframe, db_alias=db_alias)
    read_at = sorted({str(r) for r in rows.values_list("canon_read_at", flat=True) if r})
    urls = sorted({u for u in rows.values_list("canon_url", flat=True) if u})
    return {"source": "fedramp_20x_vdr timeframe rows", "rows": rows.count(), "read_at": read_at, "urls": urls}


def _pairs(edge_type: str, *, db_alias: str, **filters: Any) -> list[tuple[str, str]]:
    rel = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias).filter(edge_type=edge_type, **filters)
    return [(str(a), str(b)) for a, b in rel.values_list("from_entity_id", "to_entity_id")]


def _nodes(model: Any, ids: list[str], *, db_alias: str, **filters: Any) -> dict[str, Any]:
    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, model, db_alias=db_alias)
    return {str(r.entity_id): r for r in rel.filter(entity_id__in=ids, **filters)}


def _declaration(row: ComponentDeclaration, target: str) -> m.Declaration:
    return m.Declaration(
        component_id=target,
        exposure_intent=row.exposure_intent,
        exposure_rationale=row.exposure_rationale,
        data=tuple(row.data or ()),
        criticality=row.criticality,
        agency_scope=row.agency_scope,
        classified_by=row.classified_by,
        criticality_judged_by=row.criticality_judged_by,
    )


def _disposition(row: Disposition, statements: dict[tuple[str, str], m.VexStatement]) -> m.Disposition:
    cites = row.vex_source or row.vex_statement_key  # half a reference cites a statement no one can find: void
    return m.Disposition(
        disposition_id=f"{row.source}:{row.disposition_key}", kind=row.kind, reason=row.reason,
        decided_by=row.decided_by, decided_on=row.decided_on, review_by=row.review_by, control_id=row.control_id,
        tested=bool(row.tested), pain_after=row.pain_after,
        vex_ref=f"{row.vex_source}:{row.vex_statement_key}" if cites else None,
        vex=statements.get((row.vex_source or "", row.vex_statement_key or "")) if cites else None,
        basis_version=row.basis_version,
        basis_senders=None if row.basis_senders is None else tuple(str(x) for x in row.basis_senders),
    )  # fmt: skip


def _vex_statements(*, db_alias: str) -> dict[tuple[str, str], m.VexStatement]:
    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, VexStatement, db_alias=db_alias)
    return {
        (r.source, r.statement_key): m.VexStatement(
            statement_id=f"{r.source}:{r.statement_key}", status=r.status,
            versions=tuple(str(v) for v in (r.versions or [])), vuln_id=r.vuln_id,
        )
        for r in rel
    }  # fmt: skip


#: The facts fields the method reads. A finding may have several facts nodes: a scanner's, and the one this plugin's
#: evaluations collector writes to record the first evaluation.
FACT_FIELDS = (
    "scanner_severity", "access_network", "access_privileges", "access_user_interaction", "exploitation_observed",
    "ssvc_exploitation", "ssvc_automatable", "ssvc_technical_impact", "ssvc_source", "ssvc_recorded_at", "fix_state",
    "deployed_version", "first_evaluated_at", "non_machine", "prediction_model",
)  # fmt: skip


def merge_facts(rows: list[Any]) -> SimpleNamespace:
    """One finding's facts from all its facts nodes, in a stable order (by source, then key). Each field takes the first
    recorded value, with three exceptions: the first evaluation is the earliest recorded (REQ-DLN-1), and exploitation
    seen or a non-machine finding counts if any node says so."""
    ordered = sorted(rows, key=lambda r: (str(r.source), str(r.facts_key)))
    merged: dict[str, Any] = {}
    for name in FACT_FIELDS:
        values = [getattr(r, name) for r in ordered if getattr(r, name) is not None]
        if name == "first_evaluated_at":
            merged[name] = min(values) if values else None
        elif name in ("exploitation_observed", "non_machine"):
            merged[name] = any(values)
        else:
            merged[name] = values[0] if values else None
    return SimpleNamespace(**merged)


def _check_records(*, db_alias: str) -> dict[str, tuple[m.CheckRecord, str]]:
    """Every check record, proposals and lapsed ones included (the method publishes their state), with its vector."""
    rel = read_scope.node_relation(read_scope.DEFAULT_SCOPE, CheckRecord, db_alias=db_alias)
    return {
        r.check_id: (
            m.CheckRecord(check_id=r.check_id, precondition=r.precondition, decided_by=r.decided_by,
                          decided_on=r.decided_on, review_by=r.review_by),
            r.vector or "",
        )
        for r in rel
    }  # fmt: skip


def load_reconcile_inputs(
    p: dict[str, Any], *, db_alias: str
) -> tuple[dict[str, m.Declaration], list[rc.Observation], list[rc.Flow]]:
    """The merged declarations by component node id, every observation and every declared flow."""
    scope = read_scope.DEFAULT_SCOPE
    decl_rel = read_scope.node_relation(scope, ComponentDeclaration, db_alias=db_alias)
    if p.get("declaration_source"):
        decl_rel = decl_rel.filter(source=p["declaration_source"])
    decl_rows = {str(r.entity_id): r for r in decl_rel}
    by_target: dict[str, list[m.Declaration]] = defaultdict(list)
    for d, target in _pairs(DECLARES, db_alias=db_alias, from_entity_id__in=sorted(decl_rows)):
        by_target[target].append(_declaration(decl_rows[d], target))
    merged: dict[str, m.Declaration] = {}
    for t, ds in by_target.items():
        one = m.merge_declarations(ds)
        if one is not None:  # by_target lists are never empty
            merged[t] = replace(one, component_id=t)

    obs_rows = {str(r.entity_id): r for r in read_scope.node_relation(scope, Observation, db_alias=db_alias)}
    obs_target = dict(_pairs(OBSERVES, db_alias=db_alias, from_entity_id__in=sorted(obs_rows)))
    obs_source = dict(_pairs(OBSERVES_SENDER, db_alias=db_alias, from_entity_id__in=sorted(obs_rows)))
    observations = [
        rc.Observation(
            observation_id=f"{r.source}:{r.observation_key}", observer=r.observer, kind=r.kind, target=obs_target[oid],
            path_found=bool(r.path_found), observed_at=r.observed_at, source=obs_source.get(oid),
            allowlisted=r.allowlisted, evidence=f"{r.method or ''}: {r.evidence}".strip(": "),
        )
        for oid, r in obs_rows.items()
        if oid in obs_target
    ]  # fmt: skip
    flow_rows = {str(r.entity_id): r for r in read_scope.node_relation(scope, DeclaredFlow, db_alias=db_alias)}
    f_src = dict(_pairs(FLOW_SOURCE, db_alias=db_alias, from_entity_id__in=sorted(flow_rows)))
    f_dst = dict(_pairs(FLOW_TARGET, db_alias=db_alias, from_entity_id__in=sorted(flow_rows)))
    flows = [
        rc.Flow(flow_id=f"{r.source}:{r.flow_key}", source=f_src[fid], target=f_dst[fid], carries=tuple(r.carries or ()),
                metadata_reason=r.metadata_reason)
        for fid, r in flow_rows.items()
        if fid in f_src and fid in f_dst
    ]  # fmt: skip
    return merged, observations, flows


def reconcile_components(
    p: dict[str, Any], profile: dict[str, Any], now: datetime, *, db_alias: str
) -> tuple[dict[str, rc.ComponentState], dict[str, m.Declaration]]:
    """Every declared component's reconciliation state, and its (merged) declaration, keyed by the component's node id."""
    merged, observations, flows = load_reconcile_inputs(p, db_alias=db_alias)
    states = rc.reconcile(
        merged, observations, flows, now=now, freshness_hours=profile.get("observer_freshness_hours", 24)
    )
    return states, merged


def evaluate_rows(
    inputs: dict[str, Any] | None = None,
    *,
    db_alias: str = "default",
    deadlines: bool = True,
    states_sink: dict[str, rc.ComponentState] | None = None,
    inputs_sink: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Every row, and the block every output carries. See the module docstring.

    `deadlines=False` evaluates without a FedRAMP class: IRV, LEV and PAIN do not depend on it, the clock does, so every
    row then has no due date. `states_sink`, when given, receives each component's reconciliation state, and
    `inputs_sink` what reconciliation read: `declarations` (merged, by component), `observations` and `flows`."""
    p = _inputs(inputs or {}, INPUT_SCHEMA if deadlines else {**INPUT_SCHEMA, "required": ["profile_id"]})
    now = _as_of(p.get("now"))
    profile, profile_block = load_profile(p["profile_id"], db_alias=db_alias)
    scope = read_scope.DEFAULT_SCOPE

    findings_rel = read_scope.node_relation(scope, ComplianceFinding, db_alias=db_alias).filter(status="open")
    if p.get("entity_id"):
        findings_rel = findings_rel.filter(entity_id=p["entity_id"])
    if p.get("finding_source"):
        findings_rel = findings_rel.filter(source=p["finding_source"])
    findings = {str(f.entity_id): f for f in findings_rel}
    ids = sorted(findings)

    vulns_of: dict[str, list[str]] = defaultdict(list)
    for f, v in _pairs(CONCERNS, db_alias=db_alias, from_entity_id__in=ids):
        vulns_of[f].append(v)
    vulns = _nodes(ComplianceVulnerability, sorted({v for vs in vulns_of.values() for v in vs}), db_alias=db_alias)

    carriers: dict[str, set[str]] = defaultdict(set)
    for carrier, f in _pairs(CARRIES, db_alias=db_alias, to_entity_id__in=ids):
        carriers[f].add(carrier)

    # Declarations by the node they declare, reconciled with the observations (Figure 6) before any finding is evaluated.
    merged_decls, observations, flows = load_reconcile_inputs(p, db_alias=db_alias)
    freshness = profile.get("observer_freshness_hours", 24)
    states = rc.reconcile(merged_decls, observations, flows, now=now, freshness_hours=freshness)
    access = rc.access(observations, flows, now=now, freshness_hours=freshness)
    # What the observers show for the carriers nothing declares: read in place of the missing intent, never as one.
    undeclared = rc.observed_intents(
        sorted({c for cs in carriers.values() for c in cs}), merged_decls, observations, flows,
        now=now, freshness_hours=freshness,
    )  # fmt: skip
    if states_sink is not None:
        states_sink.update(states)
    if inputs_sink is not None:
        inputs_sink.update(declarations=merged_decls, observations=observations, flows=flows)
    declared: dict[str, list[m.Declaration]] = defaultdict(list)
    for target, decl in merged_decls.items():
        st = states[target]
        declared[target].append(
            replace(
                decl,
                undeclared_exposure=bool(st.g4),
                conflicts=tuple(st.g5),
                observer_gaps=tuple(st.g7),
                inherited_data=st.inherited_data,
                perimeter_backed=rc.perimeter_backed(st),
                ingress_authenticated=rc.ingress_authenticated(st),
                inherited_tier=st.inherited_tier,
                inherited_from=st.inherited_from,
            )
        )

    # Package findings with no declared carrier: the owner, container and programs reach names.
    reach: dict[str, set[str]] = defaultdict(set)
    if any(not any(c in declared for c in carriers[f]) for f in ids):
        for r in reach_rows({}, db_alias=db_alias):
            if r["finding_id"] in findings:
                reach[r["finding_id"]].update(
                    x for x in (r["owner_id"], r["container_id"], *(prog["id"] for prog in r["programs"])) if x
                )

    facts_rows = read_scope.node_relation(scope, FindingFacts, db_alias=db_alias)
    fact_ids = {str(r.entity_id): r for r in facts_rows}
    facts_by_finding: dict[str, list[FindingFacts]] = defaultdict(list)
    for fa, f in _pairs(DESCRIBES, db_alias=db_alias, to_entity_id__in=ids):
        if fa in fact_ids:
            facts_by_finding[f].append(fact_ids[fa])
    facts_of = {f: merge_facts(rows) for f, rows in facts_by_finding.items()}

    disp_rows = {str(r.entity_id): r for r in read_scope.node_relation(scope, Disposition, db_alias=db_alias)}
    statements = _vex_statements(db_alias=db_alias) if any(
        r.vex_source or r.vex_statement_key for r in disp_rows.values()
    ) else {}  # fmt: skip
    disps_of: dict[str, list[m.Disposition]] = defaultdict(list)
    for d, f in _pairs(DISPOSES, db_alias=db_alias, to_entity_id__in=ids):
        if d in disp_rows:
            disps_of[f].append(_disposition(disp_rows[d], statements))

    # The shared feeds (G7, T52): every advisory an open finding concerns, with its prediction date and KEV answer.
    feed_gaps, feeds_block = m.feed_status(
        [(v.epss_date, v.kev, v.kev_catalog_version) for v in vulns.values() if is_advisory(v.vuln_id)],
        now,
        profile.get("feed_max_age_hours", 48),
    )
    check_records = _check_records(db_alias=db_alias)
    max_overdue = acceptance_hours(db_alias=db_alias)
    window = evaluation_hours(p["fedramp_class"], db_alias=db_alias) if deadlines else None

    def timeframe(level: str, column: str) -> int | None:
        if level == "N0" or not deadlines:
            return None
        return deadline_hours(p["fedramp_class"], level, column, db_alias=db_alias)

    # Each (finding, vulnerability) pair with everything evaluate() reads but the chain.
    items: list[dict[str, Any]] = []
    for fid in ids:
        f = findings[fid]
        decl_list = [d for c in sorted(carriers[fid]) for d in declared.get(c, [])]
        via = "carrier"
        if not decl_list:
            decl_list = [d for n in sorted(reach[fid]) for d in declared.get(n, [])]
            via = "reach" if decl_list else "none"
        facts = facts_of.get(fid)
        vids: list[str | None] = [*vulns_of.get(fid, [])] or [None]  # a finding with no CVE is still evaluated
        for vid in vids:
            vuln = vulns.get(vid) if vid else None
            vector, vector_source = (
                (vuln.cvss_vector, "record") if vuln is not None and vuln.cvss_vector else (None, None)
            )
            check_id = vuln.vuln_id if vuln is not None and not is_advisory(vuln.vuln_id) else None
            record, record_vector = check_records.get(check_id, (None, "")) if check_id else (None, "")
            if vector is None and record is not None and record_vector and m.check_record_state(record, now.date())[0]:
                vector = record_vector
                vector_source = f"check-record (decided by {record.decided_by} on {record.decided_on})"
            finding = m.Finding(
                finding_id=fid,
                vuln_id=vuln.vuln_id if vuln is not None else None,
                status=f.status,
                first_detected_at=f.first_detected_at,
                first_evaluated_at=facts.first_evaluated_at if facts else None,
                cvss_vector=vector,
                cvss_score=vuln.cvss_score if vuln is not None else None,
                vector_source=vector_source,
                scanner_severity=facts.scanner_severity if facts else None,
                access=(facts.access_network, facts.access_privileges, facts.access_user_interaction)
                if facts
                else (None, None, None),
                kev=vuln.kev if vuln is not None else None,
                kev_due_date=vuln.kev_due_date if vuln is not None else None,
                exploitation_observed=bool(facts and facts.exploitation_observed),
                prediction=vuln.epss_score if vuln is not None else None,
                prediction_date=vuln.epss_date if vuln is not None else None,
                prediction_model=facts.prediction_model if facts else None,
                ssvc_exploitation=(facts.ssvc_exploitation if facts and facts.ssvc_exploitation else None)
                or (vuln.ssvc_exploitation if vuln is not None else None),
                ssvc_automatable=(facts.ssvc_automatable if facts and facts.ssvc_automatable else None)
                or (vuln.ssvc_automatable if vuln is not None else None),
                ssvc_technical_impact=(facts.ssvc_technical_impact if facts and facts.ssvc_technical_impact else None)
                or (vuln.ssvc_technical_impact if vuln is not None else None),
                fix_state=facts.fix_state if facts else None,
                deployed_version=facts.deployed_version if facts else None,
                non_machine=bool(facts and facts.non_machine),
                check_id=check_id,
            )
            components = tuple(sorted({d.component_id for d in decl_list}))
            # Where the finding sits, declared or not: a holder or sender with no declaration still meets a
            # precondition with its LEV findings.
            on = {*components, *carriers[fid], *(reach[fid] if via != "carrier" else ())}
            # A finding nothing declares takes the most exposed answer among its carriers, and none when the observers
            # are silent on any of them.
            seen = [undeclared.get(c) for c in sorted(carriers[fid])] if via == "none" else []
            observed = max(seen, key=m.EXPOSURE_ORDER.index) if seen and None not in seen else None
            items.append({
                "observed": observed,
                "f": f, "fid": fid, "via": via, "vuln": vuln, "vector_source": vector_source, "finding": finding,
                "decls": decl_list, "record": record, "components": components, "on": on,
                "upstream": rc.upstream(access, record.precondition, components) if record is not None else None,
                "senders": rc.exposing_senders(components, merged_decls, observations, flows, now=now,
                                               freshness_hours=freshness),
            })  # fmt: skip

    def run(item: dict[str, Any], lev_on: dict[str, set[str]]) -> m.Evaluation:
        up = item["upstream"]
        chain = m.Chain(
            components=up,
            lev_findings={c: tuple(sorted(lev_on.get(c, ()))) for c in up or ()},
        )
        return m.evaluate(
            item["finding"], item["decls"], disps_of.get(item["fid"], []), profile, now=now, timeframe_hours=timeframe,
            max_overdue_hours=max_overdue, top_level=LEVELS[-1], check_record=item["record"], chain=chain,
            feed_gaps=feed_gaps, evaluation_window_hours=window, observed=item["observed"],
            exposing_senders=item["senders"],
        )  # fmt: skip

    def lev_by_component(evals: list[m.Evaluation]) -> dict[str, set[str]]:
        out: dict[str, set[str]] = defaultdict(set)
        for item, e in zip(items, evals, strict=True):
            if e.lev:
                for c in item["on"]:
                    out[c].add(item["fid"])
        return out

    # The chain, to its least fixed point (REQ-LEV-11): start with no finding met by another, so only footholds are LEV
    # (the floor, observed exploitation, a score at or above theta, no record in force, unresolved holders), then
    # re-evaluate until nothing changes. Each round can only turn NLEV into LEV, so it ends within one round per finding.
    evals = [run(item, {}) for item in items]
    for _ in range(len(items)):
        lev_on = lev_by_component(evals)
        again = [run(item, lev_on) if item["finding"].check_id else e for item, e in zip(items, evals, strict=True)]
        if [e.lev for e in again] == [e.lev for e in evals]:
            evals = again
            break
        evals = again

    # A result that matches several components becomes one finding per component, grouped and evaluated at its most
    # exposed member (the paper's resolution section, REQ-IRV-6): one row per member, each carrying the group's
    # evaluation and naming the group.
    rows: list[dict[str, Any]] = []
    for item, e in zip(items, evals, strict=True):
        f, vuln = item["f"], item["vuln"]
        row = e.as_row()
        row.update(
            finding=f.name or f.source_key,
            finding_source=f.source,
            source_key=f.source_key,
            vuln_id=vuln.vuln_id if vuln is not None else None,
            vector_source=item["vector_source"],
            resolved_via=item["via"],
            component_group=list(item["components"]),
        )
        members = item["components"] if len(item["components"]) > 1 else (row["component_id"],)
        rows.extend({**row, "component_id": member} for member in members)
    block = {
        "method": "vulnerability-evidence (samaydlette.com/research/vulnerability-evidence.html)",
        "profile": profile_block,
        "rules": rules_block(db_alias=db_alias),
        "fedramp_class": p.get("fedramp_class"),
        "evaluated_at": now.isoformat(),
        "feeds": feeds_block,
        "not_evaluated": [
            "G6 (signing and build integrity)",
            "the build side of G7 (scanner errors)",
        ],
        # What this run handled, by the unit each kind of queue item is counted against (REQ-QUE-1).
        "handled": {
            "findings": len(ids),
            "components": len(states),
            "flows": len({(f.source, f.target) for f in flows}
                         | {(o.source, o.target) for o in observations if o.kind == rc.FLOW and o.source}),
            "dispositions": len({d.disposition_id for ds in disps_of.values() for d in ds}),
        },
    }  # fmt: skip
    return rows, block


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DECLARED = ("exposure_intent", "exposure_rationale", "data", "criticality", "agency_scope", "classified_by",
             "criticality_judged_by")  # fmt: skip


def cited_ids(value: Any) -> set[str]:
    """Every grid id (a UUID string) anywhere in `value`, as a key or a value."""
    if isinstance(value, str):
        return {value} if _UUID.match(value) else set()
    if isinstance(value, dict):
        return set().union(*(cited_ids(k) | cited_ids(v) for k, v in value.items())) if value else set()
    if isinstance(value, list | tuple | set):
        return set().union(*(cited_ids(v) for v in value)) if value else set()
    return set()


def component_evidence(
    rows: list[dict[str, Any]], states: dict[str, rc.ComponentState], read: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    """For each component the rows cite: what was declared about it, the Figure 6 cell, every observation of it (any
    kind, with observer, answer, time, sender and evidence) and every declared flow into it. With these and `names`, a
    reader checks a row's reachability, impact and precondition bases from the output alone."""
    decls: dict[str, m.Declaration] = read.get("declarations", {})
    cids = {r["component_id"] for r in rows if r.get("component_id")} | {
        c for r in rows for c in r.get("component_group") or ()
    }
    obs_of: dict[str, list[rc.Observation]] = defaultdict(list)
    for o in sorted(read.get("observations", []), key=lambda o: o.observation_id):
        obs_of[o.target].append(o)
    flows_into: dict[str, list[rc.Flow]] = defaultdict(list)
    for f in sorted(read.get("flows", []), key=lambda f: f.flow_id):
        flows_into[f.target].append(f)
    out: dict[str, dict[str, Any]] = {}
    for cid in sorted(cids):
        d, st = decls.get(cid), states.get(cid)
        out[cid] = {
            "declared": {k: (list(v) if isinstance(v, tuple) else v) for k, v in ((k, getattr(d, k)) for k in _DECLARED)}
            if d is not None else None,
            "cell": st.cell if st else None,
            "observations": [
                {"id": o.observation_id, "kind": o.kind, "observer": o.observer, "path_found": o.path_found,
                 "observed_at": o.observed_at.isoformat() if o.observed_at else None, "sender": o.source,
                 "evidence": o.evidence}
                for o in obs_of.get(cid, [])
            ],
            "declared_flows_in": [
                {"id": f.flow_id, "sender": f.source, "carries": list(f.carries), "metadata_reason": f.metadata_reason}
                for f in flows_into.get(cid, [])
            ],
        }  # fmt: skip
    return out


def names_of(ids: set[str], *, db_alias: str) -> dict[str, dict[str, str | None]]:
    """Each id's name, type and natural key, read from the grid, so a reader of the output needs no grid access to
    know what an id is. An id the grid no longer holds live is named as such."""
    from tap_grid.models import Entity

    found = {
        str(pk): {"name": name or None, "entity_type": etype, "natural_key": nk or None}
        for pk, name, etype, nk in Entity.objects.using(db_alias)
        .filter(pk__in=sorted(ids), deleted_at__isnull=True)
        .values_list("pk", "name", "entity_type", "natural_key")
    }
    return {i: found.get(i, {"name": None, "entity_type": None, "natural_key": None}) for i in sorted(ids)}


def aydlette_pain(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """One row per open finding (and vulnerability), with every decision and its basis. `info.components` holds what
    was declared and observed about each component the rows cite, and `info.names` names every grid id the output
    cites, so each basis checks by hand without access to the grid."""
    states: dict[str, rc.ComponentState] = {}
    read: dict[str, Any] = {}
    rows, block = evaluate_rows(inputs, db_alias=db_alias, states_sink=states, inputs_sink=read)
    limit = _inputs(inputs)["max_results"]
    warnings: dict[str, Any] = {}
    if len(rows) > limit:
        warnings["rows_omitted"] = [f"{len(rows) - limit} of {len(rows)} rows were left out; max_results is {limit}"]
    shown = rows[:limit]
    components = component_evidence(shown, states, read)
    return {
        "nodes": [],
        "edges": [],
        "rows": shown,
        "info": {
            "row_count": min(len(rows), limit),
            "total_rows": len(rows),
            **block,
            "components": components,
            "names": names_of(cited_ids([shown, components]), db_alias=db_alias),
        },
        "warnings": warnings,
    }


#: What each kind of queue item is counted against (REQ-QUE-1): "unresolved findings out of the findings evaluated,
#: undeclared components and over-declared components each out of the components reconciled, undeclared or
#: unknown-content flows out of the flows checked, components raised by what they can act on out of the components
#: reconciled". Every other kind is about a disposition.
QUEUE_OUT_OF: dict[str, str] = {
    "unresolved": "findings",
    "declaration": "components",
    "over-declared": "components",
    "inherited-criticality": "components",
    "undeclared-flow": "flows",
}


def aydlette_summary(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """Counts by rating, column, group and state; the gates; the decision queue with its rates (REQ-QUE-1)."""
    states: dict[str, rc.ComponentState] = {}
    rows, block = evaluate_rows(inputs, db_alias=db_alias, states_sink=states)
    gates = {
        g: sorted({r["finding_id"] for r in rows if r["gates"].get(g)}) for g in ("G1", "G2", "G3", "G4", "G5", "G7")
    }
    # Each item once: a finding's rows repeat its items, and reconciliation's own (over-declared, undeclared flows,
    # raised criticality) are per component, not per finding.
    items = [*(q for _, st in sorted(states.items()) for q in st.queue), *(q for r in rows for q in r["queue"])]
    queue = list({(q["kind"], q["subject"]): q for q in items}.values())
    kinds = Counter(q["kind"] for q in queue)
    handled = block["handled"]
    summary = {
        "findings": len({r["finding_id"] for r in rows}),
        "rows": len(rows),
        "by_pain": dict(sorted(Counter(r["pain"] or "not rated" for r in rows).items())),
        "by_column": dict(Counter(r["column"] for r in rows)),
        "by_group": dict(Counter(r["group"] for r in rows)),
        "by_state": dict(Counter(r["state"] for r in rows)),
        "resolved": sum(1 for r in rows if r["resolved"]),
        "gates": {g: {"failed": bool(ids), "findings": len(ids)} for g, ids in gates.items()},
        "queue": {
            "items": len(queue),
            "by_kind": dict(kinds),
            "rate": {k: f"{n}/{handled[QUEUE_OUT_OF.get(k, 'dispositions')]}" for k, n in kinds.items()},
            "out_of": {k: QUEUE_OUT_OF.get(k, "dispositions") for k in kinds},
        },
        "public_tier_withheld": sum(1 for r in rows if r["group"] == "open" and r["irv"] and r["lev"]),
    }
    return {"nodes": [], "edges": [], "rows": [summary], "info": block, "warnings": {}}


def aydlette_reconcile(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """One row per declared component: its declared intent, what the observers saw, the Figure 6 cell, G4, G5 and G7,
    queue items, whether it is publicly exposed (REQ-IRV-13), the intent the observations alone suggest, and what it backs
    for the environmental vector (the perimeter, authenticated ingress)."""
    p = _inputs(inputs, RECONCILE_INPUT_SCHEMA)
    now = _as_of(p.get("now"))
    profile, block = load_profile(p["profile_id"], db_alias=db_alias)
    states, merged = reconcile_components(p, profile, now, db_alias=db_alias)
    from tap_grid.models import Entity

    names = {
        str(k): v for k, v in Entity.objects.using(db_alias).filter(pk__in=sorted(states)).values_list("pk", "name")
    }
    rows = []
    for cid, st in sorted(states.items(), key=lambda kv: str(names.get(kv[0], kv[0]))):
        row = dict(st.__dict__)
        row["component_name"] = names.get(cid)
        row["data"] = list(merged[cid].data)
        row["perimeter_backed"] = rc.perimeter_backed(st)
        row["ingress_authenticated"] = rc.ingress_authenticated(st)
        rows.append(row)
    summary = {
        "components": len(rows),
        "by_cell": dict(Counter(r["cell"] for r in rows)),
        "g4": sum(1 for r in rows if r["g4"]),
        "g5": sum(1 for r in rows if r["g5"]),
        "g7": sum(1 for r in rows if r["g7"]),
        "intent_vs_suggested": dict(Counter(f"{r['intent']} / {r['suggested_intent']}" for r in rows)),
    }
    limit = p["max_results"]
    return {
        "nodes": [],
        "edges": [],
        "rows": rows[:limit],
        "info": {"summary": summary, "profile": block, "evaluated_at": now.isoformat()},
        "warnings": {},
    }
