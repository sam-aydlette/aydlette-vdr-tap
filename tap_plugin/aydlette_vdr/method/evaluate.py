"""The method for one finding: reachability, likely exploitability, impact, clock, dispositions and gates. Pure and
Django-free, so the conformance tests (Appendix B) run on it directly and a provider can run it outside TAP.

Each decision returns its value and its basis, the reason a reader can check by hand. Every absent input reads as the worst
case: an unresolved finding is reachable and takes the fail-safe classification (REQ-IRV-6, REQ-PAI-6), a missing score is
likely exploitable (Figure 7), as is a configuration check with no record in force or a precondition that cannot be
resolved (REQ-LEV-10, -11), a missing score and severity is the Critical band (REQ-PAI-7), a missing criticality is
critical and a missing scope is many agencies (REQ-PAI-3), and an unknown fix state is fixable (REQ-VD-2).

Reconciliation (method/reconcile.py) runs first and hands its results in on the declaration: undeclared exposure (G4),
contradicting declarations (G5), missing or stale observations (G7), data flags an undeclared flow may carry in, and what
it backs for the environmental vector. G6 and the build-side part of G7 (a stale scanner database, a missing feed) are the
pipeline's.

The environmental vector (`environmental`): before anything reads the vector, CVSS Environmental metrics are set where
reconciliation backs them, and only there. Modified Attack Vector is Adjacent when the perimeter is backed; Modified
Privileges Required is Low when authenticated ingress is backed. Each lowers only a Base value of Network or None. Every
other modified metric stays X (the Base value), as does every metric on an unresolved finding. The vector feeds
likely exploitability only: impact reads the base score's band (REQ-PAI-7). The record's own Environmental metrics describe
its publisher's environment and are never read.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta
from typing import Any

from . import vector as vec
from .profile import FAIL_SAFE_CLASSIFICATION, LOWEST, SCOPES, TIERS

EXPOSURE_ORDER: tuple[str, ...] = ("internal", "public-backed", "public-edge")
NOT_RECORDED = "not recorded"

# Disposition kinds. The first group changes the evaluation; the second records a decision and pauses nothing (REQ-DLN-1).
FALSE_POSITIVE = "false_positive"
FULLY_MITIGATED = "fully_mitigated"
MITIGATED = "mitigated"
NARROWING = "narrowing"
DEFLECTION = "deflection"
LEV_OVERRIDE = "lev_override"
VENDOR_DEPENDENCY = "vendor_dependency"
RISK_ACCEPTED = "risk_accepted"
OPERATIONAL_REQUIREMENT = "operational_requirement"
#: The group of a finding whose weakness is real and has been accepted: FedRAMP's accepted vulnerability, reported in
#: its accepted-vulnerability document and not among the active ones.
ACCEPTED = "accepted"
KINDS: tuple[str, ...] = (
    FALSE_POSITIVE, FULLY_MITIGATED, MITIGATED, NARROWING, DEFLECTION, LEV_OVERRIDE,
    VENDOR_DEPENDENCY, RISK_ACCEPTED, OPERATIONAL_REQUIREMENT,
)  # fmt: skip

# A configuration check's precondition (REQ-LEV-10): what an attacker must already have before the setting helps them.
NETWORK = "network"  # reaching the component is enough
CREDENTIAL = "credential"  # a credential or role with access to the component
ACCOUNT = "account"  # control of an identity in the account or its pipeline
PRECONDITIONS: tuple[str, ...] = (NETWORK, CREDENTIAL, ACCOUNT)
NO_CHECK_RECORD = "no check record in force (fail-safe)"
PRECONDITION_UNRESOLVED = "precondition cannot be resolved (fail-safe)"


# --------------------------------------------------------------------------------------------------------------- inputs
@dataclass(frozen=True)
class Declaration:
    """A component's declarations (REQ-IRV-1, REQ-PAI-3). Empty `data` or a None intent is a missing declaration."""

    component_id: str
    exposure_intent: str | None = None
    exposure_rationale: str | None = None
    data: tuple[str, ...] = ()
    criticality: str | None = None  # critical | high | moderate | low; None is critical (REQ-PAI-3, T85)
    agency_scope: str | None = None  # none | one | many; None is many (REQ-PAI-3, T44)
    classified_by: str | None = None
    criticality_judged_by: str | None = None
    undeclared_exposure: bool = False  # set by reconciliation: an observer saw a path the declaration denies (G4)
    conflicts: tuple[str, ...] = ()  # set by reconciliation: declarations that contradict each other (G5)
    observer_gaps: tuple[str, ...] = ()  # set by reconciliation: no fresh observation (G7)
    inherited_data: tuple[str, ...] = ()  # set by reconciliation: flags an undeclared flow may carry in (REQ-PAI-5)
    perimeter_backed: bool = False  # set by reconciliation: backs Modified Attack Vector Adjacent
    ingress_authenticated: bool = False  # set by reconciliation: backs Modified Privileges Required Low
    inherited_tier: str | None = None  # set by reconciliation: the tier of what it can act on (REQ-PAI-8)
    inherited_from: tuple[str, ...] = ()  # set by reconciliation: the components that raised its tier


@dataclass(frozen=True)
class VexStatement:
    """A supplier's VEX statement as the grid holds it (models/vex_statement.py)."""

    statement_id: str
    status: str  # not_affected | affected | fixed | under_investigation
    versions: tuple[str, ...] = ()
    vuln_id: str | None = None


@dataclass(frozen=True)
class Disposition:
    disposition_id: str
    kind: str
    reason: str | None = None
    decided_by: str | None = None
    decided_on: date | None = None
    review_by: date | None = None
    control_id: str | None = None  # REQ-MIT-1: a mitigation names its control by inventory identifier
    # A deflection is verified by an outside-in triggering-payload test (REQ-IRV-5); a mitigation's control is confirmed
    # to work by an observer or re-test (the clock section). Either way, `tested` records that the check passed.
    tested: bool = False
    pain_after: str | None = None  # a partial mitigation's reduced rating (FRD-PMV)
    # REQ-DSP-5: the VEX statement a false positive cites, and that statement as the grid holds it now (None when it is
    # not on the grid: withdrawn, or never supplied).
    vex_ref: str | None = None
    vex: VexStatement | None = None
    # REQ-IRV-9: what a narrowing or deflection rested on when it was decided, recorded once. The package version the
    # narrowing is about, and the senders into the component that were public, reachable or undeclared (None: not
    # recorded). The record holds until one of these is contradicted, and through every other change.
    basis_version: str | None = None
    basis_senders: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Finding:
    finding_id: str
    status: str = "open"
    first_detected_at: datetime | None = None
    first_evaluated_at: datetime | None = None
    cvss_vector: str | None = None
    cvss_score: float | None = None  # the record's CVSS base score, which sets the severity band (REQ-PAI-7)
    vector_source: str | None = None  # "record" (the advisory's own) or "check-vector" (a governed per-check vector)
    scanner_severity: str | None = None
    access: tuple[bool | None, bool | None, bool | None] = (
        None,
        None,
        None,
    )  # scanner: network, privileges, user action
    kev: bool | None = None
    kev_due_date: date | None = None
    exploitation_observed: bool = False
    prediction: float | None = None
    prediction_date: date | None = None
    prediction_model: str | None = None
    ssvc_exploitation: str | None = None  # none | poc | active
    ssvc_automatable: str | None = None  # yes | no
    ssvc_technical_impact: str | None = None  # partial | total
    ssvc_source: str | None = None
    fix_state: str | None = None  # available | none_planned | pending; None is unknown, which counts as available
    deployed_version: str | None = None
    vuln_id: str | None = None  # the vulnerability this evaluation is of; a VEX statement must be about it
    non_machine: bool = False  # a finding on a process that touches no machine-based resource (REQ-SRC-3)
    check_id: str | None = None  # a configuration finding's check (REQ-LEV-9); None for an advisory or no record


@dataclass(frozen=True)
class CheckRecord:
    """A governed record for a configuration check (REQ-LEV-10). Without decided_by and decided_on it is a proposal."""

    check_id: str
    precondition: str | None = None  # network | credential | account; None: no precondition decided
    decided_by: str | None = None
    decided_on: date | None = None
    review_by: date | None = None


@dataclass(frozen=True)
class Chain:
    """What a configuration finding's precondition is checked against (REQ-LEV-11): the upstream components, None when
    they cannot be resolved, and the open LEV findings each of them carries."""

    components: tuple[str, ...] | None
    lev_findings: dict[str, tuple[str, ...]] = field(default_factory=dict)


# -------------------------------------------------------------------------------------------------------- declarations
def merge_declarations(decls: list[Declaration]) -> Declaration | None:
    """One declaration for a finding several components carry: the most exposed and the most sensitive (REQ-SRC-3).

    A missing intent or data class on any of them stays missing, so a gap is never hidden behind a sibling's declaration.
    """
    if not decls:
        return None
    if len(decls) == 1:
        return decls[0]
    intents = [d.exposure_intent for d in decls]
    intent = None if None in intents else max(intents, key=lambda i: EXPOSURE_ORDER.index(i))
    data: tuple[str, ...] = ()
    if all(d.data for d in decls):
        flags = {f for d in decls for f in d.data}
        data = tuple(sorted(flags - {"public"})) if flags - {"public"} else ("public",)
        if set(data) - {"pii", "cui"} and set(data) & {"pii", "cui"}:
            data = tuple(sorted(set(data) - {"internal"}))  # PII or CUI need at least what internal does
    tiers = [d.criticality for d in decls]
    scopes = [d.agency_scope for d in decls]
    inherited = [d.inherited_tier for d in decls if d.inherited_tier]
    return Declaration(
        component_id="+".join(sorted(d.component_id for d in decls)),
        exposure_intent=intent,
        exposure_rationale="; ".join(d.exposure_rationale or NOT_RECORDED for d in decls),
        data=data,
        criticality=None if None in tiers else max(tiers, key=tier_rank),
        agency_scope=None if None in scopes else max(scopes, key=lambda x: SCOPES.index(x or "many")),
        classified_by="; ".join(sorted({d.classified_by or NOT_RECORDED for d in decls})),
        criticality_judged_by="; ".join(sorted({d.criticality_judged_by or NOT_RECORDED for d in decls})),
        undeclared_exposure=any(d.undeclared_exposure for d in decls),
        conflicts=tuple(c for d in decls for c in d.conflicts),
        observer_gaps=tuple(g for d in decls for g in d.observer_gaps),
        inherited_data=tuple(sorted({f for d in decls for f in d.inherited_data})),
        perimeter_backed=all(d.perimeter_backed for d in decls),
        ingress_authenticated=all(d.ingress_authenticated for d in decls),
        inherited_tier=max(inherited, key=tier_rank) if inherited else None,
        inherited_from=tuple(sorted({c for d in decls for c in d.inherited_from})),
    )


def own_tier(decl: Declaration) -> str:
    """A component's tier before inheritance: its declared tier, critical when none is declared or when it holds PII or
    CUI (or its data is undeclared, which reads as both)."""
    if decl.criticality not in TIERS or not decl.data or set(decl.data) & {"pii", "cui"}:
        return "critical"
    return decl.criticality or "critical"


def tier_rank(tier: str | None) -> int:
    """A tier's place, lowest first; anything undeclared or unknown ranks as critical, the worst case."""
    return TIERS.index(tier) if tier in TIERS else len(TIERS) - 1


def declaration_gaps(decl: Declaration | None) -> list[str]:
    """What G5 fails on for this declaration: a missing exposure intent or data classification (T6, T43)."""
    if decl is None:
        return []
    gaps = []
    if decl.exposure_intent not in EXPOSURE_ORDER:
        gaps.append("no exposure_intent")
    if not decl.data:
        gaps.append("no data classification")
    elif "public" in decl.data and len(decl.data) > 1:
        gaps.append("public data excludes every other class")
    gaps.extend(decl.conflicts)
    return gaps


def classification(decl: Declaration | None) -> tuple[str, str, str]:
    """The criticality tier, the agency scope and the basis: the declaration's, raised by the PII and CUI floor and by
    what the component can act on, or the fail-safe's for what is missing (REQ-PAI-3, -6, -8)."""
    if decl is None:
        return (
            FAIL_SAFE_CLASSIFICATION["criticality"],
            FAIL_SAFE_CLASSIFICATION["agency_scope"],
            "fail-safe (unresolved)",
        )
    notes: list[str] = []
    data = set(decl.data)
    if not data:
        data = set(FAIL_SAFE_CLASSIFICATION["data"])
        notes.append("fail-safe data (no data classification)")
    if decl.inherited_data:
        data = (data - {"public"}) | set(decl.inherited_data)
        notes.append(
            f"classified as carrying {', '.join(decl.inherited_data)} until an undeclared flow is decided (T47)"
        )
    if decl.criticality in TIERS:
        tier = decl.criticality
        notes.insert(0, f"declared {tier}")
    else:
        tier = "critical"
        notes.insert(0, "no criticality declared: read as critical (T85)")
    if data & {"pii", "cui"} and tier != "critical":
        tier = "critical"
        notes.append("PII or CUI makes it critical (REQ-PAI-3)")
    if decl.inherited_tier and tier_rank(decl.inherited_tier) > tier_rank(tier):
        tier = decl.inherited_tier
        notes.append(f"{tier}: it can act on {', '.join(decl.inherited_from)} (REQ-PAI-8)")
    scope = decl.agency_scope if decl.agency_scope in SCOPES else "many"
    if decl.agency_scope not in SCOPES:
        notes.append("no agency scope declared: read as many (T44)")
    return tier, scope, "; ".join(notes)


# -------------------------------------------------------------------------------------------------------- dispositions
INCOMPLETE = "incomplete: "
UNVERIFIED = "UNVERIFIED: "  # a mitigation no observer or re-test has confirmed
CHANGED = "CHANGED: "  # what a narrowing or deflection rested on has been contradicted


def basis_gaps(d: Disposition, finding: Finding) -> list[str]:
    """What a narrowing or deflection in force cannot be compared with (REQ-IRV-9). The rating holds: nothing shows the
    decision is wrong. The gap is queued so that someone records what it rests on."""
    gaps: list[str] = []
    if d.kind == NARROWING and not d.basis_version:
        gaps.append("the decision records no package version")
    elif d.kind == NARROWING and not finding.deployed_version:
        gaps.append("the deployed package version is not known")
    if d.kind in (NARROWING, DEFLECTION) and d.basis_senders is None:
        gaps.append("the decision records no senders")
    return gaps


def disposition_state(d: Disposition, finding: Finding, today: date, senders: tuple[str, ...] = ()) -> tuple[bool, str]:
    """Whether a disposition is in force, and why not when it is not (REQ-DSP-1, -2, -5, REQ-LEV-4, REQ-MIT-1, REQ-VD-2,
    REQ-IRV-9).

    A narrowing or deflection is void when what it rested on is contradicted, and only then: the package the narrowing
    is about is at another version, or a sender in `senders` (public, reachable or undeclared) feeds the component and
    did not when it was decided. A rebuild at the same version, an internal sender and a removed sender change nothing.

    Every kind needs the reason, who decided and when (REQ-DSP-1; REQ-LEV-4 for an override). A record missing any of
    them is published with "not recorded" but is not in force, and a decision dated after today has not been made yet.
    A reason that starts with `INCOMPLETE` names what is missing. A mitigation counts only once an observer or re-test
    confirms its control works (the clock section); until then it lowers nothing and starts no clock (`UNVERIFIED`).
    """
    if d.kind not in KINDS:
        return False, f"unknown kind {d.kind!r}"
    missing = [name for name, value in (("reason", d.reason), ("decided_by", d.decided_by), ("decided_on", d.decided_on))
               if not value]  # fmt: skip
    if missing:
        return False, f"{INCOMPLETE}no {', no '.join(missing)} (REQ-DSP-1)"
    if d.decided_on is not None and d.decided_on > today:
        return False, f"{INCOMPLETE}decided_on {d.decided_on.isoformat()} is after today"
    if d.review_by is None:
        return False, "no review_by"
    if d.review_by < today:
        return False, f"past review_by {d.review_by.isoformat()} (T16)"
    if d.kind in (FULLY_MITIGATED, MITIGATED) and not d.control_id:
        return False, "a mitigation names no control (REQ-MIT-1)"
    if d.kind == MITIGATED and not d.pain_after:
        return False, "a partial mitigation records no reduced rating (FRD-PMV)"
    if d.kind in (FULLY_MITIGATED, MITIGATED) and not d.tested:
        return False, f"{UNVERIFIED}no observer or re-test confirms that control {d.control_id} works"
    if d.kind == DEFLECTION and not d.tested:
        return False, "deflection not verified by an outside-in triggering-payload test (REQ-IRV-5)"
    if d.kind == VENDOR_DEPENDENCY and finding.fix_state not in ("none_planned", "pending"):
        return False, "a fix is available or the fix state is unknown (REQ-VD-2, T12, T13)"
    if d.kind == FALSE_POSITIVE and d.vex_ref is not None:
        s = d.vex
        if s is None:
            return False, f"the VEX statement {d.vex_ref} is not on the grid: withdrawn or never supplied (T70)"
        if s.status != "not_affected":
            return False, f"the VEX statement {d.vex_ref} now says {s.status} (T70)"
        if s.vuln_id and finding.vuln_id and s.vuln_id != finding.vuln_id:
            return False, f"the VEX statement {d.vex_ref} is about {s.vuln_id}, not {finding.vuln_id}"
        if finding.deployed_version not in s.versions:
            covered = ", ".join(s.versions) or "no version"
            return False, f"the VEX statement covers {covered}, not the deployed version (T69)"
    if d.kind == NARROWING and d.basis_version and finding.deployed_version:
        if d.basis_version != finding.deployed_version:
            return False, (
                f"{CHANGED}the package is at version {finding.deployed_version}, and the decision was made on "
                f"{d.basis_version} (REQ-IRV-9)"
            )
    if d.kind in (NARROWING, DEFLECTION) and d.basis_senders is not None:
        new = sorted(set(senders) - set(d.basis_senders))
        if new:
            return False, (
                f"{CHANGED}{', '.join(new)} now sends to the component and is public, reachable or undeclared; it did "
                "not when this was decided (REQ-IRV-9)"
            )
    return True, "in force"


# ------------------------------------------------------------------------------------------------ environmental vector
def environmental(
    finding: Finding, v: vec.Vector | None, decl: Declaration | None
) -> tuple[Finding, vec.Vector | None, dict[str, Any]]:
    """The finding and vector with the Environmental metrics reconciliation backs (see the module docstring), and the
    block that publishes them: the Base vector, the environmental one, and each modified metric with its basis."""
    network, privileges, _user = _access(finding, v)
    modified: dict[str, str] = {}
    basis: dict[str, str] = {}
    if decl is not None and decl.perimeter_backed and network:
        modified["MAV"] = "A"
        basis["MAV"] = "perimeter backed: declared internal, consistent, no path observed"
    if decl is not None and decl.ingress_authenticated and privileges is False:
        modified["MPR"] = "L"
        basis["MPR"] = "authenticated ingress backed: every observed ingress requires authentication"
    read = finding.cvss_vector if v is not None else None
    block: dict[str, Any] = {
        "base_vector": read,
        "vector": vec.with_environmental(read, modified) if read else None,
        "modified": modified,
        "basis": basis,
    }
    if not modified:
        return finding, v, block
    if v is not None:
        v = replace(
            v,
            network=v.network and "MAV" not in modified,
            privileges=v.privileges or "MPR" in modified,
        )
    else:
        net, priv, user = finding.access
        finding = replace(
            finding,
            access=(False if "MAV" in modified else net, True if "MPR" in modified else priv, user),
        )
    return finding, v, block


# ------------------------------------------------------------------------------------------------------------ IRV, LEV
#: The basis prefix of a reachability read from the observers because nothing is declared.
NOTHING_DECLARED = "nothing declared"


def irv(
    finding: Finding,
    decl: Declaration | None,
    resolved: bool,
    in_force: dict[str, Disposition],
    observed: str | None = None,
) -> tuple[bool, str]:
    """Figure 5's irv(finding), first match deciding.

    The order is the safety argument. Every reason to call a finding reachable is tested before the one reason not to:
    an unresolved finding, an observed contradiction (G4) and a missing intent all return before "declared internal"
    can lower anything. Reachability then follows the declaration, because it is the governed statement a person owns.
    A missing or stale observer does not flip it back; it fails G7, which is published beside the rating, and it
    withholds the backing the environmental vector and the bridge need.

    `observed` is the exposure the fresh observations show for a finding whose component nothing declares
    (`reconcile.observed_intents`), or None when they show none. It decides reachability only: the finding stays
    unresolved, queued and at the fail-safe classification, and the missing declaration is named in the basis. A
    declaration is still required. Its absence does not hide what the observers saw."""
    if finding.non_machine:
        return False, "non-machine resource (REQ-SRC-3)"
    if not resolved or decl is None:
        if observed in EXPOSURE_ORDER:
            path = "no path observed" if observed == "internal" else f"observed {observed}"
            return observed != "internal", f"{NOTHING_DECLARED}: {path}"
        return True, "unresolved (fail-safe)"
    if decl.undeclared_exposure:
        return True, "undeclared exposure (G4)"
    if decl.exposure_intent not in EXPOSURE_ORDER:
        return True, "no exposure_intent (G5)"
    if decl.exposure_intent == "internal":
        return False, "declared internal"
    if DEFLECTION in in_force:
        return False, f"deflection {in_force[DEFLECTION].disposition_id}"
    if NARROWING in in_force:
        return False, f"narrowing {in_force[NARROWING].disposition_id}"
    return True, f"declared {decl.exposure_intent}"


def _access(finding: Finding, v: vec.Vector | None) -> tuple[bool | None, bool | None, bool | None]:
    if v is not None:
        return v.network, v.privileges, v.user_interaction
    return finding.access


def automatable(finding: Finding, v: vec.Vector | None) -> tuple[bool, str]:
    """REQ-LEV-7: the recorded value, else the vector, else automatable (VER-EVA-AIA)."""
    if finding.ssvc_automatable in ("yes", "no"):
        return finding.ssvc_automatable == "yes", "recorded"
    if v is not None:
        return v.network and not v.user_interaction, "vector"
    return True, "default (VER-EVA-AIA)"


def lev(
    finding: Finding,
    irv_value: bool,
    v: vec.Vector | None,
    profile: dict[str, Any],
    in_force: dict[str, Disposition],
) -> tuple[bool, str]:
    """Figure 7, or the SSVC overlay's form of it, first match deciding (REQ-LEV-1).

    A governed LEV override (REQ-LEV-4) replaces only the last two checks: it never clears a known-exploited or observed
    exploitation, and it never clears the FRD-LEV floor, which is the rules' own definition (REQ-LEV-3).
    """
    if FULLY_MITIGATED in in_force:
        return False, "fully mitigated (FRD-LEV)"
    if finding.kev:
        return True, "known exploited (KEV)"
    if finding.exploitation_observed or finding.ssvc_exploitation == "active":
        return True, "exploitation observed"
    network, privileges, user = _access(finding, v)
    if profile["ssvc_overlay"]["automatable_floor"]:
        auto, _ = automatable(finding, v)
        if irv_value and auto and not privileges:
            return True, "floor: reachable, automatable, no privileges (overlay)"
        if finding.ssvc_exploitation == "poc" and auto:
            return True, "public proof of concept on an automatable flaw (overlay, REQ-LEV-6)"
    elif irv_value:
        if network is None or privileges is None or user is None:
            return True, "floor: access unknown, read as the worst case"
        if network and not privileges and not user:
            return True, "floor: reachable, network, no privileges, no user interaction (FRD-LEV)"
    if LEV_OVERRIDE in in_force:
        return False, f"override {in_force[LEV_OVERRIDE].disposition_id} (REQ-LEV-4)"
    if finding.prediction is not None:
        theta = profile["theta"]
        if finding.prediction >= theta:
            return True, f"prediction {finding.prediction:g} >= theta {theta:g}"
        return False, f"prediction {finding.prediction:g} < theta {theta:g}"
    # The only way to "not likely exploitable" is a score below theta or a governed disposition. A configuration check
    # has no CVE and so no score, which is why every such finding ends here.
    return True, "no prediction score (fail-safe)"


def check_record_state(r: CheckRecord, today: date) -> tuple[bool, str]:
    """Whether a check record is in force (REQ-LEV-10): decided by a named person on a date, and not past review_by."""
    if not (r.decided_by and r.decided_on):
        return False, "a proposal: no decided_by and decided_on"
    if r.review_by is None:
        return False, "no review_by"
    if r.review_by < today:
        return False, f"past review_by {r.review_by.isoformat()}"
    return True, "in force"


def lev_setting(
    finding: Finding,
    irv_value: bool,
    record: CheckRecord | None,
    in_force: dict[str, Disposition],
    chain: Chain | None,
    today: date,
) -> tuple[bool, str, dict[str, Any]]:
    """LEV for a configuration finding, as "When the flaw is a setting" decides it, first match deciding (REQ-LEV-9).

    Returns the value, the basis and the block that publishes the record and the chain (REQ-LEV-12). The floor comes
    before the override, as in Figure 7, so no override clears a setting an attacker can use by reaching it. Every reason
    to say LEV is tested before the one reason not to: a precondition nothing upstream meets.
    """
    state = check_record_state(record, today) if record is not None else (False, "no record")
    block: dict[str, Any] = {
        "check_id": finding.check_id,
        "record": NOT_RECORDED
        if record is None
        else {
            "precondition": record.precondition or NOT_RECORDED,
            "decided_by": record.decided_by or NOT_RECORDED,
            "decided_on": record.decided_on.isoformat() if record.decided_on else NOT_RECORDED,
            "review_by": record.review_by.isoformat() if record.review_by else NOT_RECORDED,
            "in_force": state[0],
            "state": state[1],
        },
        "precondition": None,
        "checked": None,
        "met_by": None,
    }
    precondition = record.precondition if record is not None and state[0] else None
    if FULLY_MITIGATED in in_force:
        return False, "fully mitigated (FRD-LEV)", block
    if finding.exploitation_observed or finding.ssvc_exploitation == "active":
        return True, "exploitation observed", block
    if precondition == NETWORK and irv_value:
        return True, "floor: reachable, and reaching it is enough (FRD-LEV)", block
    if LEV_OVERRIDE in in_force:
        return False, f"override {in_force[LEV_OVERRIDE].disposition_id} (REQ-LEV-4)", block
    if precondition not in PRECONDITIONS:
        return True, NO_CHECK_RECORD, block
    block["precondition"] = precondition
    if chain is None or chain.components is None:
        return True, PRECONDITION_UNRESOLVED, block
    block["checked"] = list(chain.components)
    for component in chain.components:
        others = [f for f in chain.lev_findings.get(component, ()) if f != finding.finding_id]
        if others:
            block["met_by"] = {"component": component, "finding": others[0]}
            return True, f"{precondition} precondition met: LEV finding {others[0]} on {component}", block
    return False, f"{precondition} precondition: nothing upstream has an open LEV finding", block


# --------------------------------------------------------------------------------------------------------------- impact
def severity_band(finding: Finding, profile: dict[str, Any]) -> tuple[str, str]:
    """REQ-PAI-7: the band of the CVSS base score, else the published fallback from the scanner's severity, else
    Critical. The overlay does not change it: SSVC's Technical Impact has two values, and the method reads four bands."""
    score = finding.cvss_score
    if score is not None:
        band = "critical" if score >= 9.0 else "high" if score >= 7.0 else "medium" if score >= 4.0 else "low"
        return band, f"CVSS base score {score:g}"
    sev = (finding.scanner_severity or "").strip().lower()
    fb = profile["severity_fallback"]
    if sev and fb["mode"] == "band" and sev in fb["map"]:
        return fb["map"][sev], f"severity fallback ({sev})"
    return "critical", "no base score and no mapped severity (REQ-PAI-7)"


def pain(band: str, tier: str, scope: str, profile: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """The rating in three layers (REQ-PAI-1): the band and the tier, the governed combining table that turns them into
    an initial score, and the governed mapping onto the scale by agency count.

    Returns the level and the values that produced it, so the rating can be checked by hand.
    """
    initial = profile["initial"][tier][band]
    return profile["scale"][initial][scope], {
        "function": profile["combining"],
        "band": band,
        "criticality": tier,
        "initial": initial,
        "agency_scope": scope,
    }


# ---------------------------------------------------------------------------------------------------------------- feeds
def feed_status(
    advisories: list[tuple[date | None, bool | None, str | None]], now: datetime, max_age_hours: int
) -> tuple[tuple[str, ...], dict[str, Any]]:
    """Whether the shared feeds the advisories rely on are present and current (G7, T52, REQ-LEV-2).

    `advisories` holds, for each advisory an open finding concerns, its prediction date, its KEV answer and the KEV
    catalog version it was read from. With no advisory, no feed is needed. A prediction feed none of them carries, or
    whose newest date is older than the governed maximum age, is a gap; so is a KEV catalog none of them was read from.
    A gap fails G7 for every finding, because every team relies on the shared feeds."""
    gaps: list[str] = []
    dates = [d for d, _, _ in advisories if d is not None]
    newest = max(dates) if dates else None
    versions = sorted({v for _, _, v in advisories if v})
    if advisories:
        if newest is None:
            gaps.append("prediction feed missing: no advisory carries a prediction date")
        elif datetime.combine(newest, datetime.min.time(), tzinfo=now.tzinfo) < now - timedelta(hours=max_age_hours):
            gaps.append(f"prediction feed stale: newest date {newest.isoformat()}, older than {max_age_hours} h")
        if all(kev is None for _, kev, _ in advisories):
            gaps.append("KEV catalog not read: no advisory has a KEV answer")
    block = {
        "advisories": len(advisories),
        "prediction_newest": newest.isoformat() if newest else NOT_RECORDED,
        "kev_catalog_versions": versions or [NOT_RECORDED],
        "max_age_hours": max_age_hours,
        "gaps": gaps,
    }
    return tuple(gaps), block


# --------------------------------------------------------------------------------------------------------------- result
@dataclass
class Evaluation:
    finding_id: str
    resolved: bool
    component_id: str | None
    irv: bool
    irv_basis: str
    lev: bool
    lev_basis: str
    pain: str | None  # None for a false positive, which is not rated (REQ-PAI-1, T86)
    pain_values: dict[str, Any]
    band: str
    band_basis: str
    criticality: str
    classification_basis: str
    agency_scope: str
    column: str
    dispositions: list[dict[str, Any]] = field(default_factory=list)
    group: str = "open"  # open | false_positive | fully_mitigated | accepted
    first_evaluated_at: datetime | None = None  # recorded, or this evaluation's time when none is (REQ-DLN-1)
    clock_start: datetime | None = None
    clock_basis: str = ""
    due_at: datetime | None = None
    accept_by: datetime | None = None
    state: str = "no deadline"
    gates: dict[str, bool] = field(default_factory=dict)
    queue: list[dict[str, str]] = field(default_factory=list)
    declared_by: dict[str, str] = field(default_factory=dict)
    prediction: dict[str, Any] = field(default_factory=dict)
    environmental: dict[str, Any] = field(default_factory=dict)
    check: dict[str, Any] = field(default_factory=dict)  # a configuration finding's record and chain (REQ-LEV-12)
    feed_gaps: list[str] = field(default_factory=list)  # a shared feed missing or stale (G7, T52)
    evaluation_window: dict[str, Any] = field(default_factory=dict)  # VER-TFR-EVU: hours, late, basis

    def as_row(self) -> dict[str, Any]:
        row = dict(self.__dict__)
        for key in ("first_evaluated_at", "clock_start", "due_at", "accept_by"):
            row[key] = row[key].isoformat() if row[key] else None
        return row


def column(lev_value: bool, irv_value: bool) -> str:
    """The column of the timeframe table (reachability does not matter when not likely exploitable)."""
    if not lev_value:
        return "nlev"
    return "lev_irv" if irv_value else "lev_nirv"


def evaluate(
    finding: Finding,
    decls: list[Declaration],
    dispositions: list[Disposition],
    profile: dict[str, Any],
    *,
    now: datetime,
    timeframe_hours: Any,
    max_overdue_hours: int | None,
    top_level: str,
    check_record: CheckRecord | None = None,
    chain: Chain | None = None,
    feed_gaps: tuple[str, ...] = (),
    evaluation_window_hours: int | None = None,
    observed: str | None = None,
    exposing_senders: tuple[str, ...] = (),
) -> Evaluation:
    """Evaluate one finding. `timeframe_hours(pain, column)` returns hours or None (no timeframe, as for N1);
    `profile` is a validated profile. `top_level` is the scale's highest level, for G2. A configuration finding
    (`finding.check_id` set) reads its `check_record` and the `chain` its precondition is checked against.
    `exposing_senders` are the senders into the finding's components that are public, reachable or undeclared
    (`reconcile.exposing_senders`), which a narrowing or deflection is compared with."""
    today = now.date()
    decl = merge_declarations(decls)
    resolved = decl is not None
    queue: list[dict[str, str]] = []
    opened = now.isoformat()

    in_force: dict[str, Disposition] = {}
    records = []
    for d in dispositions:
        ok, why = disposition_state(d, finding, today, exposing_senders)
        records.append({
            "id": d.disposition_id, "kind": d.kind, "in_force": ok, "state": why,
            "reason": d.reason or NOT_RECORDED, "decided_by": d.decided_by or NOT_RECORDED,
            "decided_on": d.decided_on.isoformat() if d.decided_on else NOT_RECORDED,
            "review_by": d.review_by.isoformat() if d.review_by else NOT_RECORDED,
            **({"basis_version": d.basis_version or NOT_RECORDED,
                "basis_senders": NOT_RECORDED if d.basis_senders is None else list(d.basis_senders)}
               if d.kind in (NARROWING, DEFLECTION) else {}),
        })  # fmt: skip
        if ok:
            in_force.setdefault(d.kind, d)
            gaps = basis_gaps(d, finding)
            if gaps:
                queue.append(
                    {
                        "kind": "re-confirm",
                        "subject": d.disposition_id,
                        "opened_at": opened,
                        "why": "; ".join(gaps) + ": the rating holds, but a change that matters could not be seen",
                        "options": "record the package version and the public senders the decision rests on",
                    }
                )
        elif why.startswith(CHANGED):
            queue.append(
                {
                    "kind": "disposition-changed",
                    "subject": d.disposition_id,
                    "opened_at": opened,
                    "why": why.removeprefix(CHANGED),
                    "options": "re-assess the decision and record what it now rests on, or let the finding return to "
                    "evaluation",
                }
            )
        elif why.startswith(UNVERIFIED):
            queue.append(
                {
                    "kind": "mitigation-unverified",
                    "subject": d.disposition_id,
                    "opened_at": opened,
                    "why": why.removeprefix(UNVERIFIED),
                    "options": "record the observer's or re-test's confirmation that the control works",
                }
            )
        elif why.startswith(INCOMPLETE):
            queue.append(
                {
                    "kind": "disposition-incomplete",
                    "subject": d.disposition_id,
                    "opened_at": opened,
                    "why": why.removeprefix(INCOMPLETE),
                    "options": "record the reason, who decided and the date of the decision, or remove the disposition",
                }
            )
        else:
            queue.append(
                {
                    "kind": "disposition-lapsed",
                    "subject": d.disposition_id,
                    "opened_at": opened,
                    "why": why,
                    "options": "renew with a new review_by, or let the finding return to evaluation",
                }
            )

    finding, v, env = environmental(finding, vec.parse(finding.cvss_vector), decl)
    irv_value, irv_basis = irv(finding, decl, resolved, in_force, observed)
    check: dict[str, Any] = {}
    if finding.check_id is not None:
        lev_value, lev_basis, check = lev_setting(finding, irv_value, check_record, in_force, chain, today)
    else:
        lev_value, lev_basis = lev(finding, irv_value, v, profile, in_force)
    tier, scope, classification_basis = classification(decl)
    band, band_basis = severity_band(finding, profile)
    level: str | None
    if FALSE_POSITIVE in in_force:
        level, values = None, {"function": "false positive: not rated (REQ-PAI-1, T86)"}
    elif FULLY_MITIGATED in in_force:
        level, values = LOWEST, {"function": "fully mitigated: the scale's lowest level (REQ-PAI-1, T15)"}
    else:
        level, values = pain(band, tier, scope, profile)
        if MITIGATED in in_force:
            after = in_force[MITIGATED].pain_after
            if after and level is not None and after < level:
                values = {**values, "before_mitigation": level, "mitigation": in_force[MITIGATED].disposition_id}
                level = after

    col = column(lev_value, irv_value)
    group = "open"
    if FALSE_POSITIVE in in_force:
        group = FALSE_POSITIVE
    elif FULLY_MITIGATED in in_force:
        group = FULLY_MITIGATED
    elif RISK_ACCEPTED in in_force or OPERATIONAL_REQUIREMENT in in_force:
        # A real weakness, accepted by a named person until a review date. It keeps its rating and has no deadline to
        # miss: the decision replaces the deadline, and lapses with its review_by.
        group = ACCEPTED

    # The clock (REQ-DLN-1, -3): the start carries forward; a verified mitigation that changed the rating starts a new one.
    # Re-evaluation never restarts the clock: a new declaration or a new observation changes the deadline's length, not
    # when it began, so re-rating a finding cannot be used to gain time. Only a verified mitigation that changed the
    # rating starts a new one (below).
    # The first evaluation is the one recorded, or this one when none is. The clock starts at the earlier of it and
    # detection: a detection time is never later than the true evaluation, so starting there never extends a deadline.
    recorded = finding.first_evaluated_at
    first_evaluated = recorded or now
    detected = finding.first_detected_at
    if detected is not None and detected < first_evaluated:
        first, basis = detected, "detection (never later than the first evaluation)"
    else:
        first = first_evaluated
        basis = "first evaluation" if recorded else "first evaluation (this one: none recorded, no detection time)"
    start = first
    # The evaluation window (VER-TFR-EVU, read from the rules, REQ-RUL-1): the first evaluation should come within it
    # after detection. A late one is published; it changes no deadline, which already counts from detection.
    window: dict[str, Any] = {"hours": evaluation_window_hours, "late": None, "basis": "no class: window not read"}
    if evaluation_window_hours is not None:
        if detected is None:
            window.update(late=False, basis="no detection time: evaluated on first sight")
        else:
            limit = detected + timedelta(hours=evaluation_window_hours)
            late = first_evaluated > limit
            window.update(
                late=late, basis=f"first evaluation {'after' if late else 'by'} {limit.isoformat()} (VER-TFR-EVU)"
            )
    d_on = in_force[MITIGATED].decided_on if MITIGATED in in_force else None
    if d_on is not None and "mitigation" in values:
        start, basis = datetime.combine(d_on, datetime.min.time(), tzinfo=now.tzinfo), "verified mitigation"
    due = None
    if group == "open" and start is not None and level is not None and level != LOWEST:
        hours = timeframe_hours(level, col)
        if hours is not None:
            due = start + timedelta(hours=hours)
        if finding.kev and finding.kev_due_date:
            kev_due = datetime.combine(finding.kev_due_date, datetime.max.time(), tzinfo=now.tzinfo)
            due = min(due, kev_due) if due else kev_due
    accept_by = first + timedelta(hours=max_overdue_hours) if first and max_overdue_hours is not None else None

    state = "no deadline"
    if group != "open":
        state = group.replace("_", " ")
    elif accept_by and now >= accept_by:
        state = "accepted (past the maximum overdue period, REQ-DLN-3)"
    elif due:
        margin = timedelta(hours=profile.get("likely_overdue_margin_hours", 0))
        state = "overdue" if now >= due else ("likely overdue" if now >= due - margin else "on time")

    decided = bool(in_force)
    gates = {
        "G1": bool(finding.kev and finding.kev_due_date and finding.kev_due_date < today and finding.status == "open"),
        "G2": bool(group == "open" and level == top_level and irv_value and lev_value and not decided),
        "G3": bool(group == "open" and due is not None and now >= due and not decided),
        "G4": bool(decl is not None and decl.undeclared_exposure),
        "G5": bool(declaration_gaps(decl)),
        # Detection failed: a component's observers, or a shared feed every finding relies on (T52: all teams).
        "G7": bool((decl is not None and decl.observer_gaps) or feed_gaps),
    }
    if not resolved:
        queue.append(
            {
                "kind": "unresolved",
                "subject": finding.finding_id,
                "opened_at": opened,
                "why": "the finding matches no declared component; it is IRV at the fail-safe classification",
                "options": "declare the component it belongs to, or record why it has none",
            }
        )
    for gap in declaration_gaps(decl):
        queue.append(
            {
                "kind": "declaration",
                "subject": decl.component_id if decl else "",
                "opened_at": opened,
                "why": gap,
                "options": "declare it (G5 fails until then)",
            }
        )

    return Evaluation(
        finding_id=finding.finding_id, resolved=resolved, component_id=decl.component_id if decl else None,
        irv=irv_value, irv_basis=irv_basis, lev=lev_value, lev_basis=lev_basis, pain=level, pain_values=values,
        band=band, band_basis=band_basis, criticality=tier, classification_basis=classification_basis, agency_scope=scope,
        column=col, dispositions=records, group=group, first_evaluated_at=first_evaluated, clock_start=start,
        clock_basis=basis, due_at=due, accept_by=accept_by, state=state, gates=gates, queue=queue,
        declared_by={
            "classified_by": (decl.classified_by if decl else None) or NOT_RECORDED,
            "criticality_judged_by": (decl.criticality_judged_by if decl else None) or NOT_RECORDED,
            "exposure_rationale": (decl.exposure_rationale if decl else None) or NOT_RECORDED,
        },
        prediction={
            "score": finding.prediction,
            "feed_date": finding.prediction_date.isoformat() if finding.prediction_date else NOT_RECORDED,
            "model": finding.prediction_model or NOT_RECORDED,
        },
        environmental=env,
        check=check,
        feed_gaps=list(feed_gaps),
        evaluation_window=window,
    )  # fmt: skip
