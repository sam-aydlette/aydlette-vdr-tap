"""Reconciliation: declared exposure and flows against what the observers saw (Figure 6, REQ-IRV-2, -3, -4, -8, -11,
-13, REQ-PAI-5). Pure and Django-free.

The input is vendor-neutral. A component is any node with a declaration. An observation says whether an observer found a
path from the internet to a component (kind ``internet-path``) or a flow from one component to another (kind ``flow``),
when, and on what evidence. A declared flow says a component sends data to another and what it carries. An adapter (for
AWS, aydlette-vdr-aws-tap) turns a platform's facts into observations. The method never asks how they were made.

Figure 6, as cells (intent x observed path):

* internal or public-backed, path observed: undeclared exposure ("a backed component has no direct path"). G4 fails,
  its findings are IRV, and no disposition closes it.
* public-edge, no path: over-declared. Queued, and its findings stay IRV until someone decides.
* public-backed, no path: consistent when a declared flow from a public component reaches it; otherwise over-declared.
* every other cell: consistent.

Flows (REQ-IRV-8): an observed flow from a public component into an internal one with no declared flow is undeclared
exposure (G4); any other undeclared observed flow is queued. A declared flow from a public component into an internal one
contradicts the declarations (REQ-IRV-2, T5): G5. In both, a component is public when it is declared public or a fresh
observation found a path from the internet to it, so a front door nobody declared still counts.

Classification on flows (REQ-PAI-5): a declared flow that carries a data flag into a component without it fails G5 (T45);
a metadata-only flow must publish its reason; an undeclared flow from a sensitive component is queued, and the receiver is
classified as if it carried the source's data flags until someone decides (T47).

Observer coverage (REQ-IRV-3): every declared component needs a fresh inside-out observation, and every public-edge one a
fresh outside-in observation too, within the freshness window (at most a day). A missing or stale observation is a
detection failure: G7. An observation dated after the evaluation instant is not fresh: it says nothing about the
configuration at that instant, and a future date would otherwise keep it fresh indefinitely.

Unauthenticated ingress (kind ``unauth-ingress``): whether a request can reach a component without authenticating.
`path_found` false means every ingress the observer sees requires authentication. It is optional evidence: without a
fresh answer nothing is backed and nothing fails.

Access (kind ``access``): an identity or service (the sender) holds access to a component, or, with `path_found` false
and no sender, the observer looked and found no holder. `access` resolves the holders, senders and identities a
configuration finding's precondition is checked against (REQ-LEV-11, `upstream`). Senders resolve the same way as
holders: from the declared flows into a component and its fresh flow observations, where a flow observation with
`path_found` false and no sender says the observer looked and found none. A component with neither has senders nobody
can name, so a network precondition on it cannot be resolved. Reconciliation reads access observations for one thing:
criticality follows reach (REQ-PAI-8). A holder can act on what it holds access to, so a component is at least as
critical as every declared component it can act on, directly or through other components. Being acted on raises
nothing. A declared tier can sit above that floor and never below it, whoever judged it; a raised component whose
criticality no one has judged is queued. A component with no declaration has no tier to give, but access through it
still counts.

What reconciliation backs, for the environmental vector (method/evaluate.py, `environmental`):

* the perimeter (`perimeter_backed`): declared internal, Figure 6 consistent, a fresh observation found no path from the
  internet, and G4, G5 and G7 pass. The same evidence is what the bridge hands over as not reachable.
* authenticated ingress (`ingress_authenticated`): every fresh unauth-ingress observation found no unauthenticated
  path, Figure 6 consistent, no undeclared flow observed into the component, and G4, G5 and G7 pass.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .evaluate import ACCOUNT, CREDENTIAL, EXPOSURE_ORDER, NETWORK, NOT_RECORDED, Declaration, own_tier, tier_rank

INTERNET_PATH = "internet-path"
FLOW = "flow"
UNAUTH_INGRESS = "unauth-ingress"
ACCESS = "access"
INSIDE_OUT = "inside-out"
OUTSIDE_IN = "outside-in"
TELEMETRY = "telemetry"
OBSERVERS: tuple[str, ...] = (INSIDE_OUT, OUTSIDE_IN, TELEMETRY)
KINDS: tuple[str, ...] = (INTERNET_PATH, FLOW, UNAUTH_INGRESS, ACCESS)
SENSITIVE: frozenset[str] = frozenset({"pii", "cui"})
MAX_FRESHNESS_HOURS = 24  # "at least once a day" (REQ-IRV-3); a profile may only shorten it


@dataclass(frozen=True)
class Observation:
    observation_id: str
    observer: str  # inside-out | outside-in | telemetry
    kind: str  # internet-path | flow | unauth-ingress | access
    target: str  # the component the path reaches, or the flow's receiver
    path_found: bool
    observed_at: datetime | None
    source: str | None = None  # a flow's sender
    allowlisted: bool | None = None  # REQ-IRV-11: an outside-in probe from an allowlisted address
    evidence: str = ""


@dataclass(frozen=True)
class Flow:
    flow_id: str
    source: str
    target: str
    carries: tuple[str, ...] = ()  # data flags; empty with metadata_reason means metadata only
    metadata_reason: str | None = None


@dataclass
class ComponentState:
    component: str
    intent: str | None
    observed_path: bool | None  # None: no fresh observer looked
    cell: str  # consistent | undeclared-exposure | over-declared | undeclared | unobserved
    publicly_exposed: bool  # REQ-IRV-13: yes for public-edge, no otherwise
    suggested_intent: str | None  # what the observations alone would suggest; never used as a declaration
    g4: list[str] = field(default_factory=list)
    g5: list[str] = field(default_factory=list)
    g7: list[str] = field(default_factory=list)
    queue: list[dict[str, str]] = field(default_factory=list)
    inherited_data: tuple[str, ...] = ()
    evidence: list[dict[str, object]] = field(default_factory=list)
    unauthenticated_path: bool | None = None  # None: no fresh unauth-ingress observation
    ingress_evidence: list[dict[str, object]] = field(default_factory=list)
    inherited_tier: str | None = None  # REQ-PAI-8: a more critical neighbour's tier, until criticality is judged
    inherited_from: tuple[str, ...] = ()


def perimeter_backed(st: ComponentState | None) -> bool:
    """Reconciliation backs this component's protection at the perimeter (see the module docstring).

    Each condition closes one way an "internal" declaration could be wrong and still lower a rating. The declaration
    alone is a claim; `observed_path is False` means a fresh observer looked and found nothing; `consistent` means no
    flow from a public component contradicts it; and the gates mean the declarations agree with each other and no
    observer is missing or stale. Drop any one and a mistaken declaration, or an observer that stopped running, would
    lengthen the deadline on a reachable component."""
    return (
        st is not None
        and st.intent == "internal"
        and st.cell == "consistent"
        and st.observed_path is False
        and not (st.g4 or st.g5 or st.g7)
    )


def ingress_authenticated(st: ComponentState | None) -> bool:
    """Reconciliation backs that every request into this component must authenticate (see the module docstring)."""
    return (
        st is not None
        and st.unauthenticated_path is False
        and st.cell == "consistent"
        and not (st.g4 or st.g5 or st.g7)
        and not any(q["kind"] == "undeclared-flow" for q in st.queue)
    )


def _fresh(observed_at: datetime | None, now: datetime, window: timedelta) -> bool:
    """Observed within the window before `now`. A date after `now` is not fresh."""
    return observed_at is not None and timedelta(0) <= now - observed_at <= window


def _public(decl: Declaration | None) -> bool:
    return decl is not None and decl.exposure_intent in ("public-edge", "public-backed")


def reconcile(
    declarations: dict[str, Declaration],
    observations: list[Observation],
    flows: list[Flow],
    *,
    now: datetime,
    freshness_hours: int = MAX_FRESHNESS_HOURS,
) -> dict[str, ComponentState]:
    """One state per declared component. `declarations` is keyed by component (node) id."""
    # A profile may tighten the window, never widen it: an old "no path" says nothing about today's configuration.
    window = timedelta(hours=min(freshness_hours, MAX_FRESHNESS_HOURS))
    opened = now.isoformat()

    def fresh(o: Observation) -> bool:
        return _fresh(o.observed_at, now, window)

    paths: dict[str, list[Observation]] = {}
    ingress: dict[str, list[Observation]] = {}
    observed_flows: list[Observation] = []
    for o in observations:
        if o.kind == INTERNET_PATH:
            paths.setdefault(o.target, []).append(o)
        elif o.kind == UNAUTH_INGRESS:
            ingress.setdefault(o.target, []).append(o)
        elif o.kind == FLOW and o.source:
            observed_flows.append(o)

    declared_into: dict[str, list[Flow]] = {}
    for f in flows:
        declared_into.setdefault(f.target, []).append(f)
    declared_pairs = {(f.source, f.target) for f in flows}

    # What each component can act on (REQ-PAI-8): a holder of access can act on the component it holds access to.
    acts_on: dict[str, set[str]] = {}
    for o in observations:
        if o.kind == ACCESS and o.path_found and o.source and fresh(o) and o.source != o.target:
            acts_on.setdefault(o.source, set()).add(o.target)

    def can_act_on(component: str) -> set[str]:
        """Everything `component` can act on, through every step."""
        found: set[str] = set()
        todo = [component]
        while todo:
            for nxt in acts_on.get(todo.pop(), ()):
                if nxt != component and nxt not in found:
                    found.add(nxt)
                    todo.append(nxt)
        return found

    observed_any: dict[str, bool] = {t: any(o.path_found for o in os_ if fresh(o)) for t, os_ in paths.items()}

    def reachable(component: str | None) -> bool:
        return bool(component) and (
            _public(declarations.get(component or "")) or observed_any.get(component or "", False)
        )

    out: dict[str, ComponentState] = {}
    for cid, decl in declarations.items():
        intent = decl.exposure_intent if decl.exposure_intent in EXPOSURE_ORDER else None
        mine = paths.get(cid, [])
        live = [o for o in mine if fresh(o)]
        observed = any(o.path_found for o in live) if live else None
        st = ComponentState(
            component=cid, intent=intent, observed_path=observed, cell="consistent",
            publicly_exposed=intent == "public-edge", suggested_intent=None,
        )  # fmt: skip
        st.evidence = [
            {"observer": o.observer, "path_found": o.path_found, "observed_at": o.observed_at.isoformat() if o.observed_at else None,
             "fresh": fresh(o), "allowlisted": o.allowlisted, "evidence": o.evidence}
            for o in mine
        ]  # fmt: skip

        # Observer coverage (G7).
        if not any(o.observer == INSIDE_OUT for o in live):
            st.g7.append("no fresh inside-out observation (REQ-IRV-3)")
        if intent == "public-edge" and not any(o.observer == OUTSIDE_IN for o in live):
            st.g7.append("no fresh outside-in observation of a public-edge component (REQ-IRV-3)")

        inbound_public = [f for f in declared_into.get(cid, []) if _public(declarations.get(f.source))]
        if intent is None:
            st.cell = "undeclared"
        elif observed is None:
            st.cell = "unobserved"
        elif intent in ("internal", "public-backed") and observed:
            st.cell = "undeclared-exposure"
            st.g4.append(
                f"an observer found a direct path from the internet to a component declared {intent} (Figure 6"
                + (": a backed component has no direct path)" if intent == "public-backed" else ")")
            )
        elif intent == "public-edge" and not observed:
            st.cell = "over-declared"
        elif intent == "public-backed" and not observed and not inbound_public:
            st.cell = "over-declared"
        # Over-declared is queued, not failed: the declaration claims more exposure than was seen, so its findings are
        # rated as reachable and the error costs effort, not safety. Only the opposite error (undeclared exposure) is a
        # gate failure.
        if st.cell == "over-declared":
            st.queue.append(
                {
                    "kind": "over-declared",
                    "subject": cid,
                    "opened_at": opened,
                    "why": f"declared {intent}, but no fresh observation found a path"
                    + ("" if intent == "public-edge" else " and no declared flow from a public component"),
                    "options": "narrow the declaration to internal, or record why the observers miss the path",
                }
            )

        # Declared flows into this component (REQ-IRV-2, REQ-PAI-5).
        for f in declared_into.get(cid, []):
            if reachable(f.source) and intent == "internal":
                st.g5.append(
                    f"declared flow {f.flow_id} from a public component into one declared internal (REQ-IRV-2)"
                )
            if f.carries:
                missing = sorted(set(f.carries) - set(decl.data))
                if missing:
                    st.g5.append(
                        f"declared flow {f.flow_id} carries {', '.join(missing)} into a component without it (REQ-PAI-5)"
                    )
            elif not f.metadata_reason:
                st.g5.append(
                    f"declared flow {f.flow_id} states neither what it carries nor why it is metadata only (REQ-PAI-5)"
                )

        # Observed flows into this component with no declared flow (REQ-IRV-8, REQ-PAI-5).
        inherited: set[str] = set()
        for o in observed_flows:
            if o.target != cid or not o.path_found or (o.source, cid) in declared_pairs:
                continue
            src = declarations.get(o.source) if o.source else None
            # A public component, declared or observed, feeding one declared internal means the declaration
            # understates exposure, so it fails G4 and the component loses its backing. Any other undeclared flow leaves
            # the exposure as declared and is a question for a person.
            if reachable(o.source) and intent == "internal":
                st.cell = "undeclared-exposure"
                st.g4.append(f"observed flow from public component {o.source} with no declared flow (REQ-IRV-8)")
            else:
                st.queue.append(
                    {
                        "kind": "undeclared-flow",
                        "subject": f"{o.source} -> {cid}",
                        "opened_at": opened,
                        "why": f"{o.observer} observed a flow that no declaration names",
                        "options": "declare the flow and what it carries, or remove it",
                    }
                )
            if src is not None and SENSITIVE & set(src.data):
                inherited |= SENSITIVE & set(src.data)
        st.inherited_data = tuple(sorted(inherited - set(decl.data)))

        # Unauthenticated ingress: one fresh answer that found a path is enough to say there is one.
        auth = [o for o in ingress.get(cid, []) if fresh(o)]
        st.unauthenticated_path = any(o.path_found for o in auth) if auth else None
        st.ingress_evidence = [
            {"observer": o.observer, "path_found": o.path_found, "observed_at": o.observed_at.isoformat() if o.observed_at else None,
             "fresh": fresh(o), "evidence": o.evidence}
            for o in ingress.get(cid, [])
        ]  # fmt: skip

        # Criticality follows reach (REQ-PAI-8): at least as critical as everything this component can act on. The
        # floor holds whoever judged the tier; only a component no one has judged is queued. Merged declarations join
        # their judges, so one unjudged declaration among several leaves it unjudged.
        mine_tier = own_tier(decl)
        above = {
            n: own_tier(declarations[n])
            for n in can_act_on(cid)
            if n in declarations and tier_rank(own_tier(declarations[n])) > tier_rank(mine_tier)
        }
        if above:
            top = max(above.values(), key=tier_rank)
            st.inherited_tier = top
            st.inherited_from = tuple(sorted(n for n, t in above.items() if t == top))
            judged = decl.criticality_judged_by
            if not judged or NOT_RECORDED in judged:
                st.queue.append(
                    {
                        "kind": "inherited-criticality",
                        "subject": cid,
                        "opened_at": opened,
                        "why": f"declared {decl.criticality or 'no tier'}, but it can act on "
                        f"{', '.join(st.inherited_from)} ({top}); rated {top}, and no one has judged its criticality",
                        "options": "judge its criticality and name who judged it, or remove the access",
                    }
                )

        # What the observations alone suggest. A suggestion is published beside the declaration, never used as one.
        if observed:
            st.suggested_intent = "public-edge"
        elif observed is False:
            fed = any(reachable(f.source) for f in declared_into.get(cid, [])) or any(
                o.target == cid and o.path_found and reachable(o.source) for o in observed_flows
            )
            st.suggested_intent = "public-backed" if fed else "internal"
        out[cid] = st
    return out


# ------------------------------------------------------------------------------------------------------- preconditions
@dataclass(frozen=True)
class Access:
    """Who could hand an attacker a configuration finding's precondition (REQ-LEV-11), from fresh observations and the
    declared flows. A component missing from `holders` has no fresh access observation: nobody can say who holds it. A
    component missing from `senders` has no declared flow into it and no fresh flow observation: nobody can say who
    sends to it."""

    holders: dict[str, tuple[str, ...]]
    senders: dict[str, tuple[str, ...]]
    identities: tuple[str, ...] | None  # every holder the observers name; None when no fresh access observation exists


def access(
    observations: list[Observation], flows: list[Flow], *, now: datetime, freshness_hours: int = MAX_FRESHNESS_HOURS
) -> Access:
    """Holders, senders and identities, in the same freshness window as reconciliation."""
    window = timedelta(hours=min(freshness_hours, MAX_FRESHNESS_HOURS))
    live = [o for o in observations if _fresh(o.observed_at, now, window)]
    holders: dict[str, set[str]] = {}
    for o in live:
        if o.kind == ACCESS:
            found = holders.setdefault(o.target, set())
            if o.path_found and o.source:
                found.add(o.source)
    senders: dict[str, set[str]] = {}
    for f in flows:
        senders.setdefault(f.target, set()).add(f.source)
    for o in live:
        if o.kind == FLOW:
            found = senders.setdefault(o.target, set())
            if o.path_found and o.source:
                found.add(o.source)
    identities = tuple(sorted({h for hs in holders.values() for h in hs})) if holders else None
    return Access(
        holders={t: tuple(sorted(h)) for t, h in holders.items()},
        senders={t: tuple(sorted(s)) for t, s in senders.items()},
        identities=identities,
    )


def observed_intents(
    targets: Iterable[str],
    declarations: dict[str, Declaration],
    observations: list[Observation],
    flows: list[Flow],
    *,
    now: datetime,
    freshness_hours: int = MAX_FRESHNESS_HOURS,
) -> dict[str, str]:
    """The exposure the fresh observations show for each component in `targets` that nothing declares (REQ-IRV-1).

    A path any fresh observer found is public-edge. A flow from a reachable component, declared or observed, is
    public-backed. No path is internal only when both observers cover the component and neither found one: a single
    observer's silence does not show there is no way in. Anything else is absent, and the caller reads that as
    reachable. The result stands in for the missing declaration when a finding is rated; it is never written as one."""
    window = timedelta(hours=min(freshness_hours, MAX_FRESHNESS_HOURS))
    paths: dict[str, list[Observation]] = {}
    for o in observations:
        if o.kind == INTERNET_PATH and _fresh(o.observed_at, now, window):
            paths.setdefault(o.target, []).append(o)
    seen = {t: any(o.path_found for o in os_) for t, os_ in paths.items()}

    def reachable(component: str | None) -> bool:
        return bool(component) and (_public(declarations.get(component or "")) or seen.get(component or "", False))

    out: dict[str, str] = {}
    for t in targets:
        if t in declarations:
            continue
        fed = any(f.target == t and reachable(f.source) for f in flows) or any(
            o.kind == FLOW and o.target == t and o.path_found and reachable(o.source) for o in observations
        )
        if seen.get(t):
            out[t] = "public-edge"
        elif fed:
            out[t] = "public-backed"
        elif {INSIDE_OUT, OUTSIDE_IN} <= {o.observer for o in paths.get(t, ())}:
            out[t] = "internal"
    return out


def exposing_senders(
    components: Iterable[str],
    declarations: dict[str, Declaration],
    observations: list[Observation],
    flows: list[Flow],
    *,
    now: datetime,
    freshness_hours: int = MAX_FRESHNESS_HOURS,
) -> tuple[str, ...]:
    """The senders into `components` that could bring an internet payload with them: a sender declared public, one a
    fresh observer found a path to, or one nothing declares. A narrowing or deflection is compared with these and no
    others (REQ-IRV-9), so an internal sender, a removed sender or a fresh sweep never reopens a rating."""
    mine = set(components)
    window = timedelta(hours=min(freshness_hours, MAX_FRESHNESS_HOURS))
    live = [o for o in observations if _fresh(o.observed_at, now, window)]
    seen = {o.target for o in live if o.kind == INTERNET_PATH and o.path_found}
    senders = {f.source for f in flows if f.target in mine}
    senders |= {o.source for o in live if o.kind == FLOW and o.path_found and o.source and o.target in mine}
    return tuple(sorted(s for s in senders - mine if s not in declarations or _public(declarations[s]) or s in seen))


def upstream(acc: Access, precondition: str | None, components: tuple[str, ...]) -> tuple[str, ...] | None:
    """The components a precondition is checked against, for a finding on `components`; None when they cannot be
    resolved: an unresolved finding, a component no fresh access observation covers (credential), no access observation
    at all (account), or a component with no declared flow and no fresh flow observation (network).
    A finding's own components never count as their own upstream."""
    if not components or precondition is None:
        return None
    found: set[str] = set()
    for cid in components:
        if precondition == NETWORK:
            if cid not in acc.senders:
                return None
            found.update(acc.senders[cid])
        elif precondition == CREDENTIAL:
            if cid not in acc.holders:
                return None
            found.update(acc.holders[cid])
        elif precondition == ACCOUNT:
            if acc.identities is None:
                return None
            found.update(acc.identities)
        else:
            return None
    return tuple(sorted(found - set(components)))
