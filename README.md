# aydlette-vdr-tap

A TAP plugin that implements the method in
[Vulnerability Evidence as a Product](https://samaydlette.com/research/vulnerability-evidence.html) (Sam Aydlette,
2026-10-23) for FedRAMP VDR: each open finding's reachability (IRV), likely exploitability (LEV), Potential Agency Impact
N-rating (PAIN), clock and gates. Every decision comes with the basis a reader can check by hand.

A provider brings its facts as nodes on the grid. The method reads them, applies the provider's governed
profile and writes nothing back.

| Node | What it says | Points at |
|---|---|---|
| `aydlette_vdr__declaration` | Exposure intent (public-edge, public-backed, internal) with a rationale; data class (public, internal, PII, CUI); criticality tier (critical, high, moderate, low); agency scope (none, one, many); who classified the data and who judged criticality | any node: the component (`DECLARES_COMPONENT`, a wildcard edge) |
| `aydlette_vdr__observation` | One observer's latest answer for a component: is there a path from the internet (`internet-path`), or a flow from another component (`flow`); inside-out, outside-in or telemetry; when; on what evidence | the component (`OBSERVES_COMPONENT`) and, for a flow, its sender (`OBSERVES_SENDER`); both wildcards |
| `aydlette_vdr__declared_flow` | A flow the owner declared and the data flags it carries, or why it is metadata only (REQ-PAI-5) | its two components (`FLOW_SOURCE`, `FLOW_TARGET`) |
| `aydlette_vdr__finding_facts` | Scanner severity and access data, SSVC values and their source, fix state, deployed version, first evaluation | one finding (`DESCRIBES_FINDING`) |
| `aydlette_vdr__disposition` | False positive, fully or partially mitigated (names a control, counts once an observer or re-test confirms it), narrowing, deflection (tested), LEV override, vendor dependency, risk accepted, operational requirement; reason, decided_by, decided_on (all three needed before it is in force), review_by | the findings it covers (`DISPOSES_FINDING`) |
| `aydlette_vdr__vex_statement` | A supplier's VEX statement, as an adapter reads it: the vulnerability, the product versions it covers, and its status; a false positive citing it holds only while it says `not_affected` for the deployed version | — (a disposition cites it by `vex_source` and `vex_statement_key`) |
| `aydlette_vdr__check_record` | A governed record for a configuration check: its precondition (network, credential or account) and, for a check with no vector, a CVSS vector; decided by a named person and reviewed by a date | the check's vulnerability record, by `vuln_id` |
| `aydlette_vdr__profile` | The governed choices: θ and its rationale, the combining table, the scale mapping, the severity fallback, the SSVC overlay, and which dimensions declare each field | — |

Findings, vulnerability records (CVSS, KEV, EPSS, SSVC) and `CARRIES_COMPLIANCE_FINDING` come from `compliance_core`.
Timeframes and the maximum overdue period come from `fedramp_20x_vdr`'s seeded rule rows, never from this code
(REQ-RUL-1).

To run it on AWS, start from aydlette-vdr-aws-tap's example boot record (its README, "Quickstart").

The core never asks how an observation was made. An adapter turns a platform's facts into these nodes; for AWS that is
[aydlette-vdr-aws-tap](https://github.com/sam-aydlette/aydlette-vdr-aws-tap), which reads aws_core's nodes. Declarations
can also come from the dimensions on a component's own node ("Declarations from dimensions", with its onboarding steps).

## Who owns what

This plugin rates findings: reachability, likely exploitability, agency impact, the clock (due dates, overdue,
accepted), the gates, and a snapshot with every rating's basis. Its outputs are to be written as FedRAMP's JSON and VEX
(not built yet). The rest belongs to others:

| Owner | Owns |
|---|---|
| The provider | Its facts (declarations, as dimensions on its own nodes or through an adapter), its decisions (accept, false positive, VEX, why) and its actions (fix, mitigate, design, incidents) |
| TAP and its plugins | Detection, every credential, the grid and its history, schedules and run records, signing the outputs, FedRAMP's rule rows (`fedramp_20x_vdr`) |
| An adapter (aydlette-vdr-aws-tap for AWS) | Turning a platform's facts into this plugin's inputs |
| A trust center | Publishing the signed outputs: the two tiers, history, monthly reports. It reads the outputs, never this plugin |

The FedRAMP crosswalk in `specs/` names the owner of each `VDR-*` and `VER-*` rule.

## Declarations from dimensions

The grid is the inventory, so a component's declaration can sit on its own node as dimensions, whichever plugin wrote
the node. The `aydlette_vdr:declarations` collector reads them and writes one declaration for each node that carries
any of them, pointing at that node. Each computing_core application flow gives a declared flow from each of its senders
to each of its receivers, carrying the data classes the flow's own dimensions state. Run it before `vdr_evaluations`.

The plugin ships these dimensions:

| Dimension | Values |
|---|---|
| `aydlette.exposure_intent` | `public-edge`, `public-backed`, `internal` |
| `aydlette.exposure_rationale` | one sentence, any text |
| `aydlette.data` | one or more of `public`, `internal`, `pii`, `cui`, comma-separated (on a component, or on an application flow for what it carries) |
| `aydlette.criticality` | `critical`, `high`, `moderate`, `low` |
| `aydlette.agency_scope` | `none`, `one`, `many` |
| `aydlette.metadata_reason` | on an application flow that carries no data class: why it is metadata only |

The collector's run configuration names one governed profile (`profile_id`, required), and that profile's
`classification` says which dimensions to read. Labels belong to the grid, not to one offering, so the profile the
declarations collector names sets the classification for the whole grid. A node with no declaring dimension is not
declared, and its findings are rated by what the observers saw. A declaration the dimensions no longer give is deleted
on the next run. A grid holds one configuration of this collector; with more it refuses to run.

### Onboarding: your classification

Pick the path that matches how your grid is labeled today. Nothing on the grid is relabeled in any of them.

1. **No labels yet.** Use `aydlette-starter`. Label your components with the plugin's own `aydlette.*` dimensions
   above, values exactly as the table lists them.
2. **Labeled with TAP's dataclass vocabulary** (`dataclass.customer`, `dataclass.infra`). Use
   `aydlette-tap-dataclass`. It reads data classification from those two dimensions:

   | Dimension | Value | Read as |
   |---|---|---|
   | `dataclass.customer` | `data`, `creds`, `logs` | `cui` |
   | `dataclass.customer` | `sanitized` | `internal` |
   | `dataclass.infra` | `code`, `secrets`, `logs`, `admin` | `internal` |

   Nothing maps to `pii`. Exposure intent, criticality and agency scope are still read from the `aydlette.*` dimensions.
3. **Your own vocabulary.** Copy a shipped profile under your own `profile_id` and edit its `classification`.

Name the profile in both collectors' run configurations, for example as two entries in a boot record's
`configurations` (each also takes its own `entity_id`):

```json
{"collector": "aydlette_vdr:declarations", "name": "Declarations",
 "settings": {"profile_id": "aydlette-tap-dataclass"}},
{"collector": "aydlette_vdr:vdr_evaluations", "name": "Evaluations",
 "settings": {"profile_id": "aydlette-tap-dataclass"}}
```

**Writing a classification.** In the profile's `document`, `classification` maps a declaration field (`exposure_intent`,
`exposure_rationale`, `data`, `criticality`, `agency_scope`, `metadata_reason`) to the dimensions that hold it. Each
dimension takes `null`, when its values are already the method's, or a map from your values to the method's:

```json
"classification": {
  "data": {
    "dataclass.customer": {"data": "cui", "creds": "cui", "logs": "cui", "sanitized": "internal"},
    "dataclass.infra": {"code": "internal", "secrets": "internal", "logs": "internal", "admin": "internal"}
  },
  "criticality": {"tier": {"tier-0": "critical", "tier-1": "high", "tier-2": "moderate", "tier-3": "low"}}
}
```

The rules, so you can predict every result:

* A field you leave out reads the plugin's own dimension (`aydlette.<field>`) as stated. A field you name reads only
  the dimensions you list; add `"aydlette.data": null` to keep reading the plugin's own as well.
* Map targets must be the method's values (`public-edge`, `public-backed`, `internal`; `public`, `internal`, `pii`,
  `cui`; `critical`, `high`, `moderate`, `low`; `none`, `one`, `many`). A profile that maps onto anything else is
  refused, and the runs fail until it is fixed. `exposure_rationale` and `metadata_reason` are free text and take only
  `null`.
* Nothing passes through. A value your map does not list, or a value that is not the method's on a `null` dimension, is
  dropped and named in the declaration's note. The field then reads as not declared: G5 for intent and data, critical
  and many agencies for tier and scope. Values match exactly, case included.
* Data classes add up across dimensions and comma-separated values. A single-valued field that two dimensions state
  differently is not declared, and the note names both values.
* Every declaration's note names the profile and version it was read with, and each value read through a map
  (`dataclass.customer=logs read as cui`). A profile's classification is listed in its published deviations
  (`classification.data`).

**Checking a classification.** Run the declarations collector and read its summary: it names each dimension the profile
lists that is not on the grid, and counts declarations with dropped values. Each declaration's note shows what was read
and what was dropped. An evaluation that runs with a profile whose classification differs from the declarations
collector's warns (`CLASSIFICATION_DRIFT`) and names the fields; several offerings on one grid keep the same
classification section in each of their profiles.

Two limits. Dimensions do not say who decided, so who classified the data and who judged criticality are published as
not recorded. And TAP today rebuilds a node's dimensions when a collector re-reads it, so a dimension set by hand on a
collected node (an AWS resource, a scanned host) is gone after the next collection; on those nodes, declare through an
adapter (for AWS, aydlette-vdr-aws-tap's tags) until TAP keeps them (unified-systems-com/tap#2066).

## Reconciliation (Figure 6)

Before any finding is evaluated, each declared component's intent is reconciled with fresh observations
(`method/reconcile.py`):

| Declared | Path observed | No path observed |
|---|---|---|
| internal | undeclared exposure: G4, findings IRV, no disposition closes it | consistent |
| public-edge | consistent | over-declared: queued, findings stay IRV |
| public-backed | undeclared exposure: a backed component has no direct path (G4) | consistent if a declared flow from a public component feeds it; otherwise over-declared |

A component nothing declares is rated on the observations alone and stays queued (REQ-IRV-1; T90, T91). A path, or a
flow from a reachable component, makes it IRV. It is NIRV only when a fresh inside-out and a fresh outside-in
observation both found no path and no public flow feeds it. With anything less it is IRV, the fail-safe.

Criticality follows reach (REQ-PAI-8). A component is rated at least as critical as every declared component it can act
on, directly or through other components, read from fresh `access` observations. A declared tier never lowers that
floor. The rating names the components that raised it, and the component is queued until someone is recorded as having
judged its criticality.

Flows: an undeclared observed flow from a public component into an internal one is undeclared exposure (REQ-IRV-8). A
component is public here when it is declared public or a fresh observation found a path from the internet to it.
Other undeclared flows are queued, and the receiver inherits the sender's data flags until someone decides (T47). A
declared flow that carries a flag the receiver lacks, or states neither its contents nor a metadata reason, fails G5.
Observers must have looked within `observer_freshness_hours` (at most 24): inside-out for every component, outside-in
too for public-edge ones, or G7 fails. An observation dated after the evaluation instant is not fresh. G7 also fails
for every finding when the shared feeds are missing or stale: no advisory carries a prediction date, the newest is older
than `feed_max_age_hours` (default 48), or no advisory was read against the KEV catalog (T52).

## When a disposition lapses

A rating stays as decided until the claim it rests on is contradicted. A narrowing or deflection records the package
version it was decided on (`basis_version`) and the senders that could expose the component at the time
(`basis_senders`).

| Change | Effect |
|---|---|
| the deployed version differs from the one a narrowing was decided on | the narrowing is void in the same run; queued as `disposition-changed` |
| a new sender into the component is public, observed reachable or undeclared | the narrowing or deflection is void in the same run; queued as `disposition-changed` |
| a new build of the same version, a new internal sender, a sender removed | none |
| the basis was never recorded, or the deployed version is unknown | the rating holds; queued as `re-confirm` |

The review date is the backstop for everything else. This reads REQ-IRV-9 narrowly, on purpose: only a change toward
more exposure reopens a decision.

## The environmental vector

Before anything reads a finding's vector, CVSS Environmental metrics are set where reconciliation backs them, and only
there (`environmental` in `method/evaluate.py`):

| Modified metric | Set when |
|---|---|
| Attack Vector: Adjacent | declared internal, consistent, a fresh observation found no path, G4, G5 and G7 pass |
| Privileges Required: Low | a fresh `unauth-ingress` observation found no ingress that takes unauthenticated requests, consistent, no undeclared flow in, G4, G5 and G7 pass |

A modified metric only lowers a Base value of Network or None. Everything else stays X, User Interaction included,
because no observer can show that a flaw fires only when a user acts. The vector feeds LEV only: impact reads the base
score's severity band, so no environmental score is computed. A backed
Privileges Required lifts the FRD-LEV floor, and the prediction score then decides LEV. Each row's `environmental` block
gives the Base vector, the environmental one and each metric's basis. The vector is the newest CVSS version the enricher
writes.

## Configuration findings

A configuration finding has no CVE, so no catalog, prediction score or vendor vector. Its LEV follows the paper's "When
the flaw is a setting" (REQ-LEV-9 to -12). Each check gets one governed check record (`aydlette_vdr__check_record`), which
names its precondition: what an attacker must already have before the setting helps them.

| Precondition | LEV when |
|---|---|
| `network` | the component is IRV (the floor, which no override clears), a sender into it has an open LEV finding, or the senders are unknown |
| `credential` | a holder of access to the component has an open LEV finding, or the holders are unknown |
| `account` | any identity the observers name has an open LEV finding, or none is named |

Holders and identities come from `access` observations, and senders from declared and observed flows. A component
with no declared flow and no fresh flow observation has unknown senders; a flow observation with no sender and no path
says the observer looked and found none. A check with no
record in force is LEV. Findings that wait on each other's LEV are settled from footholds, the findings that are LEV for a
reason of their own. A finding is LEV through the chain only if the chain reaches back to one, so findings that meet
each other's precondition only in a cycle are NLEV. Each row's `check` block publishes the record it read, what it checked and the finding that met the
precondition.

## Check records from a register

A check record is decided by a person (REQ-LEV-10). A provider that keeps those decisions in a file can publish it and
let the `aydlette_vdr:check_records` collector read it, instead of entering each record by hand. The register is one
JSON document at an HTTPS URL:

```json
{"records": [{"check_id": "S3.8", "precondition": "credential", "rationale": "Why.",
              "decided_by": "A named person", "decided_on": "2026-12-15", "review_by": "2027-12-15"}]}
```

`records` may also be an object keyed by check id. `vector` is optional. The collector's run configuration fits it to
the provider's own register, so nothing about a provider is in code:

| Setting | What it does |
|---|---|
| `register_url` | Where the register is. Required. |
| `id_prefixes` | What to put in front of a register's check id to get a grid `vuln_id` (`["aws-securityhub:"]`). Omitted: the ids are already the grid's. |
| `id_aliases` | For a check no prefix reaches: the register's id, and the grid ids it stands for. |
| `field_names` | The register's own name for a field (`{"rationale": "justification"}`). |

A record is written for each check on the grid it reaches, over a seeded proposal for the same check. Nothing is filled
in: a record with no decider stays a proposal. A record the register drops goes back to a proposal on the next run. A
register that cannot be read fails the run and changes nothing. Run the collector before `vdr_evaluations`.

## Searches

* `aydlette-pain` (`fedramp_class` and `profile_id` are required): one row per open finding,
  including configuration and DAST findings, which need no CVE. Each row gives the component and how the finding was
  resolved to it, IRV, LEV and PAIN with their bases, the values behind the rating (severity band, criticality tier,
  initial score, agency scope), the dispositions and whether each is in force, the clock (start, due, accept-by, state, evaluation window), gates G1 to G5 and G7,
  decision
  queue items, and the prediction feed. The output checks by hand without access to the grid: `info.components` holds,
  for each component a row is on, what was declared about it, its Figure 6 cell, every observation of it and the
  declared flows into it, and `info.names` gives the name, type and natural key of every grid id the output cites.
* `aydlette-reconcile`: one row per declared component: declared intent, what the observers saw, the Figure 6 cell, G4,
  G5, G7, queue items, whether it is publicly exposed, and the intent the observations alone suggest (never used as a
  declaration).
* `aydlette-summary`: the same evaluation, aggregated: counts by rating, column, group and state, the gates, the decision
  queue with each kind's rate against its own denominator (REQ-QUE-1), and the number of findings the public tier withholds (REQ-PUB-4).
* `aydlette-coverage`: whether the environment gives the method what it needs. Without a prerequisite the method takes
  the worst case, fails a gate or queues a decision. Its answer is still correct, but pessimistic. One row per
  prerequisite gives what it applies to, how much has it, the items missing it, and what the method does without it:
  * **declarations:** declared; intent, data, agency scope; criticality; who classified the data and who judged criticality;
    no contradictions.
  * **observers:** fresh inside-out and outside-in observations; no undeclared exposure.
  * **flows:** public-backed components fed by a declared flow; observed flows that are declared; flows that state what
    they carry.
  * **findings:** resolved to a component, and IRV, LEV, severity band and classification decided on evidence rather than a fail-safe.
  * **advisories:** for CVE, GHSA and other advisory IDs, the CVSS vector, KEV status, EPSS and SSVC. These are the
    fields vuln_mosaic fills from NVD, KEV, EPSS and CISA Vulnrichment.
  * **checks:** for Checkov, ZAP and other check IDs, a CVSS vector, from the record or a governed check record, and a
    check record in force that names the check's precondition.

  `info.check_register_template` is a register to fill in, in the format the `check_records` collector reads: one
  record per check an open finding names with no record in force, carrying a proposal's precondition and rationale
  and never a decider, date or review date. Read as it stands, every record is a proposal.

  The inventory is every node an observer looked at, a declaration names, or an open finding is carried by. The adapter
  decides what is in scope by what it observes, so the Search needs no platform knowledge (`method/coverage.py`).

Every output carries the profile's id, version, sha256 and deviations from the global defaults (REQ-GOV-1, REQ-PAI-4),
along with where the timeframes came from (REQ-RUL-2).

## fedramp_20x_vdr evaluations

One collector, `aydlette_vdr:vdr_evaluations`, puts this method on the same grid as FedRAMP's report and other methods
(fedramp_20x_vdr 0.6.0 and later). fedramp_20x_vdr evaluates exposures: one finding on one component in one container
under one owner, kept by its own `vdr_exposures` collector for every open finding that names a vulnerability. Run this
collector after the observers and after `fedramp_20x_vdr:vdr_exposures`. Its run configuration names the governed
profile (`profile_id`, required). The operator sets it, for example in a boot record's `configurations`, and a run
naming no profile on the grid fails.

fedramp_20x_vdr splits a method's answer in two. An evaluation carries the method's PAIN. Whether an exposure is
internet-reachable and likely exploitable are analysis records, conclusions any analyzer writes and that every reader
resolves the same way; no record reads as reachable and likely exploitable. Per open exposure of a rated finding, this
collector writes:

* **An evaluation of scheme `aydlette`**: PAIN, with the bases of IRV, LEV and PAIN, the governed profile and its digest
  in `rationale`, and the run configuration that produced it. Several CVEs on one finding combine to the worst, and
  every exposure of one finding carries the finding's answer.
* **A `likely_exploitability` record** of analyzer `aydlette_vdr`, always. It supersedes fedramp_20x_vdr's KEV/EPSS
  fallback for that exposure.
* **A `network_reachability` record only where reachability rests on evidence.** Not reachable only when the component
  is declared internal, Figure 6 finds it consistent, a fresh observation found no path, and G4, G5 and G7 pass.
  Reachable only where an observer saw a path. A fail-safe IRV, a declared exposure no observer confirmed, and a
  narrowing or deflection write no record: no record already reads as reachable, and a "reachable" from this method
  would outvote another analyzer's evidence that it is not.

Every record carries its own proof. Its `analysis` holds the bases, the profile and its digest and the run
configuration, and it cites the finding's basis node (`compliance_evidence`, key `basis:<source>:<key>`) and, for
reachability, the component's reconciliation evidence (`reconcile:<component>`), which lists the observations. PAIN is
backed by a `CITES_INPUT` citation of the basis node when it is a level computed on reachability that rests on
evidence. The run's own record (its `BATCH_SUBMITTED` message) counts what it wrote and lists every exposure it left
without a reachability record, with the reason, so "not analyzed on evidence" reads apart from "not looked at".

Records are keyed by profile, so an offering with its own profile states its own; where two disagree the resolution
takes the worse. What stops holding is withdrawn on the next run: a record not stated again is deleted, and an
evaluation whose PAIN is no longer backed deletes its citation. A rated finding with no open exposure gets nothing on
fedramp_20x_vdr's side, and the run's summary counts them. A finding that names no vulnerability (a configuration
check, a Security Hub control) has no exposure, so it is rated by the Searches and is not handed over.

**Read deadlines from `aydlette-pain`, not from `vdr-deadlines`.** fedramp_20x_vdr's `vdr-deadlines` Search computes a
bound on purpose: every open evaluation gets the worst-case remediation row (the class, N5, likely exploitable and
internet-reachable), counted from detection, whatever rating was handed over. It is never later than the exact deadline,
so it is safe, but it reads nearly everything as overdue. It also does not know a finding was accepted. The method's own
clock (start, due date, state) is in each `aydlette-pain` row and counted in `aydlette-summary`.

## Profiles

Two profiles are seeded. Copy one under your own `profile_id`, govern it, and name it in the declarations and evaluations
collectors' run configurations and the Searches' `profile_id`.

* `aydlette-starter`: the method's global defaults (the combining table that moves the severity band down one step
  for each criticality tier below critical, the scale table by agency count, the severity fallback to a band, no SSVC
  overlay) and θ = 0.10, the recommended value. It is the sample profile and is usable as shipped. A provider that
  governs different values copies it under its own `profile_id` and publishes its own rationale (REQ-LEV-2).
  Declarations are read from the plugin's own `aydlette.*` dimensions.
* `aydlette-tap-dataclass`: the same settings, with a classification for TAP's dataclass vocabulary
  ("Onboarding: your classification").

A profile is refused (the Search fails) when θ or its rationale is missing, when it enables half of the SSVC overlay
(T68), when its scale mapping does not cover every level the rules publish (T19), or when its classification maps onto
anything but the method's values.

## Layout

* `tap_plugin/aydlette_vdr/method/`: the method, pure Python with no TAP or Django import.
* `tests/test_conformance.py`: the Appendix B conformance tests the method decides on its own (T1, T4, T6 to T16, T18,
  T19, T23, T28, T32, T34, T35, T38, T40, T43, T44, T48, T54 to T58, T61 to T63, T68 to T70, and the paper's HTTP/2
  scenario). Run them with
  `uv run --no-project --python 3.14 --with pytest python -m pytest tap_plugin/aydlette_vdr/tests/test_conformance.py`.
* `tests/test_environmental.py`: the environmental vector and what reconciliation backs for it, on the pure core.
* `models/`, `edges/`, `grift/`, `searches/`: the TAP layer.

## Not in v0.1

* Observers themselves: the core reads observations; adapters make them (aydlette-vdr-aws-tap has inside-out and outside-in).
* Writing the outputs as FedRAMP's JSON and VEX: this plugin's, not built yet.
* Signing and run records (TAP's), the scanner-error side of G7 (TAP's run records), and G6, two-tier publication and
  the decision queue as a published product (the trust center's).
* Template inheritance (REQ-IRV-7) beyond what an adapter groups, third-party linked findings (REQ-TPR) and rating
  history (REQ-PAI-2).
* Panels.

## Specification and contributing

[`specs/spec-aydlette-vdr-v0.md`](specs/spec-aydlette-vdr-v0.md) maps every requirement to the code and the test that proves it, including each of the paper's Appendix B conformance tests. Its Paper Coverage table shows how many are implemented. [`CONTRIBUTING.md`](CONTRIBUTING.md) defines when a change, a release and the method are done.

## Known validator failure

`validate_plugin --repo --strict` fails one check on this repository, "Repository carries release-please config +
manifest (optional)": it has no release-please configuration. TAP calls the check optional, and `--strict` fails it all
the same. `validate_plugin --level loads --strict` passes.

## How this was made

Code and tests written with Claude Code (Claude Opus 5.5); method, design decisions and review by Sam Aydlette.

## License

Code: [Apache-2.0](LICENSE). Documentation, including the method's tables restated here:
[CC BY 4.0](LICENSES/CC-BY-4.0.txt). Use it freely, with attribution to Sam Aydlette,
[Vulnerability Evidence as a Product](https://samaydlette.com/research/vulnerability-evidence.html). See [NOTICE](NOTICE).
