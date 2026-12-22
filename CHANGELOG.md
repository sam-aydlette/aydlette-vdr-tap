# Changelog

## 0.7.1

No migration, and the same dependencies as 0.7.0. Ratings can get stricter on a grid where a component declared internal
receives a flow from a component an observer found an internet path to.

- A sender observed to be public counts as public (REQ-IRV-2, REQ-IRV-8; reconcile-19). A flow into a component declared
  internal, from a sender a fresh observation found an internet path to, now fails G4 when no declaration names the
  flow, and the component's findings are IRV. A declared flow from such a sender fails G5. Either way the perimeter is
  not backed. Before, only the sender's own declaration counted, so an internal tag behind a public front door nobody
  had declared was queued and its findings stayed NIRV.

## 0.7.0

No migration in this plugin. Needs fedramp_20x_vdr 0.6.0 or later and TAP 0.8.0 or later (manifest and pyproject floors,
CI pins: compliance_core 0.9.9, computing_core 0.16.3, fedramp_20x_vdr 0.6.0). What fedramp_20x_vdr receives changes
form (below). Ratings change only on a grid where the new declarations collector is configured and finds declaration
dimensions or application flows. Proven on the rampart_20x_playground grid beside StackArmor and Coalfire.

- fedramp_20x_vdr 0.6.0 (bridge-1 to -10). Its evaluation carries PAIN only, and reachability and exploitability are
  analysis records. `vdr_evaluations` now writes PAIN on the evaluation (backed by the finding's basis node, as
  before), a `likely_exploitability` record for every rated exposure, and a `network_reachability` record only where
  reachability rests on evidence: not reachable where reconciliation backs it, reachable where an observer saw a path.
  Each record names the profile, its digest and the run configuration, and cites its basis and evidence. Records are
  keyed by profile. The run's record lists every exposure left without a reachability record, with the reason. A
  record not stated again is deleted. The scheme registration drops `accepts_evidence`, which 0.6.0 removed.

- Declarations from TAP dimensions (declarations-8 to -14). The new `declarations` collector reads each component's
  exposure intent, data classification, criticality and agency scope from the dimensions on its own node, and each
  declared flow from computing_core's application flows. Its run configuration names a governed profile
  (`profile_id`, required), whose new `classification` section says which dimensions hold each field and maps their
  values onto the method's. Nothing passes through: a value the profile does not map is dropped and named. Data classes
  add up across dimensions; a single-valued field its dimensions disagree on is not declared. A profile that maps onto
  anything but the method's values is refused. A declaration the dimensions no longer give is deleted on the next run.
  Who decided is published as not recorded.
- Profiles: a second shipped profile, `aydlette-tap-dataclass`, reads TAP's `dataclass.customer` and `dataclass.infra`
  (customer data, credentials and logs as CUI; sanitized customer data and all infrastructure classes as internal). The
  starter reads the plugin's own `aydlette.*` dimensions. Every profile's digest changes, since the classification is
  part of the merged profile.
- `vdr_evaluations` warns (`CLASSIFICATION_DRIFT`) when its profile classifies dimensions differently from the profile
  the declarations were read with.
- README: "Onboarding: your classification", the three ways to start and the rules a classification follows.
- Known limit: TAP rebuilds a node's dimensions when a collector re-reads it, so a dimension set by hand on a collected
  node does not last past the next collection (unified-systems-com/tap#2066). Adapters' declarations (the AWS
  adapter's tags) are unchanged.

## 0.6.0

No migration, and no rating changes for the same grid: what changes is what the outputs carry.

- `aydlette-pain` names every grid id its output cites (`info.names`: name, type and natural key) and carries what was
  declared and observed about each component the rows cite (`info.components`: the declared fields, the Figure 6 cell,
  every observation with its observer, answer, time, sender and evidence, and the declared flows in). A basis checks
  by hand from the output alone (searches-3).
- `aydlette-coverage` gives a check register to fill in (`info.check_register_template`): one record for each check an
  open finding names with no record in force, in the format the `check_records` collector reads. A seeded proposal's
  precondition and rationale are carried over without the label that marks them a proposal; who decided, when and the
  review date are always left empty (coverage-10).
- grype's findings are tested on a grid: every finding grype writes is rated on the host that installs its package,
  and what grype does not write (a detection time, a severity) takes the worst case (grid-15, grid-16). The test runs
  where grype is installed and skips in the CI record.
- The spec maps each of the 41 VDR and VER rules of the consolidated rules to the criteria that meet it, as Met, Part
  or Not here, and a test keeps the map complete and its citations real.

## 0.5.0

Follows the paper as revised on 2026-12-16 and keeps a rating firm until the claim it rests on is contradicted.
Requires TAP 0.7.0 or later, fedramp_20x_vdr 0.5.1, compliance_core 0.9.2 and computing_core 0.13.0, as 0.4.0 did.
Migration `0007` adds two nullable columns to a disposition. Results can change for the same grid: a component's
criticality follows what it can act on, a component nothing declares is not reachable only when both observers cleared
it, and a narrowing or deflection lapses when its basis is contradicted.

- Criticality follows reach (REQ-PAI-8; T87 to T89). A component is rated at least as critical as every declared
  component it can act on, directly or through other components, read from fresh `access` observations. A declared tier
  never lowers that floor. The rating names the components that raised it, and the component is queued
  (`inherited-criticality`) only until someone is recorded as having judged its criticality. Before, the tier passed
  both ways along one step of access and only to a component no one had judged.
- A component nothing declares is rated on what the observers saw (REQ-IRV-1; T90, T91). A path, or a flow from a
  reachable component, makes it IRV. It is NIRV only when a fresh inside-out and a fresh outside-in observation both
  found no path and no public flow feeds it. Otherwise it is IRV, the fail-safe. It stays queued either way. Before,
  one observer's "no path" was enough.
- A narrowing or deflection records what it was decided on: the package version (`basis_version`) and the senders that
  could expose the component (`basis_senders`). A narrowing is void when the deployed version differs from the one it
  was decided on. Either is void when a new sender appears that is public, observed reachable or undeclared. Other
  changes, such as a new build of the same version or a new internal sender, leave the rating alone (REQ-IRV-9, read
  narrowly; criteria irv-12 to irv-14).
- A narrowing or deflection whose basis was not recorded stays in force and is queued for re-confirmation
  (`re-confirm`). One voided by a contradiction is queued as `disposition-changed`. The review date still applies.
- Each decision-queue kind publishes its rate against its own denominator: findings evaluated, components reconciled,
  flows checked or dispositions (REQ-QUE-1). `aydlette-summary` gives the rate as `n/denominator` and names the
  denominator in `out_of`.
- The spec quotes the paper at its 2026-12-16 revision, including the sentence added to REQ-DSP-4, and covers
  Appendix B tests T90 and T91. No behavior changes for REQ-DSP-4.

## 0.4.0

Follows the paper as revised on 2026-12-15 and adds a reader for a provider's check-record register. Requires TAP 0.7.0
or later, fedramp_20x_vdr 0.5.1, compliance_core 0.9.2 and computing_core 0.13.0, as 0.3.0 did. Three results change
for the same grid: an accepted finding leaves the `open` group, a component with nothing declared is rated on what the
observers saw, and a precondition cycle with no foothold is NLEV. Migration `0006` adds one nullable column.

- A finding with a risk acceptance or an operational requirement in force is in its own group, `accepted`, with state
  `accepted` and no deadline. Before, it stayed in `open`. A false positive and a full mitigation still come first.
- A finding whose component nothing declares takes its reachability from the fresh observations of its carriers, and
  its basis says nothing was declared. With no fresh answer it is IRV, the fail-safe, which before applied whatever was
  observed. The finding stays unresolved and queued, and an observation never overrides a declaration. This departs
  from REQ-IRV-1 and REQ-IRV-6 until the paper says the same (criterion irv-9).
- A new collector, `check_records`, reads a provider's register of decided check records over HTTPS. Its settings map
  the register's field names and check ids to the grid's. Migration `0006` adds `source` to a check record, so the
  reader touches only the records it wrote.
- Chained settings are settled from footholds (REQ-LEV-11 as revised 2026-12-15; T82). Findings that meet each other's
  precondition only in a cycle are NLEV unless a finding that is LEV for a reason of its own stands behind the cycle.
  Before, a cycle was LEV.
- `aydlette-starter` is now the sample profile with the recommended settings, usable as shipped (profile version
  0.2.0). Its theta is unchanged at 0.10; only its description and rationale changed. The bundle has a new batch id, so
  an existing grid takes the new wording on its next seed.

## 0.3.0

Moves the plugin to TAP 0.7 and closes the gaps between the plugin and the paper that the 2026-12-12 review found.
Requires TAP 0.7.0 or later, fedramp_20x_vdr 0.5.1, compliance_core 0.9.2 and computing_core 0.13.0. Breaking: the
evaluations collector needs a run configuration naming a profile, every Search call passes `profile_id`, and migration
`0005` replaces a disposition's `vex_version` and `vex_withdrawn` with a link to a VEX statement (upgrade notes below).

- Impact follows the paper's new model (REQ-PAI-1, -3, -4, -6 to -8; T44, T48, T61, T62, T84 to T89). The initial score
  is the CVSS base score's severity band, moved down one band for each criticality tier below critical; PII or CUI makes
  a component critical; the scale places it by agency count, and a component serving no agency is N0. A false positive
  in force is not rated. The needs map, the effect table and technical impact are gone, and a check record's vector no
  longer affects impact.
- A component whose criticality no one has judged takes the tier of a more critical declared component it holds access
  to or that holds access to it, and is queued (`inherited-criticality`) until judged.
- Declarations replace `mission_critical` with `criticality` (critical, high, moderate, low; empty reads as critical),
  and agency scope is none, one or many (empty reads as many). Migration `0003_criticality` moves Mission Critical to
  `critical` and single and multi to one and many.
- The severity fallback maps `informational` as well as `info` to the Low band.
- Configuration findings get LEV from the paper's "When the flaw is a setting" (REQ-LEV-9 to -12, T75 to T83). Each
  check's governed record names its precondition, network, credential or account, and the precondition is checked
  against the holders, senders and identities the grid shows. A check with no record in force stays LEV.
- `aydlette_vdr__check_vector` is now `aydlette_vdr__check_record`, with a `precondition` field and an optional vector.
  Migration `0002_check_record` drops the old table, so re-enter any check vectors as check records. A record now needs
  a `review_by` to be in force.
- A new observation kind, `access`, says which identity or service holds access to a component.
- The chain counts a LEV finding on every node that carries it, declared or not, so an undeclared holder or sender
  with a LEV finding meets the precondition.
- The spec quotes the paper as published at samaydlette.com `7685c9a`.
- An observation dated after the evaluation instant is not fresh, so it neither covers a component nor backs its
  perimeter, and an evaluation of a past instant ignores evidence gathered later.
- A component with no declared flow and no fresh flow observation has unknown senders, so a configuration finding whose
  check record says network is LEV (REQ-LEV-11). A flow observation with no sender and no path says none were found.
- A disposition is in force only with its reason, decided_by and decided_on (REQ-DSP-1, REQ-LEV-4), and a decided_on
  after today is not in force yet. Such a disposition is published with "not recorded" fields and queued as
  `disposition-incomplete`. Existing dispositions missing any of these stop applying.
- The profile's published sha256 is taken over the profile merged with the global defaults, so every digest changes
  once, and a change to a default now changes it.
- Requires TAP 0.7.0: the run configuration's CARES dimension key is `tap.cares`, and the collector takes the run
  context (`run(self, ctx)`) and declares no scopes.
- The `vdr_evaluations` collector withdraws a backing that no longer holds. An evaluation written without reconciliation
  evidence deletes the `CITES_INPUT` edge an earlier run left, so other methods stop reading the component as not
  internet-reachable.
- The first evaluation carries forward (REQ-DLN-1). The `vdr_evaluations` collector records a finding's first
  evaluation once, as a `finding_facts` node of source `aydlette_vdr`, and dates each evaluation it writes by it (or by
  the exposure's opening, if later) instead of the run's time, so FedRAMP's deadlines stop moving forward each run. The
  clock starts at the earlier of detection and the first evaluation, and a finding with neither recorded takes its clock
  from this evaluation instead of having none.
- A full or partial mitigation counts only once an observer or re-test confirms its control works (`tested`). Until
  then it is queued as `mitigation-unverified`, lowers no rating and starts no clock. Migration `0004` rewords the
  field's help text.
- A missing or stale shared feed fails G7 for every finding (T52): no advisory carries a prediction date, the newest is
  older than the governed `feed_max_age_hours` (default 48), or no advisory was read against the KEV catalog. Every
  output carries a `feeds` block with the newest prediction date and the KEV catalog versions read.
- Each finding publishes its evaluation window (VER-TFR-EVU), read from the rule rows for the class, and whether its
  first evaluation came after it.
- A finding carried by several components is published as one finding per component, each row naming the group
  (`component_group`) and carrying the group's evaluation at its most exposed member, instead of one row on a joined
  `a+b` id. The bridge backs a group's unreachability only when every member's reconciliation backs it.
- Each evaluations run records what it evaluated with (REQ-PUB-5): the profile, rules, feeds and counts, in its run
  report beside TAP's own record of the run and the plugin commit.
- FedRAMP's report now gets this method's PAIN and LEV, each backed by a basis node per finding (the bases, the profile
  and its digest), so it shows the provider's determination instead of its worst case. PAIN is handed over only when the
  reachability it was computed with is backed; a disposition is still not handed over.
- The evaluation profile is a governed setting (REQ-GOV-1): the evaluations collector is configurable, its run
  configuration's `profile_id` is required, and the plugin no longer seeds a configuration for it (TAP leaves a
  configurable collector's configurations to the operator). `AYDLETTE_VDR_PROFILE` is gone, and every Search requires
  `profile_id`; nothing falls back to `aydlette-starter`. **Upgrade:** add a `configurations` entry for
  `aydlette_vdr:vdr_evaluations` naming the profile to the boot record.
- A VEX false positive follows its statement (REQ-DSP-5): VEX statements are grid records
  (`aydlette_vdr__vex_statement`, supplied by an adapter from OpenVEX, CSAF or another format), and a false positive
  cites one by `vex_source` and `vex_statement_key`. It loses force when the statement is gone, no longer says
  `not_affected`, is about another vulnerability or does not cover the deployed version. The hand-set `vex_withdrawn`
  flag and `vex_version` are removed; migration `0005` makes the change.

## 0.2.0

Moves the plugin to TAP 0.6. Requires TAP 0.6.0 or later, fedramp_20x_vdr 0.4.0, compliance_core 0.9.0 and
computing_core 0.13.0. A grid built on an earlier TAP cannot be upgraded in place: TAP 0.6.0 starts from a new
baseline.

- The `vdr_evaluations` collector writes one evaluation per open fedramp_20x_vdr exposure, not per finding, and runs
  after `fedramp_20x_vdr:vdr_exposures`. A finding that names no vulnerability has no exposure and gets no evaluation.
- The plugin registers scheme `aydlette` with evaluator `aydlette_vdr`. Reconciled unreachability is backed by a
  `CITES_INPUT` edge. A person's evidence backs nothing on this scheme.
- The collector runs through a run configuration the plugin seeds.
- One baseline migration replaces the earlier two, and the seed bundles are GRIFT format 1.

## 0.1.0

The first release. It implements the method of
[Vulnerability Evidence as a Product](https://samaydlette.com/research/vulnerability-evidence.html) as a TAP plugin.

- Reconciliation of declared exposure with observations (Figure 6), with gates G1 to G5 and G7.
- Likely exploitability (Figure 7), with the optional SSVC overlay.
- The impact rating from the decision tables, under a governed profile.
- The environmental vector: evidence-backed Attack Vector and Privileges Required, applied before the vector is read.
- Dispositions with review dates, the clock, and the decision queue.
- Four Searches: `aydlette-pain`, `aydlette-reconcile`, `aydlette-summary` and `aydlette-coverage`.
- A collector that writes the results as `fedramp_20x_vdr` evaluations.

Not everything in the paper is built. The specification's Paper Coverage table gives the count, and the README lists
what is not in this release. Requires TAP 0.4.3 or later.
