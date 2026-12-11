# Changelog

## Unreleased

- Configuration findings get LEV from the paper's "When the flaw is a setting" (REQ-LEV-9 to -12, T75 to T83). Each
  check's governed record names its precondition, network, credential or account, and the precondition is checked
  against the holders, senders and identities the grid shows. A check with no record in force stays LEV.
- `aydlette_vdr__check_vector` is now `aydlette_vdr__check_record`, with a `precondition` field and an optional vector.
  Migration `0002_check_record` drops the old table, so re-enter any check vectors as check records. A record now needs
  a `review_by` to be in force.
- A new observation kind, `access`, says which identity or service holds access to a component.
- The chain counts a LEV finding on every node that carries it, declared or not, so an undeclared holder or sender
  with a LEV finding meets the precondition.
- The spec quotes the paper as published at samaydlette.com `74db8b7`.
- Requires TAP 0.7.0: the run configuration's CARES dimension key is `tap.cares`, and the collector takes the run
  context (`run(self, ctx)`) and declares no scopes.
- The `vdr_evaluations` collector withdraws a backing that no longer holds. An evaluation written without reconciliation
  evidence deletes the `CITES_INPUT` edge an earlier run left, so other methods stop reading the component as not
  internet-reachable.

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
