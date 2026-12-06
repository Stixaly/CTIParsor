# ADR-0106: ATT&CK reference-grounding edges are opt-in for the exported bundle

**Status:** Accepted (2026-12-05)
**Date:** 2026-12-05
**Deciders:** maintainer
**Relates to:** ADR-0013 (graph completion; reference grounding is its step 1b),
ADR-0082 (what waits for an analyst), ADR-0024 (edge provenance),
`docs/eval/relation-false-positives-2026-11.md` (#666)

## Context

Issue #666. Stage 4b's ATT&CK reference grounding adds MITRE-curated edges between
the report's objects with `x_evidence_label="external-reference"`, `confidence=0.85`
and `x_inference_rule="attack-reference:<idA>><idB>"`. These are facts **MITRE states,
not the report**. On the in-house evaluation
(`docs/eval/relation-false-positives-2026-11.md`) they account for **316 of the 2,041
relation false positives (15.5 %, precision 0.006)**; the top false-positive pair
`malware->attack-pattern` (225 FP) comes mostly from them.

They were already kept out of the Report's `object_refs`
(`NOT_STATED_BY_THE_REPORT` in `pipeline/stage4b_graph_completion.py`, audit B 8.4.2),
but they still shipped in the exported bundle, because the completion policy's
`"reference"` switch defaulted to `true`.

## Decision

**Option A of #666: the exported bundle carries no `attack-reference:` edge unless
the relationship policy's `completion.reference` is explicitly `true`. The default
is now `false`** (`_DEFAULTS` in `pipeline/stage4b_graph_completion.py`).

- The grounding pass still runs on every build and its candidate edges are recorded
  in `CompletionStats.reference_withheld` (triple + `x_inference_rule` + reason
  `reference_policy_off`), carried into the mapping ledger's new `withheld` list
  (`pipeline/bundle_ledger.py`). The ledger is served beside the bundle, so Review
  sees the candidates: the Graph page draws them as ghost edges where they would be,
  with the reason in the Differences panel, and the last-run panel counts them
  (`x_synthesis_stats.completion.reference_withheld`, also on the 4b stage record).
  This is the ADR-0082 pattern: not shipped by default, visible, accepted explicitly —
  by turning `completion.reference` on, or by adding the row by hand in Review, which
  ships it on the next finalize like any accepted row.
- With the policy on, the edges are built exactly as before — same construction,
  `confidence=0.85`, `x_evidence_label="external-reference"`, `x_inference_rule`
  provenance intact — and ship in the bundle outside the Report's `object_refs`
  (`outside_report` in the ledger), as ADR-0013 amended 2026-10-11 decided.
- Because a withheld edge is never appended to the working object list, no export
  path (CLI `validate_and_export`, the worker's stored `bundle_json` and export
  file, `GET /bundle`) can carry it when the policy is off, and transitive inference
  cannot compose from it as a premise either. Stage 5 therefore validates the bundle
  without these edges by default.
- A baseline's own objects (ADR-0090) are untouched: an `attack-reference` SRO the
  analyst's stored bundle already holds ships as received, as every baseline object
  does. The policy governs the edges this run builds, not the analyst's data.

## Options rejected

- **Keep shipping them (status quo).** 15.5 % of the relation false positives of the
  in-house run ship as facts in every bundle; consumers cannot tell them from
  report-stated edges except by reading `x_inference_rule`.
- **Option B of #666: emit them with `confidence < 50` and an `inferred`-equivalent
  label.** Consumers filtering on confidence would drop them automatically, but the
  bundle would still assert the relationship — OpenCTI imports it whatever the
  confidence (ADR-0082 rejected the same shape for held rows) — and it would falsify
  the provenance: `external-reference` with confidence 85 is what MITRE's curation
  is; a downgraded edge lies about both.
- **Drop the pass entirely when off.** The candidates would vanish from the ledger
  and Review would have nothing to show; an analyst could not accept one without
  first knowing it exists. The pass is cheap (a dict lookup per resolved pair).
- **Filter them at Stage 5 / export only, keeping them in the build.** The edges
  would then be premises for transitive compositions that ship while their premises
  do not — an edge whose justification is absent from the bundle. Withholding at the
  point of construction keeps the graph consistent.

## Consequences

- **Breaking change for bundle consumers before 1.0:** the exported bundle no longer
  contains `attack-reference:` SROs by default. Consumers that want them set
  `"completion": {"reference": true}` in the relationship policy; the edges then ship
  with their provenance unchanged. Flagged in `CHANGELOG.md` and listed in
  `BUNDLE_AFFECTING` (scope `mapping`): stored bundles built before the change are
  stale and a finalize rebuilds them without the edges.
- The mapping ledger gains a `withheld` list (only when non-empty); the bundle's
  Report carries `reference_withheld` in `x_synthesis_stats.completion`, and the
  Stage 4b record reports it. The bundle surface itself (`contract/stix.json`)
  does not change: properties are recorded by name and JSON type, and no property is
  added or removed.
- No regression on `uses`/`related-to` true positives: extracted rows and the
  transitive engine are untouched (`transitive` stays default on); the reference
  pass no longer feeds transitive compositions when off, which removes edges whose
  premises would not have shipped.
- The stage-4 reference fixtures (`tests/fixtures/stage4_reference/expected/`) were
  regenerated for the deliberate output change; the in-house eval figures in
  `docs/eval/relation-false-positives-2026-11.md` describe the run with the edges on
  and are annotated accordingly.

## Amendment (2026-12-05, review): the withheld list is capped and follows merges

- **Cap.** Withheld candidates count toward the same `max_new_edges` budget as
  added edges: once `total_added + len(reference_withheld)` reaches the cap, the
  pass stops and sets `capped`, so the ledger never lists more candidates than
  the policy's edge budget.
- **Merges.** An alias merge or a baseline merge follows each withheld endpoint
  onto the object that replaced it (`MappingLedger._follow_withheld`, called from
  both `apply_alias_merge` and `apply_baseline_merge`, as `_follow_refused` was),
  so the ghost edge Review draws always hangs from a node the bundle holds.
- **Baselines are not filtered.** The `reference` policy governs only the edges
  this run builds: an `attack-reference:` SRO that comes from an enriched
  baseline (ADR-0090) ships as received, like every baseline object — including
  one the analyst's bundle holds because it was exported while `reference` was
  still on. That is the intended behaviour: the analyst's own data is theirs,
  and a re-finalize does not rewrite it.

## Validation

- New/updated tests: `tests/test_stage4b_completion.py` (default withholds, policy on
  ships with provenance, exported bundle without them, ledger `withheld`, the
  `max_new_edges` cap on withheld candidates, Stage 5 verdict on the default
  bundle), `tests/test_bundle_ledger.py` (origins with the policy on and off,
  withheld entries, withheld endpoints followed by the alias and baseline
  merges), `tests/test_stage4b_dict_objects_issue_625.py`,
  the rel-benchmark fixture in `tests/eval_pipeline.py`, the ghost-edge test in
  `frontend/src/components/graph/buildBundleGraph.test.ts`, and the regenerated
  `tests/test_stage4_reference.py` fixtures.
- `ruff check` clean on the touched files; targeted pytest files green (see the
  change's report).
- The in-house eval was not re-run in this change (the run corpus and models are not
  in this worktree); `docs/eval/relation-false-positives-2026-11.md` states what the
  new default removes from the exported bundle.
