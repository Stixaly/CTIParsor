# Remediation Extraction Evaluation Harness (#1399)

`evaluation/remediation_extraction_eval.py` and
`scripts/eval_remediation_extraction.py` provide a standalone, pure-stdlib,
deterministic offline evaluation harness for remediation (`course-of-action`)
extraction, quote preservation, status classification, and STIX 2.1 target
linking.

In the CTIParsor 1.1.0 release bundles (`inhouse-rel-1.1.0-b60d6d07`), 242
`course-of-action` objects exist, yet 0 appear as an endpoint of any
`mitigates` or `remediates` relationship. Code inspection points to three
structural gaps:

- `pipeline/stage3_llm.py` stores `course_of_action` as bare strings
  (line 733) and deduplicates them only by name (line 3980), dropping verbatim
  quotes, character spans, status polarity, and passage citations.
- `pipeline/stage4_stix_mapping.py` registers `CourseOfAction` SDOs in
  `name_to_stix` exclusively under `f"coa:{coa.lower()}"` (lines 1699 and
  1706), while relationship resolution queries `name_to_stix.candidates(value.lower())`
  without adding the `coa:` prefix (line 1163).
- `pipeline/stage4_stix_mapping.py` lists `course-of-action` in
  `_UNANCHORABLE_TYPES` (lines 4236–4246) because summarized action strings
  appeared verbatim 0/344 times in reports (see
  [ADR-0027](../adr/0027-evidence-gated-pin-materialisation.md)).

> **Important:** This harness runs completely offline using deterministic
> synthetic scenarios (`source="synthetic_offline_fixture"`,
> `real_llm_executed=False`, `live_pipeline_modified=False`). No production
> files under `pipeline/*` or `api/*` were modified.

See also the evaluation directory overview in [README.md](README.md).

## Evaluation Arms

Both arms run on identical input scenarios, candidate actions, candidate links,
and target entity tables:

1. `baseline_stage4_current` — mirrors current Stage 3/4 behavior: bare
   `course_of_action` strings with no quote verification, no polarity status
   classification (all actions treated as `recommendation`), duplicate quotes
   discarded on merge, and raw lookup without automatic `coa:` prefixing
   (a reference carrying `coa:` matches; plain names trigger
   `resolution_failure`).
2. `guarded_remediation_extraction` — enforces verbatim quote and character
   span verification, classifies action status (`recommendation`,
   `already_applied_measure`, `negated_recommendation`), merges duplicate
   actions across passages while preserving all verified quotes, validates
   `course-of-action` relationships against the STIX 2.1 rules mirrored from
   `pipeline/stix_rel_spec.py`, resolves both `coa:`-prefixed and raw action
   names, rejects proximity-only cross-links, avoids fabricating targets for
   generic recommendations, and routes ambiguous target matches to review.

## Stage-by-Stage Loss Taxonomy

Every candidate or gold remediation action/link is traced through:

- `target_absent_from_text` — generic advice or action with no explicit target
  in the source text (intentionally left unlinked).
- `model_omission` — gold action or explicit target link present in the text
  but omitted by the extractor.
- `validation_rejected` — rejected by quote/span verification, status gating
  (`negated_recommendation` or `already_applied_measure`), proximity-only
  binding rejection, invalid reverse direction, or disallowed STIX target type.
- `resolution_failure` — source `course-of-action` (e.g., `coa:` prefix
  mismatch) or target entity could not be resolved against the index.
- `ambiguous_review` — target reference matched more than one entity and was
  routed to the review queue rather than guessed.
- `linked` — verified, valid `course-of-action` relationship emitted.

## STIX 2.1 Relationship Rules Mirrored

Aligned with `pipeline/stix_rel_spec.py` (`_SUGGESTED["course-of-action"]`):

| Source type | Relationship | Allowed target types |
|---|---|---|
| `course-of-action` | `investigates` | `indicator` |
| `course-of-action` | `mitigates` | `attack-pattern`, `indicator`, `malware`, `tool`, `vulnerability` |
| `course-of-action` | `remediates` | `malware`, `vulnerability` |

Reverse edges (such as `vulnerability --mitigates--> course-of-action`) and
disallowed targets (such as `course-of-action --mitigates--> threat-actor` or
`course-of-action --remediates--> attack-pattern`) are rejected.

## Synthetic Scenario Suite

`build_synthetic_scenarios()` provides 12 deterministic offline scenarios:

- `adjacent_distinct_targets` — two adjacent actions targeting two different
  entities (`CVE-2026-1001` and `KestrelLoader`), plus a proximity-only
  cross-link candidate that must be rejected (`cross_link_errors=0`).
- `generic_advice_no_target` — generic hygiene recommendation kept
  intentionally unlinked (`target_absent_from_text`).
- `negated_recommendation` — negated advice classified as
  `negated_recommendation` and blocked from emitting links.
- `already_applied_measure` — completed containment step classified as
  `already_applied_measure` and blocked from emitting links.
- `coa_prefix_resolution` — plain-name reference fails in baseline
  (`resolution_failure`) and resolves cleanly in guarded (`linked`).
- `duplicate_across_passages` — repeated action across two passages merged
  into one `course-of-action` preserving both verified quotes and spans (also
  demonstrates a `coa:`-prefixed reference resolving in baseline).
- `invalid_reverse_direction` — reverse edge
  `vulnerability --mitigates--> course-of-action` rejected.
- `ambiguous_target_review` — target name `Beacon` matching both a `malware`
  and a `tool` entity routed to `review_queue` (`ambiguous_review`).
- `model_omission_trace` — explicit remediation link in text omitted by the
  extractor (`model_omission`).
- `disallowed_target_type` — `course-of-action --mitigates--> threat-actor`
  rejected (`validation_rejected`).
- `valid_remediates_and_indicator` — valid `remediates -> vulnerability` and
  `mitigates -> indicator` links verified end-to-end.
- `unverified_quote_span_rejected` — candidate action carrying a fabricated
  quote/span rejected by quote verification.

## Baseline Synthetic Results

Output from `python scripts/eval_remediation_extraction.py` (seed `1399`,
`determinism_verified=True`, `real_llm_executed=False`,
`live_pipeline_modified=False`):

| Metric | Baseline (`stage4_current`) | Guarded (`remediation_extraction`) |
|---|---:|---:|
| Action Precision | 0.9286 | 1.0000 |
| Action Recall | 1.0000 | 1.0000 |
| Action F1 | 0.9630 | 1.0000 |
| Quote Verification Rate | 0.0000 | 0.9333 |
| Status Accuracy | 0.8462 | 1.0000 |
| Target Availability Rate | 0.6923 | 0.6923 |
| Link Precision | 1.0000 | 1.0000 |
| Link Recall | 0.1111 | 0.6667 |
| Link F1 | 0.2000 | 0.8000 |
| Cross-link Errors | 0 | 0 |
| Fabricated Generic Links | 0 | 0 |
| Duplicate Actions Merged | 1 | 1 |
| Ambiguous Links Routed to Review | 0 | 1 |

Stage-by-stage loss breakdown:

| Cause | Baseline | Guarded |
|---|---:|---:|
| `target_absent_from_text` | 4 | 4 |
| `model_omission` | 1 | 1 |
| `validation_rejected` | 1 | 5 |
| `resolution_failure` | 10 | 0 |
| `linked` | 1 | 6 |
| `ambiguous_review` | 0 | 1 |

## CLI Usage

```bash
python scripts/eval_remediation_extraction.py
python scripts/eval_remediation_extraction.py --seed 1399 --json
python scripts/eval_remediation_extraction.py --json-out /tmp/eval_1399.json --markdown-out /tmp/eval_1399.md
python scripts/eval_remediation_extraction.py --input path/to/scenarios.json --json-out /tmp/custom.json
```

Flags:

- `--input <path>`: optional JSON replay file (defaults to built-in synthetic
  scenarios).
- `--seed <int>`: deterministic seed for shuffled candidate-order verification
  (default: `1399`).
- `--json`: emit JSON output to stdout instead of Markdown.
- `--json-out <path>`: write the full JSON evaluation report to disk.
- `--markdown-out <path>`: write the Markdown summary report to disk.

Exit codes: `0` on success, `2` on invalid input (missing file, malformed JSON,
or invalid scenario schema).

## Limitations

- Evaluates deterministic synthetic offline scenarios only; no live LLM calls
  or archived release bundles were executed.
- Mirrors `pipeline/stage4_stix_mapping.py` and `pipeline/stix_rel_spec.py`
  rules in pure stdlib rather than importing or modifying live pipeline stages.
- Status classification uses deterministic English/French regex cues and does
  not perform deep syntactic negation or coreference resolution across
  sentences.
