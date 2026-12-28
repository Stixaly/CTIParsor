# Polarity-aware negative relation scoring (issue #1407)

Scoring version: `v2-polarity-1407` (`evaluation.inhouse.NEGATIVE_SCORING_VERSION`).

Per [ADR-0119](../adr/0119-the-assertion-status-of-a-relationship.md), an explicitly denied relationship stays in the exported STIX bundle with `x_assertion_polarity="denied"` rather than being dropped. Legacy v1 negative scoring treated *any* presence of a gold negative triple as a violation, so a properly denied claim was penalized identically to an erroneous affirmation.

## Backward compatibility

- `evaluation.bundle.project()` keeps `relations` in its historical `{source, type, target}` shape and adds a parallel `relation_assertions` list (same index order) carrying `polarity`, `raw_polarity`, `modality`, `epoch`, `assertion_source`, `start_time`, and `stop_time`.
- `evaluation.inhouse.score()` and `evaluation.inhouse.score_bundle()` keep `out["negatives"]` and `out["relations"]` unchanged (legacy v1 semantics).
- New fields emitted alongside the legacy ones:
  - `out["negatives_v2"]`: polarity-aware negative scoring (`version`, `cases`, `violated`, `properly_denied`, `absent`, `unknown_status`, `contradictory`, `temporal_split`, `details`).
  - `out["relations_polarity"]` (when `"relations"` is in `doc.layers`): positive relation scores excluding triples whose assertions are solely `"denied"`, plus `excluded_denied` and `delta_vs_legacy` (`tp`, `fp`, `fn` deltas relative to `out["relations"]`).

## Polarity propagation and alias merging

`evaluation.bundle.project()` normalizes `x_assertion_polarity` (strip + lowercase) into `"affirmed"`, `"denied"`, `"hypothetical"`, `"uncertain"`, or `None` when absent or unrecognized. The raw lowercased value is preserved in `raw_polarity` for diagnostics. The other fields are propagated trimmed (and in lowercase, dates aside), or as `None`:

| Property of the relationship | Values Stage 4 writes | Use in the score |
|---|---|---|
| `x_assertion_polarity` | `affirmed`, `denied` | Decides the outcome |
| `start_time`, `stop_time` | Dates | Separate two opposite polarities (`temporal_split`) |
| `x_assertion_modality` | `certain`, `probable`, `hypothetical` | None: reported in `unscored` |
| `x_assertion_epoch` | `current`, `past` | None: reported in `unscored` |
| `x_assertion_source` | `report`, `named_third_party` | None: reported in `unscored` |

An affirmed claim counts as a violation even when its modality is `hypothetical`: whether it should is the policy decision of #1047. Stage 4 never writes the polarities `hypothetical` and `uncertain`, which the score accepts from other bundles. A bundle from before ADR-0119 carries none of these properties: a negative case that one of its relations matches is `unknown_status`, a violation in v1 and not in v2.

In `evaluation.inhouse`, assertions are grouped as a list/multiset per normalized `(source, type, target)` triple *after* alias resolution (`end(source)`, `type`, `end(target)`). Multiple assertions on the same triple are never overwritten, whether they originate from the same entity name or from distinct aliases.

## Negative case taxonomy (`case_kind`)

Each entry in `gold["negatives"]` is tagged with:

- `explicit_denial`: when the gold entry explicitly marks a denial (`denial=True`, `polarity == "denied"`, `kind_detail == "explicit_denial"`, or `reason` mentioning explicit denial / denied).
- `inconclusive`: when `kind_detail == "inconclusive"`, a person's ruling that the report leaves the link open: it neither states nor denies it.
- `absent_or_ungrounded`: default when the entry does not carry an explicit denial marker (including legacy entries that carry only `why`; see `evaluation/negative_cases.py` for the curated context table used in issue #670).

## Outcome states (`negatives_v2.details[*].outcome`)

For each negative relation case:

| Outcome | Condition | Counted in `violated`? |
|---|---|---|
| `absent` | Normalized triple is not present in predictions (or the gold entry has an incomplete triple). | No |
| `affirmed_violation` | Triple is present with `"affirmed"` polarity (and no `"denied"` assertion). | Yes |
| `properly_denied` | Triple is present with `"denied"` polarity (and no `"affirmed"` assertion), matching ADR-0119. | No |
| `temporal_split` | Both `"affirmed"` and `"denied"` assertions exist, each with a `start_time`, a `stop_time` or both, and different periods between affirmed and denied assertions. | No |
| `contradictory_same_period` | Both `"affirmed"` and `"denied"` assertions exist for the same, overlapping, or unseparated (missing-period) time window. | Yes |
| `unknown_status` | Triple is present, with neither `"affirmed"` nor `"denied"` polarity (for example `None`, unrecognized raw value, or only `"hypothetical"`/`"uncertain"`). Raw values are preserved in `raw_statuses`. | No |

For negative technique cases, a canonical parent-level hit is reported as `technique_violation` (counted in `violated`); otherwise `absent`.

Thus:

```text
negatives_v2.violated = affirmed_violation + contradictory + technique_violations
```

## Effect on positive relations (`relations_polarity`)

When `"relations"` is in `doc.layers`, `relations_polarity` excludes a normalized predicted triple if and only if **every** assertion grouped on that triple has `polarity == "denied"`. Triples with mixed polarities or unknown/`None` polarity remain in the positive set. `delta_vs_legacy` reports `current - legacy` for `tp`, `fp`, and `fn` on both `stated` and `with_enrichment` strict counts, and `excluded_denied` reports how many unique normalized triples were excluded.

## Offline archived bundle replay

`evaluation.inhouse.compare_archived_bundles_v1_v2(bundle_dir, gold_dir, canonical)` replays archived STIX bundles against gold files offline (zero LLM calls) and returns `version`, `documents`, `document_ids`, `summary` (`v1`, `v2`, `delta`, `changed_case_count`, `no_diff`), `changed_cases`, `per_case`, and `unmatched_bundles`. It supports both `<gold_dir>/<doc_id>/gold.json` and flat `<gold_dir>/<doc_id>.json` layouts. When no negative verdict changes and no denied triple is excluded, `summary.no_diff` is `True` and `changed_cases` is empty.

`python -m evaluation inhouse-negatives <run>` runs it on `data/eval/inhouse-runs/<run>/bundles`, with the ATT&CK release of the run. It prints the totals, then one line per case. A case is named by the position of its report and its own position, so that the table names neither the report nor the claim.

### Replay of three archived runs

Run on 2026-12-26, with no model call, on the eight reports of the in-house gold (36 negative cases: 24 techniques, 12 relations). The gold and the bundles are not in the repository: the figures can be reproduced only where these archives exist.
Gold: `b056074a6a9e1c42`. Bundles: `72383ccd29304d48` (1.1.0), `86e84cc7ecf53822` (schema off), `ba65d12c8b6caa8e` (schema on). Each is the start of the SHA-256 of the list of the SHA-256 of its eight files, one per line, in the order of the file names. Model of the three runs: `qwen4-35b-a3b`, ATT&CK 19.2.

| Run | Violations, v1 → v2 | Denied triples excluded | Stated relations, TP / FP / FN, v1 → v2 | F1, v1 → v2 |
|---|---:|---:|---|---:|
| `inhouse-rel-1.1.0-b60d6d07` (candidate 1.1.0) | 10 → 10 | 3 | 144 / 503 / 176 → 144 / 500 / 176 | 0.2978 → 0.2988 |
| `schema955-off-r1` (schema off) | 12 → 12 | 0 | 106 / 312 / 214 → unchanged | 0.2873 → 0.2873 |
| `schema955-on-r1` (schema on) | 9 → 9 | 0 | 108 / 339 / 212 → unchanged | 0.2816 → 0.2816 |

No verdict on a negative case changes. The three denied relationships of the 1.1.0 bundles match no negative case: they only stop counting as false positives. The gain in F1 comes from the scoring, not from a better extraction.

| Case | Kind | 1.1.0 | Schema off | Schema on | v1 and v2 differ |
|---|---|---|---|---|---|
| 1.1 | technique | `absent` | `technique_violation` | `absent` | no |
| 1.2 | technique | `absent` | `technique_violation` | `absent` | no |
| 1.3 | relation | `absent` | `absent` | `absent` | no |
| 1.4 | relation | `absent` | `absent` | `absent` | no |
| 1.5 | technique | `absent` | `absent` | `absent` | no |
| 1.6 | technique | `absent` | `absent` | `absent` | no |
| 1.7 | technique | `absent` | `technique_violation` | `absent` | no |
| 2.1 | technique | `absent` | `absent` | `absent` | no |
| 2.2 | technique | `absent` | `absent` | `absent` | no |
| 2.3 | technique | `technique_violation` | `technique_violation` | `technique_violation` | no |
| 2.4 | relation | `absent` | `absent` | `absent` | no |
| 2.5 | relation | `absent` | `absent` | `absent` | no |
| 2.6 | relation | `absent` | `absent` | `absent` | no |
| 2.7 | technique | `absent` | `absent` | `absent` | no |
| 4.1 | technique | `technique_violation` | `technique_violation` | `technique_violation` | no |
| 4.2 | technique | `technique_violation` | `technique_violation` | `technique_violation` | no |
| 4.3 | technique | `technique_violation` | `technique_violation` | `technique_violation` | no |
| 4.4 | technique | `technique_violation` | `technique_violation` | `technique_violation` | no |
| 4.5 | technique | `absent` | `absent` | `absent` | no |
| 4.6 | technique | `technique_violation` | `technique_violation` | `technique_violation` | no |
| 4.7 | technique | `absent` | `absent` | `absent` | no |
| 4.8 | technique | `technique_violation` | `technique_violation` | `technique_violation` | no |
| 4.9 | relation | `absent` | `absent` | `absent` | no |
| 4.10 | relation | `absent` | `absent` | `absent` | no |
| 4.11 | relation | `absent` | `absent` | `absent` | no |
| 4.12 | relation | `absent` | `absent` | `absent` | no |
| 4.13 | relation | `absent` | `absent` | `absent` | no |
| 5.1 | relation | `affirmed_violation` | `absent` | `absent` | no |
| 5.2 | relation | `absent` | `absent` | `absent` | no |
| 5.3 | technique | `technique_violation` | `technique_violation` | `technique_violation` | no |
| 6.1 | technique | `absent` | `absent` | `absent` | no |
| 6.2 | technique | `technique_violation` | `technique_violation` | `technique_violation` | no |
| 8.1 | technique | `absent` | `absent` | `absent` | no |
| 8.2 | technique | `absent` | `absent` | `absent` | no |
| 8.3 | technique | `absent` | `absent` | `absent` | no |
| 8.4 | technique | `absent` | `absent` | `absent` | no |

Nearly all the violations are techniques, which carry no polarity. On relations, one case out of 12 is violated, in one run.

### The six relation cases marked `negated`, ruled on

On 2026-12-27 the maintainer read the sentence of each of the six relation cases that carry `why: "negated"` (#933). A `why` alone never made them denials; the ruling is now written in `kind_detail`:

| Case | Ruling | What the sentence does |
|---|---|---|
| 2.4, 2.5 | `explicit_denial` | Says that two pieces of code share no similarity, while it notes one technique in common |
| 2.6 | `inconclusive` | Leaves the attribution open |
| 4.9, 5.1 | `inconclusive` | Finds the evidence insufficient, and leaves the hypothesis open |
| 4.13 | `inconclusive` | Leaves the attribution open |

So two of the six are denials. The rulings are in the provisional version of the gold, under review for #933, not in the one of the table above.

The replay was run again with them, on 2026-12-27, on the same three runs and on the two runs of the qualified configuration of 1.0 (`qualified-vllm-inhouse-1` and `-2`, whose bundles date from before ADR-0119).
Provisional gold: `0944b72ab768e562`. Bundles of the two added runs: `7f5b92e398a9b067` and `2eaf7813bd9a0bcd`, computed as above.

| Run | Violations, v1 → v2 | Verdicts that the rulings change | Case 5.1 |
|---|---:|---:|---|
| `inhouse-rel-1.1.0-b60d6d07` | 10 → 10 | 0 | `affirmed_violation` |
| `schema955-off-r1` | 12 → 12 | 0 | `absent` |
| `schema955-on-r1` | 9 → 9 | 0 | `absent` |
| `qualified-vllm-inhouse-1` | 13 → 12 | 0 | `unknown_status` |
| `qualified-vllm-inhouse-2` | 13 → 12 | 0 | `unknown_status` |

- The five other cases are `absent` from the five runs. The two denials are never exported, neither as an affirmation nor as a denial: these runs say nothing about how the pipeline marks a denial.
- The only violation on a relation is on an open hypothesis, which the bundle exports as affirmed and `probable`. It is not a denial read the wrong way round, and v2 does not take the modality into account.
- The step from 13 to 12 is not an improvement: the relation is still there, but the older bundle carries no polarity, and v2 does not count an unknown status.

The rulings change no verdict by construction: `case_kind` is a label. The nine technique cases marked `negated` have not been ruled on; a technique carries no polarity.

### The two runs of the qualified configuration of 1.0, case by case

Both runs give the same outcome on every case. They are compared with the reference gold, `b056074a6a9e1c42`. The numbers are those
of the table of the three runs. "v1" is the historical verdict.

| Case | Kind | v1 | v2 | v1 and v2 differ |
|---|---|---|---|---|
| 1.1 | technique | ok | `absent` | no |
| 1.2 | technique | ok | `absent` | no |
| 1.3 | relation | ok | `absent` | no |
| 1.4 | relation | ok | `absent` | no |
| 1.5 | technique | ok | `absent` | no |
| 1.6 | technique | ok | `absent` | no |
| 1.7 | technique | ok | `absent` | no |
| 2.1 | technique | violated | `technique_violation` | no |
| 2.2 | technique | ok | `absent` | no |
| 2.3 | technique | violated | `technique_violation` | no |
| 2.4 | relation | ok | `absent` | no |
| 2.5 | relation | ok | `absent` | no |
| 2.6 | relation | ok | `absent` | no |
| 2.7 | technique | ok | `absent` | no |
| 4.1 | technique | violated | `technique_violation` | no |
| 4.2 | technique | violated | `technique_violation` | no |
| 4.3 | technique | violated | `technique_violation` | no |
| 4.4 | technique | violated | `technique_violation` | no |
| 4.5 | technique | ok | `absent` | no |
| 4.6 | technique | violated | `technique_violation` | no |
| 4.7 | technique | ok | `absent` | no |
| 4.8 | technique | violated | `technique_violation` | no |
| 4.9 | relation | ok | `absent` | no |
| 4.10 | relation | ok | `absent` | no |
| 4.11 | relation | ok | `absent` | no |
| 4.12 | relation | ok | `absent` | no |
| 4.13 | relation | ok | `absent` | no |
| 5.1 | relation | violated | `unknown_status` | **yes** |
| 5.2 | relation | ok | `absent` | no |
| 5.3 | technique | violated | `technique_violation` | no |
| 6.1 | technique | ok | `absent` | no |
| 6.2 | technique | violated | `technique_violation` | no |
| 8.1 | technique | violated | `technique_violation` | no |
| 8.2 | technique | ok | `absent` | no |
| 8.3 | technique | ok | `absent` | no |
| 8.4 | technique | violated | `technique_violation` | no |

Case 5.1 is the only one whose verdict changes between v1 and v2. The relation is in the bundle, without a polarity.

### From Stage 4 to the score

The tests of `tests/test_issue_1407.py` build the bundle with the real mapping of Stage 4, not by hand:

| Dimension | Written on the relationship | Read back | Used by the score |
|---|---|---|---|
| Polarity | `x_assertion_polarity` | yes | yes: verdict of the negative case, and exclusion of a denied triple from the positive score |
| Period | `start_time`, `stop_time`, when the report gives an exact instant (ADR-0063) | yes | only to tell two opposite statements of distinct periods from a contradiction |
| Modality, epoch, source | `x_assertion_modality`, `x_assertion_epoch`, `x_assertion_source` | yes | no: listed under `unscored` |
| Word of the doubt, name of the third party | not written | — | no |

When a report states a relationship and denies it, the pipeline ships the statement alone and keeps the denial for review
([ADR-0156](../adr/0156-opposite-assertions-are-not-merged.md), #1406). `temporal_split` and `contradictory_same_period` can
therefore only come from a bundle that an analyst or another tool completed.

### What nobody else can reproduce

The gold and the archived bundles hold the text of reports that cannot be redistributed. Outside the maintainer's machine, the
fingerprints identify them and the tests replay the rule on synthetic bundles, but the figures of this page cannot be computed
again.

To replay with another version of the gold, call the function behind the command, which takes its folder:

```python
import json
from pathlib import Path
from evaluation import inhouse
from evaluation.__main__ import _canonical_fn, run_release

run = Path("data/eval/inhouse-runs/<run>")
canonical, _ = _canonical_fn(run_release(json.loads((run / "run.json").read_text(encoding="utf-8"))))
report = inhouse.compare_archived_bundles_v1_v2(run / "bundles", Path("<gold folder>"), canonical)
print([(c["case_kind"], c["v2_outcome"]) for c in report["per_case"]])
```
