# Polarity-aware negative relation scoring (issue #1407)

Scoring version: `v2-polarity-1407` (`evaluation.inhouse.NEGATIVE_SCORING_VERSION`).

Per [ADR-0119](../adr/0119-the-assertion-status-of-a-relationship.md), an explicitly denied relationship stays in the exported STIX bundle with `x_assertion_polarity="denied"` rather than being dropped. Legacy v1 negative scoring treated *any* presence of a gold negative triple as a violation, so a properly denied claim was penalized identically to an erroneous affirmation.

## Backward compatibility

- `evaluation.bundle.project()` keeps `relations` in its historical `{source, type, target}` shape and adds a parallel `relation_assertions` list (same index order) carrying `polarity`, `raw_polarity`, `assertion_status`, `assertion_attribution`, `start_time`, and `stop_time`.
- `evaluation.inhouse.score()` and `evaluation.inhouse.score_bundle()` keep `out["negatives"]` and `out["relations"]` unchanged (legacy v1 semantics).
- New fields emitted alongside the legacy ones:
  - `out["negatives_v2"]`: polarity-aware negative scoring (`version`, `cases`, `violated`, `properly_denied`, `absent`, `unknown_status`, `contradictory`, `temporal_split`, `details`).
  - `out["relations_polarity"]` (when `"relations"` is in `doc.layers`): positive relation scores excluding triples whose assertions are solely `"denied"`, plus `excluded_denied` and `delta_vs_legacy` (`tp`, `fp`, `fn` deltas relative to `out["relations"]`).

## Polarity propagation and alias merging

`evaluation.bundle.project()` normalizes `x_assertion_polarity` (strip + lowercase) into `"affirmed"`, `"denied"`, `"hypothetical"`, `"uncertain"`, or `None` when absent or unrecognized. The raw lowercased value is preserved in `raw_polarity` for diagnostics. `x_assertion_status`, `x_assertion_attribution`, `start_time`, and `stop_time` are propagated as trimmed strings or `None`.

In `evaluation.inhouse`, assertions are grouped as a list/multiset per normalized `(source, type, target)` triple *after* alias resolution (`end(source)`, `type`, `end(target)`). Multiple assertions on the same triple are never overwritten, whether they originate from the same entity name or from distinct aliases.

## Negative case taxonomy (`case_kind`)

Each entry in `gold["negatives"]` is tagged with:

- `explicit_denial`: when the gold entry explicitly marks a denial (`denial=True`, `polarity == "denied"`, `kind_detail == "explicit_denial"`, or `reason` mentioning explicit denial / denied).
- `absent_or_ungrounded`: default when the entry does not carry an explicit denial marker (including legacy entries that carry only `why`; see `evaluation/negative_cases.py` for the curated context table used in issue #670).

## Outcome states (`negatives_v2.details[*].outcome`)

For each negative relation case:

| Outcome | Condition | Counted in `violated`? |
|---|---|---|
| `absent` | Normalized triple is not present in predictions (or the gold entry has an incomplete triple). | No |
| `affirmed_violation` | Triple is present with `"affirmed"` polarity (and no `"denied"` assertion). | Yes |
| `properly_denied` | Triple is present with `"denied"` polarity (and no `"affirmed"` assertion), matching ADR-0119. | No |
| `temporal_split` | Both `"affirmed"` and `"denied"` assertions exist, all with non-empty `(start_time, stop_time)` windows and disjoint periods between affirmed and denied assertions. | No |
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

Archived bundle replay was **not** run in this checkout because `data/eval/inhouse` is not present in the worktree. To run it locally where the gold and archived bundles exist:

```bash
python -c '
import json
from pathlib import Path
from evaluation import inhouse
report = inhouse.compare_archived_bundles_v1_v2(
    Path("data/eval/inhouse-runs/<run>/bundles"),
    Path("data/eval/inhouse"),
    lambda t: t,
)
print(json.dumps(report["summary"], indent=2))
'
```
