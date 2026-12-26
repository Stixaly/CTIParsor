# ATT&CK Competing-Technique Quote Discrimination (#1409)

`evaluation/ttp_discrimination_eval.py` and `scripts/eval_ttp_discrimination.py`
provide a standalone, pure-stdlib offline harness for diagnosing how Stage 3f
selection handles competing ATT&CK candidates, quote span verification,
explicitly cited ATT&CK IDs, and decoupled `subtechnique-of` policy decisions.
Related context: [ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0072](../adr/0072-ttp-retrieve-then-select.md),
[ADR-0082](../adr/0082-what-the-model-could-not-decide-waits-for-an-analyst.md),
[ttp-exact-id-935-981.md](ttp-exact-id-935-981.md), and [README.md](README.md).

> **Offline only:** Default runs execute against bundled synthetic fixtures with
> `source="synthetic_offline_fixture"` and `real_llm_executed=False`. No live
> LLM calls were executed and no pipeline defaults were modified. A blind
> sub-technique development sample from real reports remains pending before any
> production default change.

## CLI usage

Print the Markdown summary on the bundled synthetic fixtures:

```bash
python scripts/eval_ttp_discrimination.py
```

Emit JSON to stdout and save both JSON and Markdown artifacts:

```bash
python scripts/eval_ttp_discrimination.py --json --out-json /tmp/ttp_1409.json --out-md /tmp/ttp_1409.md
```

Evaluate an archived JSON payload:

```bash
python scripts/eval_ttp_discrimination.py --input path/to/ttp_cases.json --json
```

Malformed or missing input files print a concise message to `stderr` and exit
with code `1`.

## Competition taxonomy

Cases where the gold technique was retrieved among competing candidates are
classified deterministically into four categories:

- `cross_domain`: competing candidates span multiple ATT&CK domains (for
  example `enterprise` vs `ics`).
- `parent_vs_subtechnique`: competing candidates include both a parent
  technique and one of its sub-techniques.
- `sibling_techniques`: competing candidates include two distinct
  sub-techniques sharing the same parent without the parent being paired.
- `no_relevant_candidate`: no gold technique exists or the gold technique is
  absent from the recorded candidate set.

## Candidate trace schema (#981)

Each evaluation case records candidate entries across three statuses:

- `proposed`: retrieved or proposed candidate prior to final selection.
- `presented`: candidate included in the Stage 3f prompt.
- `omitted`: candidate excluded before selection with an explicit reason (for
  example `prompt_budget_trimmed_981`, `retrieval_cap_40`, or `low_rank`).

Aggregate summaries report `proposed`, `presented`, `omitted`,
`gold_presented`, and `gold_omitted`.

## Quote span verification

`verify_quote_span()` checks every proposed quote directly against the exact
`source_text`:

1. Case-insensitive exact substring search (`match_mode="exact_ci"`).
2. Whitespace-normalized regex fallback (`match_mode="whitespace_normalized_ci"`)
   so wrapped lines still return exact `[match_start, match_end)` character
   offsets in the original text.
3. Discriminating-term check within the matched span, recording
   `discriminating_terms_found`, `discriminating_terms_missing`, and
   `detail_verified`.

Fabricated details fail `quote_verified` (and `detail_verified`), while generic
quotes that match the text without discriminating sub-technique words set
`quote_verified=True` and `detail_verified=False`.

## Explicit ATT&CK ID preservation and decoupled `subtechnique-of` policy

- **Explicit IDs:** ATT&CK IDs written verbatim in `source_text` (matching
  `\bT\d{4}(?:\.\d{3})?\b`, such as `T1053.005`) are extracted and preserved
  with their evidence across all selection arms regardless of fallback policy.
- **Decoupled `subtechnique-of` (#976/#1034):** STIX `subtechnique-of`
  relationship emission is tracked as an explicit policy field
  (`subtechnique_of_policy`: `"abstain"` or `"deferred_976_1034"`, default
  `"deferred_976_1034"`) with `subtechnique_of_emitted=False`. Parent fallback
  never implicitly enables or disables `subtechnique-of` emission.

## Selection arms

Three arms are compared on the same cases and candidate traces:

1. `baseline_current`: keeps the baseline proposed ATT&CK ID as emitted.
2. `parent_fallback_1178`: falls back to an offered parent when the proposed ID
   is a sub-technique (unless explicitly cited verbatim in the source text).
3. `quote_discriminating_detail`: retains a sub-technique when its
   discriminating terms are verified in the source quote span; otherwise falls
   back to an offered parent or routes the case to `needs_review`.

Every arm reports `direct_quote_support_rate`, `exact_id_accuracy`,
`parent_recall`, `lost_correct_subtechniques`, `needs_review_count`,
`extra_calls`, and explicit ID preservation counts, always with explicit
denominators. Empty denominators emit `None` in JSON and `not_measurable (0/0)`
in Markdown.

## `#960` verifier-bench handoff

`TTPDiscriminationReport.to_verifier_cases()` and the module-level helper
`to_verifier_cases()` export cases using `format="verifier-bench/1"` alongside
quote-verification offsets, competition type, explicit IDs, candidate trace
entries, and `subtechnique_of_policy`, allowing shared inspection with the
Stage 3f verifier bench.

## Synthetic fixture results (`real_llm_executed=False`)

| Arm | Direct quote support | Exact ID accuracy | Parent recall | Lost correct subs | Needs review | Extra calls | Explicit IDs kept |
|---|---|---|---|---:|---:|---:|---|
| `baseline_current` | 0.5714 (4/7) | 0.6667 (4/6) | 1.0000 (6/6) | 0/4 | 0 | 0 | 1/1 |
| `parent_fallback_1178` | 0.7143 (5/7) | 0.6667 (4/6) | 1.0000 (6/6) | 1/4 | 0 | 0 | 1/1 |
| `quote_discriminating_detail` | 1.0000 (5/5) | 0.8333 (5/6) | 0.8333 (5/6) | 0/4 | 2 | 0 | 1/1 |

On the 7 synthetic cases (`3` `parent_vs_subtechnique`, `2`
`sibling_techniques`, `1` `cross_domain`, `1` `no_relevant_candidate`),
`parent_fallback_1178` fixes the generic-quote over-specification but drops the
verified `T1059.001` sub-technique (`1/4` lost). `quote_discriminating_detail`
keeps verified sub-techniques (`0/4` lost), falls back on generic quotes, and
routes unverified/irrelevant cases to `needs_review`.

## Limitations

- Offline evaluation harness only: `real_llm_executed=False` by default and no
  live model calls are made.
- Synthetic results validate harness invariants and do not measure real-world
  ATT&CK F1.
- A blind sub-technique development sample from real reports remains pending
  before altering `pipeline/stage3f_ttp_select.py` defaults.
- STIX `subtechnique-of` emission remains decoupled under `#976`/`#1034`.
