# Chunk Signal Filter Evaluation Harness (#971)

`evaluation/chunk_signal_filter.py` and `scripts/eval_chunk_signal_filter.py`
provide a standalone, pure-stdlib evaluation harness for comparing five
`chunk_has_signals` selection variants side by side and emitting a visible
discarded-chunk ledger under [ADR-0060](../adr/0060-evaluation-protocol.md) and
[README.md](README.md).

> **Important:** No real LLM calls were executed for #971
> (`real_llm_executed=False`), and **no live changes** were made to
> `pipeline/orchestrator.py`, `pipeline/stage3_llm.py`, or `frontend/src/`.
> All numbers below come from the bundled offline synthetic fixture
> (`source="synthetic_offline_fixture"`). Replay on AnnoCTR dev and archived
> internal chunk exports remains pending.

## Scope and baseline mirrored

The `baseline_length_first` variant mirrors the current decision order of
`chunk_has_signals` in `pipeline/orchestrator.py` (see also
[pipeline.md](../pipeline.md)):

1. Reject any chunk whose stripped length is below `min_length` (default `200`
   characters), even when regex observables or known document entity names are
   present.
2. Keep the chunk if `chunk_ents` is non-empty (observable detected).
3. Keep the chunk if any document `known_values` entry appears as a
   case-insensitive substring of the chunk text.
4. Otherwise skip the chunk with reason `no_signal`.

Live gating in `pipeline/orchestrator.py`, Stage 3 enrichment in
`pipeline/stage3_llm.py`, and analyst UI surfacing are intentionally **outside**
this PR.

## Selection variants compared

Each variant is evaluated independently on the exact same chunk set:

| Variant | Decision rule |
|---|---|
| `baseline_length_first` | Length check first (`len(text.strip()) < min_length` rejects even with observables or known names), then `chunk_ents`, then `known_values`. |
| `signals_before_length` | Checks `chunk_ents` and `known_values` *before* enforcing `min_length`, preserving short chunks that carry concrete signals. |
| `domain_triggers` | Extends `signals_before_length` with word-boundary CTI domain nouns (`group`, `malware`, `campaign`, `backdoor`, `attributed`, ...) and threat-action verbs (`deployed`, `compromised`, `exfiltrated`, `targeted`, `operated`, ...). |
| `section_aware_965` | Applies #965 section-type awareness: always skips `references`, `bibliography`, and `cover`; always keeps `narrative` and `technical_analysis`; falls back to `domain_triggers` for other/unknown sections. |
| `threat_activity_scorer` | Deterministic rule-based scorer combining observables (`+3.0`), known names (`+2.5`), domain nouns (`+1.5` / `+2.0`), action verbs (`+1.5` / `+2.0`), priority sections (`+1.0`), excluded sections (`-4.0`), substantial length (`+0.5`), and very-short no-signal penalty (`-1.5`), compared against `--scorer-threshold` (default `2.0`). Returns both score and `matched_features`. |

## Commands

Run on the bundled synthetic offline fixture:

```bash
python scripts/eval_chunk_signal_filter.py
python scripts/eval_chunk_signal_filter.py --json
python scripts/eval_chunk_signal_filter.py --scorer-threshold 1.5
python scripts/eval_chunk_signal_filter.py --out-json /tmp/csf.json --out-md /tmp/csf.md
```

Replay on an offline JSON export (AnnoCTR dev or archived internal chunks):

```bash
python scripts/eval_chunk_signal_filter.py --input path/to/chunks.json --json
```

Accepted JSON input shapes:

- A top-level JSON array of chunk objects (`doc_id`, `chunk_id`, `text`, and
  optional `section_type`, `chunk_ents`, `known_values`, `gold_entities`,
  `gold_relations`, `gold_techniques`, `note`).
- A JSON object containing `"chunks"` plus optional `"source"`,
  `"real_llm_executed"`, and `"known_values_by_doc"` mapping `doc_id` to a list
  of document-level known entity names.

## Synthetic benchmark results

Corpus denominators: `2` documents (`doc-alpha`, `doc-beta`), `11` chunks, `9`
gold entities, `6` gold relations, `6` gold techniques (`min_length=200`,
`scorer_threshold=2.0`, `real_llm_executed=false`).

| Variant | Kept | Skipped | Dropped Share | Extra LLM Calls vs Baseline | Exclusive Entity Loss | Exclusive Relation Loss | Exclusive Technique Loss |
|---|--:|--:|--:|--:|--:|--:|--:|
| `baseline_length_first` | 2/11 | 9 | 81.8% | +0 | 5/9 (55.6%) | 4/6 (66.7%) | 4/6 (66.7%) |
| `signals_before_length` | 4/11 | 7 | 63.6% | +2 | 3/9 (33.3%) | 2/6 (33.3%) | 2/6 (33.3%) |
| `domain_triggers` | 8/11 | 3 | 27.3% | +6 | 1/9 (11.1%) | 1/6 (16.7%) | 1/6 (16.7%) |
| `section_aware_965` | 6/11 | 5 | 45.5% | +4 | 0/9 (0.0%) | 0/6 (0.0%) | 0/6 (0.0%) |
| `threat_activity_scorer` | 5/11 | 6 | 54.5% | +3 | 1/9 (11.1%) | 1/6 (16.7%) | 1/6 (16.7%) |

Key observations on the synthetic fixture:

- `signals_before_length` rescues both short high-value chunks (`c2-short-ioc`
  and `c3-short-known`) for `+2` LLM calls relative to `baseline_length_first`.
- `domain_triggers` rescues the new-actor narrative (`c4-new-actor-narrative`)
  with zero observables and zero known names, but also triggers on `c1-cover`,
  `c7-refs`, and `c8-bib-only` (`+6` calls total).
- `section_aware_965` drops `cover`, `references`, and `bibliography` even when
  they contain CTI trigger words, keeps both `narrative` passages, and reaches
  `0.0%` exclusive loss across entities, relations, and techniques for `+4`
  calls.
- `threat_activity_scorer` drops `cover`, `references`, and `bibliography` via
  its `-4.0` section penalty and skips the subtle trigger-free narrative
  (`c9-narrative-no-triggers`, score `1.50 < 2.00`) for `+3` calls; lowering
  `--scorer-threshold` to `1.5` retains `c9-narrative-no-triggers` as well.
- `c6-redundant-short` is skipped by every variant with zero exclusive loss
  because its gold items also appear in `c5-main-kept` within `doc-alpha`.

## Metric definitions and denominators

- **`dropped_chunk_share`**: `skipped_chunks / total_chunks` (`0.0` when
  `total_chunks == 0`).
- **`extra_llm_calls_vs_baseline`**: `kept_chunks - baseline_kept_chunks`, where
  baseline is `baseline_length_first`.
- **Exclusive loss (`entities_loss`, `relations_loss`, `techniques_loss`)**:
  Scoped per `(doc_id, gold_item)`. A gold item counts as exclusively lost only
  when it appears in at least one skipped chunk of `doc_id` and in **no** kept
  chunk of that same `doc_id`. `exclusive_loss_share` is
  `exclusive_lost / total_gold` (`0.0` when `total_gold == 0`). Items duplicated
  across multiple skipped chunks in the same document are counted once in the
  summary denominator and listed on each skipped chunk carrying them.

## Discarded-chunk ledger schema (#1148, #1381)

Every variant report includes a full `discarded_ledger` array containing one
record per skipped chunk so analysts and downstream audits (#1148, #1381) can
inspect exactly what was withheld without modifying live pipeline stages:

| Field | Type | Description |
|---|---|---|
| `doc_id` | `str` | Source document identifier. |
| `chunk_id` | `str` | Chunk identifier within the document. |
| `section_type` | `str` | Normalized section label (e.g. `cover`, `references`, `narrative`, `unknown`). |
| `char_len` | `int` | Stripped character length of the chunk. |
| `reason` | `str` | Deterministic reason code explaining why the chunk was skipped. |
| `preview` | `str` | Whitespace-collapsed preview capped at 160 characters. |
| `exclusive_gold_entities` | `list[str]` | Gold entities present only in skipped chunks of this document. |
| `exclusive_gold_relations` | `list[str]` | Gold relations present only in skipped chunks of this document. |
| `exclusive_gold_techniques` | `list[str]` | Gold techniques present only in skipped chunks of this document. |
| `score` | `float \| null` | Numeric score for `threat_activity_scorer`, `null` for rule variants. |
| `matched_features` | `list[str]` | Explainable feature strings emitted by the scorer when applicable. |

## Caveats

- `real_llm_executed` is `false`: this harness evaluates pre-LLM selection
  rules and does not measure downstream extraction precision/recall or token
  cost.
- Synthetic fixture results validate harness mechanics and explainability, not
  production recall on real threat reports. Replaying AnnoCTR dev and internal
  archived chunks is required before deciding whether to change
  `pipeline/orchestrator.py`.
- Because `section_aware_965` relies on `section_type` labels, upstream section
  classification errors (#965) will directly affect its recall and skip rate.
