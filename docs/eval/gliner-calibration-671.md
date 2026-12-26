# GLiNER Per-Label Calibration and Windowing Harness (#671)

`evaluation/gliner_calibration.py` and `scripts/eval_gliner_calibration.py`
provide a standalone, pure-stdlib evaluation harness for Stage-2e GLiNER
per-label threshold calibration and windowing comparisons under
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0051](../adr/0051-calibrated-ner-thresholds.md), and
[ADR-0098](../adr/0098-stage-2e-asks-its-model.md).

> **Important:** Real GLiNER and real LLM runs were **NOT** executed for #671,
> and **NO** default in `pipeline/stage2e_gliner.py` was modified. All metrics
> below come from the deterministic offline synthetic fixture
> (`source="synthetic_offline_fixture"`, `real_llm_executed=False`,
> `real_gliner_executed=False`).

## Inventoried `stage2e_gliner` Settings (Read-Only)

The harness mirrors the active configuration and post-prediction filters of
[`pipeline/stage2e_gliner.py`](../../pipeline/stage2e_gliner.py) without
importing heavy model dependencies. `tests/test_issue_671.py` verifies parity
against the source AST.

| Setting | Value | Notes |
|---|---|---|
| `GLINER_MODEL` | `urchade/gliner_large-v2.1` | Default zero-shot NER model |
| `GLINER_THRESHOLD` | `0.40` | Default per-type fallback cutoff (ADR-0051) |
| `GLINER_ENABLED` | `true` | Stage default |
| `GLINER_ENTITY_TYPES` (`main` default) | `identity,location,infrastructure` | Active default (ADR-0098 / #977) |
| `GLINER_ENTITY_TYPES` (`1.1.0` reference) | `identity,location` | Recorded alongside `main` default |
| `GLINER_CHUNK_TOKENS` / overlap | `320` / `64` | Token windows under `384`-token limit (#1245) |
| `GLINER_CHUNK_CHARS` / overlap | `1600` / `200` | Fallback char windows (`min_chunk_chars=400`) |
| `GLINER_UNREAD_WARN_RATIO` | `0.05` | Stage note threshold for unread share |
| `GLINER_BATCH_SIZE` | `4` | Batched inference chunk count |
| Inference flags | `flat_ner=True`, `multi_label=False` | Passed to `_ask_batch` / `_ask_chunk` |
| Post-prediction filters | `unknown_label_drop`, `min_length_3`, `per_type_score_cutoff`, `bare_version_numeric_reject` (`\d[\d.\-]*\d?`), `case_insensitive_type_dedup`, `deny_list_override` | Toggleable in `FilterConfig`; `FilterConfig.disabled()` preserves raw inputs verbatim |
| High-precision merge sources | `gazetteer`, `cyner`, `ioc` | Override GLiNER only for `malware`, `threat_actor` |

## One-Prediction–One-Mention Matching Rules

Before computing precision–recall curves or fitting thresholds,
`match_one_to_one()` pairs predictions and gold mentions strictly one-to-one on
`(doc_id, normalized_label, start, end, normalized_text)`:

- **Nested mentions:** overlapping spans with different normalized text or
  different labels remain distinct (e.g., `Central Bank of Freedonia` vs
  `Freedonia`).
- **Acronyms:** exact short spans (e.g., `ECB`, `USA`) match independently
  without colliding with expanded forms.
- **Homonyms:** identical text at non-overlapping offsets (e.g., `Delta` at
  `50..55` vs `150..155`) stays distinct across deduplication and matching.
- **Cross-window overlapping spans (#1711):** duplicate predictions sharing
  `(doc_id, split, window_mode, fusion_scope, normalized_label, normalized_text)`
  with overlapping offsets collapse to a single normalized prediction keeping
  the highest confidence score, preventing overcounting.
- **Empty labels and batch outputs:** blank labels are counted explicitly in
  `empty_label_count` and dropped only when allowlist filtering is enabled;
  batch IDs are preserved across merged predictions.
- **Disabled-filter equivalence:** `FilterConfig.disabled()` disables all
  post-filters and cross-window deduplication so output matches input exactly.

## Windowing and Fusion-Scope Isolation

Legacy character chunking (`char`) and token windowing (`token`, #1245 / #1341)
are reported in `windowing_comparison` at the **fixed default threshold
`0.40`**, separately from threshold calibration and separately from
Stage-3/STIX-bundle fusion (`gliner_only` vs `stix_bundle`).

Optional runtime telemetry (`latency_ms`, `peak_memory_mib`, `unread_ratio`,
`truncated_chunks`) explicitly distinguishes `None` (rendered as `N/A`,
unavailable) from measured zero (`0` / `0.0000`).

## ADR-0060 Split Discipline and `#672` Handoff Contract

`fit_threshold_adr0060()` enforces strict split separation:

- Thresholds may only be learned on `train`.
- Evaluation runs on `dev`.
- Attempting to fit on `internal` holdout (or any non-`train` split) raises
  `ValueError`.
- Labels with fewer than `min_support` positive `train` mentions (including
  zero-support labels) emit `no_defensible_threshold=True`,
  `learned_threshold=None`, an explicit Wilson 95% interval (`None` when
  denominator is zero), and `handoff_issue="#672"`.

## CLI Usage

```bash
python scripts/eval_gliner_calibration.py
python scripts/eval_gliner_calibration.py --json
python scripts/eval_gliner_calibration.py --input path/to/input.json --out-json report.json --out-md report.md
```

## Observed Synthetic CLI Output

Generated by [`scripts/eval_gliner_calibration.py`](../../scripts/eval_gliner_calibration.py)
using offline synthetic fixtures (`real_llm_executed=False`,
`real_gliner_executed=False`):

Schema: `ctiparsor-gliner-calibration/1` | Source: `synthetic_offline_fixture` | `real_llm_executed=False` | `real_gliner_executed=False`

- Empty labels observed: `1`
- Cross-window dedup (#1711): `2` duplicates collapsed (`48` -> `46`)
- Disabled-filter equivalence: `exact_preservation=True` (`51` -> `51`)

### Per-Label Calibration and #672 Handoff

| Label | Type | Active | Train | Dev | Holdout | Dedup | Threshold | Dev P | Dev R | Dev F1 | Train Recall 95% CI | Status |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| `malware family` | `malware` | no | 0 | 0 | 0 | 0 | N/A | N/A | N/A | N/A | N/A | `no_defensible_threshold` -> #672 (zero_support_in_train) |
| `threat actor group` | `threat_actor` | no | 0 | 0 | 0 | 0 | N/A | N/A | N/A | N/A | N/A | `no_defensible_threshold` -> #672 (zero_support_in_train) |
| `targeted sector` | `identity` | yes | 6 | 5 | 1 | 1 | 0.61 | 1.0000 | 1.0000 | 1.0000 | [0.6097, 1.0000] | defensible |
| `targeted country` | `location` | yes | 6 | 4 | 1 | 1 | 0.54 | 1.0000 | 0.7500 | 0.8571 | [0.6097, 1.0000] | defensible |
| `attack campaign` | `campaign` | no | 0 | 0 | 0 | 0 | N/A | N/A | N/A | N/A | N/A | `no_defensible_threshold` -> #672 (zero_support_in_train) |
| `attack infrastructure` | `infrastructure` | yes | 2 | 2 | 0 | 0 | N/A | 1.0000 | 1.0000 | 1.0000 | [0.0000, 0.6576] | `no_defensible_threshold` -> #672 (support_below_minimum:2<5) |

### Windowing and Fusion-Scope Comparison (Fixed Threshold 0.40)

| Window | Scope | Split | Raw | Deduped | Dup Removed | TP/FP/FN | P | R | F1 | Latency (ms) | Mem (MiB) | Unread | Truncated |
|---|---|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `char` | `gliner_only` | `dev` | 6 | 6 | 0 | 6/0/5 | 1.0000 | 0.5455 | 0.7059 | 118.0 | 296.0 | 0.1400 | 2 |
| `token` | `gliner_only` | `dev` | 15 | 13 | 2 | 11/2/0 | 0.8462 | 1.0000 | 0.9167 | 142.5 | N/A | 0.0000 | 0 |
| `token` | `gliner_only` | `internal` | 2 | 2 | 0 | 2/0/0 | 1.0000 | 1.0000 | 1.0000 | N/A | N/A | N/A | N/A |
| `token` | `gliner_only` | `train` | 17 | 17 | 0 | 14/2/0 | 0.8750 | 1.0000 | 0.9333 | N/A | N/A | N/A | N/A |
| `token` | `stix_bundle` | `dev` | 8 | 8 | 0 | 8/0/3 | 1.0000 | 0.7273 | 0.8421 | 165.0 | 324.0 | 0.0000 | 0 |

## Limitations

- Synthetic fixtures exercise harness invariants only; they are **not** evidence
  of production GLiNER accuracy or recommended production threshold changes.
- `real_gliner_executed=False` and `real_llm_executed=False`.
- Pipeline defaults in `pipeline/stage2e_gliner.py` remain unchanged.
- See [README.md](README.md) for the full evaluation protocol.
