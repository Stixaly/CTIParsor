# Public benchmark harness (#1156)

Standalone, standard-library-only scoring, dataset conversion, and paired
pipeline-vs-single-call comparison harness implementing the protocol side of
issue #1156 under [ADR-0060](README.md) (`TLP:CLEAR`).

> **Execution status:** Real LLM runs and external dataset downloads were
> **NOT** executed for this deliverable. All scores reported below come from
> deterministic offline synthetic fixtures (`real_llm_executed=false`,
> `datasets_downloaded=false`) and verify harness math, converter rules, and
> integrity checks only.

## Clean-room licensing note

- No code is copied from XTM One. XTM One's aligned scoring helpers under
  `evaluation_metrics/` are Enterprise-licensed and are strictly excluded.
- This module (`evaluation/public_benchmark.py`) and CLI
  (`scripts/eval_public_benchmark.py`) use only the Python standard library and
  CTIParsor's own evaluation conventions.
- External benchmark corpora are never bundled in the repository.

## Metrics and formulas

The harness always reports **per-report mean F1** and **pooled micro-F1** side
by side so results from different aggregation rules are never conflated:

- Per report $i$ with gold set $G_i$ and predicted set $P_i$:
  - $\mathrm{TP}_i = |G_i \cap P_i|$, $\mathrm{FP}_i = |P_i \setminus G_i|$, $\mathrm{FN}_i = |G_i \setminus P_i|$.
  - $F_{1,i} = \frac{2\,\mathrm{TP}_i}{2\,\mathrm{TP}_i + \mathrm{FP}_i + \mathrm{FN}_i}$ (0 when the denominator is 0).
- **Per-report mean F1**: arithmetic mean of $F_{1,i}$ over reports where
  $\mathrm{TP}_i + \mathrm{FP}_i + \mathrm{FN}_i > 0$ (matching
  `evaluation/metrics.py`).
- **Pooled micro-F1**: F1 computed after summing $\mathrm{TP}$, $\mathrm{FP}$,
  and $\mathrm{FN}$ across all reports.
- **95% report-level bootstrap CI**: deterministic percentile bootstrap using
  `random.Random(seed)` (default `seed=1156`, `iterations=2000`), taking the
  2.5th and 97.5th percentile indices of the sorted resampled means.
- **Zero-prediction tracking**: `zero_prediction_reports` explicitly counts
  reports whose predicted item set is empty.
- **Paired pipeline vs single-call delta**: computes
  $\Delta_i = F_{1,i}^{\text{pipeline}} - F_{1,i}^{\text{single\_call}}$ over
  overlapping report IDs only when both runs share the same `model_id`
  (`is_paired=true`).

## Dataset manifests and SHA-256 pinning rules

`verify_dataset_sha256(payload_bytes, expected_sha256)` validates raw archive
or fixture bytes against a pinned lowercase 64-hex-character SHA-256 digest and
raises `ValueError` on mismatch or malformed input. External datasets are
always downloaded outside git and pinned by SHA-256 locally:

| Dataset ID | External Reference | Granularity / Matching | External License | Repo Bundled? |
|---|---|---|---|---|
| `annoctr` | AnnoCTR / Zenodo `16753555` | Parent-level ATT&CK techniques | CC-BY-SA 4.0 | No |
| `tram2_sok` | TRAM2 SoK split | Exact ATT&CK IDs (`T####` / `T####.###`, case-normalized) | Apache-2.0 source, CC-BY-SA 4.0 split | No |
| `azerg` | AZERG (`arXiv:2507.16576`), explicit `version_pin` required | Normalized exact tokens: `ent:<type>:<name>` and `rel:<source>|<rel_type>|<target>` | Apache-2.0 | No |

### Converter contracts

- `convert_tram2_sok_records(records)`: preserves sub-technique precision
  (`T1059.001` never truncates to `T1059`), strips whitespace, uppercases IDs,
  and raises `ValueError` on invalid IDs or missing `report_id` / `gold_ids`.
- `convert_azerg_records(records, version_pin=...)`: requires a non-empty
  `version_pin` so upstream dataset changes cannot silently alter scores.
  Normalizes entity names and `(source, rel_type, target)` triples by
  lowercasing and collapsing internal whitespace.

## Training contamination caveat

Public CTI reports and benchmark corpora (including AnnoCTR, TRAM2, and AZERG)
may appear in LLM pretraining datasets. Treat absolute F1 numbers as regression
checks only; use paired same-model comparisons (`pipeline - single_call`) to
isolate extraction-method gains from model memorization or capacity.

See [support-policy.md](../support-policy.md) for CTIParsor's measurement and
publishing policy.

## Running the CLI

```bash
python scripts/eval_public_benchmark.py --help
python scripts/eval_public_benchmark.py
python scripts/eval_public_benchmark.py --json --out-json /tmp/bench.json --out-md /tmp/bench.md
```

## Observed CLI output (synthetic offline fixtures)

Observed output of `scripts/eval_public_benchmark.py` (`seed=1156`,
`iterations=2000`, `real_llm_executed=False`, `datasets_downloaded=False`,
`TLP:CLEAR`):

| Dataset | Split | System | Model | Per-Report Mean F1 (95% CI) | Pooled Micro-F1 | Reports | Zero-Pred |
|---|---|---|---|---|---:|---:|---:|
| `annoctr` | `test-synthetic` | `ctiparsor-pipeline` | `synthetic-offline-stub` | 0.6667 [0.2500, 1.0000] | 0.7619 | 4 | 1 |
| `annoctr` | `test-synthetic` | `single-call-baseline` | `synthetic-offline-stub` | 0.6060 [0.4500, 0.7679] | 0.6316 | 4 | 0 |
| `tram2_sok` | `test-synthetic` | `ctiparsor-pipeline` | `synthetic-offline-stub` | 0.5000 [0.0000, 1.0000] | 0.6000 | 3 | 1 |
| `tram2_sok` | `test-synthetic` | `single-call-baseline` | `synthetic-offline-stub` | 0.6667 [0.6667, 0.6667] | 0.6667 | 3 | 0 |
| `azerg` | `test-synthetic` | `ctiparsor-pipeline` | `synthetic-offline-stub` | 0.7500 [0.5000, 1.0000] | 0.8000 | 2 | 0 |
| `azerg` | `test-synthetic` | `single-call-baseline` | `synthetic-offline-stub` | 0.5000 [0.5000, 0.5000] | 0.5000 | 2 | 0 |

### Paired pipeline vs single-call delta

| Dataset | Model | Paired | Paired Reports | Delta Per-Report F1 (95% CI) |
|---|---|---|---:|---|
| `annoctr` | `synthetic-offline-stub` | `True` | 4 | +0.0607 [-0.3083, +0.3000] |
| `tram2_sok` | `synthetic-offline-stub` | `True` | 3 | -0.1667 [-0.6667, +0.3333] |
| `azerg` | `synthetic-offline-stub` | `True` | 2 | +0.2500 [+0.0000, +0.5000] |

## External comparability matrix (reference only)

Published external scores are recorded in `REFERENCE_PUBLISHED_SCORES` with
`paired=False` and `directly_comparable=False`. They reflect different models,
non-paired evaluations, or isolated supervised subtasks (for example,
AZERG's reported T4 verb classification F1 is not end-to-end bundle F1).

| System | Published F1 | Model | Paired | Directly Comparable | Reason |
|---|---:|---|---|---|---|
| XTM One (AnnoCTR test, parent, per-report) | 0.6500 | Claude Sonnet 5.5 | `false` | `false` | Different model and non-paired published figure; byte-for-byte split equality unverified. |
| GPT-5.5 single-call (cited by XTM One, AnnoCTR test, parent) | 0.6350 | GPT-5.5 | `false` | `false` | Different model and non-paired external figure cited without confidence interval. |
| CTIParsor sel-test-dcd685e (AnnoCTR test, parent, per-report) | 0.5650 | Qwen3.8 27B local | `false` | `false` | Historical run on a different model (pooled micro-F1 was 0.690; per-report 95% CI 0.468-0.653). |
| ARBITRA (cited by XTM One, AnnoCTR test, parent) | 0.5540 | fine-tuned supervised model | `false` | `false` | Different model family (supervised fine-tune) and non-paired published figure. |
| XTM One (TRAM2 SoK, exact IDs) | 0.3410 | XTM One published benchmark | `false` | `false` | Different model and non-paired published figure; clean-room converter scores exact IDs only. |
| SoK TTP USENIX Security 2025 (TRAM2) | 0.7055 | RoBERTa (fine-tuned) | `false` | `false` | Supervised fine-tuned model; not paired with a general-purpose LLM pipeline. |
| SoK TTP USENIX Security 2025 (AnnoCTR) | 0.6275 | CySecBERT (fine-tuned) | `false` | `false` | Supervised fine-tuned model; not paired with a general-purpose LLM pipeline. |
| AZERG RAID 2025 T4 verb classification (arXiv:2507.16576) | 0.8460 | fine-tuned subtask model | `false` | `false` | Isolated supervised subtask F1, not end-to-end bundle F1, and non-paired. |
