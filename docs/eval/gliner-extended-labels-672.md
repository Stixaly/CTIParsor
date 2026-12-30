# GLiNER Extended Labels Offline Evaluation Protocol (#672)

This document describes the standalone offline evaluation harness introduced for
issue #672 (`evaluation/gliner_extended_labels_eval.py` and
`scripts/eval_gliner_extended_labels.py`). It compares the delivered `main`
default (`GLINER_ENTITY_TYPES=identity,location,infrastructure`, PR #1372 /
#977 / [ADR-0098](../adr/0098-stage-2e-asks-its-model.md)) against the
historical 1.1.0 control (`identity,location`), the ADR-0099 CyNER witness
([ADR-0099](../adr/0099-cyner-off-by-default.md)), no-NER and LLM-only
controls, a GLiNER+CyNER combo arm, and unmeasured candidate cyber-NER models.

For repository evaluation discipline, see
[ADR-0060](../adr/0060-evaluation-protocol.md), [README.md](README.md),
[ner-swap-2026-11.md](ner-swap-2026-11.md), and
[campaign-f1-diagnostics-1366.md](campaign-f1-diagnostics-1366.md). For pipeline
stages and configuration variables, see [pipeline.md](../pipeline.md) and
[configuration.md](../configuration.md).

## Offline Honesty Scope

- **Synthetic offline fixture only**: default runs emit
  `source="synthetic_offline_fixture"`, `live_models_executed=False`, and
  `real_llm_executed=False`.
- **Zero live inference or downloads**: no Hugging Face download, no GLiNER or
  CyNER model load, and no LLM API or local server call is executed.
- **No production default change**: `.env.example`, `pipeline/`, `api/`,
  `frontend/`, and `contract/` are untouched.
- **No fabricated candidate scores**: `attack-vector/SecureModernBERT-NER` and
  `cisco-ai/SecureBERT2.0-NER` are explicitly reported as
  `status="not_measured"` with pending checklists unless precomputed
  predictions are supplied via `--input`.

## Arms Compared (Single-Factor Control)

All arms run on the exact same reports with constant LLM, gazetteer, and spaCy
control flags recorded in each arm's `config_snapshot`.

| Arm | Role | Key Parameter Difference |
| --- | --- | --- |
| `gliner_off` | Baseline without specialized NER | `GLINER_ENABLED=false`, `CYNER_ENABLED=false` |
| `cyner_control` | ADR-0099 historical witness | `CYNER_ENABLED=true`, `GLINER_ENABLED=false` (`PranavaKailash/CyNER-2.0-DeBERTa-v3-base`) |
| `gliner_v110_identity_location` | Historical 1.1.0 control | `GLINER_ENTITY_TYPES=identity,location` |
| `gliner_default_extended` | Delivered `main` default | `GLINER_ENTITY_TYPES=identity,location,infrastructure` |
| `candidate_secure_modernbert_ner` | Candidate cyber NER | `attack-vector/SecureModernBERT-NER` (`not_measured` offline) |
| `candidate_securebert2_ner` | Candidate cyber NER | `cisco-ai/SecureBERT2.0-NER` (`not_measured` offline) |
| `gliner_plus_cyner_combo` | Optional synthetic combo arm | `GLINER_ENTITY_TYPES=identity,location,infrastructure`, `CYNER_ENABLED=true` |
| `llm_only_control` | Citation-conditioned Stage 3 witness | `GLINER_ENABLED=false`, `CYNER_ENABLED=false`, citation-conditioned LLM |

### Alignment Note for `cyner_control`

As documented in `pipeline/stage2d_cyner.py` and
[ner-swap-2026-11.md](ner-swap-2026-11.md), Stage 2d ships `Malware` and
`Threat_group` and skips `Organization`, `Indicator`, and `System`. It emits
no native `identity` (targeted sector), `location`, or `infrastructure` labels.
The harness therefore marks all three target types as `status="not_alignable"`
for `cyner_control` while aggregating non-target predictions under
`out_of_scope_counts`.

## Matching Policy and #933 Coordination

- **Strict matching**: one-to-one exact `(entity_type, start, end)` match.
- **Tolerant matching**: one-to-one greedy best-IoU match within the same
  `entity_type` at a fixed pre-read threshold (`overlap_iou_threshold = 0.50`,
  configurable via `--overlap-iou`).
- **Missing annotations (#933)**: if zero reports in a dataset mark a target
  type in `annotated_types`, that type is reported as `status="not_measured"`
  with `status_reason="no_gold_annotations_for_type"`, and the marginal
  `infrastructure` isolation summary stays `status="not_measured"` instead of
  emitting synthetic zeros.
- **Multi-campaign representation (#1366 / #977)**: for reports with two or
  more distinct `campaign_ids`, the harness checks whether each gold campaign
  has at least one strict-matched entity represented per target type.
- **Negative cases**: predictions overlapping (`IoU > 0`) annotated negative
  spans (cited report authors, negated targets, generic prose, reference
  domains) count against `negative_case_fp`.

## Observed Offline Synthetic Results

Produced by:

```bash
python scripts/eval_gliner_extended_labels.py --seed 672 --overlap-iou 0.5
```

- **Reports**: 6 (`train`: 1, `dev`: 3, `internal`: 2; all synthetic)
- **Annotated type coverage**: `identity`: 6, `location`: 6, `infrastructure`: 6
- **Flags**: `source="synthetic_offline_fixture"`,
  `live_models_executed=False`, `real_llm_executed=False`
- **Order invariance**: `checked=True`, `invariant=True`, `max_metric_diff=0.00e+00`

| Arm | Status | Macro Strict F1 | Macro Tol. F1 | Micro Strict F1 | Dedup Lost | Err. Merges | Rel TP/FP | Latency ms | Peak MB | Cost Proxy |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| `gliner_off` | `measured` | 0.3111 | 0.3111 | 0.4000 | 0 | 0 | 7/0 | 167.5 | 680.0 | 1.00 |
| `cyner_control` | `measured` | not_measured | not_measured | not_measured | 0 | 0 | 0/0 | 590.8 | 2650.0 | 1.18 |
| `gliner_v110_identity_location` | `measured` | 0.6471 | 0.6471 | 0.7111 | 0 | 0 | 15/0 | 910.8 | 3430.0 | 1.32 |
| `gliner_default_extended` | `measured` | 0.8971 | 0.9526 | 0.8772 | 1 | 1 | 25/1 | 995.0 | 3500.0 | 1.36 |
| `candidate_secure_modernbert_ner` | `not_measured` | not_measured | not_measured | not_measured | 0 | 0 | not_measured | not_measured | not_measured | not_measured |
| `candidate_securebert2_ner` | `not_measured` | not_measured | not_measured | not_measured | 0 | 0 | not_measured | not_measured | not_measured | not_measured |
| `gliner_plus_cyner_combo` | `measured` | 0.8143 | 0.8619 | 0.7812 | 2 | 4 | 25/2 | 1436.7 | 5460.0 | 1.54 |
| `llm_only_control` | `measured` | 0.8190 | 0.8190 | 0.8085 | 0 | 0 | 19/0 | 1192.5 | 930.0 | 1.65 |

### Marginal Isolation of `infrastructure`

Comparing `gliner_v110_identity_location` to `gliner_default_extended`
(constant LLM/gazetteer/spaCy controls verified):

- **`infrastructure` TP / FP / FN delta**: `+9` / `+3` / `-9`
- **`infrastructure` strict F1 delta**: `+0.7500` (`0.0000` -> `0.7500`)
- **`infrastructure` tolerant F1 delta**: `+0.9167` (`0.0000` -> `0.9167`;
  recovers two boundary-shifted spans at IoU `0.68` and `0.54`)
- **`identity` / `location` strict F1 delta**: `+0.0000` / `+0.0000`
- **Relation TP / FP delta**: `+10` / `+1` (typed `beacons-to`,
  `exfiltrates-to`, `consists-of` unlocked per #977)
- **Multi-campaign representation**: `10/10` vs `6/10`
- **Synthetic resource proxy delta**: `+84.2 ms/report`, `+70.0 MB/report`,
  `+0.04` cost proxy

Note: latency, peak memory, and cost proxy values in the default fixture are
**deterministic synthetic placeholders**, not live CPU/GPU measurements. For
real Stage 2d/2e CPU and RSS measurements on AnnoCTR dev and the in-house set,
see [ner-swap-2026-11.md](ner-swap-2026-11.md).

## Candidate Model Checklists

Both `candidate_secure_modernbert_ner` (`attack-vector/SecureModernBERT-NER`)
and `candidate_securebert2_ner` (`cisco-ai/SecureBERT2.0-NER`) emit pending
checklists in JSON output covering:

1. **License review** (verify upstream license and redistribution terms).
2. **Weight pinning** (exact Hugging Face commit SHA, `safetensors` only).
3. **Label alignment** (explicit map to `identity`, `location`, and
   `infrastructure` before scoring).
4. **Split discipline** (fit thresholds on `train` only; keep `dev` and
   `internal` untouched per [ADR-0060](../adr/0060-evaluation-protocol.md)).
5. **Offline packaging and cost** (CPU/GPU ms/report, peak RSS MB/report,
   offline cache completeness).

## Running the Live Protocol (Future Measurement)

When real annotated reports (including `infrastructure` gold spans under #933)
and pinned model weights are available:

1. Export per-report gold spans, negative cases, relations, and precomputed arm
   outputs into the JSON schema expected by `load_report_fixtures`.
2. Run:

```bash
python scripts/eval_gliner_extended_labels.py \
  --input path/to/live_precomputed_reports.json \
  --seed 672 \
  --overlap-iou 0.5 \
  --json-out /tmp/eval_672.json \
  --markdown-out /tmp/eval_672.md
```

3. Record exact CLI command, model commit SHAs, CPU/GPU device info, peak RSS,
   and wall-clock latency alongside the exported JSON provenance block.
