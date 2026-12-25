# Stage Ablation Matrix Harness (#1424)

`evaluation/ablation_matrix.py` and `scripts/run_ablation_matrix.py` define a
standalone, pure-stdlib reporting and validation harness for controlled
single-stage pipeline ablations under [ADR-0060](../adr/0060-evaluation-protocol.md)
and [README.md](README.md).

> **Important:** Real-LLM ablation runs were **NOT** executed for #1424, and
> **NO** pipeline defaults were changed. Every table below is produced from the
> curated offline synthetic fixture (`source="synthetic_offline_fixture"`,
> `real_llm_executed=False`).

## Stage inventory

The harness separates non-disableable pipeline invariants from disableable
stages and passes (see [pipeline.md](../pipeline.md) and
[support-policy.md](../support-policy.md)). Every entry in the harness
inventory carries `default_enabled=True`: zero stages are disabled by default
by this harness.

| Stage ID | Disableable | Harness Default Enabled | Dependencies | References |
|---|---|---|---|---|
| `stage1_ingestion` | no | `true` | — | ADR-0059, ADR-0060 |
| `stage2_regex_iocs` | no | `true` | — | ADR-0059, ADR-0060 |
| `stage3b_quote_validation` | no | `true` | — | ADR-0059, ADR-0060 |
| `stage5_stix_validation` | no | `true` | — | ADR-0059, ADR-0094 |
| `security_egress_guards` | no | `true` | — | ADR-0094 |
| `2b_gazetteer` | yes | `true` | `stage1_ingestion` | ADR-0060 |
| `2c_ttp_semantic` | yes | `true` | `stage1_ingestion` | ADR-0060 |
| `2d_cyner` | yes | `true` | `stage1_ingestion` | ADR-0060 |
| `2e_gliner` | yes | `true` | `stage1_ingestion` | ADR-0060 |
| `3d_verify` | yes | `true` | `stage1_ingestion`, `stage3b_quote_validation` | ADR-0060 |
| `3doc_relations` | yes | `true` | `stage1_ingestion`, `stage3b_quote_validation` | ADR-0060 |
| `4b_reference_edges` | yes | `true` | `stage1_ingestion`, `stage2_regex_iocs` | #666, #1035, ADR-0060 |
| `4b_comention_marking` | yes | `true` | `stage1_ingestion`, `stage2_regex_iocs` | #667, #1174, ADR-0135, ADR-0101, ADR-0060 |

*Note on production opt-in flags:* In production code
(`pipeline/stage4b_graph_completion.py`), `completion.reference` (#666 /
PR #1035 / ADR-0106) and `completion.comention_identify` (#667 / PR #1174 /
[ADR-0135](../adr/0135-comention-edges-are-identified-inferences.md)) are
opt-in flags that default to `false`. This harness models both passes as
explicitly enabled in its baseline inventory (`default_enabled=True`) so that
neither is silently omitted or conflated when measuring ablations.

## Verification and exclusion rules

`validate_ablation_variant()` never trusts requested flags alone. A variant is
marked `valid_comparison=False` with an explicit `exclusion_reason` and `null`
deltas whenever any of the following checks fails:

1. **Explicit caller exclusion** — e.g. `missing_gold_annotations:#933`.
2. **Unknown stage or non-disableable invariant** — any attempt to disable
   `stage1_ingestion`, `stage2_regex_iocs`, `stage3b_quote_validation`,
   `stage5_stix_validation`, or `security_egress_guards`.
3. **Single-stage isolation** — when `require_single_stage=True` (default),
   disabling anything other than exactly one distinct stage is rejected.
4. **Dependency violation** — disabling a stage required by another active
   stage in the inventory is rejected.
5. **ADR-0060 split discipline** — only `dev` and `reference` splits are
   accepted, and `variant.split` must match `baseline.split`. Tuning and
   ablation selection remain confined to `dev`; `reference` stays separated.
6. **Configuration parity** — `document_set_id`, `model_id`, and
   `settings_fingerprint` (covering non-ablated settings) must match baseline.
7. **Execution-report verification** — `execution_report` must be non-empty,
   confirm every non-disableable invariant actually ran (`ran=True`, status
   `ran`/`ok`), confirm every declared disabled stage was observed with
   `ran=False`, reject any stage whose `status == "failed"`, and reject any
   incompatible cache reuse (`cache_reused=True` and `cache_compatible=False`).

## Separate Stage 4b passes and ADR-0135 / #933 audit

Two distinct Stage 4b mechanisms are tracked separately:

- **`4b_reference_edges`** (#666, PR #1035): MITRE ATT&CK curated reference
  grounding edges. Disabling removes external reference edges and measures the
  change in `relations` precision, recall, F1, and `review_load`.
- **`4b_comention_marking`** (#667, PR #1174,
  [ADR-0135](../adr/0135-comention-edges-are-identified-inferences.md),
  [ADR-0101](../adr/0101-the-targets-product-needs-one-actor.md)): provenance
  stamping for single-actor `actor x target` co-mention edges. Disabling leaves
  the bundle's TP/FP/FN unchanged while increasing `unmarked_inferences` in
  `ComentionAuditMetrics`.

Per issue #933, `ComentionAuditMetrics` keeps `missing_annotation_count`
strictly separate from `unmarked_inferences` so missing gold annotations are
never counted as unmarked inference failures or false positives.

## CLI usage

```bash
python scripts/run_ablation_matrix.py
python scripts/run_ablation_matrix.py --json
python scripts/run_ablation_matrix.py --out-json matrix.json --out-md matrix.md
```

## Observed synthetic CLI output

Generated by running `scripts/run_ablation_matrix.py` (offline fixture only;
`real_llm_executed=False`):

Schema: `ctiparsor-ablation/1` | Source: `synthetic_offline_fixture` | `real_llm_executed=False`

> Caveat: Synthetic offline fixture only. Real LLM runs were NOT executed, and zero stages are disabled by default.

### Baseline Variability

- Reference baseline: `baseline-dev-r1`
- Runs: 2
- Micro-F1 min / max / mean / spread: 0.7554 / 0.7609 / 0.7581 / 0.0055
- Cost spread (ms): 18.00

### Variant Deltas

| Variant | Disabled | Split | Valid | Layer | P | R | F1 | +TP / -TP | Review Load | Delta Cost (ms) | Delta LLM | Delta Mem (MiB) | Co-mention Unmarked / Missing (#933) | Reason |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `ablate-2b_gazetteer` | `2b_gazetteer` | `dev` | yes | `entities` | 0.8372 | 0.7826 | 0.8090 | +0/-8 | 86 | -30.00 | +0 | -46.00 | 0 / 4 | - |
| `ablate-2b_gazetteer` | `2b_gazetteer` | `dev` | yes | `relations` | 0.5714 | 0.6000 | 0.5854 | +0/-2 | 42 | -30.00 | +0 | -46.00 | 0 / 4 | - |
| `ablate-2b_gazetteer` | `2b_gazetteer` | `dev` | yes | `ttps` | 0.7083 | 0.7727 | 0.7391 | +0/-0 | 48 | -30.00 | +0 | -46.00 | 0 / 4 | - |
| `ablate-2c_ttp_semantic` | `2c_ttp_semantic` | `dev` | yes | `entities` | 0.8163 | 0.8696 | 0.8421 | +0/-0 | 98 | -210.00 | +0 | -256.00 | 0 / 4 | - |
| `ablate-2c_ttp_semantic` | `2c_ttp_semantic` | `dev` | yes | `relations` | 0.5652 | 0.6500 | 0.6047 | +0/-0 | 46 | -210.00 | +0 | -256.00 | 0 / 4 | - |
| `ablate-2c_ttp_semantic` | `2c_ttp_semantic` | `dev` | yes | `ttps` | 0.7895 | 0.6818 | 0.7317 | +1/-5 | 38 | -210.00 | +0 | -256.00 | 0 / 4 | - |
| `ablate-2d_cyner` | `2d_cyner` | `dev` | yes | `entities` | 0.8621 | 0.8152 | 0.8380 | +0/-5 | 87 | -180.00 | +0 | -216.00 | 0 / 4 | - |
| `ablate-2d_cyner` | `2d_cyner` | `dev` | yes | `relations` | 0.5682 | 0.6250 | 0.5952 | +0/-1 | 44 | -180.00 | +0 | -216.00 | 0 / 4 | - |
| `ablate-2d_cyner` | `2d_cyner` | `dev` | yes | `ttps` | 0.7083 | 0.7727 | 0.7391 | +0/-0 | 48 | -180.00 | +0 | -216.00 | 0 / 4 | - |
| `ablate-2e_gliner` | `2e_gliner` | `dev` | yes | `entities` | 0.8370 | 0.8370 | 0.8370 | +1/-4 | 92 | -240.00 | +0 | -296.00 | 0 / 4 | - |
| `ablate-2e_gliner` | `2e_gliner` | `dev` | yes | `relations` | 0.5778 | 0.6500 | 0.6118 | +0/-0 | 45 | -240.00 | +0 | -296.00 | 0 / 4 | - |
| `ablate-2e_gliner` | `2e_gliner` | `dev` | yes | `ttps` | 0.7083 | 0.7727 | 0.7391 | +0/-0 | 48 | -240.00 | +0 | -296.00 | 0 / 4 | - |
| `ablate-3d_verify` | `3d_verify` | `dev` | yes | `entities` | 0.8163 | 0.8696 | 0.8421 | +0/-0 | 98 | -420.00 | -16 | -26.00 | 0 / 4 | - |
| `ablate-3d_verify` | `3d_verify` | `dev` | yes | `relations` | 0.4746 | 0.7000 | 0.5657 | +2/-0 | 59 | -420.00 | -16 | -26.00 | 0 / 4 | - |
| `ablate-3d_verify` | `3d_verify` | `dev` | yes | `ttps` | 0.7083 | 0.7727 | 0.7391 | +0/-0 | 48 | -420.00 | -16 | -26.00 | 0 / 4 | - |
| `ablate-3doc_relations` | `3doc_relations` | `dev` | yes | `entities` | 0.8163 | 0.8696 | 0.8421 | +0/-0 | 98 | -650.00 | -8 | -56.00 | 0 / 4 | - |
| `ablate-3doc_relations` | `3doc_relations` | `dev` | yes | `relations` | 0.6176 | 0.5250 | 0.5676 | +0/-5 | 34 | -650.00 | -8 | -56.00 | 0 / 4 | - |
| `ablate-3doc_relations` | `3doc_relations` | `dev` | yes | `ttps` | 0.7083 | 0.7727 | 0.7391 | +0/-0 | 48 | -650.00 | -8 | -56.00 | 0 / 4 | - |
| `ablate-4b_reference_edges` | `4b_reference_edges` | `dev` | yes | `entities` | 0.8163 | 0.8696 | 0.8421 | +0/-0 | 98 | -50.00 | +0 | -4.00 | 0 / 4 | - |
| `ablate-4b_reference_edges` | `4b_reference_edges` | `dev` | yes | `relations` | 0.6944 | 0.6250 | 0.6579 | +0/-1 | 36 | -50.00 | +0 | -4.00 | 0 / 4 | - |
| `ablate-4b_reference_edges` | `4b_reference_edges` | `dev` | yes | `ttps` | 0.7083 | 0.7727 | 0.7391 | +0/-0 | 48 | -50.00 | +0 | -4.00 | 0 / 4 | - |
| `ablate-4b_comention_marking` | `4b_comention_marking` | `dev` | yes | `entities` | 0.8163 | 0.8696 | 0.8421 | +0/-0 | 98 | -25.00 | +0 | -2.00 | 12 / 4 | - |
| `ablate-4b_comention_marking` | `4b_comention_marking` | `dev` | yes | `relations` | 0.5652 | 0.6500 | 0.6047 | +0/-0 | 46 | -25.00 | +0 | -2.00 | 12 / 4 | - |
| `ablate-4b_comention_marking` | `4b_comention_marking` | `dev` | yes | `ttps` | 0.7083 | 0.7727 | 0.7391 | +0/-0 | 48 | -25.00 | +0 | -2.00 | 12 / 4 | - |
| `ablate-2c_ttp_semantic-stale-cache` | `2c_ttp_semantic` | `dev` | no | - | - | - | - | - | - | - | - | - | 0 / 4 | `incompatible_cache:3doc_relations` |
| `ablate-stage3b_quote_validation` | `stage3b_quote_validation` | `dev` | no | - | - | - | - | - | - | - | - | - | 0 / 4 | `non_disableable_invariant:stage3b_quote_validation` |
| `ablate-3doc_relations-unmeasurable` | `3doc_relations` | `dev` | no | - | - | - | - | - | - | - | - | - | - | `missing_gold_annotations:#933` |

### Excluded / Unmeasurable Cases

| Variant | Reason |
|---|---|
| `ablate-2c_ttp_semantic-stale-cache` | `incompatible_cache:3doc_relations` |
| `ablate-stage3b_quote_validation` | `non_disableable_invariant:stage3b_quote_validation` |
| `ablate-3doc_relations-unmeasurable` | `missing_gold_annotations:#933` |
