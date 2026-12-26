# Recall Regression Diagnostics for Tools and IoCs (#1365)

`evaluation/recall_regression_diag.py` and `scripts/diag_recall_regression.py`
provide a standalone, pure-stdlib diagnostic harness for attributing `tools` and
`iocs` recall regressions under the
[ADR-0060](../adr/0060-evaluation-protocol.md) evaluation protocol (see also
[README.md](README.md) and [stage-ablation-1424.md](stage-ablation-1424.md)).

> **Important:** Real-LLM runs and real-data `#1377` replays were **NOT**
> executed for `#1365`. All bundled numbers come from curated synthetic offline
> fixtures (`source="synthetic_offline_fixture"`, `real_llm_executed=False`).
> No production pipeline code or default behavior was changed.

## Scope and commands

```bash
python scripts/diag_recall_regression.py --help
python scripts/diag_recall_regression.py
python scripts/diag_recall_regression.py --json
python scripts/diag_recall_regression.py --out-json report.json --out-md report.md
python scripts/diag_recall_regression.py --input archived_1377_pairs.json --json
```

When `--input` is omitted, the CLI runs the bundled synthetic offline fixtures.
Invalid paths, malformed JSON, or schema violations exit non-zero with an error
message on stderr.

## Historical cross-model vs constant-model protocol

Every comparison pair records `commit`, `model`, `vision_config`,
`generation_params`, `resources`, and `input_hashes` for both baseline and
candidate runs:

- **Historical cross-model (`model_changed=True`):** Tagged
  `attribution_status="non_attributable_cross_model"` and
  `attributable_to_pipeline_only=False`. Model changes across runs are never
  attributed to pipeline code alone.
- **Confounded config diff (`model_changed=False` with non-commit diffs):**
  Differences in `vision_config`, `generation_params`, `resources`, or
  `input_hashes` are surfaced in `unneutralized_config_diffs` and tagged
  `attribution_status="confounded_config_diff"`
  (`attributable_to_pipeline_only=False`).
- **Controlled constant-model (`model_changed=False`, config matched):**
  Only `commit` may differ; tagged
  `attribution_status="constant_model_controlled"` and
  `attributable_to_pipeline_only=True`.

## Matching semantics and reconciliation

Both runs and both layers (`tools` and `iocs`) are scored with identical
normalization and maximum-weight one-to-one Hungarian matching (mirroring
`evaluation/metrics.py`):

- Primary-name matches strictly outweigh alias matches, and each match records
  `match_kind` (`"primary"` or `"alias"`).
- For URLs (explicit scheme or `ioc_type="url"`), only scheme and host are
  lowercased while path casing is preserved, keeping `url_path_case_1390`
  regressions visible under strict matching.
- Every per-report and aggregate row exposes `common`, `gained`, `lost`,
  `net_delta` (reconciling `gained - lost == net_delta`), and precision/recall
  with explicit `numerator/denominator` ratios.

## First-drop stage attribution taxonomy

Every lost gold item is assigned one of the following first-drop stages:

| Stage | Meaning |
|---|---|
| `ingestion_983` | Lost or mangled during ingestion (see [ingestion-983.md](ingestion-983.md)). |
| `extraction` | Not emitted as the expected object type during extraction. |
| `chunk_filter_971` | Excluded by chunk filtering prior to emission. |
| `truncation_1148` | Dropped because chunk or output hit truncation limits. |
| `merge` | Collapsed or dropped during entity/alias merging. |
| `filtering` | Removed by post-extraction filtering rules. |
| `stix_export` | Dropped or altered during STIX object/pattern export. |
| `matching_gap` | Present in candidate output under a non-matching form (e.g., URL path case). |
| `model_variation` | Attributable to model change across runs (`model_changed=True`). |
| `indeterminate` | Insufficient trace evidence to isolate a single stage. |

## Tool-miss and IoC-miss breakdowns

### Tools

- **`found_as_malware_1383`:** Gold tools emitted as `malware`, broken down by
  recorded source (`cyner`, `spacy`, `llm`, `dictionary`, `unknown`).
- **`absent_from_four_families_1378`:** Tools absent from all four families,
  tracking whether the item was still `present_as_file_or_domain`.
- **`alias_merge_collision_1384`:** Distinct annotations colliding on a single
  exported object (e.g., `EMPIRE` and `EMPYRE` collapsing onto one exported
  `EMPIRE` object).

### IoCs and audit counters (with denominators)

- **`url_path_case_1390`:** Candidate emitted another URL differing only by
  path casing.
- **`same_host_email_1391`:** Lost domain/host where an email on the same host
  appears in the chunk.
- **`defanged_domain_ingestion_1392`:** Records `original_form` vs
  `ingested_form` for defanged-domain truncation or corruption.
- **`schemeless_url_path_1006_1033`:** Tracks extraction, STIX pattern
  validity, and OpenCTI match rates against the total schemeless URL path
  denominator.
- **`targeted_indicator_rule_1196_1278`:** Tracks `evaluated`, `removed`,
  `recovered`, and `sent_to_review` counts per rule.
- **`ipv4_ambiguous_rejection_1226_1304`:** Tracks valid IPv4 recall
  (`recalled/total`) separately from ambiguous-value rejection
  (`rejected/candidates`).

## Synthetic offline fixture summary

Generated by `scripts/diag_recall_regression.py` (`real_llm_executed=False`):

| Pair | `model_changed` | Attribution Status | Layer | Common | Gained | Lost | Net Delta | Baseline R | Candidate R |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `historical-cross-model-1377` | `true` | `non_attributable_cross_model` | `tools` | 1 | 0 | 1 | -1 | 1.0000 (2/2) | 0.5000 (1/2) |
| `historical-cross-model-1377` | `true` | `non_attributable_cross_model` | `iocs` | 1 | 0 | 1 | -1 | 1.0000 (2/2) | 0.5000 (1/2) |
| `constant-model-controlled-1365` | `false` | `constant_model_controlled` | `tools` | 3 | 1 | 8 | -7 | 0.8462 (11/13) | 0.3077 (4/13) |
| `constant-model-controlled-1365` | `false` | `constant_model_controlled` | `iocs` | 2 | 1 | 5 | -4 | 0.8750 (7/8) | 0.3750 (3/8) |

In the controlled fixture, `found_as_malware_1383` has one loss per named
source (`cyner`, `spacy`, `llm`, `dictionary`), `absent_from_four_families_1378`
has 2 losses (`present_as_file_or_domain=1`), `alias_merge_collision_1384`
captures `EMPIRE`/`EMPYRE` colliding onto `EMPIRE`, and all IoC-miss and audit
denominators are populated (schemeless URL paths total `6`, valid IPv4 total
`7`, ambiguous IPv4 candidates `4`, targeted rules `rule_1196_vendor_noise` and
`rule_1278_example_domain`).

## Limitations and ADR-0060 note

- **Synthetic only (`real_llm_executed=False`):** These numbers validate the
  diagnostic harness schema, matching rules, attribution guards, and reporting
  tables. They are **not** measurements of CTIParsor on real reports.
- **Separate follow-up tracking:** Real-data `#1377` replay and production
  fixes are routed separately to `#983`, `#971`, `#1148`, `#1383`, `#1378`,
  `#1384`, `#1390`, `#1391`, and `#1392` (with audit tracking for
  `#1006`/`#1033`, `#1196`/`#1278`, and `#1226`/`#1304`).
- **ADR-0060 alignment:** Consistent with
  [ADR-0060](../adr/0060-evaluation-protocol.md), controlled evaluations hold
  the model, generation parameters (`LLM_TEMPERATURE`/`LLM_SEED`), vision
  settings, resources, and input hashes constant before interpreting deltas as
  pipeline regressions.
