# Conditional Second-Pass Tool Recall Evaluation Harness (#1378)

`evaluation/tool_recall_second_pass_eval.py` and
`scripts/eval_tool_recall_second_pass.py` provide a standalone, pure-stdlib
evaluation harness for testing whether a conditional second extraction phase
recovers missed tools on fully-read, non-truncated chunks under
[ADR-0060](../adr/0060-evaluation-protocol.md). See also the upstream chunk
signal filter harness in [chunk-signal-filter-971.md](chunk-signal-filter-971.md),
the Stage-3 truncation harness in
[stage3-truncation-1148.md](stage3-truncation-1148.md), and the protocol
overview in [README.md](README.md).

> **Important:** No real LLM calls were executed for #1378
> (`real_llm_executed=False`), and **no live changes** were made to
> `pipeline/`, `api/`, `frontend/`, or `contract/`. All synthetic numbers below
> come from the bundled offline fixture
> (`source="synthetic_offline_fixture"`). Live second-phase prompting and
> replay on AnnoCTR dev or archived internal exports remain pending.

## Eligibility filtering and upstream isolation

Every chunk or document record is classified into one mutually exclusive
eligibility bucket before scoring:

| Status | Trigger | Included in arm comparison? |
|---|---|---|
| `eligible` | `fully_read=True`, not skipped by #971, not truncated by #1148 | Yes |
| `skipped_upstream_971` | `skipped_upstream_971=True` | No (tracked separately) |
| `truncated_upstream_1148` | `truncated_upstream_1148=True` | No (tracked separately) |
| `partial_read_excluded` | `fully_read=False` | No (tracked separately) |

Missed threat-activity gold tools in `#971` and `#1148` chunks are counted in
the full-corpus missed-tool denominator so upstream losses are never misread
as second-phase recall headroom.

## Arms compared at constant model and seed

All three arms run on the exact same `eligible` chunk subset at constant
`model_name` and `seed`, bounded to at most one extra call per eligible chunk
and constrained by `--timeout-budget-s` (modeling `WORKER_JOB_TIMEOUT`, default
`120.0s`):

| Arm | Provenance tag | Purpose |
|---|---|---|
| `baseline_single_pass` | `baseline_single_phase` | Reference single-phase tool extraction precision and recall. |
| `closed_system_tools_second_pass` | `second_phase_closed_tools` | Narrow second phase restricted to closed system-tool candidates. |
| `general_second_pass` | `second_phase_general` | Broader open second phase including dual-use software and hijacked services. |

## Verification, taxonomy, context, and routing gates

Every second-phase candidate passes through a deterministic ordered gate:

1. **Malware-retyped routing (`#1383`):** items flagged `retyped_as_malware=True`
   emit `routed_to_1383` and are never counted as missing-entity recall gains.
2. **Alias-collision routing (`#1384`):** items flagged `alias_collision=True`
   emit `routed_to_1384` and are never counted as missing-entity recall gains.
3. **Duplicate suppression:** tools already predicted by the baseline (or
   already accepted in the same arm and chunk) emit `duplicate_of_baseline`.
4. **Observable-only rejection:** items with
   `justification_kind="observable_only"` emit `rejected_observable_only`.
5. **Exact usage-quote verification:** missing quotes emit
   `rejected_quote_missing`; quotes not appearing verbatim in `chunk.text` emit
   `rejected_quote_not_in_source`.
6. **Passage-context separation:** only `threat_activity` passages can be
   accepted; `defensive_recommendation` and `comparison` emit
   `rejected_non_threat_context`.
7. **Tool categories (`#933`):** accepted items are tallied by `system_tool`,
   `dual_use_software`, `hijacked_service` (such as `Dropbox`), and `unknown`.
   Items marked `needs_review=True` or categorized as `dual_use_software` or
   `hijacked_service` increment `review_count`.

## Abandonment criteria (#1378)

The harness evaluates two explicit abandonment triggers:

- **`added_precision_below_baseline`:** a second-phase arm's added precision
  (`added_tp / (added_tp + added_fp)`) is strictly lower than baseline tool
  precision (`baseline_tp / (baseline_tp + baseline_fp)`).
- **`majority_missed_explained_by_971_and_1148`:** missed threat-activity tools
  in `#971` skipped plus `#1148` truncated chunks exceed `50%` of total missed
  tools across the corpus (`> 0.5`).

`abandon_recommended` is reported both per arm and at the corpus level. Any
zero denominator yields `null` in JSON and `n/a` in Markdown.

## Synthetic benchmark summary

Bundle denominators (`source="synthetic_offline_fixture"`,
`real_llm_executed=false`, `timeout_budget_s=120.0`,
`max_extra_calls_per_chunk=1`):

- `7` records total (`4` eligible, `1` `skipped_upstream_971`, `2`
  `truncated_upstream_1148`)
- `9` eligible threat-activity gold tools (`12` total across corpus)
- `9` total missed tools (`6` eligible, `1` `#971`, `2` `#1148`; upstream
  share `3/9 = 33.3%`, not majority)
- Baseline eligible: `3` TP, `1` FP (`75.0%` precision, `33.3%` recall)

| Arm | Provenance | Added TP/FP | Added Precision | Total Precision | Total Recall | Duplicates | Review | #1383 | #1384 | Obs-Only Rej. | Quote Rej. | Ctx Rej. | Extra Calls | Duration (s) | Tokens | Budget Refused | Abandon? |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `baseline_single_pass` | `baseline_single_phase` | 0/0 | n/a | 75.0% | 33.3% | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.0 | 0 | 0 | `false` |
| `closed_system_tools_second_pass` | `second_phase_closed_tools` | 4/0 | 100.0% | 87.5% | 77.8% | 1 | 0 | 1 | 1 | 1 | 0 | 1 | 3 | 79.0 | 5400 | 1 | `false` |
| `general_second_pass` | `second_phase_general` | 5/2 | 71.4% | 72.7% | 88.9% | 1 | 3 | 1 | 1 | 1 | 1 | 2 | 3 | 96.0 | 7400 | 1 | `true` |

On this synthetic fixture, `closed_system_tools_second_pass` passes precision
(`100.0% >= 75.0%`), whereas `general_second_pass` triggers
`added_precision_below_baseline` (`71.4% < 75.0%`) due to two dual-use false
positives (`putty`, `rclone`).

## CLI usage

Run on the bundled synthetic offline fixture:

```bash
python scripts/eval_tool_recall_second_pass.py
python scripts/eval_tool_recall_second_pass.py --json
python scripts/eval_tool_recall_second_pass.py --timeout-budget-s 180.0
python scripts/eval_tool_recall_second_pass.py --out-json /tmp/tr1378.json --out-md /tmp/tr1378.md
```

Replay from an offline JSON export:

```bash
python scripts/eval_tool_recall_second_pass.py --input path/to/tool_recall_chunks.json --json
```

Accepted JSON input shapes:

- A top-level JSON list of chunk objects (`doc_id`, `chunk_id`, `text`, and
  optional `call_scope`, `fully_read`, `skipped_upstream_971`,
  `truncated_upstream_1148`, `gold_tools`, `baseline_predictions`,
  `closed_candidates`, `general_candidates`, `closed_cost`, `general_cost`,
  `note`).
- A JSON object with `"chunks"` plus optional `"source"`,
  `"real_llm_executed"`, `"model_name"`, and `"seed"`.

## Limitations and caveats

- `real_llm_executed` is `false` on the bundled fixture. Results validate
  eligibility isolation, quote verification, `#1383`/`#1384` routing, budget
  enforcement, and abandonment verdicts — not empirical LLM precision or recall.
- Live second-phase prompting in `pipeline/` remains out of scope until offline
  replay on AnnoCTR dev and archived internal exports measures both added
  precision and upstream `#971`/`#1148` attribution on real data.
