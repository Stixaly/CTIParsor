# Per-Usage LLM Cost Accounting and 3doc Net Contribution (#1410)

`evaluation/llm_usage_3doc_eval.py` and `scripts/eval_llm_usage_3doc.py` provide
a standalone, pure-stdlib offline harness for reconciling per-usage LLM call costs
and measuring the post-merge net contribution of the whole-document `3doc` pass
under [ADR-0060](../adr/0060-evaluation-protocol.md) and
[ADR-0082](../adr/0082-what-the-model-could-not-decide-waits-for-an-analyst.md).
See also [llm-inference-comparison.md](llm-inference-comparison.md),
[settings-recommendation-1458.md](settings-recommendation-1458.md),
[llm-cache-669.md](llm-cache-669.md), and [README.md](README.md).

> **Important:** This harness runs **offline** only. Its default synthetic
> baseline sets `source="synthetic_offline_fixture"`,
> `real_llm_executed=False`, and `defaults_modified=False`. No live LLM calls
> were executed and no pipeline defaults, prompts, or thresholds were modified.

## Bounded usage schema and privacy guards

Call records and counter dimensions are strictly constrained to six bounded
usage categories so costs can be attributed without storing CTI report text,
prompts, model responses, quotes, or credentials:

| Usage category | Scope | Meaning |
|---|---|---|
| `chunk_extract` | `core` | Primary Stage 3 per-chunk extraction calls |
| `verify_3d` | `core` | Stage 3d relationship verification calls |
| `ttp_select_3f` | `core` | Stage 3f TTP selection/verification calls |
| `doc_pass_3doc` | `core` | Whole-document `3doc` relation pass calls |
| `batch_overflow_1408` | `isolated` | Overflow-list recovery calls (#1408, see [ioc-layout-1144.md](ioc-layout-1144.md)) |
| `failed_chunk_retry_1511` | `isolated` | Failed-chunk retry calls (#1511) |

Unexpected keys on call records, payload roots, or `dimensions` mappings raise
`ValueError`. Dimension keys are restricted to `usage`, `scope`, `provider`,
`model`, `status`, `retry_reason`, `split`, and `arm`. Values must match a
bounded identifier pattern (max 96 characters, no newlines, no secret-like
patterns such as bearer tokens or key prefixes).

## Wall-clock union vs cumulative concurrency duration

Summing concurrent call durations overstates wall-clock latency. For every
rollup, the harness reports both quantities separately:

- **`wall_elapsed_s`**: the total length of the **union** of overlapping
  `[start_s, end_s]` intervals within each report (for example, `[0.0, 4.0]`
  and `[1.0, 5.0]` yield `5.0 s`, not `8.0 s`). Across multiple reports, each
  report's relative clock is unioned independently and the per-report wall times
  are summed so separate report clocks are never merged.
- **`cumulative_call_s`**: the sum of individual call durations (`8.0 s` in the
  example above).

## Explicit `None` vs `0` semantics

In 1.1.0 telemetry, unrecorded `3d` and `3f` durations could appear as `0`,
making missing instrumentation indistinguishable from zero-duration skips. This
harness enforces strict separation across all records, rollups, and exports:

- **`None` / `null`** means **unavailable** (not recorded). It renders as
  `unavailable` in Markdown, is never coerced to `0` or `0.0`, and increments
  `unavailable_counts` (setting `has_unavailable_metrics=true`).
- **`0` / `0.0`** means a **measured zero** (for example, a skipped pass or a
  checkpoint resume with zero provider time and zero tokens). It leaves
  `unavailable_counts` at `0`.

## Downstream compatibility contract

`UsageEvalResult.to_consumer_counters()` exports three bounded sections:

- **`#1403` outcome statuses**: every call and rollup uses `ok`, `degraded`,
  `failed`, `skipped`, or `not_recorded`, keeping unrecorded or failed passes
  distinct from empty successful passes.
- **`#1408` and `#1511` cost isolation**: `core_total` excludes
  `batch_overflow_1408` and `failed_chunk_retry_1511`, while `isolated_total`
  tracks them separately and `total` combines both. This lets `#1458` compare
  configurations at equal scope.
- **`#1435` (`inference_bench_1435`)**: exposes separated `core`, `isolated`,
  and `total` summaries (`logical_calls`, `provider_calls`, `retries`,
  `failures`, `resumes`, `wait_s`, `wall_elapsed_s`, `cumulative_call_s`,
  `input_tokens`, `output_tokens`, `total_tokens`, `has_unavailable_metrics`).
- **`#1458` (`settings_recommender_1458`)**: exports flat
  `dict[str, int | None]` mappings under `call_counts` and
  `core_only_call_counts`, preserving explicit `0` vs `None` verbatim for
  [settings-recommendation-1458.md](settings-recommendation-1458.md).
- **`#705` (`observability_705`)**: emits bounded label-safe counters keyed
  exclusively by `usage`, `scope`, and `status`.

## Controlled 3-arm `3doc` net-contribution comparison

All three arms must share identical `model`, `seed`, and `options_fingerprint`,
and post-merge counts must reconcile (`baseline_total + added - lost == total`):

| Arm | Role |
|---|---|
| `chunks_only` | Baseline (no `3doc` pass) |
| `chunks_plus_3doc_current` | Baseline plus current `3doc` implementation |
| `chunks_plus_3doc_cross_chunk_targeted` | Baseline plus targeted cross-chunk `3doc` pass |

For each arm, the harness records post-merge `correct_relations_total`,
`correct_relations_added`, `correct_relations_lost`, `net_correct_delta`
(`added - lost`), `false_positives`, `duplicates`, `recall`, `tokens`,
`delta_tokens`, `wall_elapsed_s`, `delta_wall_elapsed_s`,
`cumulative_call_s`, and `delta_cumulative_call_s`.

### Zero-denominator handling

Cost per additional correct relation (`tokens_per_added_correct`,
`seconds_per_added_correct`, and `cumulative_seconds_per_added_correct`) is
computed strictly as `delta_cost / net_correct_delta`. Whenever
`net_correct_delta <= 0` or the required cost delta is `None`, the value is
`None` with status `"not_measurable"` (never division by zero, infinity, or a
synthetic zero).

## CLI usage

Run the bundled synthetic offline fixture (Markdown to stdout):

```bash
python scripts/eval_llm_usage_3doc.py
```

Emit JSON and write both artifacts:

```bash
python scripts/eval_llm_usage_3doc.py --json --out-json /tmp/usage_1410.json --out-md /tmp/usage_1410.md
```

Run against an external JSON input payload:

```bash
python scripts/eval_llm_usage_3doc.py --input path/to/usage_eval_input.json --json
```

Invalid or malformed inputs print a concise error message to `stderr` and exit
with code `1`.

## Limitations

- Offline accounting and evaluation harness only: `real_llm_executed=False` for
  the bundled synthetic baseline; no live provider requests are sent.
- Default pipeline behavior, prompts, thresholds, and settings are untouched
  (`defaults_modified=False`).
- Real-data `3doc` ablations must be executed separately on authorized splits
  under [ADR-0060](../adr/0060-evaluation-protocol.md) and fed into this
  harness via `--input`.
