# Stage-3 LLM Truncation Classification and Bounded Recovery (#1148)

`evaluation/stage3_truncation_eval.py` and `scripts/eval_stage3_truncation.py`
provide a standalone, pure-stdlib evaluation harness for classifying Stage-3
LLM output cut-offs (`provider_at_ceiling`) and comparing bounded recovery
strategies under [ADR-0060](../adr/0060-evaluation-protocol.md) and
[ADR-0110](../adr/0110-partial-reads-are-said-in-the-stage-report.md). See also
the Stage 3f loop investigations in
[selection-cut-off-2026-10.md](selection-cut-off-2026-10.md) and
[selection-loop-2026-10.md](selection-loop-2026-10.md), the upstream chunk
signal filter harness in
[chunk-signal-filter-971.md](chunk-signal-filter-971.md), and the protocol
overview in [README.md](README.md).

> **Important:** No real LLM calls were executed for #1148
> (`real_llm_executed=False`), and **no live changes** were made to
> `pipeline/stage3_llm.py`, `pipeline/llm_stats.py`, or
> `pipeline/orchestrator.py`. All numbers below come from the bundled offline
> synthetic fixture (`source="synthetic_offline_fixture"`). Live Stage-3
> recovery logic and replay on AnnoCTR dev and archived internal exports remain
> pending.

## Classification taxonomy

The harness counts chunk (`call_scope="chunk"`) and whole-document
(`call_scope="document"`) calls separately and classifies every item into one of
four mutually exclusive causes:

| Cause | Trigger | Counted in `provider_at_ceiling`? | Meaning |
|---|---|---:|---|
| `response_too_long` | `at_ceiling=True`, no loop evidence | Yes | Structured JSON payload cut off before closing (for example, a dense IoC or relationship table with unclosed braces/brackets). Higher token ceiling or chunk splitting can recover missing items. |
| `looping_response` | `at_ceiling=True`, repeated JSON object, repeated line, or repeated n-gram ratio above threshold | Yes | Model entered a repetition loop (repeated entity/choice objects or deliberation prose loop). Retrying with a higher output ceiling wastes tokens without fixing the loop. |
| `not_truncated` | `at_ceiling=False` and not skipped upstream | No | Response completed before reaching the output-token ceiling. |
| `skipped_upstream_971` | `skipped_upstream_971=True` | No | Chunk withheld upstream by the #971 `chunk_has_signals` filter. Explicitly separated so upstream skips are never double-counted as Stage-3 truncation. |

The deterministic detector `classify_truncation_cause(text, *, at_ceiling, ...)`
uses a string-aware JSON delimiter scan (ignoring braces/brackets inside string
literals) and returns:

- `repeated_ngram_ratio` (excess share of repeated 6-grams; default threshold `0.40`),
- `repeated_line_count` (excess duplicate normalized lines of length ≥ 12; default threshold `3`),
- `repeated_object_count` (excess duplicate compact JSON objects of length ≥ 16 at depth 1 or 2; default threshold `2`),
- `open_braces`, `open_brackets`, and `unclosed_string`.

## Recovery strategies and single-level timeout bound

Each strategy is evaluated independently on the exact same classified items
with a **strict single-level retry bound** (`max_retry_depth=1`) and a latency
budget modeling `worker_job_timeout_s` (`--timeout-budget-s`, default `120.0s`;
production `WORKER_JOB_TIMEOUT` defaults to `1800s`):

| Strategy | Policy |
|---|---|
| `baseline_no_retry` | Never retries; every `provider_at_ceiling` item remains a residual cut-off. |
| `single_retry_higher_ceiling` | Automatically **skips** `looping_response` items (`skipped_as_loop`), retries `response_too_long` items once when `depth <= 1` and cumulative latency stays within `timeout_budget_s`, and refuses over-budget items (`refused_by_timeout_budget`). |
| `split_chunk_half` | Attempts a single-level split (`depth <= 1`) when cumulative latency stays within `timeout_budget_s`; refuses over-budget or deeper splits. |

Every strategy tracks recovered `entities`, `relations`, `iocs`, `extra_calls`,
`extra_tokens`, `extra_latency_s`, `skipped_as_loop`,
`refused_by_timeout_budget`, `refused_by_depth_bound`, and `residual_cutoffs`.

## ADR-0110 residual stage-report contract

Any cut-off that still remains truncated after bounded recovery (including
baseline items, loops skipped by `single_retry_higher_ceiling`, budget/depth
refusals, and unresolved recoveries) emits a record in
`stage_report_residual_records` matching ADR-0110's `partial_reads` shape:

```json
{
  "stage": "3",
  "status": "ran",
  "doc_id": "doc-beta",
  "item_id": "c8-persistent-loop",
  "call_scope": "chunk",
  "cause": "looping_response",
  "strategy": "single_retry_higher_ceiling",
  "residual_reason": "skipped_as_loop",
  "partial_reads": [
    {
      "bound": "llm_provider_at_ceiling",
      "label": "Stage 3 extraction",
      "unit": "complete_responses",
      "read": 0,
      "total": 1,
      "limit": 4096,
      "env": "LLM_MAX_OUTPUT_TOKENS",
      "message": "Stage 3 extraction (c8-persistent-loop) read 0 of 1 complete_responses (LLM_MAX_OUTPUT_TOKENS=4096; cause=looping_response, strategy=single_retry_higher_ceiling, reason=skipped_as_loop)"
    }
  ]
}
```

Document-level cut-offs map to `"stage": "3doc"` with label
`"document-level relations (3doc)"`.

## CLI usage

Run on the bundled synthetic offline fixture:

```bash
python scripts/eval_stage3_truncation.py
python scripts/eval_stage3_truncation.py --json
python scripts/eval_stage3_truncation.py --timeout-budget-s 180.0
python scripts/eval_stage3_truncation.py --out-json /tmp/s3t.json --out-md /tmp/s3t.md
```

Replay from an offline JSON export:

```bash
python scripts/eval_stage3_truncation.py --input path/to/truncation_calls.json --json
```

Accepted JSON input shapes:

- A top-level JSON list of item objects (`doc_id`, `item_id`, `call_scope`,
  `response_text`, `provider_at_ceiling`, optional `skipped_upstream_971`,
  `output_tokens_limit`, `tokens_used`, `latency_s`, `retry_outcome`,
  `split_outcome`, `note`).
- A JSON object with `"items"` plus optional `"source"` and
  `"real_llm_executed"`.

## Synthetic benchmark results

Corpus denominators (`source="synthetic_offline_fixture"`,
`real_llm_executed=false`, `timeout_budget_s=120.0`, `max_retry_depth=1`):

- `10` items total (`8` chunk, `2` document)
- `5` `provider_at_ceiling` cut-offs (`3` `response_too_long`, `2`
  `looping_response`; `4` chunk, `1` document)
- `3` `not_truncated`
- `2` `skipped_upstream_971` (never counted in `provider_at_ceiling`)

| Strategy | Recovered (E/R/IoC) | Extra Calls | Extra Tokens | Extra Latency (s) | Skipped Loop | Budget Refused | Depth Refused | Residual Cut-offs |
|---|---|--:|--:|--:|--:|--:|--:|--:|
| `baseline_no_retry` | 0/0/0 | 0 | 0 | 0.0 | 0 | 0 | 0 | 5 |
| `single_retry_higher_ceiling` | 8/19/14 | 2 | 11600 | 80.0 | 2 | 1 | 0 | 3 |
| `split_chunk_half` | 11/21/17 | 8 | 15800 | 115.0 | 0 | 1 | 0 | 2 |

Key observations on the synthetic fixture:

- `single_retry_higher_ceiling` skips both `looping_response` items
  (`c4-looping-json` and `c8-persistent-loop`), avoiding wasted retry tokens,
  and recovers `c3-dense-ioc-table` and `doc-alpha:3doc` before
  `c7-dense-rel-timeout` exceeds the `120.0s` budget.
- `split_chunk_half` recovers `c3-dense-ioc-table`, `c4-looping-json`, and
  `doc-alpha:3doc`, refuses `c7-dense-rel-timeout` on the `120.0s` budget, and
  leaves `c8-persistent-loop` residual after its bounded split attempt fails to
  terminate the loop.
- Raising `--timeout-budget-s` to `180.0` allows both recovery strategies to
  process `c7-dense-rel-timeout`.

## Limitations and caveats

- `real_llm_executed` is `false` on the bundled fixture. Recovery metrics
  validate harness logic, budget enforcement, and ADR-0110 residual reporting,
  not empirical LLM recall or latency.
- Live recovery wiring in `pipeline/stage3_llm.py` and `pipeline/orchestrator.py`
  remains out of scope until offline replay on AnnoCTR dev and archived internal
  Stage-3 exports validates both the loop detector thresholds and cost bounds.
