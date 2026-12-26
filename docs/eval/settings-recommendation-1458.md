# Measured Extraction Settings Recommendation (#1458)

`evaluation/settings_recommender.py` and `scripts/recommend_settings.py` turn a
measured comparison report into either a traceable, human-reviewable settings
recommendation or an explicit abstention. The recommender never edits
application defaults, database settings, or running services.

## Separation of responsibilities

CTIParsor separates four steps so that measurements never silently change
production behavior:

1. **Comparison (#1435)** — `evaluation/llm_inference_bench.py` executes
   bounded OFAT sweeps and writes quality, performance, and delta reports; see
   [llm-inference-comparison.md](llm-inference-comparison.md).
2. **Recommendation (#1458)** — `evaluation/settings_recommender.py` checks
   split eligibility, environment compatibility, stability, reliability,
   consistency, and policy constraints, then emits either `recommend` or
   `abstain` with exact diffs, gains, regressions, and limits.
3. **Preview (#1448)** — A winning recommendation attaches an
   `AdminPreviewPayload` with `auto_apply: false` and
   `requires_human_approval: true`. This module produces the preview contract
   without changing admin API routes or UI screens.
4. **Human application** — An operator inspects the trade-offs and limits and
   explicitly applies any chosen parameter change through normal configuration
   or administration workflows.

## ADR-0060 split discipline

Following [ADR-0060](../adr/0060-evaluation-protocol.md) and
[README.md](README.md), parameter selection is allowed only on `dev` and
`train` splits. Reports from `test`, `inhouse`, missing splits, or any report
marked `selectable: false` are rejected with `adr0060_non_selectable_split`.

## Abstention conditions

When evidence is missing, incompatible, noisy, contradictory, or ambiguous, the
recommender returns `decision: "abstain"` (no winner and `preview: null`) and
records machine-readable reasons:

| Reason code | Trigger |
|---|---|
| `dry_run_report_not_measured` | Report is a dry-run plan (`dry_run: true`, `mode: "dry_run"`, or lacks measured `quality` and `performance` sections). |
| `adr0060_non_selectable_split` | Split is not `dev`/`train`, or `selectable` is `false`. |
| `incompatible_target_environment` | `provider`, `model`, `corpus`, `modality`, or requested `hardware_profile` does not match the report. |
| `missing_baseline` | No baseline variant can be identified. |
| `missing_required_metrics` | Baseline or candidates lack non-null `quality_f1`, `duration_s`, or `total_tokens`. |
| `insufficient_passes` | Baseline or candidate has fewer than `min_passes` measured passes. |
| `unstable_measurements` | Baseline or candidate exceeds `max_quality_stddev`. |
| `unreliable_variant` | Candidate has `failure_rate > 0`. |
| `contradictory_results` | Variant is flagged `contradictory: true` or its pass-level outcomes both improve and regress versus baseline beyond `tie_tolerance`. |
| `constraints_not_met` | No candidate satisfies all hard policy constraints (`min_quality_f1`, `max_quality_regression`, `max_duration_s`, `max_total_tokens`). |
| `no_candidate_beats_baseline` | No candidate exists, or none improves on the baseline beyond `tie_tolerance` when `require_improvement_over_baseline` is true. |
| `tie_between_top_candidates` | Top two or more eligible candidates fall within `tie_tolerance` of each other; tied IDs are listed in `limits`. |

## Cost-counter semantics (#1410)

Per-usage `call_counts` mappings produced by #1410 instrumentation are
preserved verbatim with strict distinction between missing and zero:

- An explicit integer `0` (for example `{"llm_calls": 0}`) is a **valid
  measured zero** and is never treated as missing.
- `null` / `None` (for example `{"vision_calls": null}`) means the counter is
  **unavailable**, renders as `unavailable` in Markdown, and is noted in
  `limits` rather than coerced to zero.

The same distinction applies to required top-level metrics (`quality_f1`,
`duration_s`, and `total_tokens`): `0` is valid; `null` triggers
`missing_required_metrics`.

## CLI usage

```bash
python scripts/recommend_settings.py \
    --input report.json \
    --provider vllm \
    --model qwen-local \
    --corpus annoctr-dev \
    --hardware-profile 1x-gpu \
    --objective balanced \
    --min-passes 2 \
    --max-quality-stddev 0.05 \
    --out-json recommendation.json \
    --out-md recommendation.md
```

Pass `--json` to print JSON to stdout instead of Markdown.

### Exit codes

- `0` — Recommendation produced (`decision == "recommend"`).
- `2` — Safely abstained (`decision == "abstain"`).
- `1` — Invalid input, malformed JSON, invalid policy argument, or I/O error.

## Objectives

- `maximize_quality`: selects highest `quality_f1`.
- `minimize_duration`: selects lowest `duration_s`.
- `minimize_tokens`: selects lowest `total_tokens`.
- `balanced`: combines three gains, each relative to the baseline: quality F1
  (weight `0.50`), duration (weight `0.25`) and tokens (weight `0.25`). Losing 1 %
  of the baseline F1 therefore costs as much as saving 2 % of its duration brings.

## Scope limits

- This tool is an offline decision-support utility, not a supported production
  interface under [support-policy.md](../support-policy.md).
- A recommendation reflects only the provided evaluation split and does not
  guarantee identical extraction quality or cost on unseen reports.
- Trade-offs (for example higher latency or token usage alongside an F1 gain)
  are always surfaced under `regressions` and `limits` so a human makes the
  final call.
