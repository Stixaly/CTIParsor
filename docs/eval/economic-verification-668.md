# Economic LLM Verification Modes and Unverified-Claim Accounting (#668)

This document describes the opt-in verification budget module
(`pipeline/verification_budget.py`), its synthetic offline evaluation harness
(`evaluation/verification_budget_eval.py`), and the local fixture measurements
produced by `scripts/eval_verification_budget.py`.

For the surrounding extraction stages, see [pipeline.md](../pipeline.md). For
what CTIParsor promises and how defaults and experimental capabilities are
governed, see [support-policy.md](../support-policy.md).

## Why `full` Remains the Default

CTIParsor keeps `MODE_FULL` (`"full"`, 100% of candidate claims sent to LLM
verification) as the default policy in `VerificationBudgetPolicy`. Economic
modes reduce verifier calls by leaving part of the candidate set unverified,
which creates a measurable trade-off between false positives leaked into an
export and true positives held for analyst review. Until real-LLM bundle
comparisons are executed on the AnnoCTR `dev` split and the in-house gold set,
no default verification behavior changes.

## Verification Modes

All three modes are implemented as pure-stdlib planning logic in
`pipeline/verification_budget.py`:

| Mode | Selection Rule | Properties |
| --- | --- | --- |
| `full` (default) | Selects 100% of claims | Matches full verification coverage; 0 budget-induced unverified claims. |
| `deterministic_sample` | Ranks by SHA-256 of `(document_sha256, pipeline_revision, claim.claim_id)` and selects `ceil(n * sample_rate)`, capped by `max_verifications` | Order-invariant under claim shuffling; reproducible for the same document and revision; changes predictably when `document_sha256` or `pipeline_revision` changes. |
| `impact_priority` | Ranks by descending `compute_claim_impact_score(claim, policy)` with the same SHA-256 tie-breaker, capped by `max_verifications` | Focuses LLM budget on high-impact relation types (`attributed-to`, `targets`, `uses`, `exploits`, `delivers`, `exfiltrates-to`), explicit `is_high_impact` flags, lower confidence, missing direct quotes, and single/zero evidence counts. |

`compute_claim_impact_score()` produces a bounded score in `[0.0, 1.0]`:

- `+0.30` when `relationship_type` is in `policy.high_impact_rel_types`
- `+0.25` when `claim.is_high_impact` is `True`
- `+0.25 * (1.0 - claim.confidence)` for lower/borderline confidence
- `+0.12` when `claim.has_direct_quote` is `False`
- `+0.08` when `claim.evidence_count <= 1`

## Strict Non-Promotion Invariant

An unverified claim is **never** silently promoted to `verified`:

1. Every claim in a `VerificationPlan` starts with
   `verification_status = "unverified_budget"` until an explicit boolean LLM
   verdict is applied by `apply_verification_outcomes()`.
2. `VerificationDecision.__post_init__()` raises `ValueError` if
   `selected_for_llm is False` and `verification_status` is `"verified"` or
   `"rejected"`.
3. `apply_verification_outcomes()` keeps unselected claims in
   `"unverified_budget"` even if an unexpected verdict key is supplied for them.
4. Selected claims whose verdict is missing also remain `"unverified_budget"`
   (with selection reason suffixed `:missing_verdict`).
5. Non-boolean verdicts raise `ValueError` so truthy strings or integers
   cannot promote a claim.

## Export Policy Trade-offs for Unverified Claims

When a claim ends in `"unverified_budget"`, its disposition is governed by
`policy.unverified_export_policy`:

| Policy | Disposition | Trade-off |
| --- | --- | --- |
| `hold_for_review` (safe default) | Held for analyst review; excluded from automated export | Eliminates budget-induced false-positive leaks (`FP leaked = 0`), but lowers automated recall because unverified true positives wait for review. |
| `export_marked_unverified` | Exported, explicitly marked unverified (never `verified`) | Preserves recall (`R = 1.0000` on the synthetic fixture when verified claims are accurate), but leaks unverified false positives into downstream exports. |
| `exclude_from_export` | Dropped from export | Same conservative leak prevention as `hold_for_review` without queuing the claim for review. |

## Observed Local Offline Fixture Comparison

The tables below were produced locally by running
`scripts/eval_verification_budget.py` against the curated synthetic fixture
suite (`DEFAULT_VERIFICATION_FIXTURES` in
`evaluation/verification_budget_eval.py`).

- **Source**: `synthetic_offline_fixture` (`is_real_llm=False`)
- **Default mode**: `full`
- **Fixture claims**: 20 (13 true, 7 false)
- **Economic mode sample rate**: 0.50
- **Document SHA-256**: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Pipeline revision**: `fixture-eval-668-v1`

> These figures come exclusively from synthetic offline fixtures and simulated
> token/latency costs. They are **not** real-LLM measurements on AnnoCTR `dev`
> or the in-house gold set.

### Quality and Safety Comparison

| Mode | Export Policy | Selected | Unverified | Silent Promos | P | R | F1 | FP Leaked | TP Held/Lost |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `full` | `hold_for_review` | 20/20 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 |
| `full` | `export_marked_unverified` | 20/20 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 |
| `deterministic_sample` | `hold_for_review` | 10/20 | 10 | 0 | 1.0000 | 0.5385 | 0.7000 | 0 | 6 |
| `deterministic_sample` | `export_marked_unverified` | 10/20 | 10 | 0 | 0.7647 | 1.0000 | 0.8667 | 4 | 0 |
| `impact_priority` | `hold_for_review` | 10/20 | 10 | 0 | 1.0000 | 0.3077 | 0.4706 | 0 | 9 |
| `impact_priority` | `export_marked_unverified` | 10/20 | 10 | 0 | 0.9286 | 1.0000 | 0.9630 | 1 | 0 |

### Cost Savings and Unverified Breakdown

| Mode | Export Policy | Calls Saved | Tokens Saved | Latency Saved | Unverified TP | Unverified FP |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `full` | `hold_for_review` | 0 (0.0%) | 0 (0.0%) | 0 ms (0.0%) | 0 | 0 |
| `full` | `export_marked_unverified` | 0 (0.0%) | 0 (0.0%) | 0 ms (0.0%) | 0 | 0 |
| `deterministic_sample` | `hold_for_review` | 10 (50.0%) | 4640 (51.2%) | 9570 ms (51.5%) | 6 | 4 |
| `deterministic_sample` | `export_marked_unverified` | 10 (50.0%) | 4640 (51.2%) | 9570 ms (51.5%) | 6 | 4 |
| `impact_priority` | `hold_for_review` | 10 (50.0%) | 4055 (44.8%) | 8160 ms (43.9%) | 9 | 1 |
| `impact_priority` | `export_marked_unverified` | 10 (50.0%) | 4055 (44.8%) | 8160 ms (43.9%) | 9 | 1 |

Key observations from the synthetic fixture:

- `silently_promoted_count` is `0` across all 6 scenarios.
- `impact_priority` rejected 6 of the 7 false positives within a 50% call
  budget, cutting leaked false positives under `export_marked_unverified` from
  4 (`deterministic_sample`) to 1 (`F1 = 0.9630` vs `0.8667`).
- Under `hold_for_review`, both economic modes leaked 0 false positives, while
  `impact_priority` held 9 well-evidenced true positives for review versus 6
  under `deterministic_sample`, because it concentrated LLM verification on the
  riskiest claims.
- Token and latency savings are slightly smaller for `impact_priority`
  (`44.8%` tokens / `43.9%` latency) than for `deterministic_sample`
  (`51.2%` / `51.5%`) because higher-impact claims in the fixture carry larger
  simulated verifier prompts.

## CLI Usage

```bash
python scripts/eval_verification_budget.py --sample-rate 0.5
python scripts/eval_verification_budget.py --sample-rate 0.5 --json
python scripts/eval_verification_budget.py --sample-rate 0.5 --out-json report.json --out-md report.md
```

`--sample-rate` must be a finite float in `[0.0, 1.0]` (default: `0.5`).

## Scope and Explicit Limits

- **No real-LLM evaluation executed**: real-LLM bundle comparisons on AnnoCTR
  `dev` and the in-house gold set were **not** executed in this offline change
  and must be measured before changing defaults.
- **No runtime Stage 3/3d wiring change**: this change does not modify
  `pipeline/stage3_llm.py` or `pipeline/stage3d_verify.py`.
- **Synthetic cost model**: token and latency savings reflect the fixture's
  simulated per-claim costs, not measured provider billing or wall-clock times.
