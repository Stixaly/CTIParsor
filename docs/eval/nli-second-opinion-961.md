# Independent NLI Second-Opinion Verification Offline Evaluation (#961)

This document describes the standalone offline evaluation harness introduced for
issue #961 (`evaluation/nli_second_opinion_eval.py` and
`scripts/eval_nli_second_opinion.py`). It compares same-model Stage 3d
self-verification, full Stage 3e second-LLM replay, and a hypothetical small
entailment/NLI second-opinion verifier (MiniCheck-class) on a fixed synthetic
claim-passage benchmark.

For the surrounding extraction and verification stages, see
[pipeline.md](../pipeline.md). For how experimental capabilities and default
pipeline flags are governed, see [support-policy.md](../support-policy.md).

## Scope and Offline Caveat

- **Synthetic offline fixture only**: every report sets
  `real_model_executed=False` and `source="synthetic_offline_fixture"`.
- **Zero live model calls or downloads**: no LLM API, Hugging Face download, or
  runtime NLI dependency is invoked.
- **No production default change**: `pipeline/stage3d_verify.py`,
  `pipeline/stage3e_consensus.py`, and API/UI behavior are untouched.

## Alignment with Existing Stages

- `pipeline/stage3d_verify.py` verifies extracted relationships using the same
  LLM that produced them. Correlated training-data priors can therefore survive
  self-verification. When a verification call fails or returns no usable
  verdict, Stage 3d holds the claim for analyst review (`rel_review`, ADR-0082).
  When a claim is explicitly denied by the passage, Stage 3d preserves it marked
  `polarity=denied` rather than silently dropping it (ADR-0119).
- `pipeline/stage3e_consensus.py` replays full extraction on a second provider
  (`CONSENSUS_PROVIDER`). This breaks single-model correlation but carries a
  `2.0x` extraction cost proxy. With `CONSENSUS_DISAGREE_REVIEW=true`,
  disagreements move to `rel_review` using `CONSENSUS_HELD_REASON`.

## Verifier Arms and Verdicts

| Arm | Description | Cost Proxy |
| --- | --- | --- |
| `stage3d_self_verify_only` | Baseline same-model self-verification | `1.00x` |
| `stage3e_full_second_llm` | Full second-LLM extraction replay | `2.00x` |
| `nli_second_opinion_all` | Small entailment verifier run on every claim | `1.00x + nli_unit_cost` |
| `nli_second_opinion_selective` | Small entailment verifier routed only to risky or doubtful claims | `1.00x + invoked_rate * nli_unit_cost` |

Verdicts map fail-closed to dispositions:

| Verdict | Disposition | Rationale |
| --- | --- | --- |
| `entailed` | `accepted` | Supported by the passage |
| `contradicted` | `marked_denied` | Not shipped as affirmed; polarity preserved (ADR-0119) |
| `neutral_insufficient` | `held_for_review` | Insufficient textual evidence (ADR-0082) |
| `model_unavailable_abstain` | `held_for_review` | Verifier unavailable; never silently accepted as verified |

When combining Stage 3d with a second opinion (`combine_verdicts`), conservative
precedence applies:
`contradicted` > `model_unavailable_abstain` > `neutral_insufficient` > `entailed`.

Selective routing (`selective_routing_reasons`) invokes NLI when **any** of
the following hold (without peeking at `nli_verdict` or `gold_entailed`):

- `extraction_confidence < doubt_threshold` (default `0.75`)
- `has_direct_quote` is `False`
- `is_high_risk` is `True`
- `relationship_type` is in `HIGH_RISK_RELATION_TYPES` (`attributed-to`,
  `targets`, `exploits`, `exfiltrates-to`, `delivers`)
- `stage3d_verdict != "entailed"`

## Observed Local Offline Results

Produced by running:

```bash
python scripts/eval_nli_second_opinion.py --seed 961 --doubt-threshold 0.75
```

- **Source**: `synthetic_offline_fixture` (`real_model_executed=False`)
- **Cases**: 24 (8 entailed, 16 non-entailed across 8 scenarios)
- **Latency budget**: `150.0 ms/claim`
- **NLI unit cost proxy**: `0.08x` of Stage 3d baseline

| Arm | Precision | Recall | F1 | FP Catch | Over-Reject | Disagree vs 3d | Cost | Mean ms | Budget | Review Load | Fail-Closed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: |
| `stage3d_self_verify_only` | 0.3810 | 1.0000 | 0.5517 | 0.1875 | 0.0000 | 0.0000 | 1.00x | 46.7 | yes | 0.1250 | 1 |
| `stage3e_full_second_llm` | 0.6667 | 0.7500 | 0.7059 | 0.8125 | 0.2500 | 0.5000 | 2.00x | 315.1 | no | 0.6250 | 1 |
| `nli_second_opinion_all` | 1.0000 | 0.8750 | 0.9333 | 1.0000 | 0.1250 | 0.5833 | 1.08x | 79.9 | yes | 0.7083 | 3 |
| `nli_second_opinion_selective` | 1.0000 | 0.8750 | 0.9333 | 1.0000 | 0.1250 | 0.5833 | 1.07x | 75.8 | yes | 0.7083 | 3 |

The single non-accepted gold-entailed claim (`over_rejection_rate = 0.1250`,
1 of 8) in both NLI arms is `c20` inside `model_unavailable_fail_closed`, where
the unavailable verifier intentionally abstains to `held_for_review` instead of
silently promoting the claim. All 7 entailed claims with an available NLI
verdict (including all 3 `genuine_rare_supported_claim` cases) remain accepted.

## Scenario Breakdown (`accepted / held_for_review / marked_denied`)

| Scenario | Cases | Gold E/NE | `3d_only` | `3e_2nd_llm` | `nli_all` | `nli_selective` |
| --- | ---: | :---: | :---: | :---: | :---: | :---: |
| `clear_entailment` | 3 | 3/0 | 3/0/0 | 3/0/0 | 3/0/0 | 3/0/0 |
| `correlated_fp_caught_by_nli` | 3 | 0/3 | 3/0/0 | 1/2/0 | 0/3/0 | 0/3/0 |
| `direction_reversal` | 3 | 0/3 | 3/0/0 | 1/2/0 | 0/0/3 | 0/0/3 |
| `negated_claim_vs_affirmed_quote` | 3 | 0/3 | 2/0/1 | 0/0/3 | 0/0/3 | 0/0/3 |
| `insufficient_neutral_passage` | 3 | 0/3 | 2/1/0 | 0/3/0 | 0/3/0 | 0/3/0 |
| `ambiguous_multi_entity_passage` | 3 | 1/2 | 3/0/0 | 1/1/1 | 1/1/1 | 1/1/1 |
| `model_unavailable_fail_closed` | 3 | 1/2 | 2/1/0 | 1/2/0 | 0/3/0 | 0/3/0 |
| `genuine_rare_supported_claim` | 3 | 3/0 | 3/0/0 | 2/1/0 | 3/0/0 | 3/0/0 |

On this synthetic suite, selective routing invokes NLI on 21 of 24 claims
(skipping the 3 high-confidence, quoted, non-high-risk `clear_entailment`
claims), trimming proxy cost from `1.08x` to `1.07x` and mean latency from
`79.9 ms` to `75.8 ms`.

## Running with Custom Benchmarks

Pass a JSON list of cases or `{"cases": [...]}` via `--input`:

```bash
python scripts/eval_nli_second_opinion.py \
  --input custom_cases.json \
  --seed 961 \
  --doubt-threshold 0.75 \
  --json-out /tmp/eval_961.json \
  --markdown-out /tmp/eval_961.md
```

Invalid flags, missing files, malformed JSON, unknown verdicts, or out-of-range
probabilities return exit code `2`.

## Air-Gap, Licensing, and Pre-Integration Checklist

| ID | Category | Status | Requirement |
| --- | --- | --- | --- |
| `AG-01` | air-gap | `pending_live_integration` | Local weights only with `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1` |
| `AG-02` | integrity | `pending_live_integration` | Pin model checkpoint revision and verify SHA-256 digest before loading |
| `AG-03` | licensing | `pending_live_integration` | Verify Apache-2.0/MIT compatibility for weights/tokenizer and update `THIRD_PARTY_NOTICES.md` and `REUSE.toml` |
| `AG-04` | safety | `verified_in_harness` | Map `model_unavailable_abstain` fail-closed to `held_for_review` (ADR-0082) |
| `AG-05` | performance | `pending_live_integration` | Measure real CPU/GPU latency and memory footprint on target hardware |
| `AG-06` | evaluation | `pending_live_integration` | Execute live comparison on AnnoCTR `dev` and in-house gold set with a neutral witness before enabling any opt-in flag |
