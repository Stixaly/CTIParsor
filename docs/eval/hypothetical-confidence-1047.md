# Hypothetical Relationship Confidence Evaluation (#1047)

`evaluation/hypothetical_confidence_eval.py` and
`scripts/eval_hypothetical_confidence.py` provide a standalone, pure-stdlib
offline evaluation harness for comparing pre-registered confidence policies on
qualified relationships without changing `pipeline/*`, `api/*`, or production
defaults. Related context:
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0063](../adr/0063-relationship-dates-keep-what-the-source-said.md),
[ADR-0093](../adr/0093-context-in-stix-descriptions.md),
[ADR-0119](../adr/0119-the-assertion-status-of-a-relationship.md),
[ADR-0134](../adr/0134-confidence-score-policy.md),
[ADR-0154](../adr/0154-relationship-score-and-review.md),
[ADR-0156](../adr/0156-opposite-assertions-are-not-merged.md),
[negative-relations-1407.md](negative-relations-1407.md),
[ttp-discrimination-1409.md](ttp-discrimination-1409.md),
[assertion-accuracy-2026-12.md](assertion-accuracy-2026-12.md),
[assertion-status-readback-2026-12.md](assertion-status-readback-2026-12.md),
[confidence-calibration-2026-12-17.md](confidence-calibration-2026-12-17.md),
and [README.md](README.md).

> **Important:** No real LLM calls were executed for #1047
> (`real_llm_executed=False`), and **no production default was changed**
> (`default_policy_changed=False`, `recommended_default="status_quo"`). All
> metrics below come from the bundled deterministic offline synthetic fixture
> (`source="synthetic_offline_fixture"`).

## Pre-registered policy variants

All five variants run on the exact same 30 synthetic relationship records and 3
`#1406` temporal-merge test cases:

1. `status_quo` — leaves producer confidence untouched and relies on
   `x_assertion_*` properties plus the ADR-0093 `**Claim:**` description line.
2. `cap_hypothetical_60` — caps confidence at `60` when `modality="hypothetical"`.
3. `cap_hypothetical_50` — caps confidence at `50` when `modality="hypothetical"`.
4. `cap_hypothetical_and_third_party_65` — caps confidence at `65` when
   `modality="hypothetical"` or `assertion_source="named_third_party"`.
5. `review_flag_only_no_cap` — leaves producer confidence unchanged while
   raising explicit review flags for `denied`, `hypothetical`, or
   `named_third_party` claims.

## Orthogonal dimensions

The harness keeps these axes strictly separate:

- **Assertion modality / class:** `asserted`, `hypothetical`,
  `attributed_third_party` (derived without overwriting ADR-0119 `modality` or
  `assertion_source`).
- **Polarity:** `affirmed` vs `denied`. Per ADR-0119 (amendment 2026-12-19),
  denied relationships stay in the bundle marked `x_assertion_polarity="denied"`
  with their quote and are never silently suppressed.
- **Source reliability:** Admiralty/STIX grades `A`–`F`, independent of claim
  modality and polarity.
- **Calibration error vs assertion status accuracy:** Binned ECE and Brier
  score quantify how closely confidence tracks ground-truth correctness, while
  status accuracy tracks whether `polarity`, `modality`, `epoch`, and
  `assertion_source` match gold annotations.
- **Review routing:** Explicit `review_route` and `review_reasons`, never
  derived from a score threshold alone (ADR-0154).

## Synthetic baseline results (`real_llm_executed=False`)

| Policy | Capped | Flagged | ECE (all) | ECE (hyp.) | Brier | Status acc. | Auto-accept n (prec.) | Hyp. in >=90 | 3rd-party in >=90 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `status_quo` | 0 | 0 | 0.4120 | 0.6500 | 0.4315 | 0.9667 | 15 (0.4000) | 4 | 3 |
| `cap_hypothetical_60` | 6 | 5 | 0.3590 | 0.2000 | 0.3724 | 0.9667 | 11 (0.5455) | 0 | 2 |
| `cap_hypothetical_50` | 6 | 5 | 0.3390 | 0.1000 | 0.3637 | 0.9667 | 11 (0.5455) | 0 | 2 |
| `cap_hypothetical_and_third_party_65` | 8 | 7 | 0.3520 | 0.2500 | 0.3691 | 0.9667 | 9 (0.5556) | 0 | 0 |
| `review_flag_only_no_cap` | 0 | 11 | 0.4120 | 0.6500 | 0.4315 | 0.9667 | 15 (0.4000) | 4 | 3 |

Status accuracy stays constant at `0.9667` across every policy, illustrating
that confidence caps adjust producer-score calibration (`ECE (hyp.)` moves from
`0.6500` to `0.1000`–`0.2500`) without altering assertion status labels.

## Scoring comparison: legacy v1 vs `v2-polarity-1407` (#1407)

- Violations: `4` (v1) -> `1` (v2), delta `-3`
- Outcomes: `2` `properly_denied`, `1` `temporal_split`, `0`
  `contradictory_same_period`, `1` `affirmed_violation`
- Positive relations TP/FP/FN: `11/18/0` (v1, F1 `0.5500`) -> `11/15/0` (v2,
  F1 `0.5946`, `3` solely-denied triples excluded)

## `#1406` temporal merge preservation

| Case | Triple | Shipped | Held | Scoring v2 | Order invariant | Passed |
|---|---|---|---|---|---|---|
| `merge_split_2022_2025` | `ActorOrion / uses / MalwareNacre` | `affirmed` (2022) | `denied` (2025) | `temporal_split` | `True` | `True` |
| `merge_split_2021_2024` | `ActorAlpha / uses / ToolVein` | `affirmed` (2021-06) | `denied` (2024-02) | `temporal_split` | `True` | `True` |
| `merge_contradiction_same_year` | `ActorBeta / uses / MalwareWisp` | `affirmed` (2024) | `denied` (2024) | `contradictory_same_period` | `True` | `True` |

Dates and quotes are never mixed between opposite-polarity passages, and
reversing input order produces the exact same merged outcome.

## Surface preservation and rebuild checks

- Denied markers (`x_assertion_polarity="denied"`): `4/4`
- Past-relation dates unpadded (ADR-0063): `3/3`
- OpenCTI-readable `**Claim:**` description prefix on non-plain links
  (ADR-0093): `17/17` (`13/13` plain links without prefix)
- Analyst overrides preserved across 2 simulated rebuilds: `2/2` (accept
  raised confidence: `0`)

## YARA-rule-to-malware slice sensitivity (ADR-0154)

| View | All kept P | All kept F1 | Hold quoteless P | Hold quoteless F1 |
|---|---:|---:|---:|---:|
| Unannotated (rule-title = FP) | 0.4231 | 0.5946 | 0.5500 | 0.7097 |
| Annotated (3/4 correct) | 0.5385 | 0.7000 | 0.5500 | 0.6471 |
| Excluded unjudged rule-title | 0.5000 | 0.6667 | n/a | n/a |

This synthetic slice mirrors the finding documented in ADR-0154: holding
quote-less edges improves F1 when unannotated `embedded_rule_title` links count
as false positives (`0.5946 -> 0.7097`), but degrades F1 when those links are
annotated as correct (`0.7000 -> 0.6471`). Reference figures from ADR-0154 are
also embedded in the JSON output under
`yara_slice_sensitivity.adr_0154_reference`.

## Fixed-review-volume error cost analysis

Evaluates residual error cost across identical analyst review budgets (`0`, `3`,
`6`, `9`, `12` cards) using transparent synthetic weights (`denied_misread=8.0`,
`false_affirmation=5.0`, `unflagged_hypothetical_high_conf=3.0`,
`unflagged_third_party_high_conf=2.0`, `missed_true_relation_held=1.0`).

| Policy | Budget | Reviewed | Residual cost | Cost caught | Coverage | Unreviewed high-risk |
|---|---:|---:|---:|---:|---:|---:|
| `status_quo` | 0 | 0 | 104.00 | 0.00 | 0.0000 | 11 |
| `status_quo` | 6 | 6 | 68.00 | 36.00 | 0.3462 | 6 |
| `status_quo` | 12 | 12 | 38.00 | 66.00 | 0.6346 | 1 |
| `cap_hypothetical_60` | 0 | 0 | 91.00 | 0.00 | 0.0000 | 7 |
| `cap_hypothetical_60` | 6 | 6 | 70.00 | 21.00 | 0.2308 | 7 |
| `cap_hypothetical_60` | 12 | 12 | 60.00 | 31.00 | 0.3407 | 7 |
| `cap_hypothetical_50` | 0 | 0 | 91.00 | 0.00 | 0.0000 | 7 |
| `cap_hypothetical_50` | 6 | 6 | 70.00 | 21.00 | 0.2308 | 7 |
| `cap_hypothetical_50` | 12 | 12 | 60.00 | 31.00 | 0.3407 | 7 |
| `cap_hypothetical_and_third_party_65` | 0 | 0 | 88.00 | 0.00 | 0.0000 | 5 |
| `cap_hypothetical_and_third_party_65` | 6 | 6 | 66.00 | 22.00 | 0.2500 | 5 |
| `cap_hypothetical_and_third_party_65` | 12 | 12 | 51.00 | 37.00 | 0.4205 | 5 |
| `review_flag_only_no_cap` | 0 | 0 | 88.00 | 0.00 | 0.0000 | 10 |
| `review_flag_only_no_cap` | 6 | 6 | 78.00 | 10.00 | 0.1136 | 8 |
| `review_flag_only_no_cap` | 12 | 12 | 56.00 | 32.00 | 0.3636 | 4 |

At budget `0`, capping/flagging policies lower raw unflagged exposure relative
to `status_quo` (`104.00 -> 88.00`–`91.00`). At higher budgets (`12`), putting
all capped/flagged items ahead of unflagged high-confidence affirmations leaves
some high-confidence false affirmations unreviewed, underscoring why confidence
caps and review triage must be chosen independently.

## ATT&CK technique assertion-status feasibility matrix (`#1409` boundary)

| Scenario | Scope | Quote | Discr. terms | Clear signal | Verdict |
|---|---|---|---|---|---|
| `tech_direct_affirmed` | `is_behavior_asserted` | `True` | `True` | `True` | `feasible` |
| `tech_explicit_denial` | `is_behavior_asserted` | `True` | `True` | `True` | `feasible` |
| `tech_hypothetical_worded` | `is_behavior_asserted` | `True` | `True` | `True` | `feasible` |
| `tech_third_party_attributed` | `is_behavior_asserted` | `True` | `True` | `True` | `feasible` |
| `tech_generic_quote_multi_sub` | `is_behavior_asserted` | `True` | `False` | `False` | `ambiguous` |
| `tech_inferred_attack_reference` | `is_behavior_asserted` | `False` | `False` | `False` | `infeasible` |
| `tech_sibling_disambiguation_1409` | `which_technique_supported_1409` | `True` | `False` | `True` | `out_of_scope_1409` |

Question A (*is the behavior asserted?*) is feasible whenever a verbatim quote
carries clear polarity/modality/source markers. Question B (*which specific
ATT&CK technique ID is supported?*) remains explicitly out of scope for `#1047`
and belongs to `#1409`.

## CLI usage

```bash
python scripts/eval_hypothetical_confidence.py
python scripts/eval_hypothetical_confidence.py --json
python scripts/eval_hypothetical_confidence.py --json-out /tmp/eval_1047.json --markdown-out /tmp/eval_1047.md
python scripts/eval_hypothetical_confidence.py --input path/to/replay.json --json-out /tmp/eval_1047.json
```

Flags:

- `--input <path>`: optional JSON replay file (defaults to synthetic fixtures).
- `--seed <int>`: deterministic seed for synthetic fixture construction.
- `--json`: write JSON instead of Markdown to stdout.
- `--json-out <path>`: write JSON report to disk.
- `--markdown-out <path>`: write Markdown report to disk.

## Limitations

- Synthetic offline fixtures only (`real_llm_executed=False`); no live LLM was
  called.
- No production pipeline code or default confidence policy was changed
  (`status_quo` retained).
- Error-cost weights are illustrative synthetic priors for equal-budget
  comparison, not SLA promises (ADR-0094).
- ATT&CK technique ID disambiguation remains out of scope (`#1409`).
- ADR-0154 recorded figures are included as reference context and are not
  recomputed from private archives.
