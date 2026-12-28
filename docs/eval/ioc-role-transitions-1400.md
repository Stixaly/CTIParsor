# IoC Role Transition and Contradiction Evaluation Harness (#1400)

`evaluation/ioc_role_transition_eval.py` and
`scripts/eval_ioc_role_transitions.py` provide a standalone, pure-stdlib,
deterministic offline evaluation harness for preserving per-assertion IoC roles
and surfacing contradictions across a report. Related context:
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0063](../adr/0063-relationship-dates-keep-what-the-source-said.md), and [README.md](README.md).

> **Offline only:** Default runs evaluate bundled RFC 5737/2606 synthetic
> scenarios with `source="synthetic_offline_fixture"` and
> `real_llm_executed=False`. No network requests, live LLM calls, or changes to
> live `pipeline/ioc_role.py`, Stage 2, Stage 4, or API defaults are made.

## Problem modeled

In `pipeline/ioc_role.py`, `role_for_entity()` evaluates every mention of an
observable and returns the single role with the highest rank
(`malicious=6 > legitimate_abused=5 > neutralized=4 > victim=3 > reference=2 > undetermined=1`).
That protects detection recall, but it collapses temporal role changes and hides
contradictory passages — for example, a domain that operated as a C2 server in
January and was sinkholed in March, even when the executive summary opens with
the March neutralization.

## Assertion model and relationship taxonomy

Each `RoleAssertion` retains `role`, `quote`, `span_start`, `span_end`,
`source`, `negated`, and optional `date_value` + `date_precision` (only when
actually attachable to the assertion). Date precision semantics mirror
`pipeline/temporal.py` (`year`, `half` `40`/`41`, `quarter` `33`..`36`, `month`,
`day`, `instant`).

Every pair of assertions targeting the same IoC is classified without ever
treating paragraph or text order as chronology:

| Relationship kind | Rule |
| --- | --- |
| `dated_succession` | Different non-negated roles whose attached EDTF half-open windows are strictly disjoint (`a_hi <= b_lo` or `b_hi <= a_lo`). Records `earlier_assertion_id`, `later_assertion_id`, and `paragraph_order_reversed`. |
| `contradiction_unordered` | Different non-negated roles that lack an attachable date on at least one assertion, share the same window, or have overlapping partial windows (for example `2025` vs `2025-03`). |
| `simple_repetition` | Assertions carrying the same role (and negation polarity), never counted as a transition or contradiction. |
| `negated_assertion` | At least one assertion is negated (for example "was NOT sinkholed"), preserved as evidence without triggering a transition or false contradiction. |

## Safety and governance boundaries

- **No automatic revocation or expiry (#698 boundary):** A `neutralized`
  assertion alone — even after analyst acceptance — triggers zero automatic
  revocation and zero computed expiry.
- **No global reputation mutation (#702 boundary):** Report-local role
  assertions never alter global reputation or cross-report trust state.
- **Analyst arbitration persistence (#673 boundary):** A `ReviewDecisionRecord`
  requires a non-empty `reason` and stays preserved across rebuilds even when
  a later passage mentions reactivation; newly arrived post-decision assertions
  are surfaced via `new_assertions_after_decision` and `needs_attention=True`.

## Bundled synthetic scenarios

The default suite (`synthetic-ioc-role-transitions-v1`) contains 10 RFC
5737/2606 scenarios covering:

1. `sc-01-reverse-chronology`: summary announces neutralization before body
   describes earlier C2 activity (`dated_succession`, `paragraph_order_reversed=True`).
2. `sc-02-partial-dates-unorderable`: `2025` vs `2025-03` (`contradiction_unordered`).
3. `sc-03-negated-event`: active C2 vs explicit "was NOT sinkholed" (`negated_assertion`).
4. `sc-04-neutralized-then-reactivated`: C2 -> sinkholed -> reactivated C2.
5. `sc-05-documentary-reference`: repeated `reference` citations (`simple_repetition`).
6. `sc-06-repeated-identical-mention`: repeated malicious IP across three sections.
7. `sc-07-clean-single-role`: single malicious IP with zero conflicts.
8. `sc-08-analyst-arbitration-rebuild`: analyst decision preserved across rebuild
   despite a new June reactivation passage.
9. `sc-09-unordered-no-dates`: conflicting undated roles stay `contradiction_unordered`.
10. `sc-10-cross-precision-disjoint`: `2024` vs `2025-33` (Q1 2025) strictly ordered.

## Metrics and baseline comparison

Running `scripts/eval_ioc_role_transitions.py` reports:

- `transition_attribution_accuracy` (`1.0000 (13/13)` on bundled suite)
- `false_contradiction_rate` (`0.0000 (0/11)` on bundled suite)
- `max_rank_baseline_loss_count` (`6` IoCs where max-rank collapses a role)
- `review_decision_stability` (`1.0000 (1/1)` on bundled suite)
- `forbidden_side_effect_count` (`0`, mandatory invariant)

## CLI usage

```bash
python scripts/eval_ioc_role_transitions.py
python scripts/eval_ioc_role_transitions.py --seed 42 --json
python scripts/eval_ioc_role_transitions.py --json-out out.json --markdown-out out.md
python scripts/eval_ioc_role_transitions.py --input archived_cases.json
```

Exit code is `0` on success and `2` on invalid input.
