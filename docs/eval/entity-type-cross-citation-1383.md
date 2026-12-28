# Entity-Type Cross-Citation Evaluation Harness (#1383)

`evaluation/entity_type_cross_citation_eval.py` and
`scripts/eval_entity_type_cross_citation.py` provide a standalone, pure-stdlib
evaluation harness comparing targeted cross-citation entity-type verification
against the current Stage 3t single-pass verifier and the disabled baseline,
under [ADR-0060](../adr/0060-evaluation-protocol.md) and
[ADR-0121](../adr/0121-entity-type-verification-is-off-by-default.md). See
also the Stage 3t reference measurements in
[entity-type-citation-2026-12-14-off.md](entity-type-citation-2026-12-14-off.md),
[entity-type-citation-2026-12-14-auto.md](entity-type-citation-2026-12-14-auto.md),
and the evaluation protocol overview in [README.md](README.md).

> **Important:** No real LLM calls were executed for #1383
> (`real_llm_executed=False`), and **no live changes** were made to
> `pipeline/*`, `api/*`, or production defaults. `ENABLE_ENTITY_TYPE_VERIFICATION`
> remains `false` by default per ADR-0121.

## Motivation

In the ADR-0121 measurement on 8 in-house gold reports (483 candidates: 258
true-typed, 225 false), Stage 3t (#949) achieved high precision (0 of 225
false candidates kept) but held **221 of 258 correctly typed candidates (85.7%)**
for analyst review, failing ADR-0121 clause (b) by a factor of 17. Most holds
came from silent batch omissions and `"aucun"` answers rather than from the
citation check itself.

Issue #1383 evaluates whether narrowing verification to genuinely ambiguous
candidates — conflicting source proposals (especially `tool` vs `malware` from
#1365) and single-source proposals explicitly contradicted by mention text —
with deduplicated local cross-citations and one bounded retry improves coverage
and review efficiency while keeping cost and safety guarantees bounded.

## Evaluation strategies

All four strategies run at constant configuration and fixed seed (`1383`) over
the same deterministic mock verifier:

1. `disabled_baseline` — Stage 3t off. Keeps every baseline type with zero LLM
   calls, tokens, or duration.
2. `single_pass_3t` — mirrors the current Stage 3t verifier
   (`ENTITY_TYPE_VERIFY_BATCH_SIZE=40`), sending all non-human-locked,
   non-exempt, unresolved candidates in large batches.
3. `targeted_local_excerpt` — targets only candidates with conflicting source
   proposals or single-source contradiction cues, skips human-locked,
   already-resolved, gazetteer-exempt, and clean uncontested entities, gathers
   deduplicated cross-citation excerpts, and verifies in small batches
   (`targeted_batch_size=6`).
4. `targeted_bounded_retry` — extends `targeted_local_excerpt` with one bounded
   retry pass strictly for candidates omitted from a partial batch response
   (`no_response`). Already-resolved, confirmed, contradicted, fabricated-quote,
   and human-locked entities are never retried.

## Hard invariants

- **Strict quote verification:** Quotes must occur word-for-word in the original
  report text (linear token match returning bounded `(start, end)` offsets,
  never substring matching) and must name the entity as a whole word.
- **Repeated-excerpt invariance:** Excerpts are deduplicated on a normalized
  `quote_key` (collapsed whitespace, stripped trailing punctuation, lowercased).
  Repeated identical excerpts increment `repeat_count` inside a single unique
  evidence cluster without altering verdicts or unique evidence counts.
- **Overlap deduplication & counter-example retention:** Overlapping character
  spans are collapsed, and excerpt selection within `max_excerpts_per_candidate`
  always reserves slots for counter-examples supporting a competing type.
- **Mention-role tags (#952 alignment):** Excerpts carry deterministic role tags
  (`active_subject`, `historical`, `cited`, `unknown`), with optional explicit
  annotation overrides.
- **Human decision & resolution protection:** Entities with `human_locked=True`,
  `decision_origin` in `{"human", "baseline_stix"}`, or `already_resolved=True`
  are never targeted, modified, or re-triggered.
- **Explicit verdicts:** Distinct verdicts separate `confirmed`,
  `contradiction`, `no_response`, `no_evidence`, `fabricated_quote`, and
  `unresolved_review`.
- **Budget & limit compliance:** Each strategy tracks calls, failed calls,
  egress calls, prompt/completion/total token estimates, and duration against
  `max_calls`, `max_tokens`, `max_duration_s`, and `max_egress_calls`.
- **ADR-0121 adoption gate:** Evaluates clause (a) false kept <= 50% of
  baseline, clause (b) true lost <= 5% of baseline true-typed candidates, and
  clause (c) calls per candidate <= 0.10.

## Synthetic validation scenarios

`build_synthetic_fixtures()` builds 10 deterministic scenarios (19 candidates):

1. `tool_vs_malware_conflict_1365`: dual-use utility vs custom backdoor/wiper
   with conflicting `tool`/`malware` proposals.
2. `software_history_vs_incident`: software cited in an earlier advisory
   (`historical`) and executed in the current incident (`active_subject`).
3. `two_homonyms`: two distinct entities sharing a name across utility and
   trojan contexts, held as `unresolved_review`.
4. `two_contradictory_passages`: independent grounded passages directly
   contradicting each other, retaining counter-examples under
   `unresolved_review`.
5. `fabricated_quote`: both an invented sentence not in the text and a real
   sentence naming `BeaconX200` rather than whole-word `BeaconX`, both flagged
   as `fabricated_quote`.
6. `partial_batch_retry`: partial batch omission resolved on a single bounded
   retry, alongside a persistent omission kept as `no_response` and an
   already-resolved sibling never retried.
7. `repeated_excerpt_invariance`: identical excerpt repeated three times with
   trailing punctuation variation, collapsing to one unique evidence cluster.
8. `human_locked_protection`: analyst-locked entity and already-resolved entity
   left untouched despite competing extractor proposals.
9. `single_source_contradiction`: single-source `malware` proposal contradicted
   by an explicit legitimate utility cue in the text.
10. `clean_uncontested_entity`: uncontested correctly typed entities (plus one
    gazetteer-exempt entry) skipped by targeted strategies.

## Synthetic baseline summary

Output from `scripts/eval_entity_type_cross_citation.py`
(`real_llm_executed=False`, `seed=1383`, 10 reports, 19 candidates):

| Strategy | Candidates | Targeted | Correct kept | True lost (review) | Right corr. | Wrong corr. | False kept | False held | Review rate | Precision | Recall | F1 | Calls | Calls/cand. | Tokens | Duration (s) | Limits OK |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `disabled_baseline` | 19 | 0 | 7 | 0 | 0 | 0 | 12 | 0 | 0.0000 | 0.3684 | 1.0000 | 0.5384 | 0 | 0.0000 | 0 | 0.00 | yes |
| `single_pass_3t` | 19 | 16 | 3 | 4 | 1 | 0 | 0 | 11 | 0.7895 | 1.0000 | 0.5000 | 0.6667 | 9 | 0.4737 | 5140 | 5.07 | yes |
| `targeted_local_excerpt` | 19 | 12 | 7 | 0 | 6 | 0 | 0 | 6 | 0.3158 | 1.0000 | 1.0000 | 1.0000 | 8 | 0.4211 | 3585 | 4.06 | yes |
| `targeted_bounded_retry` | 19 | 12 | 7 | 0 | 7 | 0 | 0 | 5 | 0.2632 | 1.0000 | 1.0000 | 1.0000 | 9 | 0.4737 | 4095 | 4.61 | yes |

### ADR-0121 adoption gate verdict

| Strategy | Clause (a) false kept <= 50% | Clause (b) true lost <= 5% | Clause (c) calls/cand. <= 0.10 | All met | Recommendation |
|---|---|---|---|---|---|
| `single_pass_3t` | 0 <= 6.00 (PASS) | 4 <= 0.35 (FAIL) | 0.4737 <= 0.10 (FAIL) | FAIL | `keep_off_by_default` |
| `targeted_local_excerpt` | 0 <= 6.00 (PASS) | 0 <= 0.35 (PASS) | 0.4211 <= 0.10 (FAIL) | FAIL | `keep_off_by_default` |
| `targeted_bounded_retry` | 0 <= 6.00 (PASS) | 0 <= 0.35 (PASS) | 0.4737 <= 0.10 (FAIL) | FAIL | `keep_off_by_default` |

Because each short synthetic scenario report carries only 1–5 candidates, per-call
overhead keeps `calls/candidate` above `0.10` across all active strategies. Per
ADR-0121, Stage 3t remains **off by default**.

### Verdict distribution

| Strategy | `confirmed` | `contradiction` | `fabricated_quote` | `no_evidence` | `no_response` | `unresolved_review` |
|---|---:|---:|---:|---:|---:|---:|
| `disabled_baseline` | 19 | 0 | 0 | 0 | 0 | 0 |
| `single_pass_3t` | 3 | 1 | 2 | 5 | 7 | 1 |
| `targeted_local_excerpt` | 7 | 6 | 2 | 0 | 2 | 2 |
| `targeted_bounded_retry` | 7 | 7 | 2 | 0 | 1 | 2 |

## CLI usage

```bash
python scripts/eval_entity_type_cross_citation.py
python scripts/eval_entity_type_cross_citation.py --json
python scripts/eval_entity_type_cross_citation.py --json-out /tmp/eval1383.json --markdown-out /tmp/eval1383.md
python scripts/eval_entity_type_cross_citation.py --input path/to/replay.json --seed 1383
```

Flags:

- `--input <path>`: optional JSON replay payload (defaults to bundled synthetic
  #1383 scenarios).
- `--seed <int>`: optional deterministic seed override (default: `1383`).
- `--json`: write JSON instead of Markdown to stdout.
- `--json-out <path>`: write the JSON report to disk.
- `--markdown-out <path>`: write the Markdown report to disk.

## Limitations

- Synthetic offline fixtures only (`real_llm_executed=False`); no live LLM was
  called.
- Token counts and durations are deterministic budget estimates, not provider
  telemetry.
- Live pipeline code and ADR-0121 defaults
  (`ENABLE_ENTITY_TYPE_VERIFICATION=false`) are unchanged.
- Re-enabling Stage 3t by default requires a published measurement on real gold
  reports meeting all three ADR-0121 clauses.
