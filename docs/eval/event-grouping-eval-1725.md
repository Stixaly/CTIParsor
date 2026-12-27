# Event Grouping vs Enriched Triples Evaluation Prototype (#1725)

`evaluation/event_grouping_eval.py` and `scripts/eval_event_grouping.py` provide
a standalone, pure-stdlib offline harness that compares three representation
arms on identical frozen intermediate passages under
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0119](../adr/0119-the-assertion-status-of-a-relationship.md), and
[ADR-0140](../adr/0140-two-pass-relations.md). See also
[relation-fn-reconcile-1724.md](relation-fn-reconcile-1724.md),
[negative-relations-1407.md](negative-relations-1407.md), and
[README.md](README.md).

> **Important:** This prototype runs **offline** only. Its default synthetic
> bilingual dataset sets `source="synthetic_offline_fixture"` and
> `real_llm_executed=False`. No new STIX SDO/SRO type is shipped, and real
> annotated corpus evaluation remains pending under `#933`. No thresholds,
> prompts, or pipeline defaults were modified (ADR-0060).

## Local event occurrence model

`EventOccurrence` represents a single text-anchored local event occurrence:

- **Identity and anchor:** `event_id`, optional `trigger` (never required for
  triple arms), `action`, `anchor_text`, and `paragraph_id`.
- **Optional roles:** `actor`, `target`, `instrument`, `malware`, `campaign`,
  and `location`.
- **Partial temporal interval (`PartialDateInterval`):** `start_period`,
  `end_period`, and `precision` in `{year, month, day, unknown}`. Missing
  month or day components are **never fabricated** to force a total order.
- **Epistemic fields:** `polarity` (`affirmed` / `denied`), `modality`
  (`asserted` / `hypothetical` / `attributed`), `source`, per-role
  `role_quotes`, `score`, `verdict`, and `abstention_reason`.

`compare_partial_intervals` returns `before` or `after` strictly when calendar
bounds do not overlap, and `None` for overlapping or `unknown` intervals.

## Projection-loss logging

`project_event_to_links(event)` projects only individually justified
STIX-style binary links under the current relationship contract and records
every lost property as an explicit `ProjectionLossRecord`:

- `lost_shared_event_grouping` — flattening two or more binary links (or three
  or more roles) discards the shared event boundary.
- `lost_partial_date_precision` — `year` or `month` intervals cannot be stored
  in flat links without fabricating missing date components.
- `lost_denied_temporal_link` / `lost_denied_polarity_link` — denied
  occurrences are withheld from affirmed STIX links rather than misencoded as
  positive relationships.
- `lost_non_asserted_modality` — `hypothetical` or `attributed` occurrences
  are withheld from unqualified STIX binary links.
- `lost_abstention_context` — motivated abstentions emit zero links while
  recording that the unresolved-role record is lost in projection.
- `lost_unjustified_role_link` / `lost_unpaired_role` — links lacking per-role
  quotes (when per-role quotes are supplied) or unpaired roles are logged.

## Three-arm comparison, boundary modes, and ablations

Every frozen passage is evaluated across:

1. **Three representation arms:**
   - `current_triples` — baseline flat triples without partial dates, polarity,
     or explicit event grouping.
   - `enriched_triples_1406` — triples enriched with polarity, partial dates,
     and per-occurrence quotes.
   - `event_grouped_roles` — local event occurrences grouping roles under a
     shared event boundary.
2. **Two separately reported boundary modes:**
   - `oracle_boundaries` — gold event boundaries supplied.
   - `predicted_boundaries` — boundaries predicted without gold hints.
3. **Four deterministic ablations:**
   - `full` — unmodified predictions.
   - `no_coreference` — clears coreferred `actor` roles and marks affected
     occurrences abstained (`coreference_ablated`).
   - `no_time` — strips all predicted partial dates to `unknown`.
   - `no_extended_context` — drops occurrences marked
     `requires_extended_context`.

## Bilingual synthetic fixtures (offline)

`build_synthetic_event_fixtures()` bundles four document families
(`real_llm_executed=False`):

1. **`family-fr-two-events` (French shared-tool separation):**
   `"En mai 2026, A emploie X contre B."` and
   `"En juin 2026, C emploie X contre D."` — verifies zero `A -> D` cross-link
   under `event_grouped_roles`.
2. **`family-fr-ambiguous-coref` (French motivated abstention):**
   `"AlphaTeam et BetaGroup observent X."` followed by
   `"Ils le réutilisent contre BanqueSud."` — verifies motivated abstention
   (`ambiguous_collective_antecedent`) with no guessed antecedent.
3. **`family-fr-contradiction` (French temporal negation & permutation
   invariance):**
   `"En mai 2026, A emploie X contre B."` paired with
   `"En juin 2026, A n'emploie plus X contre B."` — verifies both affirmed and
   denied dated occurrences are preserved regardless of paragraph order.
4. **`family-en-control` (English single-event control witness):**
   `"On 2026-07-14, CobaltGroup deployed LoaderZ against AcmeEnergy in France
   during CampaignNorth."` — verifies no regression on clean single-event prose.

## Matching, metrics, and zero-denominator policy

Matching uses an exact maximum-weight **one-to-one text-anchored** assignment
(Hungarian algorithm) driven by anchor-token overlap, shared role values,
paragraph ID, polarity, and partial-date compatibility. Explicit triggers are
never required so triple arms match fairly. Unmatched predictions count as
false positives (`unmatched_pred_fp_count`), and unmatched expected occurrences
count as omissions (`unmatched_gold_fn_count`).

Per-slice metrics:

- `cross_event_misattachment_rate` = `wrong_event_roles / evaluable_predicted_roles`
- `omission_rate` = `unmatched_gold_occurrences / total_gold_occurrences`
- `role_tuple_f1` = F1 over `(occurrence_id, role, normalized_value)` tuples
- `complete_event_rate` = `complete_events / total_gold_occurrences`
- `temporal_order_accuracy` = `correct_ordered_pairs / orderable_gold_pairs`
  (overlapping and `unknown` pairs are excluded from the denominator and
  counted in `excluded_unorderable_pairs`)
- `preserved_contradictions_rate` = `preserved / annotated` (order-invariant)
- `pre_projection_relation_f1` vs `post_projection_relation_f1`
- Paired family-level bootstrap CIs (`n_resamples=10000`, `seed=13`, 95% CI)

Whenever a denominator is zero, the metric reports `None` (`null` in JSON) with
`status="not_measurable"` (`not_measurable` in Markdown).

## CLI usage

Run the bundled synthetic offline fixtures and print Markdown:

```bash
python scripts/eval_event_grouping.py
```

Emit JSON to stdout and write both JSON and Markdown reports:

```bash
python scripts/eval_event_grouping.py --json --out-json /tmp/event_eval.json --out-md /tmp/event_eval.md
```

Evaluate a frozen intermediate-passage JSON payload:

```bash
python scripts/eval_event_grouping.py --input path/to/frozen_passages.json --json
```

Invalid or malformed input files print an error message to `stderr` and exit
with code `1`.

## Limitations

- Offline evaluation prototype only: no live LLM calls or pipeline runs are
  executed here.
- Synthetic bilingual fixtures validate harness invariants only and do not
  measure real-corpus accuracy (`real_llm_executed=False`).
- No new STIX type is shipped; projection losses are logged against the current
  binary relationship contract.
- Real annotated corpus evaluation remains pending under `#933`.
- Diagnostics only under ADR-0060: no threshold, prompt, or pipeline default
  was tuned or modified.
