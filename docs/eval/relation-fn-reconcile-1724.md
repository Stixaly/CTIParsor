# Relation False-Negative First-Loss Reconciliation (#1724)

`evaluation/relation_fn_reconcile.py` and `scripts/reconcile_relation_fn.py`
provide a standalone, pure-stdlib offline harness for reconciling relation
false negatives (FNs) to their **first attested persistent break** across
pipeline stages and branches under
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0091](../adr/0091-a-name-that-denotes-several-objects-resolves-by-the-verb.md),
[ADR-0109](../adr/0109-the-funnel-accounts-losses-and-noise-per-stage.md),
[ADR-0119](../adr/0119-the-assertion-status-of-a-relationship.md),
[ADR-0140](../adr/0140-two-pass-relations.md), and
[ADR-0154](../adr/0154-relationship-score-and-review.md). See also
[relation-fp-taxonomy-2026-12-13.md](relation-fp-taxonomy-2026-12-13.md),
[relation-review-1364.md](relation-review-1364.md),
[negative-relations-1407.md](negative-relations-1407.md), and
[README.md](README.md).

> **Important:** This harness runs **offline** only. Its default synthetic
> baseline sets `source="synthetic_offline_fixture"` and
> `real_llm_executed=False`. Real archived replay against exported bundle,
> stage-report, and decision-ledger artifacts and blind human audit remain
> pending. No thresholds, prompts, or pipeline defaults were modified
> (ADR-0060).

## Reconciliation contract

The harness joins three offline inputs per document on
`(doc_id, canonical_oriented_triple)` while keeping raw surface keys local in
each attribution record and preserving branch provenance (`3doc`,
`chunk_extract`, `verify_3d`, `merge`, `review`, `stix_serialize`):

1. **Bundle score (`relations.stated`):** expected per-predicate counts (`tp`,
   `fn`, `fp`, `gold` or `stated`).
2. **Stage report (`stage_events`):** attested stage transitions and
   unverified hypotheses.
3. **Decision ledger (`decision_ledger`):** merge, review, and serialization
   decisions linked to the relation triple.

Triple orientation is strictly preserved: `(A, uses, B)` and `(B, uses, A)`
never collapse into the same key.

### Zero unexplained count discrepancy

For every `(doc_id, predicate)`, reconciled `TP`, `FN`, `FP`, and `gold`
(`TP + FN`) counts are compared against `relations.stated`. Any non-zero delta
is recorded in `discrepancies` and sets `reconciliation_ok=False`.

### `non_comparable` handling when `bundle_relations` is absent

If a document omits `bundle_relations` (or sets `has_bundle_relations=false`)
and falls back to pre-filtered `relations`, the archive cannot prove the first
persistent drop. The harness:

- marks that document and the overall result as
  `comparability_status="non_comparable"`,
- lists the affected documents in `non_comparable_documents`, and
- leaves unproven FNs attributed to `indeterminate` with reason
  `missing_bundle_relations_non_comparable` rather than silently guessing.

## Ordered cause stages

Attested persistent breaks are ordered across ten stages plus `indeterminate`:

1. `chunk_selection`
2. `proposal`
3. `verification_reject`
4. `held_for_review`
5. `merge_collision`
6. `alias_resolution`
7. `direction_reversed`
8. `filtering`
9. `stix_serialization`
10. `matching_gap`
11. `indeterminate`

### Recovery cancellation

When an attested recovery (`recover`, `recovered`, `restore`, `restored`,
`pass`, `passed`, `present`, `kept`, `accepted`) follows an earlier attested
drop on the same relation, the earlier drop is **cancelled** and recorded in
`cancelled_drops`:

- If the relation ends up as a true positive (TP), it is recorded in
  `recovered_tp_cancelled_drops` and excluded from FN causes.
- If a later stage drops the relation persistently (for example, recovered by
  `3doc` then omitted at `stix_serialization`), the earlier drop is cancelled
  and the later persistent stage becomes `primary_cause`.
- If a recovered relation still ends up unmatched with no later attested drop,
  it is attributed to `indeterminate` rather than blaming the cancelled drop.

### Concurrent causes without double-counting

When multiple uncancelled attested drops survive for the same FN:

- the earliest stage's break is assigned as `primary_cause`, and
- additional distinct stage breaks are recorded in `alternative_causes`.

`primary_cause_counts` forms an exact partition (`sum == total_fn`).
`alternative_cause_counts` is reported separately and never double-counts FNs.

### Attested causes vs hypotheses and `indeterminate` denominator discipline

Unverified hypotheses (`kind="hypothesis"` or `hypothesis=true`, such as
`coreference_hypothesis` for an ambiguous `"the group"` mention without a
coreference trace) are recorded in `hypotheses` and never promote to
`primary_cause` or `alternative_causes`.

When no attested persistent drop exists, the FN stays `indeterminate`.
`indeterminate` remains explicitly in the denominator for attested coverage:

```text
attested_coverage = attested_fn_count / (attested_fn_count + indeterminate_fn_count)
```

### Polarity isolation (`relations_polarity`)

Denied or negated claims (for example, `"APT28 does not use CredStealer"` with
`polarity="denied"` or `assertion="denied"`) without a matching positive gold
annotation are isolated under `denied_assertions` and never inflate positive
`FN` counts or the `TP + FN` denominator. If a denied assertion collides with
an explicit positive gold annotation on the same oriented triple, the positive
FN is still tracked and flagged via `has_denied_conflict=true`.

## Metrics and statistical helpers

- **Optimistic recoverable recall upper bound:** for each cause `c`,
  `k / (TP + FN)`. When `TP + FN == 0`, `upper_bound` is `None` and
  `status="not_measurable"`.
- **Paired family-level bootstrap CI (`bootstrap_family_ci`):** deterministic
  resampling across document families with replacement
  (`n_resamples=10000`, `seed=13`, 95% percentile CI).
- **Inter-annotator agreement (`compute_cohen_kappa`):** exact observed
  agreement, expected agreement, and Cohen's kappa across paired nominal cause
  labels, handling empty inputs (`not_measurable`) and degenerate single-label
  agreement cleanly.

## Synthetic offline fixture results

Running `python scripts/reconcile_relation_fn.py` on the bundled synthetic
fixture (`dataset_version=synthetic-relation-fn-reconcile-v1`,
`real_llm_executed=False`) exercises all `#1724` edge cases:

- **Reconciliation OK:** `True` (`discrepancies: 0`)
- **Comparability:** `non_comparable` (`syn-delta-noncomparable` omits
  `bundle_relations`)
- **Totals:** `TP=4`, `FN=8`, `FP=0`, `TP+FN=12`, baseline recall `0.3333`
- **Attested coverage:** `6/8` (`0.7500`), with `indeterminate` kept in the
  denominator
- **Isolated denied assertions (non-FN):** `1`
- **Primary cause breakdown:** `alias_resolution=2` (`0.1667`),
  `direction_reversed=1` (`0.0833`, plus `1` concurrent alternative),
  `held_for_review=1` (`0.0833`), `merge_collision=1` (`0.0833`),
  `stix_serialization=1` (`0.0833`), `indeterminate=2` (`0.1667`)
- **Paired family-level bootstrap CI (`n_resamples=10000`, `seed=13`):**
  mean delta `0.2083`, 95% CI `[0.0625, 0.3125]`
- **Cohen's kappa (synthetic 8-item dual-label sample):** `0.8491`
  (`observed=0.8750`, `expected=0.1719`, `disagreements=1`)

## Commands

Run the bundled synthetic offline fixture and print Markdown:

```bash
python scripts/reconcile_relation_fn.py
```

Emit JSON and write both Markdown and JSON reports:

```bash
python scripts/reconcile_relation_fn.py --json --out-json /tmp/relation_fn_reconcile.json --out-md /tmp/relation_fn_reconcile.md
```

Run against an archived reconciliation JSON payload:

```bash
python scripts/reconcile_relation_fn.py --input path/to/archived_relation_fn.json --json
```

Invalid or malformed input files print a concise error message to `stderr` and
exit with code `1`.

## Limitations

- Offline reconciliation harness only: no live LLM calls or pipeline runs are
  executed here.
- Synthetic fixture numbers validate harness invariants and do not measure
  real-world relation recall.
- Real archived replay against exported bundle/stage/ledger artifacts and blind
  human audit remain pending.
- Diagnostics only under ADR-0060: no threshold, prompt, or pipeline default
  was tuned or modified on the internal evaluation set.
