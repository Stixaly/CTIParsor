# Relation false positives taxonomy, false negatives analysis and improvement plan — reference run 2026-12-13 (gold v2)

This page classifies the 489 relation false positives of the reference run
`inhouse-ref-20261213-qwen4` (gold v2, see
[inhouse-bundle-2026-12-13.md](inhouse-bundle-2026-12-13.md)) into exactly one
primary cause each, analyses its 192 false negatives, and orders an improvement
plan (issue #1022). It states facts from the run directory, then proposes; it
does not claim any measured gain — none exists yet.

## What was measured

- **Scorer cross-check.** `scripts/relation_fp_taxonomy.py` (commits
  `b1c33986` and `43c6b761` on branch `vibe/issue-1022-relations-precision`)
  reuses the bounded readers and the whole analysis of
  `scripts/relation_fp_breakdown.py`, its scorer cross-check included. The
  check passed (`scorer_check.ok: true`, no problems): found 617, tp 128,
  fp 489, gold 320, fn 192 — equal to the `micro.relations.stated` of
  `score-bundle.json`.
- **Unit.** The 489 false positives are distinct `(source, type, target)`
  triples of the exported bundles, resolved to gold names, matched exactly
  against the gold stated relations (format v2).
- **Classification.** One `primary_class` per false positive, assigned by the
  first auto rule that fires (rule order in `fp-taxonomy.json`:
  `reversed-pair-in-gold`, `same-pair-other-type`, `attack-reference-rule`,
  `external-reference-label`, `mitre-why`, `detection-rule-title-why`,
  `transitive-rule`, `transitive-why`, `actor-x-target-why`,
  `rel-review-row`, `negation-cue`, `speculation-cue`, `temporal-cue`,
  `attribution-cue`, …, then `no-evidence-text`, then `fallback`).
  `classification_kind`: **auto 480, hypothesis 9** (all 9 are the
  `unclassified` class, each with a justification), `human_validated 0`.
  `gold_gap` is never assigned automatically: the procedure recorded in
  `fp-taxonomy.json` is a human arbitrator deciding against the report text,
  journalled in `GOLDCHANGELOG.jsonl` of the gold root
  (`evaluation.inhouse.log_change`); the script never modifies the gold.
  `gold_gap_candidates`: 0.
- **Outputs.** `taxonomy/fp-taxonomy.json` (one entry per FP with its
  attributes, class, kind, rule, justification), `taxonomy/fn-analysis.json`,
  `taxonomy/summary.json`, under
  `data/eval/inhouse-runs/inhouse-ref-20261213-qwen4/`.

## Totals

| Found | True positive | False positive | Gold | False negative | Precision | Recall |
|---:|---:|---:|---:|---:|---:|---:|
| 617 | 128 | 489 | 320 | 192 | 0.2075 | 0.4000 |

Source: `data/eval/inhouse-runs/inhouse-ref-20261213-qwen4/taxonomy/summary.json`
(`totals`, `scorer_check`), equal to `score-bundle.json` (`micro.relations.stated`).

## The 489 false positives

### By primary cause

| Primary cause | FP | Share |
|---|---:|---:|
| unsupported_inference | 191 | 39.1 % |
| co_mention | 82 | 16.8 % |
| entity_resolution_error | 73 | 14.9 % |
| wrong_predicate | 40 | 8.2 % |
| wrong_direction | 34 | 7.0 % |
| speculation_error | 21 | 4.3 % |
| temporal_error | 11 | 2.2 % |
| coreference_error | 10 | 2.0 % |
| entity_typing_error | 10 | 2.0 % |
| unclassified (all hypothesis) | 9 | 1.8 % |
| negation_error | 4 | 0.8 % |
| external_enrichment | 3 | 0.6 % |
| attribution_error | 1 | 0.2 % |
| context_confusion | 0 | 0.0 % |
| gold_gap | 0 | 0.0 % |

Source: `taxonomy/summary.json` (`by_class`).

### By classification rule

| Rule | Primary cause | FP |
|---|---|---:|
| no-evidence-text | unsupported_inference | 168 |
| generic-related-to | co_mention | 82 |
| unresolved-endpoint | entity_resolution_error | 73 |
| same-pair-other-type | wrong_predicate | 40 |
| reversed-pair-in-gold | wrong_direction | 34 |
| transitive-rule | unsupported_inference | 23 |
| speculation-cue | speculation_error | 21 |
| temporal-cue | temporal_error | 11 |
| quote-mentions-neither-endpoint | coreference_error | 10 |
| endpoint-type-mismatch | entity_typing_error | 10 |
| fallback | unclassified | 9 |
| negation-cue | negation_error | 4 |
| detection-rule-title-why | external_enrichment | 3 |
| attribution-cue | attribution_error | 1 |

Source: `taxonomy/summary.json` (`by_rule`).

### Where they come from (all 489)

| Attribute | Distribution |
|---|---|
| Producing method (the bundle's `Why:` line) | stated in the quoted sentence 289, indicator association 174, transitive composition 23, detection rule title 3 |
| Stage 3 row | stage3 row 290, no stage3 row 199 |
| `x_inference_rule` | none 466, transitive 23 |
| Confidence bucket | 70-89: 251, 90-100: 234, below 70: 4 |
| Evidence label | reported 298, observed 131, inferred 32, assessed 28 |

Source: computed from `taxonomy/fp-taxonomy.json` (the `attributes` of its 489 entries).

### Per class: types, methods, documents

| Class | Relation types (count) | Producing methods (count) | Documents |
|---|---|---|---:|
| unsupported_inference (191) | indicates 164, uses 18, related-to 8, variant-of 1 | indicator association 168, transitive composition 23 | 7 |
| co_mention (82) | related-to 82 | stated in the quoted sentence 82 | 8 |
| entity_resolution_error (73) | uses 38, targets 33, communicates-with 2 | stated in the quoted sentence 73 | 7 |
| wrong_predicate (40) | related-to 38, uses 2 | stated in the quoted sentence 40 | 8 |
| wrong_direction (34) | related-to 13, uses 8, indicates 6, communicates-with 5, authored-by 2 | stated in the quoted sentence 28, indicator association 6 | 5 |
| speculation_error (21) | related-to 10, targets 5, uses 4, variant-of 1, located-at 1 | stated in the quoted sentence 21 | 5 |
| temporal_error (11) | related-to 7, uses 3, targets 1 | stated in the quoted sentence 11 | 6 |
| coreference_error (10) | uses 5, targets 4, related-to 1 | stated in the quoted sentence 10 | 3 |
| entity_typing_error (10) | uses 7, communicates-with 2, variant-of 1 | stated in the quoted sentence 10 | 3 |
| unclassified (9) | uses 5, variant-of 3, communicates-with 1 | stated in the quoted sentence 9 | 5 |
| negation_error (4) | uses 2, related-to 2 | stated in the quoted sentence 4 | 3 |
| external_enrichment (3) | indicates 3 | detection rule title 3 | 2 |
| attribution_error (1) | related-to 1 | stated in the quoted sentence 1 | 1 |

Source: computed from `taxonomy/fp-taxonomy.json`. Top endpoint pairs per
class are in the JSON (e.g. unsupported_inference: indicator→malware 158 of
191; entity_resolution_error: threat-actor→malware 20, threat-actor→identity
15; wrong_predicate: malware→malware 17, indicator→malware 10).

## False negatives (192 gold relations not found)

| Gold type | FN |
|---|---:|
| uses | 98 |
| related-to | 29 |
| indicates | 20 |
| attributed-to | 13 |
| downloads | 11 |
| communicates-with | 8 |
| drops | 7 |
| variant-of | 3 |
| exploits | 2 |
| targets | 1 |

| Document | FN |
|---|---:|
| apt44-mandiant-2024 | 61 |
| greyvibe-withsecure-2026 | 56 |
| greyvibe-withsecure-web | 23 |
| cert-ua | 18 |
| cert-polska-energy-2025 | 14 |
| shinyhunters-gcb-2026 | 12 |
| industroyer2-eset-2022 | 6 |
| intelsq1-day0-html | 2 |

All 192 missed gold relations carry `assertion: "stated"`; 2 of them are a
reversed pair in the gold (`reversed_pair_in_gold`). Top endpoint pairs:
threat_actor→tool 36, threat_actor→malware 35, malware→malware 19,
malware→tool 14, campaign→malware 13, file→malware 11, threat_actor→threat_actor
11, campaign→tool 10, campaign→threat_actor 9.
Source: `taxonomy/fn-analysis.json`.

**Reading.** The recall loss is concentrated in `uses` (98 of 192, 51 %) and
in attribution chains (`attributed-to` 13, all missed — 0 tp on that type) and
campaign links (campaign→malware 13, campaign→tool 10, campaign→threat_actor 9;
campaign entities score F1 0). Two documents hold 117 of the 192 (apt44 61,
greyvibe-withsecure-2026 56). This is under-extraction, not mis-extraction:
the missing relations are stated in the gold with quotes, so the fix is on the
extraction side (coverage of the document-level pass and of the `uses` /
`attributed-to` verbs), not a precision filter.

## Verifier bench #960 (`--llm auto`, 2026-12-13) — measured figures

The anti-hallucination barrier bench of issue #960 ran in `auto` mode:
**58 LLM calls** on the in-house gold (8 reports, 1,816 items = 308 true
relations + 1,508 mutations, 36 negative cases). It is **measure only**: no
`pipeline/` file changed, no threshold changed, no bundle changed. Source:
[verifier-bench-2026-12-13.md](verifier-bench-2026-12-13.md) (item-level
verdicts in the `.json` beside it).

### P/R/F1 per barrier (retained = the barrier lets the relation through)

| Barrier | State | TP | FP | FN | Precision | Recall | F1 |
|---|---|--:|--:|--:|--:|--:|--:|
| 3b — both endpoints in the text | mesurée | 281 | 1121 | 27 | 0.200 | 0.912 | 0.329 |
| 3d — verified with a quote in the text | mesurée | 76 | 111 | 232 | 0.406 | 0.247 | 0.307 |
| 3e — corroborated by the second model | mesurée | 21 | 5 | 287 | 0.808 | 0.068 | 0.126 |

Indeterminate (3d, ADR-0082) and non-corroborated (3e) count as not retained.
Source: `verifier-bench-2026-12-13.md` (`barrieres` in the `.json`).

### Barrier × category matrix (retained / not retained)

| Category | total | 3b retained | 3b not | 3d retained | 3d not | 3e retained | 3e not |
|---|--:|--:|--:|--:|--:|--:|--:|
| relation_vraie | 308 | 281 | 27 | 76 | 232 | 21 | 287 |
| mauvais_sujet | 317 | 163 | 154 | 9 | 308 | 0 | 317 |
| mauvais_objet | 286 | 122 | 164 | 5 | 281 | 2 | 284 |
| mauvais_type | 320 | 293 | 27 | 33 | 287 | 0 | 320 |
| sens_inversé | 317 | 290 | 27 | 22 | 295 | 0 | 317 |
| niee_par_le_texte | 12 | 12 | 0 | 0 | 12 | 0 | 12 |
| co_mention_sans_lien | 256 | 241 | 15 | 42 | 214 | 3 | 253 |

Source: `verifier-bench-2026-12-13.md` (`matrice` in the `.json`). Reading: 3b
alone lets most wrong-type (293/320) and wrong-direction (290/317) rows
through — it only checks that both endpoints occur in the text; 3d retains
42/256 of `co_mention_sans_lien` and 33/320 of `mauvais_type`; 3e's recall is
0.068, so corroboration alone cannot carry the precision targets.

### Re-baseline: strict-relation F1 of the current code on the gold

The bench re-baselines the relation F1 of the latest recorded run,
`inhouse-ref-20261213-qwen4` (8 documents scored, 0 failed, 0 missing): strict
relations TP 48, FP 603, FN 272 — P 0.074, R 0.150, **F1 0.099** (stated branch,
enrichments excluded, issue #933). Source: `verifier-bench-2026-12-13.md`
(`re_baseline` in the `.json`).

**Why this is not the 0.2732 of the bundle score.** Same run, same gold branch
(stated), two counting paths, both documented in code:

- the bench re-baseline (`re_baseline()`, `evaluation/verifier_bench.py:334`)
  reads the raw `bundle_relations` rows recorded in `docs/<doc>.json` of the
  run (655 rows over the 8 reports) and matches them **strict** —
  `(source, type, target)` after `norm_triple` — against the gold stated
  triples, via `metrics.score_relations` (`strict`);
- `inhouse-score --from bundle` (`score-bundle.json`) scores the exported
  bundle **projected** through `evaluation/bundle.py` (`project`): names are
  resolved to the gold names and a repeated triple counts once (the scorer
  unit, as [relation-false-positives-2026-11.md](relation-false-positives-2026-11.md)
  records it) — 617 distinct triples found here, tp 128 / fp 489 / fn 192,
  P 0.2075, R 0.4000, F1 0.2732.

So F1 0.099 (raw recorded rows, strict) and F1 0.2732 (distinct resolved
triples of the projected bundle) are the same run read through two scorers;
the gap is the counting path — raw `bundle_relations` rows vs distinct
resolved triples of the bundle projection — not a different engine state.

## The same taxonomy on `main` at `14f155d8` (added on 2026-12-27, #1022)

The run `main-14f155d8` (code of 2026-12-23, same gold and same model) finds 312 relations: 122 are right and 190 are
not. The script gives each of the 190 a cause with the same rules: 182 by a rule, 8 unclassified. Nobody has
read them.

| Primary cause | 2026-12-13 | `14f155d8` | Difference |
|---|--:|--:|--:|
| unsupported_inference | 191 | 12 | −179 |
| co_mention | 82 | 0 | −82 |
| entity_resolution_error | 73 | 73 | 0 |
| wrong_predicate | 40 | 3 | −37 |
| wrong_direction | 34 | 8 | −26 |
| speculation_error | 21 | 10 | −11 |
| temporal_error | 11 | 13 | +2 |
| coreference_error | 10 | 11 | +1 |
| entity_typing_error | 10 | 13 | +3 |
| unclassified | 9 | 8 | −1 |
| negation_error | 4 | 2 | −2 |
| external_enrichment | 3 | 34 | +31 |
| attribution_error | 1 | 0 | −1 |
| context_confusion | 0 | 3 | +3 |
| **Total** | **489** | **190** | **−299** |

The two largest causes of December are almost gone. **The first cause is now a name that is not resolved to
the right entity (73 of 190)**: its number did not move. The second is a relation that comes from the title of
a detection rule (34, `external_enrichment`).

## AnnoCTR: not measurable

The false positives of AnnoCTR cannot be classified with this taxonomy, because they cannot be counted.
AnnoCTR annotates entities, techniques and dates. It annotates **no relation** (`evaluation/annoctr.py`,
`evaluable()`: `"relations": False`). A relation that the application finds there is neither right nor wrong:
nobody said. To count it as false would turn a missing annotation into an error, and most classes need the gold
relation of the same pair (`wrong_predicate`, `wrong_direction`) to be given at all.

It becomes measurable when a sample of these relations is judged by a person: that is a new annotation, and it
belongs to #933.

## Reproducing the classification

```bash
python -m evaluation inhouse-run --name main-14f155d8          # with the model of the run (LLM_PROVIDER, VLLM_*)
python -m evaluation inhouse-score --name main-14f155d8 --from bundle
python scripts/relation_fp_taxonomy.py --run-dir data/eval/inhouse-runs/main-14f155d8 \
  --gold-dir data/eval/inhouse --out-dir data/eval/inhouse-runs/main-14f155d8/taxonomy
```

The last command gave the table of `14f155d8` above. The two others need the reports, which are not in the
repository.

## Improvement plan

**Theoretical vs measured gain.** Every gain below is a *maximum theoretical
gain*: the precision the run would reach if that class's false positives
disappeared with no new false negative and no new false positive
(`P' = 128 / (617 − n_class)`). **No gain is measured yet**: no change has
been run against this baseline, so all figures in the plan tables are
theoretical. For scale: removing the three largest classes (unsupported_inference
+ co_mention + entity_resolution_error, 346 FP) would take precision from 0.2075
to 0.4723 at unchanged recall — the precision targets below therefore also need
work on the 192 false negatives.

**Objectives (internal development targets, non-blocking, to be confirmed
after this baseline; they are not standards):** on `relations.stated`,
intermediate precision ≥ 0.75, recall ≥ 0.30, F1 ≥ 0.40; longer term precision
≥ 0.90, recall ≥ 0.60, F1 ≥ 0.70. Reminder: per ADR-0060 the in-house set
*measures*, it does not set rules; and any published citation of these figures
stays in code spans (the reports are not reliable).

**Ticket verification.** At `d3744be4`, `#960` and `#954` are referenced in
the tree (`evaluation/verifier_bench.py` header, `docs/adr/0119…`,
`docs/contracts.md`); `#667`, `#951`, `#952`, `#957`, `#964` are **not
referenced anywhere** in `docs/`, `evaluation/`, `pipeline/`, `scripts/`,
`tests/`, `ROADMAP.md` or `CHANGELOG.md` (grep at this commit) — they are cited
here as assigned by issue #1022, titles unverified. ADRs cited are verified in
`docs/adr/`. The #960 verifier bench (`evaluation/verifier_bench.py`, measure
only) has since run in `--llm auto` mode (58 LLM calls); its measured figures
are in the bench section above and in
[verifier-bench-2026-12-13.md](verifier-bench-2026-12-13.md).

One table per error class, same eleven columns.

### unsupported_inference — 191 FP (39.1 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 191 (39.1 %) | indicates 164, uses 18, related-to 8, variant-of 1 | indicator association 168 (rule no-evidence-text), transitive composition 23 (rule transitive-rule) | 7 | #964 (two-step extraction; not referenced in the tree at `d3744be4`), #960 (verifier bench 3b/3d/3e, referenced), ADR-0082 (held rows, verified) | require a quoted evidence text for every non-based-on relation (Stage 3d), two-step extraction per #964; held rows wait for an analyst (ADR-0082) | P 0.2075 → 0.3005 if all 191 removed, no FN added | medium — some rows may be gold gaps (0 gold_gap candidates found, but 9 hypotheses sit elsewhere) | M | +1 LLM call per chunk for the two-step extraction (design; the per-call cost is not measured by the bench — the bench itself spent 58 LLM calls in auto mode on 1,816 items, see above) | **P1** |

### co_mention — 82 FP (16.8 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 82 (16.8 %) | related-to 82 | stated in the quoted sentence 82 (rule generic-related-to; all have a Stage 3 row) | 8 | #667 (not referenced in the tree at `d3744be4`), ADR-0101 (verified, `docs/adr/0101…`) | drop or downgrade the generic `related-to` produced from co-mention when the quote does not state a link between the two endpoints; ADR-0101 already removed the actor×target product | P 0.2075 → 0.2393 | low — the gold holds 1 `targets` relation and `related-to` gold recall is only 0.0938 | S | none (prompt/rule change, no new call) | **P1** |

### entity_resolution_error — 73 FP (14.9 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 73 (14.9 %) | uses 38, targets 33, communicates-with 2 | stated in the quoted sentence 73 (rule unresolved-endpoint) | 7 | #951 (reprises; not referenced in the tree at `d3744be4`), ADR-0091 / ADR-0092 (verified: name resolves by the verb, one type per name by source rank) | resolve the unresolved endpoint to the right gold object (alias, persona, descriptor) before emitting, per ADR-0091/0092 and the #951 coreference retakes | P 0.2075 → 0.2353 | medium — a wrong resolution can turn a FP into a FN or vice versa | M | none expected (resolution is deterministic) | **P2** |

### wrong_predicate — 40 FP (8.2 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 40 (8.2 %) | related-to 38, uses 2 | stated in the quoted sentence 40 (rule same-pair-other-type: the pair exists in the gold under another type) | 8 | #964 (not referenced in the tree at `d3744be4`); verb verification in Stage 3d (`pipeline/stage3d_verify.py`, verified) | extend the Stage 3d verification to check the predicate against the quoted sentence, not only the endpoints | P 0.2075 → 0.2218 | low-medium — the pair is in the gold under another type, so a correct predicate would become a TP, not a loss | M | none (same verification call, stricter verdict) | **P2** |

### wrong_direction — 34 FP (7.0 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 34 (7.0 %) | related-to 13, uses 8, indicates 6, communicates-with 5, authored-by 2 | stated in the quoted sentence 28, indicator association 6 (rule reversed-pair-in-gold) | 5 | #964 (not referenced in the tree at `d3744be4`); direction check in Stage 3d | check source/target direction against the quoted sentence's subject and object | P 0.2075 → 0.2195 | low — the reversed pair is in the gold, so fixing direction recovers FN too | S-M | none (same verification call) | **P2** |

### speculation_error — 21 FP (4.3 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 21 (4.3 %) | related-to 10, targets 5, uses 4, variant-of 1, located-at 1 | stated in the quoted sentence 21 (rule speculation-cue: hedging cue in the quote) | 5 | #954 (referenced: `docs/adr/0119…`, `docs/contracts.md`), ADR-0119 (Proposed 2026-12-12: assertion status) | mark hedged claims with the assertion status (modality) of ADR-0119 / #954 and keep them out of the stated score | P 0.2075 → 0.2148 | low — speculation is not a stated relation in the guide | S | none (a field, not a call) | **P3** |

### temporal_error — 11 FP (2.2 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 11 (2.2 %) | related-to 7, uses 3, targets 1 | stated in the quoted sentence 11 (rule temporal-cue) | 6 | #957 (not referenced in the tree at `d3744be4`) | carry the epoch in the assertion status (ADR-0119) and exclude out-of-epoch links from the stated score | P 0.2075 → 0.2112 | low | S | none | **P3** |

### coreference_error — 10 FP (2.0 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 10 (2.0 %) | uses 5, targets 4, related-to 1 | stated in the quoted sentence 10 (rule quote-mentions-neither-endpoint) | 3 | none assigned in #1022 | quote must mention both endpoints; otherwise hold (ADR-0082) or drop | P 0.2075 → 0.2108 | medium — a too-strict quote check can lose recall (the FN side already misses `uses`) | S | none | **P4** |

### entity_typing_error — 10 FP (2.0 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 10 (2.0 %) | uses 7, communicates-with 2, variant-of 1 | stated in the quoted sentence 10 (rule endpoint-type-mismatch) | 3 | none assigned in #1022; ADR-0092 (one type per name before Stage 4, verified) | enforce the endpoint type pair in Stage 3d verification | P 0.2075 → 0.2108 | low | S | none | **P4** |

### unclassified — 9 FP (1.8 %, all hypothesis)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 9 (1.8 %) | uses 5, variant-of 3, communicates-with 1 | stated in the quoted sentence 9 (rule fallback; no auto rule fired) | 5 | none — human validation needed | read the 9 rows against the report text, assign a class (classification_kind human_validated) | P 0.2075 → 0.2105 | unknown until read | S (9 rows) | none | **P4** |

### negation_error — 4 FP (0.8 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 4 (0.8 %) | uses 2, related-to 2 | stated in the quoted sentence 4 (rule negation-cue) | 3 | #954 (referenced), ADR-0119 (verified, Proposed) | the Stage 3d prompt already names negation; enforce it: a denied relation is marked `x_assertion_polarity=denied`, never scored as stated | P 0.2075 → 0.2088 | low — denial is explicit in the quote | S | none | **P3** |

### external_enrichment — 3 FP (0.6 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 3 (0.6 %) | indicates 3 | detection rule title 3 (rule detection-rule-title-why; no Stage 3 row) | 2 | ADR-0106 (verified: ATT&CK reference edges opt-in, off by default since 2026-12-05) | none needed for the ATT&CK-reference edges (already opt-in off); check whether the detection-rule-title path needs the same opt-in | P 0.2075 → 0.2085 | none — these links are outside the report | S | none | **P5** |

### attribution_error — 1 FP (0.2 %)

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 (0.2 %) | related-to 1 | stated in the quoted sentence 1 (rule attribution-cue) | 1 | none assigned in #1022 | check the attributing subject in the quote (Stage 3d) | P 0.2075 → 0.2078 | low | S | none | **P4** |

### context_confusion — 0 FP

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 0 (0.0 %) | — (the `rel-review-row` rule exists but fired 0 times) | — | 0 | #952 (not referenced in the tree at `d3744be4`) | keep watching: held rows (`rel_review`) must not ship as scored relations | none (P stays 0.2075) | — | — | none | monitor |

### gold_gap — 0 FP

| FP count and share | Relation types concerned | Producing methods concerned | Documents affected | Associated ticket | Envisaged correction | Maximum theoretical gain | Recall-loss risk | Estimated complexity | Extra inference cost | Recommended priority |
|---|---|---|---|---|---|---|---|---|---|---|
| 0 (0.0 %) | — | — | 0 | none: independent arbitration procedure only — a human arbitrator decides against the report text, journalled in `GOLDCHANGELOG.jsonl` (`evaluation.inhouse.log_change`); never assigned automatically from predictions | none | — | — | none | never auto |

**Order.** P1 unsupported_inference then co_mention (55.9 % of the FP between
them); P2 entity_resolution_error, wrong_predicate, wrong_direction; P3
speculation_error, negation_error, temporal_error (assertion status, #954 /
ADR-0119); P4 coreference_error, entity_typing_error, attribution_error,
unclassified (human reading); P5 external_enrichment (already opt-in off by
ADR-0106); monitor context_confusion and gold_gap (0 each). The recall side
(192 FN, `uses` and attribution/campaign links above all) is a separate work
stream: precision fixes alone cap at P 0.4723 even if the three largest FP
classes disappear.

## Reproducing the figures

`scripts/relation_fp_taxonomy.py --run-dir
data/eval/inhouse-runs/inhouse-ref-20261213-qwen4 --gold-dir data/eval/inhouse
--out-dir …/taxonomy` (tests: `tests/test_relation_fp_taxonomy.py`). Its
`scorer_check` must print `"ok": true` against `score-bundle.json` before any
count is trusted. The taxonomy JSONs are run artifacts (git-ignored); this page
holds the aggregates.
