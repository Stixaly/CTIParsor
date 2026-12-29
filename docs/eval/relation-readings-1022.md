# Two readings of every relationship of a run

Issue #1022, 2026-12-27. The in-house set counts a relationship as wrong when the annotation does not hold it. This page
asks a reader of the report instead. The readings change no score and no annotation; a later section adds a second score.

## In short

- Of the 222 relationships counted as wrong, **131 (59 %) are right** for a reader of the report. 91 are wrong.
- The precision that a reader sees is **0.70**, with a 95 % interval of 0.46 to 0.84. The published measure gives 0.36
  on the same bundles.
- 75 of the 131 are of a kind the annotation does not cover: victims, detection rules, techniques.
- The automatic class of a false positive cannot order the work: of the 73 wrong ones whose cause is settled, it names
  that cause 20 times.
- No filter built on an automatic class is adopted. The largest one would remove 64 right relationships for 18 wrong
  ones.

The readers and the arbiter are **AI models, not people**. Nobody has checked their verdicts.

## What was read

The run is `p1435-c3000`: 8 reports, Qwen4 35B, the code of 2026-12-27 before #954. It is scored against version 3 of
the annotation (2026-12-27), whose optional fields and last additions were also decided by an AI.

All its 346 relationships were read: the 222 that the annotation lacks and the 124 that it holds, in two shuffled
batches. Two different models judged each one on the text of the report. They were not told the annotation, the
automatic class, the score, nor that some were counted as right. Each gave a verdict and, for a wrong one, a single
cause.

- **First batch, 224 relationships.** The readers also saw the quoted sentence and the reason the product gives. An
  arbiter, who knew both readings, settled the 13 on which they differ or cannot decide.
- **Second batch, 122 relationships.** The source, the verb and the target alone. A review of the first readings found
  that the displayed reason gave the answer away for the transitive links ("the report does not state it") and for the
  titles of detection rules. These 58 were read again, mixed with 64 that the annotation holds. One verdict of the 58
  changed.

## Agreement

| | Compared | Raw agreement | Cohen's κ |
|---|---:|---:|---:|
| Verdict | 346 | 0.962 | 0.909 |
| Cause, when both say wrong | 92 | 0.804 | 0.709 |

Two models may share the same mistakes, so a high agreement is not a proof.

## Verdicts

| Kind of relationship | Counted as wrong | Right for a reader | Wrong for a reader |
|---|---:|---:|---:|
| Kinds the annotation covers | 124 | 56 | 68 |
| Victim (`targets`, or a place, a sector, an organisation) | 52 | 35 | 17 |
| Title of a detection rule → malware | 34 | 28 | 6 |
| Technique as a target of `uses` | 12 | 12 | 0 |

- **Kinds not covered.** The annotation holds one `targets` in 345 relationships, no place and no sector. It does not
  link the YARA rules of a report to the malware they name either.
- **Names.** Of the 54 right ones of an annotated kind that needed no arbiter in the first readings, 32 have an end that
  the annotation does not know under that name: "APT group Sandworm", "Russian Military Unit 74455", a stray parenthesis
  after "UNC6240". The scorer compares names, so each variant is one more wrong relationship.
- **Gaps.** The 22 others link two names that are both annotated. Most say that Static Tundra uses a tool, in one
  report.

Of the 124 relationships counted as right, 112 are right for a reader. The 12 others all have a wrong type on one end,
for instance a campaign shipped as a malware. The scorer compares names only and does not see it.

**Precision.** (131 + 112) / 346 = 0.70. The share of right ones among the 222 is 0.59, with a 95 % interval of 0.39 to
0.78. Both intervals draw the events again, not the reports: two reports are about GREYVIBE and two about the attack on
Ukraine of April 2022, which leaves six events. Six are few. The recall cannot be read this way: nobody looked for what
the run missed beyond the annotation.

## The automatic class does not say why

| Automatic class | Read | Right | Wrong |
|---|---:|---:|---:|
| entity_resolution_error | 82 | 64 | 18 |
| external_enrichment | 34 | 28 | 6 |
| unsupported_inference | 24 | 5 | 19 |
| entity_typing_error | 16 | 4 | 12 |
| unclassified | 16 | 12 | 4 |
| speculation_error | 12 | 3 | 9 |
| temporal_error | 12 | 7 | 5 |
| coreference_error | 11 | 4 | 7 |
| wrong_direction | 6 | 1 | 5 |
| negation_error | 4 | 1 | 3 |
| attribution_error | 2 | 2 | 0 |
| wrong_predicate | 2 | 0 | 2 |
| context_confusion | 1 | 0 | 1 |

The table is also the comparison of filters: a filter that drops a class avoids the "wrong" column and loses the "right"
one. Two classes of some size lose clearly less than they avoid: `unsupported_inference`, here the transitive links (5
for 19), and `entity_typing_error` (4 for 12). The second is better mended at its source, the type of the entity. An
operator can already turn the transitive links off with `transitive` in the `completion` block of the relationship
policy (ADR-0013). The three other large classes lose more than they avoid, and the rest hold a dozen
relationships or fewer, which is too few to decide on.

For the wrong ones, the cause that both readers name most often is the **type** of an end, then a name that is not the
right entity. The classifier reads words around the quote ("no", "may", a year), and mostly finds something else.

## The classes on other archived runs

The same annotation and the same classifier. The first run was made before the changes of 1.2.

| Class | 1.1.0 | `main` of 2026-12-24 | This run |
|---|---:|---:|---:|
| Relationships found | 647 | 312 | 346 |
| Counted as right | 148 | 123 | 124 |
| Counted as wrong | 499 | 189 | 222 |
| co_mention | 105 | 0 | 0 |
| unsupported_inference | 142 | 12 | 24 |
| wrong_predicate | 54 | 3 | 2 |
| wrong_direction | 35 | 8 | 6 |
| entity_resolution_error | 61 | 73 | 82 |
| external_enrichment | 34 | 34 | 34 |

The links without evidence, the co-mentions, the wrong verbs and the wrong directions that led the list of 2026-12-13
are nearly gone. What is left is mostly not an error of the extraction.

## What follows

1. The maintainer chose on 2026-12-28 to count victims and detection rules apart. The section below gives the two
   scores.
2. The next gain on the extraction is the type of the entities, before any filter on relationships.
3. A new filter must be judged on readings, not only on the annotation: on the annotation alone, dropping the 34
   detection rules looks free, and it loses 28 right links.

**AnnoCTR.** The same taxonomy cannot be applied there: its annotation marks entities and techniques, not relationships,
and its runs export no bundle. The absence of an annotation is not turned into a false positive.

## Victims and detection rules counted apart

`inhouse-score --from bundle` now gives `relations.covered` next to the historical `relations.stated`: the same score
without `targets` and without the `indicates` of a detection rule. Same archives, same version 3 of the annotation, which is not
yet the reference one: on the reference, this run goes from 0.356 to 0.473 in precision.

| Run | Precision, stated → covered | Recall, stated → covered | F1, stated → covered | Victims set aside | Rules set aside |
|---|---:|---:|---:|---:|---:|
| Qualified configuration of 1.0 (`qualified-vllm-inhouse-2`) | 0.060 → 0.163 | 0.386 → 0.387 | 0.103 → 0.229 | 1,414 | 3 |
| Candidate 1.1.0 | 0.229 → 0.256 | 0.429 → 0.430 | 0.298 → 0.321 | 36 | 34 |
| `main` of 2026-12-24 | 0.394 → 0.535 | 0.357 → 0.358 | 0.374 → 0.429 | 48 | 34 |
| This run | 0.358 → 0.477 | 0.359 → 0.360 | 0.359 → 0.411 | 52 | 34 |

- **The higher figures are not an improvement of the extraction.** Nothing is extracted differently.
- **The number set aside has to be read with the score.** The first line shows why: 1,414 victims in eight reports is a
  flood, and `relations.covered` alone does not show it. For the fourth run, a reader finds 35 of the 52 victims right, and
  28 of the 34 rules.
- The annotation holds one `targets`. It leaves the covered score too, on both sides.
- The 12 links from a group to a technique stay in both scores.

## Limits

- One run, eight reports, one language model. The figures describe this set, not the product in general.
- The readers applied the annotation rules of 2026-12-27. One rule weighs a lot: a link that is true but has a wrong
  type on one end counts as wrong.
- One reader searched the annex of the longest report instead of reading all of it.
- The arbiter knew the two readings, so this third opinion is not independent.

## Do it again

```
python scripts/relation_fp_taxonomy.py --run-dir <run> --gold-dir <gold> --out-dir <folder>
python -m evaluation.relation_readings_1022 <readings.json>
```

The readings name entities of the reports, so they stay out of the repository, with the reports themselves.
