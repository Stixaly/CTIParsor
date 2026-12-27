# Would another score export more relationships at the same risk?

Issue #934, 2026-12-27. A relationship carries the score of the step that wrote it. This study asks whether an estimator
fitted on annotated reports would sort the relationships better, so that more of them could leave without a review.
No bundle, no score and no default changes.

## Verdict

**No.** On the current code no estimator sorts the relationships better than the score already shipped, and none can
promise 90 %. The study keeps ADR-0154: no threshold on the score, and no fitted table in the product.

- Judged by a reader of the reports, the shipped score does sort: none right of 5 below 70, 1 of 13 from 70 to 79,
  85 of 121 (70 %) from 80 to 89, 170 of 207 (82 %) at 90 and above.
- Judged by the annotation alone, everything looks far worse (124 right of 346). Most of that gap is what the annotation
  does not cover (#1022), so a table fitted on it would learn the habits of the annotation.
- Claiming 90 % for one threshold needs about 7 reports like these **without a single error** in what is exported. For
  99 % it is 66 reports. The set has 8 reports, and errors at every level of the score.

## Protocol

Fixed in the code before the first result (`evaluation/selective_export_934.py`), and not tuned after it.

- **Target.** A distinct relationship of the bundle is right when the annotation holds it, counted as the official scorer
  counts it. The program stops when its totals differ from that scorer. Aliases, repeats and indicators that the
  annotation lacks are tested.
- **Second target.** For the relationships the annotation lacks, the verdict of two blind readers and an arbiter (#1022).
  They are AI models, not people. The 124 relationships that the annotation holds stay right, although the readers refused
  8 of the 60 they saw.
- **Families.** Reports of one event form one family: 7 families for 8 reports. Every probability below comes from a fit
  that never saw the family. The thresholds are chosen on the other families too, by the same rule one level down.
- **Estimators.** The shipped score; a constant; Platt; isotonic; and logistic fits that add to the score the way the
  relationship was produced, its evidence (label, quoted sentence), its verb and end types, or all of them.
- **Order.** The mean risk over every coverage, inside each family, averaged: lower is better. Across families, a
  held-out fit gives a family a higher rate exactly when it is a worse one, which would punish the fits unfairly.
- **Intervals.** 95 %, by drawing the families again 2,000 times. The fits are not repeated, so they are a little narrow.

## Results on the current code

Run `p1435-c3000`, Qwen4 35B, annotation version 3, 346 relationships, all with a score.

Target: the readers (256 right).

| Estimator | ECE | Brier | Log-loss | Mean risk | Against the shipped score |
|---|---:|---:|---:|---:|---|
| Shipped score | 0.148 | 0.199 | 0.617 | 0.191 | |
| Constant | 0.198 | 0.218 | 0.647 | 0.260 | +0.069 [0.000, +0.128] |
| Platt | 0.124 | 0.210 | 0.612 | 0.191 | 0 (same order) |
| Isotonic | 0.138 | 0.215 | 0.638 | 0.201 | +0.010 [−0.005, +0.018] |
| Score + producer | 0.094 | 0.207 | 0.610 | 0.191 | 0.000 [−0.002, +0.001] |
| Score + evidence | 0.130 | 0.212 | 0.620 | 0.196 | +0.005 [−0.002, +0.022] |
| Score + verb and ends | 0.103 | 0.192 | 0.584 | 0.225 | +0.034 [0.000, +0.065] |
| All | 0.109 | 0.187 | 0.574 | 0.218 | +0.027 [−0.002, +0.097] |

Target: the annotation (124 right).

| Estimator | ECE | Brier | Log-loss | Mean risk | Against the shipped score |
|---|---:|---:|---:|---:|---|
| Shipped score | 0.530 | 0.511 | 1.535 | 0.597 | |
| Constant | 0.145 | 0.250 | 0.697 | 0.642 | +0.045 [−0.125, +0.140] |
| Platt | 0.288 | 0.279 | 0.774 | 0.796 | +0.198 [0.000, +0.350] |
| Isotonic | 0.186 | 0.273 | 0.755 | 0.658 | +0.061 [−0.021, +0.140] |
| Score + producer | 0.292 | 0.270 | 0.734 | 0.632 | +0.035 [−0.009, +0.093] |
| Score + evidence | 0.223 | 0.258 | 0.731 | 0.562 | −0.035 [−0.238, +0.074] |
| Score + verb and ends | 0.355 | 0.368 | 1.005 | 0.716 | +0.119 [−0.175, +0.302] |
| All | 0.199 | 0.239 | 0.687 | 0.594 | −0.003 [−0.298, +0.193] |

The fits bring the numbers closer to a rate, as they must, but the constant does so as well: that is no better sorting.
On the annotation, Platt even turns the order over in some folds, because the slope it learns there is negative.

**Reliability of the shipped score**

| Score | Relationships | Mean score | Right, annotation | Right, readers |
|---|---:|---:|---:|---:|
| 60–69 | 5 | 0.64 | 0 | 0 |
| 70–79 | 13 | 0.73 | 0 | 1 |
| 80–89 | 121 | 0.84 | 39 (0.32) | 85 (0.70) |
| 90–100 | 207 | 0.93 | 85 (0.41) | 170 (0.82) |

## Export, review or reject, simulated

Thresholds frozen on the other families. The reject threshold may lose at most 5 % of the right ones there. Target: the
readers. The recall is not given: nobody looked for what the run missed.

| Estimator | Aim | Exported | Right among them | Coverage | To review per report | Rejected (right ones) |
|---|---:|---:|---:|---:|---:|---:|
| Shipped score | 75 % | 290 | 226 (78 %) | 84 % | 4.8 | 18 (1) |
| Score + verb and ends | 75 % | 299 | 219 (73 %) | 86 % | 5.1 | 6 (3) |
| All | 75 % | 213 | 150 (70 %) | 62 % | 14.9 | 14 (3) |
| Shipped score | 90 % | 27 | 18 (67 %) | 8 % | 37.6 | 18 (1) |
| Isotonic | 90 % | 27 | 18 (67 %) | 8 % | 39.9 | 0 |
| All | 90 % | 1 | 0 | 0 % | 39.0 | 33 (13) |

An aim of 90 % reaches 67 % on reports the threshold did not see. At 95, 98 and 99 % nobody exports more than 4
relationships. On the annotation, nothing is exported at 90 %.

## Another version of the pipeline

On the bundles of 1.1.0 (647 relationships, 148 right by the annotation; no readings), the verb and the end types do
sort better than the score: −0.113 [−0.198, −0.050], and −0.124 [−0.209, −0.062] with every feature. That version still
shipped the generic `related-to` and the unsupported indicators. The gain does not survive on the current code
(+0.119 on the same target), nor when the fit of one version is applied to the other: 0.768 against 0.734 for the score
from the current code to 1.1.0, 0.537 against 0.597 the other way. A fitted table would have to be made again at each
change of the extraction, on reports annotated for it.

## By family and by verb, target: the readers

| Family | Relationships | Right |
|---|---:|---:|
| APT44 (Mandiant) | 120 | 104 (0.87) |
| GREYVIBE (two reports) | 88 | 40 (0.45) |
| Poland, December 2025 | 49 | 44 (0.90) |
| Industroyer2 (ESET) | 36 | 26 (0.72) |
| CERT-UA | 32 | 29 (0.91) |
| ShinyHunters | 14 | 10 (0.71) |
| IntelSQ1 | 7 | 3 (0.43) |

| Verb | Relationships | Right |
|---|---:|---:|
| uses | 197 | 144 (0.73) |
| indicates | 70 | 60 (0.86) |
| targets | 52 | 35 (0.67) |
| variant-of | 11 | 5 (0.45) |
| communicates-with | 9 | 7 (0.78) |
| the five others | 7 | 5 |

By producer: 222 of 288 stated in a sentence, 28 of 34 titles of detection rules, 6 of 24 transitive links.

## How many reports a promise takes

With no error at all among the exported ones, for a one-sided 95 % bound. The relationships of a report are alike (an
intra-family correlation of 0.20), so 43 of them are worth far fewer than 43.

| Promise | Independent relationships | With this correlation | Reports | Reports, four promises at once |
|---|---:|---:|---:|---:|
| 90 % | 29 | 277 | 7 | 10 |
| 95 % | 59 | 563 | 14 | 19 |
| 98 % | 149 | 1,422 | 33 | 48 |
| 99 % | 299 | 2,852 | 66 | 97 |

One error raises these numbers. Exporting only a part of each report raises the number of reports in proportion.

## Not measured

- **Independent sources.** Each run reads one report alone, so no relationship has a second source to weigh (#1426).
- **The verdict of the verification** (#960) enters only through what the bundle keeps of it: the label and the quote.
- **Another period or publisher** is covered only as far as each family is another publisher.
- The reading time is not known. The load is given as a number of relationships to read.

## Do it again

```
python -m evaluation.selective_export_934 --run <run> --run <another run> --gold-dir <gold> --readings <readings.json>
```
