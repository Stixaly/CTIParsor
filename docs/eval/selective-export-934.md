# Would another score export more relationships at the same risk?

Issue #934, 2026-12-27. A relationship carries the score of the step that wrote it. This study asks whether an estimator
fitted on annotated reports would sort the relationships better, so that more of them could leave without a review.
No bundle, no score and no default changes. Read again on 2026-12-29 [with Mistral 5 Nano](#with-mistral-5-nano).
What does sort them is [the agreement of two runs](#found-by-two-runs), above all of two different models.

## Verdict

**Not shown.** On the current code no estimator is shown to sort the relationships better than the score already
shipped, and none can promise 90 %. The study keeps ADR-0154: no threshold on the score, and no fitted table in the
product.

- Judged by a reader of the reports, the shipped score does sort: none right of 5 below 70, 1 of 13 from 70 to 79,
  76 of 121 (63 %) from 80 to 89, 166 of 207 (80 %) at 90 and above.
- Judged by the annotation alone, everything looks far worse (124 right of 346, against 243 for the readers). Most of
  that gap is what the annotation does not cover (#1022), so a table fitted on it would learn the habits of the
  annotation.
- Six events are few. A real gain of a few points would not show here, and this study does not rule one out.
- Claiming 90 % for one threshold needs about 8 reports like these **without a single error** in what is exported. For
  99 % it is 75 reports. The set has 8 reports, and errors at every level of the score.

## Protocol

Fixed in the code before the first result (`evaluation/selective_export_934.py`). Two corrections came after it, from a
review and not from the figures: the families, and the readers' verdict on the relationships that the annotation holds.

- **Target.** A distinct relationship of the bundle is right when the annotation holds it, counted as the official
  scorer counts it. The program stops when its totals differ from that scorer. Aliases, repeats and indicators that the
  annotation lacks are tested.
- **Second target.** The verdict of two readers, and of an arbiter where they differ, on every one of the 346
  relationships, those that the annotation holds too ([#1022](relation-readings-1022.md)). They are AI models, not
  people.
- **Families.** Reports of one event form one family: 6 families for 8 reports. A review of the first version found that
  the CERT-UA notice and the ESET article, both on the attack of April 2022, were apart. They are now together. Every
  probability below comes from a fit that never saw the family. The thresholds are chosen on the other families too, by
  the same rule one level down.
- **Estimators.** The shipped score; a constant; Platt; isotonic; and logistic fits that add to the score the way the
  relationship was produced, its evidence (label, quoted sentence), its verb and end types, or all of them.
- **Order.** The mean risk over every coverage, inside each family, averaged: lower is better. Across families, a
  held-out fit gives a family a higher rate exactly when it is a worse one, which would punish the fits unfairly.
- **Intervals.** 95 %, by drawing the families again 2,000 times. The fits are not repeated, so they are a little
  narrow.

## Results on the current code

Run `p1435-c3000`, Qwen4 35B, annotation version 3, 346 relationships, all with a score.

Target: the readers (243 right).

| Estimator | ECE | Brier | Log-loss | Mean risk | Against the shipped score |
|---|---:|---:|---:|---:|---|
| Shipped score | 0.186 | 0.226 | 0.692 | 0.223 | |
| Constant | 0.247 | 0.244 | 0.699 | 0.298 | +0.075 [+0.042, +0.121] |
| Platt | 0.140 | 0.224 | 0.644 | 0.223 | 0 (same order) |
| Isotonic | 0.151 | 0.227 | 0.663 | 0.241 | +0.018 [−0.007, +0.042] |
| Score + producer | 0.150 | 0.223 | 0.645 | 0.221 | −0.002 [−0.007, +0.002] |
| Score + evidence | 0.138 | 0.234 | 0.669 | 0.227 | +0.004 [−0.006, +0.026] |
| Score + verb and ends | 0.130 | 0.178 | 0.553 | 0.216 | −0.006 [−0.057, +0.035] |
| All | 0.110 | 0.182 | 0.561 | 0.219 | −0.004 [−0.042, +0.025] |

Target: the annotation (124 right).

| Estimator | ECE | Brier | Log-loss | Mean risk | Against the shipped score |
|---|---:|---:|---:|---:|---|
| Shipped score | 0.530 | 0.511 | 1.535 | 0.616 | |
| Constant | 0.142 | 0.247 | 0.691 | 0.642 | +0.026 [−0.150, +0.142] |
| Platt | 0.287 | 0.277 | 0.767 | 0.814 | +0.198 [0.000, +0.369] |
| Isotonic | 0.197 | 0.271 | 0.749 | 0.677 | +0.061 [−0.017, +0.145] |
| Score + producer | 0.291 | 0.267 | 0.729 | 0.634 | +0.018 [−0.016, +0.079] |
| Score + evidence | 0.142 | 0.256 | 0.725 | 0.556 | −0.059 [−0.280, +0.072] |
| Score + verb and ends | 0.351 | 0.366 | 0.999 | 0.735 | +0.119 [−0.158, +0.317] |
| All | 0.204 | 0.239 | 0.687 | 0.563 | −0.053 [−0.402, +0.213] |

For the readers, the verb and the end types bring the numbers closer to a rate (Brier 0.178 against 0.226), but not the
order: every interval but the constant's holds zero. On the annotation the intervals are too wide to conclude, and Platt
even turns the order over in some folds, because the slope it learns there is negative.

**Reliability of the shipped score**

| Score | Relationships | Mean score | Right, annotation | Right, readers |
|---|---:|---:|---:|---:|
| 60–69 | 5 | 0.64 | 0 | 0 |
| 70–79 | 13 | 0.73 | 0 | 1 |
| 80–89 | 121 | 0.84 | 39 (0.32) | 76 (0.63) |
| 90–100 | 207 | 0.93 | 85 (0.41) | 166 (0.80) |

**Precision against coverage**, target: the readers. The share of right ones among the relationships an estimator puts
first, all reports together. A held-out fit is at a disadvantage here, for the reason given under "Order".

| First relationships kept | 10 % | 25 % | 50 % | 75 % | 100 % |
|---|---:|---:|---:|---:|---:|
| Shipped score | 0.82 | 0.82 | 0.81 | 0.77 | 0.70 |
| Platt | 0.67 | 0.75 | 0.71 | 0.72 | 0.70 |
| Isotonic | 0.62 | 0.67 | 0.78 | 0.69 | 0.70 |
| Score + producer | 0.67 | 0.72 | 0.71 | 0.71 | 0.70 |
| Score + evidence | 0.62 | 0.73 | 0.75 | 0.69 | 0.70 |
| Score + verb and ends | 0.83 | 0.76 | 0.83 | 0.80 | 0.70 |
| All | 0.67 | 0.73 | 0.82 | 0.80 | 0.70 |

## Export, review or reject, simulated

Thresholds frozen on the other families. The reject threshold may lose at most 5 % of the right ones there. Target: the
readers. The recall is not given: nobody looked for what the run missed.

| Estimator | Aim | Exported | Right among them | Coverage | To review per report | Rejected (right ones) |
|---|---:|---:|---:|---:|---:|---:|
| Shipped score | 75 % | 211 | 149 (71 %) | 61 % | 14.6 | 18 (1) |
| Score + verb and ends | 75 % | 313 | 235 (75 %) | 90 % | 0 | 33 (8) |
| All | 75 % | 292 | 218 (75 %) | 84 % | 3.1 | 29 (5) |
| Shipped score | 90 % | 4 | 2 (50 %) | 1 % | 40.5 | 18 (1) |
| Score + verb and ends | 90 % | 0 | | 0 % | 35.5 | 62 (12) |
| All | 90 % | 8 | 6 (75 %) | 2 % | 35.8 | 52 (11) |

At 90, 95, 98 and 99 %, nobody exports more than 8 relationships, and none reaches its aim. On the annotation, nothing
is exported at 90 %.

The aim of 75 % is **exploratory**: it is not one of the promises asked for, and 70 % are right with no threshold at
all. Of the aims tried, it is the one where the two fits with the verb and the end types export clearly more than the
score, at a higher precision, on one run. It is a lead for #1047, not a result.

## Another version of the pipeline

On the bundles of 1.1.0 (647 relationships, 148 right by the annotation; no readings), the verb and the end types do
sort better than the score: −0.101 [−0.123, −0.057], and −0.115 [−0.136, −0.073] with every feature. That version still
shipped the generic `related-to` and the unsupported indicators. On the current code, against the same annotation, the
gain is not there: +0.119 and −0.053, with wide intervals.

A fit made on one version and applied to the other, on events it never saw (mean risk, lower is better, no interval):

| From → to | Shipped score | Verb and ends | All |
|---|---:|---:|---:|
| Current code → 1.1.0 | 0.735 | 0.788 | 0.767 |
| 1.1.0 → current code | 0.616 | 0.687 | 0.544 |

The transfer loses in one direction and, with every feature, gains in the other. This is not stable enough for a table
that would live longer than the version it was fitted on.

## With Mistral 5 Nano

2026-12-29. The two in-house runs of the model that is a candidate for the qualified configuration (#944,
`candidate-mistral-5-nano-inhouse-1` and `-2`), at a temperature of 0.6 and with two seeds. Annotation version 3 with
its last additions. **The target is the annotation alone**, so the figures compare with the second table above and not
with the first. The [readings of these two runs](relation-readings-1022.md#by-score-for-a-reader) came after.

The verdict does not change: no estimator is shown to sort better than the shipped score.

| | Run 1 | Run 2 |
|---|---:|---:|
| Relationships, all with a score | 306 | 341 |
| Right by the annotation | 97 (0.32) | 116 (0.34) |
| Right at 90 and above | 60 of 179 (0.34) | 83 of 212 (0.39) |
| Right from 80 to 89 | 37 of 116 (0.32) | 32 of 99 (0.32) |
| Right below 80 | 0 of 11 | 1 of 30 |
| First 10 % kept: share of right ones | 0.43 | 0.38 |
| First 50 % kept: share of right ones | 0.36 | 0.39 |

| Estimator | Run 1: Brier | Run 1: mean risk against the shipped score | Run 2: Brier | Run 2: mean risk against the shipped score |
|---|---:|---|---:|---|
| Shipped score | 0.569 | | 0.538 | |
| Constant | 0.227 | +0.045 [−0.157, +0.132] | 0.235 | +0.017 [−0.094, +0.066] |
| Platt | 0.249 | +0.121 [−0.015, +0.245] | 0.241 | −0.008 [−0.011, 0.000] |
| Isotonic | 0.236 | −0.002 [−0.082, +0.026] | 0.249 | +0.036 [+0.013, +0.056] |
| Score + producer | 0.231 | +0.064 [−0.036, +0.143] | 0.221 | −0.023 [−0.093, +0.085] |
| Score + evidence | 0.257 | +0.147 [−0.026, +0.242] | 0.217 | −0.029 [−0.126, +0.070] |
| Score + verb and ends | 0.260 | +0.014 [−0.257, +0.149] | 0.279 | −0.005 [−0.191, +0.154] |
| All | 0.203 | −0.009 [−0.338, +0.148] | 0.204 | −0.086 [−0.272, +0.021] |

- **Below 80, the annotation holds 1 relationship of 41** over the two runs. Most of these are transitive links, a kind
  that it never holds and that the readers judged right 5 times of 24 on the first run studied. The readers find 8 of these 41 right. From 80 up, its share
  hardly changes with the score.
- **The sign of the difference changes between the two runs** for most estimators, with the same model, code and
  reports. Nearly every interval holds zero, so this is what chance would do.
- **Fitted on one run and applied to the other**, on events it never saw, the fit with every feature has a lower mean
  risk than the shipped score both ways: 0.605 against 0.643, and 0.543 against 0.638. No interval was computed, and
  the target is the annotation. It is a lead for #1047, like the one above, not a result.
- At 90, 95, 98 and 99 %, no estimator exports a single relationship.

## Found by two runs

2026-12-29. Is a relationship that two runs both hold right more often than one that a single run holds? Stated
relationships only, target: the annotation. The transitive links and the titles of rules come from fixed rules, not
from the model.

| Two runs | Found by both: right | Found by one: right | Difference |
|---|---:|---:|---|
| Mistral 5 Nano, two seeds | 79 of 168 (0.47) | 55 of 186 (0.30) | +0.17 [−0.02, +0.55] |
| Mistral run 1 and Qwen4 35B | 77 of 129 (0.60) | 67 of 277 (0.24) | +0.36 [+0.16, +0.70] |
| Mistral run 2 and Qwen4 35B | 104 of 166 (0.63) | 32 of 227 (0.14) | +0.49 [+0.23, +0.68] |

- **Two different models that agree are right more often**, in both pairs. For two runs of one model it is not shown.
- The price is recall: keeping only what both hold loses 67 of the 144 right ones in one pair, 32 of 136 in the other.
- Two models are not two sources: they read the same report, and can share a mistake.
- The Qwen4 run (`p1435-c3000`) also has the code of 2026-12-27, a little older, and the set is small.

The relationships of the two Mistral runs were then read too ([how](relation-readings-1022.md#the-same-readings-on-four-runs)).
For the readers, the gain is smaller, and it holds for two runs of one model as well:

| Two runs | Found by both: right | Found by one: right | Difference |
|---|---:|---:|---|
| Mistral 5 Nano, two seeds | 127 of 166 (0.77) | 111 of 185 (0.60) | +0.17 [+0.07, +0.31] |
| Mistral run 1 and Qwen4 35B | 102 of 127 (0.80) | 169 of 277 (0.61) | +0.19 [+0.04, +0.36] |
| Mistral run 2 and Qwen4 35B | 138 of 164 (0.84) | 129 of 227 (0.57) | +0.27 [+0.09, +0.42] |

More than half of what a single run finds is right too: keeping only what both hold would lose a lot.
The two or three relationships that nobody read under these types are left out of each line.

This is the strongest signal of the study, and it costs a second extraction of every report. Whether the product should use
it belongs to #1047.

## By family and by verb, target: the readers

| Family | Relationships | Right |
|---|---:|---:|
| APT44 (Mandiant) | 120 | 103 (0.86) |
| GREYVIBE (two reports) | 88 | 33 (0.38) |
| Ukraine, April 2022 (CERT-UA, ESET) | 68 | 55 (0.81) |
| Poland, December 2025 | 49 | 40 (0.82) |
| ShinyHunters | 14 | 9 (0.64) |
| IntelSQ1 | 7 | 3 (0.43) |

| Verb | Relationships | Right |
|---|---:|---:|
| uses | 197 | 132 (0.67) |
| indicates | 70 | 60 (0.86) |
| targets | 52 | 35 (0.67) |
| variant-of | 11 | 5 (0.45) |
| communicates-with | 9 | 6 (0.67) |
| the five others | 7 | 5 |

By producer: 210 of 288 stated in a sentence, 28 of 34 titles of detection rules, 5 of 24 transitive links.

## How many reports a promise takes

With no error at all among the exported ones, for a one-sided 95 % bound. The relationships of a report are alike (a
correlation of 0.23, estimated inside the families and applied to the reports), so 43 of them are worth far fewer than
43.

| Promise | Independent relationships | With this correlation | Reports | Reports, four promises at once |
|---|---:|---:|---:|---:|
| 90 % | 29 | 314 | 8 | 11 |
| 95 % | 59 | 639 | 15 | 22 |
| 98 % | 149 | 1,612 | 38 | 55 |
| 99 % | 299 | 3,235 | 75 | 110 |

One error raises these numbers. Exporting only a part of each report saves little: the correlation weighs more than the
number of relationships, so half of each report still takes about as many reports, and a few more.

## Not measured

- **Independent sources.** Each run reads one report alone, so no relationship has a second source to weigh (#1426).
  The agreement of two runs, above, is not one.
- **The verdict of the verification** (#960) enters only through what the bundle keeps of it: the label and the quote.
- **Another period or publisher** is covered only as far as each family is another publisher.
- The reading time is not known. The load is given as a number of relationships to read.

## Do it again

```
python -m evaluation.selective_export_934 --run <run> --run <another run> --gold-dir <gold> --readings <readings.json>
python -m evaluation.selective_export_934 --run <run> --run <another run> --gold-dir <gold> --concordance-readings <readings.json>
```
