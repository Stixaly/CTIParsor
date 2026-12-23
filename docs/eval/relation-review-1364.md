# Which relationships should wait for review (#1364)

What a stricter review rule would avoid, lose and cost. The decision is in
[ADR-0154](../adr/0154-relationship-score-and-review.md).

Two recorded runs are read again; the language model was not called for the comparison. The set is the 8 in-house
reports (gold v2), annotated by one maintainer with AI assistance: it does not detect a small difference, and no rule
was tuned on it. The nine candidate rules were written before any result was read.

```bash
python -m evaluation.ioc_layout_1144 --ingest --run-dir data/eval/inhouse-runs/<run> --text-dir <texts>
python -m evaluation.relation_review_1364 --run-dir data/eval/inhouse-runs/<run> --text-dir <texts>
```

*Cards* are the relationships an analyst would have to read. A right relationship that is held is not lost for good: it
waits until somebody accepts it.

## Version 1.1, and what #1153 and #1144 change

Run `inhouse-rel-1.1.0-b60d6d07`. The two steps shipped after it are replayed on its bundles.

| | Right | Wrong | Missed | Precision | Recall | F1 | Cards per report |
|---|--:|--:|--:|--:|--:|--:|--:|
| Bundles of 1.1 | 144 | 503 | 176 | 0.223 | 0.450 | 0.298 | |
| #1153 alone | 135 | 310 | 185 | 0.303 | 0.422 | 0.353 | 26 (11 to 51) |
| #1144 alone | 125 | 380 | 195 | 0.248 | 0.391 | 0.303 | 20 |
| **Both** | **116** | **187** | **204** | **0.383** | **0.363** | **0.372** | **46 (18 to 98)** |

Together they avoid 316 wrong relationships and hold 28 right ones.

A new run of `main` at `14f155d8`, where both steps are in the pipeline, confirms the replay: 122 right, 190 wrong, 198
missed, precision 0.391, recall 0.381, **F1 0.386**. The model is the same, but the run holds the other
changes merged since 1.1 too: it is not a measurement of the two steps alone. The replay still finds 5 associations to
hold on it (4 wrong), which was not looked into.

## The candidate rules, once both are applied

Each cell reads *wrong avoided / right held / cards*, then the F1 that results.

| It waits if | Bundles of 1.1 (F1 0.372 without) | `main` (F1 0.389 without) |
|---|--:|--:|
| its score is below 50 | 0 / 0 / 0, 0.372 | 0 / 0 / 0, 0.389 |
| its score is below 70 | 4 / 0 / 4, 0.375 | 0 / 0 / 0, 0.389 |
| its score is below 90 | 95 / 28 / 128, 0.352 | 86 / 50 / 139, 0.293 |
| it has no score | 0 / 0 / 0, 0.372 | 0 / 0 / 0, 0.389 |
| it quotes no sentence | 67 / 21 / 93, 0.355 | 47 / 0 / 50, 0.420 (see below) |
| the report does not state it | 67 / 21 / 93, 0.355 | 47 / 0 / 50, 0.420 (see below) |
| it is an indicator association | 19 / 20 / 39, 0.329 | 0 / 0 / 0, 0.389 |
| it comes from a co-mention of a target | 0 / 0 / 0, 0.372 | 0 / 0 / 0, 0.389 |
| always, whatever it is | 187 / 116 / 316, 0 | 186 / 122 / 322, 0 |

**A threshold on the score does not pay.** Holding below 90 takes 28 of the 116 right relationships out of the bundle (1.1)
or 50 of 122 (`main`), and the F1 goes down in both. The F1 counts a held relationship as missed, until somebody accepts
it, and does not count the time to read the cards. Every relationship carries a score, so the rule on missing
scores holds nothing.

**The gain of "it quotes no sentence" on `main` is mostly one of counting.** On 1.1, 20 of the 21
right relationships this rule held were indicator associations; they now carry the row of the report that links them (#1144), so it costs nothing any more. But of the 50
relationships it holds on `main`:

- **34 link a YARA rule to the malware its title names**, all in one report. The annotation has no detection rule, so none
  of these links can be right in this count, whatever they are worth. They are not judged here.
- **16 are transitive links** (Stage 4b), in four reports: 1 right, which the report also states, and 13 wrong ones that
  would leave the bundle. The annotation holds what a report states, and these are deduced from it. That is too few, and
  too unfavourable a count, to change a default.

## Precision by group

After both steps, right out of all:

| Score | Right | | Produced by | Right | | Verb | Right |
|---|--:|---|---|--:|---|---|--:|
| 90 to 100 | 88 / 180 | | the report states it | 95 / 215 | | `uses` | 87 / 171 |
| 80 to 89 | 27 / 118 | | an indicator association | 20 / 39 | | `indicates` | 20 / 74 |
| 70 to 79 | 1 / 4 | | a detection rule's title | not judged (34) | | `targets` | 0 / 36 |
| 60 to 69 | 0 / 4 | | a transitive link | 1 / 18 | | `communicates-with` | 5 / 13 |

- The 34 links of a rule's title are counted wrong in the tables above and in the score groups.
- Half of the relationships scored 90 or more are wrong. In the bundles of 1.1 as they shipped, 95 of the 338 stated
  ones at that level were right (0.28), against 86 of 271 (0.32) in the run of November
  ([its measurement](confidence-calibration-2026-12-17.md), not computed again).
- `targets` has no right one, here (0 of 36) or on `main` (0 of 48). The annotation of the 8 reports holds a single
  `targets` in 320 relationships, so this may be the annotation as much as the pipeline. Nothing is concluded from it.
- On `main`: 122 of the 261 stated relationships are right (0.47), 72 of 172 at 90 or more (0.42) and 50 of 87 from 80 to
  89 (0.57). **The lower score is right more often there.**

## Not measured

- Whether the links between a detection rule and a malware are right: it needs an annotation of the rules.
- Another set of reports, or the hosted models. AnnoCTR has no relationships to compare with.
