# The checks of a relationship, alone and together (#960)

This page fixes how the results are read. It was written before the measure; the results go under it.

## Question

Which wrong relationships does each check stop, and what does it cost in right ones? The checks are 3b (are both names
in the text?), 3d (does a second reading quote the sentence?) and 3e (does a second
extraction of the report find it too?). In the product 3e asks another provider. Here it is the same model, which does
not see the relationship: these figures say nothing about two different models.

## Material

| Set | What it is | What it can say |
|---|---|---|
| Changed relationships | relationships of the annotation, each changed in one way (subject, object, type, direction, denied, only named together) | which kind of error a check sees. The share of wrong ones is made up |
| Judged relationships | 346 relationships of a run, read one by one | what a check changes on real errors |
| Frozen passages | 20 invented passages, 10 causes in two languages, each with one right and one wrong relationship. No passage for a wrong time or a wrong source: the triple is right there | whether a cause is seen at all: one pair is an example, not a rate |

The annotation is version 3. An AI prepared it. One person ruled on part of the doubtful cases, and read few of the other items. The passages are
invented, so they can be published.

## Rules fixed before the figures

1. Every arm is read on the same candidates. A candidate that one check could not judge leaves all the arms, and their
   number is given.
2. The reference is 3b alone, because it costs no call.
3. An interval draws the events again, not the relationships. Two reports of one event are drawn together.
4. A check helps when its precision rises over the reference and the interval of the difference excludes 0. The recall
   it loses is always written beside the gain.
5. 3d can keep a relationship and mark it denied or hypothetical. The text does not affirm it, so it is counted as
   marked, not as kept.
6. 3e only lowers a confidence in the product. The arm with 3e shows what a strict use would keep, not what ships.
7. The precision of the changed relationships is never quoted as the precision of the product.
8. A result against a check is published like the others. No threshold and no default changes in this work.

## Commands

```bash
python -m evaluation.verifier_arms_960 run --llm auto --gold <folder> --out changed.md
python -m evaluation.verifier_arms_960 run --llm auto --gold <folder> --readings <file> --out judged.md
python -m evaluation.verifier_arms_960 table changed.json
python -m evaluation.relation_causes_1022 --llm auto --out <folder>
python -m evaluation.proof_forms_960 --gold <folder> --report changed.json
python -m evaluation.negative_cases --gold-root <folder> --llm auto --draws 3
```

The annotation and the readings quote reports, so they are not in the repository.

## Results

### In short

Measured on 2026-12-28 with `mistral-5-nano` at temperature 0.6, thinking on. One pass, no candidate in error.

- **On made-up errors, 3d and 3e stop most of them.** 3d keeps 3 % of the wrong subjects and objects, 11 % of the wrong
  types and 17 % of the reversed ones. Among the kinds with enough cases, it is weakest on two entities that are only
  named together: 26 % kept.
- **On real errors, no check alone is shown to help.** 3d goes from 0.690 to 0.729 in precision, and the interval of the
  difference holds 0. It still keeps 64 of the 97 wrong relationships.
- **Of the single checks, 3e is the most precise and loses the most.** It keeps 88 of the 215 right relationships. It
  must not remove anything; the product does not use it so.
- **All three together raise the precision** (0.894 against 0.690), but the interval of the gain starts just above 0, and
  they keep two right relationships in five. This is a strict use of 3e, which the product does not make (rule 6).
- Nothing changes in the product with this page.

### Changed relationships

2,173 candidates, 383 of them right, from 12 reports of 9 events. The share of right ones is made up, so the precision
only compares the lines with each other.

| Checks | Precision | Recall | To review | Precision against 3b | Recall against 3b |
|---|--:|--:|--:|---|---|
| none | 0.176 | 1.000 | 0.000 | -0.034 [-0.040; -0.027] | 0.091 [0.023; 0.177] |
| 3b | 0.210 | 0.909 | 0.000 | reference | reference |
| 3d | 0.532 | 0.627 | 0.060 | 0.322 [0.244; 0.371] | -0.282 [-0.379; -0.170] |
| 3e | 0.808 | 0.407 | 0.000 | 0.598 [0.461; 0.686] | -0.501 [-0.759; -0.407] |
| 3b+3d | 0.535 | 0.580 | 0.054 | 0.325 [0.235; 0.373] | -0.329 [-0.430; -0.241] |
| 3b+3d+3e | 0.822 | 0.290 | 0.014 | 0.612 [0.444; 0.683] | -0.619 [-0.781; -0.566] |

Share kept, by kind of candidate:

| Kind | Number | 3b | 3d | 3e | 3b+3d | 3b+3d+3e |
|---|--:|--:|--:|--:|--:|--:|
| **right** | 383 | 0.909 | 0.627 | 0.407 | 0.580 | 0.290 |
| wrong subject | 379 | 0.499 | 0.034 | 0.003 | 0.032 | 0.003 |
| wrong object | 335 | 0.397 | 0.027 | 0.018 | 0.024 | 0.009 |
| wrong type | 382 | 0.908 | 0.113 | 0.003 | 0.107 | 0.000 |
| reversed | 380 | 0.908 | 0.166 | 0.024 | 0.140 | 0.013 |
| denied by the text | 14 | 1.000 | 0.357 | 0.071 | 0.357 | 0.071 |
| only named together | 300 | 0.940 | 0.260 | 0.063 | 0.247 | 0.047 |

Three things to know before reading 3d here. It gets a list in which five claims out of six are wrong, which no run
gives it. It sees the right claim and its changed copies in the same list. And 14 denied relationships are too few for a
rate.

### Judged relationships

312 relationships that a run shipped, 215 right and 97 wrong for a reader, from 8 reports of 6 events
([how they were read](relation-readings-1022.md)). The readers were AI models. The run had already passed 3b and 3d with
another model (`qwen4-35b-a3b`): what is left is what that pass did not stop, plus the links that Stage 4 infers itself.

34 other relationships are left out (28 right, 6 wrong). They link a detection rule to a malware by the identifier of the
rule. Stage 4 makes them after these checks, and no text holds an identifier: the three checks refused all of them. This was
decided after the first reading of the table. With them, no precision changes by more than 0.013, and the recall of every check is lower.

| Checks | Precision | Recall | To review | Precision against 3b | Recall against 3b |
|---|--:|--:|--:|---|---|
| none | 0.689 | 1.000 | 0.000 | -0.001 [-0.013; 0.032] | 0.070 [0.009; 0.254] |
| 3b | 0.690 | 0.930 | 0.000 | reference | reference |
| 3d | 0.729 | 0.800 | 0.048 | 0.039 [-0.073; 0.114] | -0.130 [-0.460; 0.167] |
| 3e | 0.889 | 0.409 | 0.000 | 0.199 [-0.023; 0.260] | -0.521 [-0.839; -0.245] |
| 3b+3d | 0.723 | 0.740 | 0.042 | 0.033 [-0.102; 0.084] | -0.191 [-0.503; -0.043] |
| 3b+3d+3e | 0.894 | 0.391 | 0.013 | 0.204 [0.004; 0.271] | -0.539 [-0.839; -0.284] |

By rule 4, only the last line shows a gain in precision, by a small margin. 3b used alone
as a filter would lose 15 right relationships to stop 7 wrong ones: a name that the report writes otherwise is not an error.

### Why 3e finds so little

3e compares names letter by letter. The second extraction was asked again on each report, and its answers compared with
the 383 relationships of the annotation:

| Same names, type and direction | One more when another name of the entity counts | Same pair, other type | Same pair, reversed | Not proposed |
|--:|--:|--:|--:|--:|
| 145 | 11 | 45 | 21 | 161 |

So names explain little. 3e misses a relationship because the second extraction does not propose it (161), or
gives it another type or direction (66). 624 of its 769 proposals are not an exact match of an annotated
relationship; nobody read them. This was a second draw at temperature 0.6: it finds 145 here, and 156 in the table above.

### What the proof of a right relationship looks like

The quotes of the 383 right relationships, sorted by the names they hold, other names of the same entity included:

| The quote holds | Relationships | Kept by 3b | Kept by 3d | Kept by 3e |
|---|--:|---|---|---|
| both names, one sentence | 115 | 0.957 [0.839; 1.000] | 0.722 [0.576; 0.807] | 0.313 [0.090; 0.422] |
| both names, several sentences | 4 | 1.000 [1.000; 1.000] | 0.750 [0.000; 1.000] | 0.000 [0.000; 0.000] |
| target only | 199 | 0.955 [0.833; 0.989] | 0.598 [0.450; 0.697] | 0.543 [0.110; 0.744] |
| source only | 34 | 0.882 [0.706; 1.000] | 0.647 [0.333; 0.894] | 0.059 [0.000; 0.158] |
| neither name | 31 | 0.452 [0.000; 0.857] | 0.419 [0.143; 1.000] | 0.323 [0.000; 0.405] |

**In 264 cases out of 383, the sentence that proves a relationship does not hold both names.** The other name is in a
heading, in a table header, in the sentence before, or behind "the group". So a rule that asks for both names in one
quoted sentence would refuse seven right relationships in ten. 3d does not ask for it. It keeps fewer of the
relationships whose quote lacks a name (0.60 against 0.72 when only the target is there), but the intervals are too wide
to show that this is the cause.

The quotes are those of the annotators, who chose one passage. They do not say which words are the shortest proof, nor
which relationships need two passages.

### Frozen passages, by cause of error

Right ones kept / wrong ones not kept, on two passages for each cause:

| Cause | 3b | 3d | 3e | 3b+3d+3e |
|---|---|---|---|---|
| type of an entity, wrong entity, verb, direction, only named together, knowledge from outside, speculation, denial (16) | 16 / 0 | 16 / 16 | 16 / 16 | 16 / 16 |
| inference that the text does not make (2) | 2 / 0 | 2 / 2 | 0 / 2 | 0 / 2 |
| "it", "the group" (2) | 2 / 0 | 2 / 2 | 1 / 2 | 1 / 2 |

3d is right on all 20. A short passage with two claims is much easier than a report: this shows that the check
sees each cause, not that it finds it in a run.

### Techniques (3f)

3f judges techniques, not relationships, so its table stays apart
([pairs, both modes, limits](ttp-barrier-bench-2026-12-27.md#second-measure-2026-12-28)). On version 3 of the annotation, 13 reports and
291 passages, no error:

| Pairs | Number | Kept, select mode (default) | Kept, verify mode |
|---|--:|---|---|
| **true** | 1,064 | 0.773 [0.746; 0.808] | 0.793 [0.756; 0.830] |
| near | 297 | 0.030 [0.012; 0.047] | 0.047 [0.018; 0.077] |
| parent_or_sub | 195 | 0.123 [0.073; 0.187] | 0.569 [0.494; 0.653] |
| other_tactic | 301 | 0.010 [0.000; 0.017] | 0.013 [0.005; 0.021] |
| elsewhere | 265 | 0.045 [0.021; 0.092] | 0.057 [0.023; 0.122] |
| not_stated | 18 | 0.167 [0.000; 0.294] | 0.167 [0.045; 0.333] |

3f stops nearly all the wrong techniques and loses about one right technique in five. The one exception is the verify
mode, which keeps more than half of the parents and sub-techniques that the annotation does not give.

### Ligatures of a PDF

A PDF may give "ﬁ" as one character, or an accent apart from its letter. 3d then did not find a right quote, until #1321.
The text extracted from the 12 PDF of the annotation that hold text (61,791 words) has no such character. So that correction changes
nothing here, neither in the quotes that are not found nor in the wrong relationships kept. Its tests cover the case; a
corpus that shows its effect is still to be found.

### The denied cases of #670, asked to a real model

`STIX_VERIFY_HOLD_NON_STATEMENT` holds for review a relationship whose sentence denies it or leaves it open. It is off by
default. Its effect (12 denied relationships kept, then 6) was only simulated. Here 3d reads the 14 denied relationships
of the annotation, mixed with the 383 right ones, three times with the option off and three times with it on: one seed
for each pass (13, 14, 15). No answer was missing.

| Relationships | Option | Kept, as if true | Marked denied or uncertain | To review | Refused |
|---|---|---|---|---|---|
| Denied (14) | off | 4, 2, 3 | 2, 3, 2 | 0, 0, 0 | 8, 9, 9 |
| | on | 3, 1, 4 | 3, 3, 2 | 3, 1, 1 | 5, 9, 7 |
| Right (383) | off | 260, 245, 285 | 0, 0, 0 | 54, 58, 50 | 69, 80, 48 |
| | on | 226, 288, 279 | 0, 0, 0 | 104, 58, 65 | 53, 37, 39 |

**The simulated gain is not found.** Over the three passes, 9 answers out of 42 keep a denied relationship as if it were
true with the option off, and 8 out of 42 with it on. Without the option, 3d already refuses or marks most of
them, which the simulation did not count on.

For the right relationships, fewer are refused with the option (129 answers out of 1,149, against 197) and more wait for
review (227 against 162). The number kept is the same (793 against 790). One pass alone would have misled: the number
kept moves by 40 to 62 from one seed to another. So nothing here asks for a change of the default.

### Cost

| Check | Calls, changed | Seconds | Calls, judged | Seconds |
|---|--:|--:|--:|--:|
| 3d | 59 | 2,117 | 12 | 543 |
| 3e | 12 | 479 | 8 | 401 |

### Limits

- One pass at temperature 0.6, except for the denied cases of #670: two passes would differ. The intervals draw the events again, not the answers.
- One model, nine events. The model is not the qualified one, whose server no longer exists (#944).
- 3e is here the same model twice. Two different models may agree less, or better.
- The annotation and the readings were prepared by AI models; one person ruled on part of the doubtful cases of the first.
