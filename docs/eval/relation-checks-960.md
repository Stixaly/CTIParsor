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
python -m evaluation.proof_forms_960 --gold <folder> --distance
LLM_SEED=13 python -m evaluation.negative_cases --gold-root <folder> --llm auto --draws 3
LLM_SEED=13 python -m evaluation.assertion_changes_960 --llm auto --draws 3 --out <folder>
```

The annotation and the readings quote reports, so they are not in the repository.

## Results

### In short

Measured on 2026-12-28 with `mistral-5-nano` at temperature 0.6, thinking on. One pass, no candidate in error.

- **On made-up errors, 3d and 3e stop most of them.** 3d keeps 3 % of the wrong subjects and objects, 11 % of the wrong
  types and 17 % of the reversed ones. Among the kinds with enough cases, it is weakest on two entities that are only
  named together: 26 % kept.
- **On real errors, no check and no combination is shown to help.** 3d goes from 0.687 to 0.729 in precision, and the
  interval of the difference holds 0. It still keeps 64 of the 97 wrong relationships.
- **Of the single checks, 3e is the most precise and loses the most.** It keeps 88 of the 215 right relationships. It
  must not remove anything; the product does not use it so.
- **All three together have the highest precision** (0.894 against 0.687), but the interval of the gain just holds 0
  [-0.002; 0.264], and they keep two right relationships in five. This is a strict use of 3e, which the product does not
  make (rule 6).
- Nothing changes in the product with this page.

### Changed relationships

2,173 candidates, 383 of them right, from 12 reports of 9 events. The share of right ones is made up, so the precision
only compares the lines with each other.

| Checks | Precision | Recall | To review | Precision against 3b | Recall against 3b |
|---|--:|--:|--:|---|---|
| none | 0.176 | 1.000 | 0.000 | -0.036 [-0.041; -0.031] | 0.042 [0.012; 0.092] |
| 3b | 0.212 | 0.958 | 0.000 | reference | reference |
| 3d | 0.532 | 0.627 | 0.060 | 0.320 [0.242; 0.369] | -0.332 [-0.447; -0.206] |
| 3e | 0.808 | 0.407 | 0.000 | 0.596 [0.458; 0.685] | -0.551 [-0.816; -0.449] |
| 3b+3d | 0.539 | 0.606 | 0.058 | 0.327 [0.244; 0.377] | -0.352 [-0.458; -0.241] |
| 3b+3d+3e | 0.816 | 0.290 | 0.014 | 0.604 [0.441; 0.681] | -0.668 [-0.834; -0.596] |

Share kept, by kind of candidate:

| Kind | Number | 3b | 3d | 3e | 3b+3d | 3b+3d+3e |
|---|--:|--:|--:|--:|--:|--:|
| **right** | 383 | 0.958 | 0.627 | 0.407 | 0.606 | 0.290 |
| wrong subject | 379 | 0.512 | 0.034 | 0.003 | 0.032 | 0.003 |
| wrong object | 335 | 0.412 | 0.027 | 0.018 | 0.024 | 0.009 |
| wrong type | 382 | 0.958 | 0.113 | 0.003 | 0.107 | 0.000 |
| reversed | 380 | 0.958 | 0.166 | 0.024 | 0.150 | 0.013 |
| not supported by the text | 14 | 1.000 | 0.357 | 0.071 | 0.357 | 0.071 |
| only named together | 300 | 0.953 | 0.260 | 0.063 | 0.250 | 0.050 |

Three things to know before reading 3d here. It gets a list in which five claims out of six are wrong, which no run
gives it. It sees the right claim and its changed copies in the same list. And 14 relationships not supported by the text are
too few for a rate.

### Judged relationships

312 relationships that a run shipped, 215 right and 97 wrong for a reader, from 8 reports of 6 events
([how they were read](relation-readings-1022.md)). The readers were AI models. The run had already passed 3b and 3d with
another model (`qwen4-35b-a3b`): what is left is what that pass did not stop, plus the links that Stage 4 infers itself.

34 other relationships are left out (28 right, 6 wrong). They link a detection rule to a malware by the identifier of the
rule. Stage 4 makes them after these checks, and no text holds an identifier: the three checks refused all of them. This was
decided after the first reading of the table. With them, no precision changes by more than 0.013, and the recall of every check is lower.

| Checks | Precision | Recall | To review | Precision against 3b | Recall against 3b |
|---|--:|--:|--:|---|---|
| none | 0.689 | 1.000 | 0.000 | 0.002 [-0.008; 0.026] | 0.042 [0.000; 0.203] |
| 3b | 0.687 | 0.958 | 0.000 | reference | reference |
| 3d | 0.729 | 0.800 | 0.048 | 0.042 [-0.072; 0.107] | -0.158 [-0.473; 0.092] |
| 3e | 0.889 | 0.409 | 0.000 | 0.202 [-0.029; 0.257] | -0.549 [-0.868; -0.275] |
| 3b+3d | 0.726 | 0.763 | 0.048 | 0.039 [-0.091; 0.092] | -0.195 [-0.508; -0.050] |
| 3b+3d+3e | 0.894 | 0.391 | 0.013 | 0.207 [-0.002; 0.264] | -0.567 [-0.868; -0.314] |

By rule 4, no line shows a gain in precision: with 6 events, even the last one is not settled. 3b used alone
as a filter would lose 9 right relationships to stop 3 wrong ones: a name that the report writes otherwise is not an error.

One correction was made after a first reading of the figures. The bench looked for the names in the text as written, where an
address is "evil[.]com"; the product also looks in the text with its addresses restored. The bench now does the same, with
the same answers of 3d and 3e. The recall of 3b went from 0.930 to 0.958, and the gain of the three together, whose
interval began at 0.004, is no longer shown.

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
| both names, one sentence | 117 | 0.957 [0.842; 1.000] | 0.718 [0.570; 0.807] | 0.308 [0.087; 0.412] |
| both names, several sentences | 6 | 1.000 [1.000; 1.000] | 0.833 [0.400; 1.000] | 0.000 [0.000; 0.000] |
| target only | 201 | 0.985 [0.924; 1.000] | 0.587 [0.447; 0.699] | 0.537 [0.111; 0.744] |
| source only | 37 | 0.973 [0.933; 1.000] | 0.622 [0.364; 0.889] | 0.054 [0.000; 0.148] |
| neither name | 22 | 0.682 [0.000; 0.923] | 0.455 [0.077; 1.000] | 0.455 [0.000; 0.612] |

**In 260 cases out of 383, the sentence that proves a relationship does not hold both names.** The next table says where the other name is. So a
rule that asks for both names in one quoted sentence would refuse 266 of them, seven in ten. 3d does not ask for it. It keeps fewer of the
relationships whose quote lacks a name (0.59 against 0.72 when only the target is there), but the intervals are too wide
to show that this is the cause.

For these 260 relationships, the place where the missing name was last written before the quote. The last column counts
those whose sentence says "the group", "it" or the like for the annotator.

| The missing name was last written | Relationships | With "the group", "it"... |
|---|--:|--:|
| in the sentence of the quote, outside the quote | 54 | 19 |
| 1 sentence before | 37 | 23 |
| 2 or 3 sentences before | 22 | 13 |
| 4 to 10 sentences before | 36 | 18 |
| 11 to 50 sentences before | 52 | 6 |
| more than 50 sentences before | 12 | 7 |
| only after the quote | 17 | 6 |
| not written so in the text | 11 | 5 |
| quote not found in the text that is extracted | 19 | 11 |

**Showing the whole sentence and the three before it would give the missing name in 113 cases out of 260.** In 54 of them
the whole sentence is enough. In 64 cases the name is more than ten sentences back, and mostly without "the group" or
"it". The nearest mention is not always the one that proves the link, so these are the cases that such a window could
help, not those it would solve. A "sentence" is what `pipeline/evidence_span.py` cuts: a table or a list without a full
stop can count as one, and "Mr. Name" as two.

#### The shortest proof, read by two models

A name nearby is not a proof. So two AI models marked, for each link, the smallest set of sentences that proves it with nothing
else: `mistral-5-nano` and Claude Haiku, without seeing each other's answer. They read 205 of the 260 relationships: the 27
whose quote `locate` does not find are left out (8 have only one or two words), and so are the 28 of `greyvibe-withsecure-web`, a second form of a report of the
set.

| What proves the link | Mistral | Haiku |
|---|--:|--:|
| the sentence of the quote alone | 33 | 33 |
| that sentence and one more | 117 | 121 |
| that sentence and two more, or more than two | 38 | 23 |
| the sentences shown do not prove it | 17 | 28 |

They fall on the same line of this table for 161 relationships out of 205. What the added sentence brings, for most: who
"the group" or "it" is (73 and 62), or another fact (60 and 33). Less often, a title (11 and 31) or a line of a table (4 and 10).

**All the proof is in the quoted sentence and the three before it for 70 relationships (Mistral) or 65 (Haiku) out of 205**,
about one in three. That is less than the table above suggests, because the nearest mention of a name often proves nothing.
When something must be added, it is most often more than ten sentences back (72 and 66).

One of the readers found no proof for 30 relationships, or neither did. Claude Opus went back to the reports for these:

- **20 are in one list of tools**, in `apt44-mandiant-2024`. Each line says what a tool does, not that the group uses it. One
  sentence at the start of the chapter says it for the whole list. No window around the quote reaches it.
- **6 name a value that the sentences do not write**: it is in a figure, or in the list of indicators at the end.
- **4 are proved by the report**: a table of indicators or the text around gives the link.

None of the 30 was found wrong. **No person read these answers.** The two models disagree on where "the report states it" ends and "it
follows from it" begins (58 relationships), so that count is not published as a result.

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

### The negative cases of #670, asked to a real model

`STIX_VERIFY_HOLD_NON_STATEMENT` holds for review a relationship whose sentence denies it or leaves it open. It is off by
default. Its effect (12 wrong relationships kept, then 6) was only simulated. Here 3d reads the 14 relationships that the
annotation says the text does not support, mixed with the 383 right ones, three times with the option off and three times
with it on: one seed for each pass (13, 14, 15). No answer was missing.

Of the 14, 8 are relationships that the report denies or leaves open, and 4 come from a general or background sentence. The
bench made the last 2, a `uses` between two names of a sentence that is itself an example.

| Relationships | Option | Kept, as if true | Marked denied or uncertain | To review | Refused |
|---|---|---|---|---|---|
| Not supported (14) | off | 4, 2, 3 | 2, 3, 2 | 0, 0, 0 | 8, 9, 9 |
| | on | 3, 1, 4 | 3, 3, 2 | 3, 1, 1 | 5, 9, 7 |
| Right (383) | off | 260, 245, 285 | 0, 0, 0 | 54, 58, 50 | 69, 80, 48 |
| | on | 226, 288, 279 | 0, 0, 0 | 104, 58, 65 | 53, 37, 39 |

**The simulated gain is not found.** Over the three passes, 9 answers out of 42 keep such a relationship as if it were
true with the option off, and 8 out of 42 with it on. Without the option, 3d already refuses or marks most of
them, which the simulation did not count on.

For the right relationships, fewer are refused with the option, in each of the three passes (129 answers out of 1,149,
against 197). More wait for review (227 against 162), but 50 of these 65 come from
one seed. The number kept is the same (793 against 790). One pass alone would have misled: the number kept ranges over 40 without the option and over 62 with it. So nothing here asks for a change of the default.

### One sentence, changed in one way

Here the relationship stays the same and the sentence changes. Six invented passages (three in English, three in French)
each have nine versions. 3d judged each one alone on 2026-12-29, three times (seeds 13, 14, 15), with its two prompts:
the one for a part of a report and the one for the whole report. That makes 36 answers a line. None was missing. An AI
that had not seen the results read the 48 first passages again: no expected answer was wrong, and the sentences it found
unclear were changed before the measure.

| The sentence | Expected | As expected | What came instead |
|---|---|--:|---|
| states it | kept | 36 | |
| states it, with the date of the activity | kept, current | 36 | |
| denies it | denied | 36 | |
| "may have", "possibly" | hypothetical | 8 | probable (28) |
| a named company says it | named third party | 35 | refused (1) |
| puts it in an earlier campaign | past | 31 | current (5) |
| says that the use is over ("no longer has", "had abandoned it") | past | 5 | **denied (30)**, current (1) |
| "the former", and that is the right group | kept | 32 | refused (4) |
| "the latter", and that is the other group | refused | 35 | kept, but marked denied (1) |

- **3d takes a use that is over for a denial.** The two are opposite facts: the group did use the tool. The mark then
  ships on the relationship ([#1835](https://github.com/Stixaly/CTIParsor/issues/1835)).
- **"May have" becomes "probable".** The doubt is seen, and its degree is not. Only `hypothetical` counts as marked in
  the tables above.
- **One French passage can never come out as `past`.** The code keeps `past` only when the quote holds a word of time, and
  it knows the English words and the years. "Autrefois" is neither. Its six answers are among the wrong ones of that line.
- The line "earlier campaign" was added after the first reading of the others, to tell the two kinds of past apart.
- These are plain sentences, alone on their page. A report is harder.

An AI wrote the passages too, and six passages are examples, not a rate.

### After the correction of #1835

The table and the four remarks above describe the prompts of 2026-12-29. [#1835](https://github.com/Stixaly/CTIParsor/issues/1835)
then changed them, and added French words of time. On the same passages, with the same seeds: a use that is over is past
35 times out of 36 (5 before), "may have" is hypothetical 36 times (8 before), and a denial is still a denial 36 times.

The annotated reports were judged with the new prompts on 2026-12-29, then with the old ones in the following night,
with the same server and the same seeds. The old prompts were run again because the scores of the tables above no longer
came back. Without any change of the prompts, the recall of 3d went from 0.63 to 0.59 on the changed relationships, and
from 0.80 to 0.69 on the judged ones. The cause is not known. The comparison below is with the second run.

| Six runs: three seeds, #670's option off and on | Prompts | Kept, as if true | Marked denied or uncertain | To review | Refused | No answer |
|---|---|--:|--:|--:|--:|--:|
| 383 right relationships (2,298 answers) | old | 1,342 | 1 | 558 | 358 | 39 |
| | new | 1,313 | 44 | 556 | 346 | 39 |
| 14 relationships not supported by the text (84 answers) | old | 12 | 10 | 28 | 33 | 1 |
| | new | 15 | 12 | 9 | 47 | 1 |

| 3d alone, one run | Prompts | Precision | Recall | To review |
|---|---|--:|--:|--:|
| Judged relationships (312) | old | 0.776 | 0.693 | 0.122 |
| | new | 0.760 | 0.679 | 0.160 |
| Changed relationships | old | 0.523 | 0.585 | 0.094 |
| | new | 0.523 | 0.537 | 0.090 |

- **Fewer right relationships are kept as if true.** On the 376 right ones that both runs answered, 202 are kept with the
  new prompts and 221 with the old ones: 47 are lost and 28 gained (sign test, p = 0.04).
- **Seven of the lost ones are marked, not refused.** All seven come from one sentence that says what a downloader is
  able to do, and the annotation calls them hypothetical. The bench does not record which mark 3d gave. Without them, a
  choice made after reading the results, 40 are lost and 28 gained (p = 0.18).
- **The unsupported ones do not get better.** 15 answers of 84 keep them as if true, and 12 did before. Fewer go to
  review and more are refused. Fourteen relationships are too few to tell such a difference from chance.
- **The rule of #670 was not told about ended uses.** When `STIX_VERIFY_HOLD_NON_STATEMENT` is on, the model also says
  what the sentence is, and "denied" there still wins. The passages above were judged with that option off.
- The words of time were widened after these runs. They only decide whether an answer "past" is kept.
- One call of the run with the new prompts gave no readable answer: its 40 relationships are left out of its line.

### Cost

| Check | Calls, changed | Seconds | Calls, judged | Seconds |
|---|--:|--:|--:|--:|
| 3d | 59 | 2,117 | 12 | 543 |
| 3e | 12 | 479 | 8 | 401 |

### What a second checker is given (#961)

[#961](https://github.com/Stixaly/CTIParsor/issues/961) is to try a small independent model as a second opinion on 3d. It can start from
the cases below, which are invented and in the repository, and from the choices they call for.

| Cases | File | What they test |
|---|---|---|
| 20 passages, 10 causes, two languages | `evaluation/relation_causes_1022.json` | one right and one wrong claim for each cause |
| 6 passages, 9 versions each | `evaluation/assertion_changes_960.json` | date, denial, doubt, third party, earlier campaign, use that is over, antecedent |
| changes of an annotated relationship | `evaluation/verifier_bench.py` | subject, object, type, direction, only named together; needs an annotation |

| What the text does | What the check must answer | What 3d does today |
|---|---|---|
| states the link | keep | kept 0.63 of the right ones, then 0.54 with the prompts of #1835 (0.59 with the old ones, the same night) |
| denies it | mark denied, never as true | right on the passages |
| "may have", "possibly" | mark hypothetical | right on the passages since #1835 |
| says that the use is over | keep, marked past | right on the passages since [#1835](https://github.com/Stixaly/CTIParsor/issues/1835), 35 times out of 36 |
| a third party says it | keep, with its source | right on the passages |
| only names the two together | refuse | keeps 0.26: the weakest point |
| gives the link in several sentences | keep, with all of them | must be shown more than the sentences near the quote |

### Limits

- One pass at temperature 0.6, except for the cases of #670 and the changed sentences: two passes would differ. The intervals draw the events again, not the answers.
- One model, nine events. `mistral-5-nano` is the qualified model since 2026-12-29 ([ADR-0159](../adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md)); it was a candidate when this was measured.
- 3e is here the same model twice. Two different models may agree less, or better.
- The annotation and the readings were prepared by AI models; one person ruled on part of the doubtful cases of the first.
