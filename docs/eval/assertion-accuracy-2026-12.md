# Is the status of a claim right? (#954)

A relationship ships with four words on the claim behind it: affirmed or denied, certain or not, current or past, from
the report or from a named third party (ADR-0119). The path of these words was
[checked on 2026-12-27](assertion-status-readback-2026-12.md). This page asks whether the words themselves are right.

**The epoch is not: most claims shipped as past are not past**, and the description of
such a link tells the reader "the report places it in the past". The
other three are seldom wrong here, but these reports hardly test them.

## Run

- 2026-12-27, five archived runs of the eight in-house reports with `qwen4-35b-a3b`, made by different versions of the
  code. No model is called again.
- `python -m evaluation.assertion_accuracy RUN --gold data/eval/inhouse-review/applied`. A relationship is
  compared when the bundle holds the annotated triple with a status: 84 to 104 of the 320 annotated ones, according to
  the run. A wrong or a missing link says nothing of the status.
- **The annotated statuses are provisional.** An AI proposed and decided them; a person read a sample,
  seeing the AI's answer. On its 12 relations, they changed the certainty of one and the epoch of another, from current
  to past. Each such change moves the figures below a little.

## Results

Right values, against what the default alone would get (affirmed, certain, current, report):

| Run | Compared | Polarity | Certainty | Epoch | Epoch, default alone | Source |
|---|--:|--:|--:|--:|--:|--:|
| `inhouse-rel-1.1.0-b60d6d07` | 104 | 104 | 100 | **41** | 94 | 104 |
| `main-14f155d8` | 92 | 92 | 88 | **25** | 83 | 91 |
| `d935-inh-w0` | 84 | 84 | 80 | **51** | 74 | 83 |
| `p1435-c6000` | 87 | 87 | 83 | **47** | 76 | 85 |
| `p1435-c3000` | 93 | 93 | 89 | **48** | 80 | 91 |

**Marking no claim as past would be right more often than the model, in the five runs.** Over the five, 270 of
these claims ship as past, and 37 of them are annotated so. One more ships both ways, each from its own sentence.

Polarity and source prove little: no compared relation is annotated as denied or from a third party. For the
certainty, 4 or 5 relations a run are annotated as less than certain, and the model finds 2 at most.

## Why

By reading, the model takes the past tense for the past: "the group used X", "X was deployed". Almost every report is
written in that tense. At the time of these runs, the prompts said only that "in 2019, X used Y" is past.

| The quoted sentence | Shipped as past | Right |
|---|--:|--:|
| holds no year and no word such as "previously" | 114 | 9 |
| holds one | 156 | 28 |

A check that refuses "past" when the sentence gives no time would remove 105 wrong marks and lose 9 right ones, over
the five runs. The code already does so for a claim less than certain, whose word must be in the quote. It would not be enough: a year is often the
one of another name of the sentence, or the start of a use that continues.

Both corrections were made afterwards: the check, then the definition measured below.

## The definition in the prompts (2026-12-28)

"Past" now means that the report says the relationship was over before the activity it describes: an earlier campaign, a
former member, a tool since replaced. A verb in the past tense, or the date of the activity itself, is not enough. The
prompts of the extraction and of the verification both say so.

Stage 3d alone was run on the annotated relations of 12 reports, in passages of 3,000 characters, with the prompt before
and after, `mistral-5-nano`, temperature 0. The check of the date is on in both. The script of this test is not
in the repository.

| | Before | After |
|---|--:|--:|
| Annotated current, and verified by both prompts | 124 | 124 |
| … the model answers "past" | 16 | **0** |
| … shipped as past, after the check | 5 | **0** |
| Annotated past, and verified by both prompts | 10 | 10 |
| … shipped as past | 4 | 4 |

- Of the relations asked, 249 in all, the new prompt verifies 139 and the old one 141: 5 more, 7 fewer.
- On 117 relations of five reports, 26 true and 91 made false by rule (`evaluation.verify3d_forms`), the new prompt keeps 23 true ones
  against 22, and stops 73 false ones against 74.
- Three model seeds for the first test and four for the second gave the same counts, except one relation. At temperature 0
  the seed changes nothing here: these are not independent runs.
- The definition of the extraction prompt was not measured alone.
- **Most past relations are still missed**: the model now names 6 of the 10, against 4, and the check of the date
  removes 2 of them. Few are annotated: this says little of the rate.
- That check knows a year and words such as "previously", not every way to say it: "Oldrat was later replaced by Newrat"
  ships as current even when the model answers "past".

## Limits

- The five runs read the same eight reports: 270 is not 270 independent claims.
- The annotation guide did not define "past" when these relations were annotated. It does since 2026-12-27.
- The words that give a time are searched in English. One report is in Ukrainian.
