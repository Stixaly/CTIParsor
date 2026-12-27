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
written in that tense. The prompts say only that "in 2019, X used Y" is past.

| The quoted sentence | Shipped as past | Right |
|---|--:|--:|
| holds no year and no word such as "previously" | 114 | 9 |
| holds one | 156 | 28 |

A check that refuses "past" when the sentence gives no time would remove 105 wrong marks and lose 9 right ones, over
the five runs. The code already does so for a claim less than certain, whose word must be in the quote. It would not be enough: a year is often the
one of another name of the sentence, or the start of a use that continues.

**The behaviour is not changed here.** What is left for #954: this check, and a definition of "past" in the prompts, to be
measured on a new run.

## Limits

- The five runs read the same eight reports: 270 is not 270 independent claims.
- "Past" is not defined precisely in the guide either, so two people may differ on it.
- The words that give a time are searched in English. One report is in Ukrainian.
