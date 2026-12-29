# Are references resolved right, and what would a perfect resolution bring? (issue #951)

[coref-review-951.md](coref-review-951.md) measured the option `COREF_RESOLUTION` on whole reports and found almost no
effect. It left two questions open. Does "the group" lead to the right name, in English and in French? And how much could
a perfect resolution bring to the check of the relationships (Stage 3d)?

## Run

- 2026-12-28, model `mistral-5-nano`, temperature 0. The seed is read from `LLM_SEED`.
- `python -m evaluation.coref_pairs_951 pairs`: 20 short invented texts, 10 per language, without any report. The two
  texts of a pair differ by one fact: a second group, a second malware, a title, a cited third party, a new paragraph.
- `python -m evaluation.coref_pairs_951 bound --gold <folder>`: 68 annotated relationships whose sentence uses a reference. Stage 3d reads
  each one three times on the same passage. Each has a wrong twin: the same sentence, attached to another entity of the
  same type.
- The annotations are version 3 of the in-house set, which is not the reference in use yet. They were prepared with an
  AI.

## The invented pairs

| Model | Language | Right | Kept open, a name was expected | Named, open was expected | Not seen |
|---|---|---:|---:|---:|---:|
| Before the correction | English | 7 | 0 | 0 | 3 |
| | French | 0 | 0 | 0 | 10 |
| After the correction | English | 9 | 0 | 0 | 1 |
| | French | 8 | 1 | 1 | 0 |

**French references were not read at all.** The words looked for were English only. The correction adds the French ones.
It also keeps "the group" as ambiguous when the model leaves it out and the rules find two possible names. Before, it was
lost without a trace. An omitted "it" is still lost: the rules cannot tell it from an "it" that stands for nothing.

The local rules, without a model, now give the same result in both languages: 7 right, 1 kept open, 2 not seen.

The correction was written with these texts in view. They show that it works, not how well it does on other texts.

## The 68 relationships

What Stage 3d does with the right relationship:

| Help given to Stage 3d | Kept | Held for review | Refused |
|---|---:|---:|---:|
| None | 44 | 4 | 20 |
| The references that the model resolves | 44 | 5 | 19 |
| The annotated references (the upper bound) | 56 | 4 | 8 |

What it does with the 68 wrong twins:

| Help given to Stage 3d | Kept | Held for review | Refused |
|---|---:|---:|---:|
| None | 0 | 1 | 67 |
| The references that the model resolves | 1 | 1 | 66 |
| The annotated references | 0 | 1 | 67 |

| Resolution by the model | |
|---|---:|
| References to resolve | 68 |
| Resolved | 4 |
| Resolved to the right name | 3 |

## What it shows

- **A perfect resolution would be worth having**: 12 more relationships kept out of 68, and no wrong twin let through.
- **The resolution in place brings none of it**, and one wrong twin was kept with it. It resolves 4 references out of 68. For 47 of them, the expression,
  such as "operators" or "the archives", is not among the words that the code looks for. The model leaves most of the 21
  others unresolved.
- The option therefore stays off by default.
- **The wording of the Stage 3d prompt weighs as much as the help.** The same test was run three times earlier the same
  day, before #954 changed what the prompt calls "past". Without help it kept 38 relationships, not 44, and 56 with the
  annotated references: the gain looked like 18. A difference of a few relationships means nothing here.
- Before the correction, and with the earlier prompt, the model resolved 5 references, all 5 right. The correction did
  not improve the resolution on these reports.

## Limits

- 42 of the 68 relationships come from two versions, web and PDF, of one report. The real variety is smaller than 68.
- 42 other annotated relationships with a reference were left out: the reference is outside the sentence (15), the
  sentence is not found in the text (11), no other entity of that type can make a wrong twin (9), the end is not a named
  entity (7).
- The wrong twins are easy: Stage 3d keeps none of them without help. They do not show what a wrong resolution would let
  through.
- Three seeds gave the same totals on the pairs, before and after the correction. At temperature 0 they are not
  independent runs. The 68 relationships were read with seed 13 only.
- Stage 3d alone is measured here, not the bundle.
