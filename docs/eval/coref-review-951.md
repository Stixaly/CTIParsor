# Do resolved references help the verification? (issue #951)

A report often says "the group" or "it" instead of a name. Two changes of #951 were measured together: the check of each
relationship (Stage 3d) now receives the names behind these words, and a relationship that rests on an ambiguous one
waits for review.

## Run

- 2026-12-27, the eight in-house reports, `qwen4-35b-a3b`, seed 951, temperature 0, `COREF_RESOLUTION=llm`.
- `python -m evaluation.coref_951 run`, then `compare`. Three runs: before the change, after it, and before it again.
- 264 model calls in each run, 8 of them to resolve the references.
- The two runs "before" give the same counts in every cell: the differences below come from the change, not from chance.

## Results

A relationship of the reference is counted by the sentence that states it.

| Sentence | | Right | Attached to the wrong name | Held for review | Not found |
|---|---|---:|---:|---:|---:|
| A phrase with a type, such as "the malware" (26) | before | 7 | 2 | 3 | 14 |
| | after | 7 | 2 | 3 | 14 |
| Another reference, such as "it" (63) | before | 26 | 3 | 6 | 28 |
| | after | 26 | 3 | 7 | 27 |
| No reference to resolve (231) | before | 75 | 34 | 52 | 70 |
| | after | 77 | 32 | 51 | 71 |

## What it shows

**The change does what it should, and its effect on these reports is very small.** One more relationship reaches the analyst
instead of being lost. Among the sentences with a reference, the counts of right relationships and of wrong names do not
move. The two more right ones are in sentences that need no reference: they are probably a side effect of the changed prompt,
not a success of the feature.

The main loss is elsewhere: 41 of the 89 relationships stated with a reference are
neither shipped nor held. Better references do not bring them back.

## Limits

- 89 sentences with a reference, from 8 reports: a small effect cannot be told from none.
- The upper bound is not measured: it needs the right name written by an annotator behind each reference.
- Reports in French are not in this set.
