# IoC associations read from the page layout (#1144)

What [ADR-0151](../adr/0151-ioc-associations-need-evidence.md) changes, computed on recorded results.

**This is not a new run.** The bundles, the entities and the mapping ledger of `inhouse-rel-1.1.0-b60d6d07` (version
1.1, 8 reports, gold v2) are read again with the text of each report. The language model was not called.

**These numbers are optimistic.** The rules were written while looking at these same eight reports, and no other
annotated set holds `indicates` relationships. Eight reports annotated by one maintainer with AI assistance do not
detect a small difference either.

```bash
python -m evaluation.ioc_layout_1144 --run-dir data/eval/inhouse-runs/inhouse-rel-1.1.0-b60d6d07 \
    --gold-dir data/eval/inhouse --text-dir <dir> --ingest
```

## Each rule alone

Counted by link: one observable that has an Indicator in the bundle, and the threat it is linked to. The gold holds 61.

| Links | Right | Wrong | Precision | Recall | F1 |
|---|--:|--:|--:|--:|--:|
| The model's associations (version 1.1) | 39 | 144 | 0.213 | 0.639 | 0.320 |
| The model's associations that have evidence | 20 | 17 | 0.541 | 0.328 | 0.408 |
| Row rule alone | 25 | 9 | 0.735 | 0.410 | 0.526 |
| Title rule alone | 6 | 9 | 0.400 | 0.098 | 0.158 |
| Both rules | 31 | 18 | 0.633 | 0.508 | 0.564 |
| **What Stage 3i ships** | **31** | **25** | **0.554** | **0.508** | **0.530** |

Recall falls: 39 right links shipped before, 31 ship now.

## The model's associations, by evidence

Counted by association, before two spellings of one threat are merged: 189.

| Evidence | Right | Wrong |
|---|--:|--:|
| Row | 18 | 6 |
| Title | 2 | 5 |
| Sentence | 0 | 7 |
| **None: held for review** | **19** | **132** |

A sentence that holds both names does not say that one indicates the other: the seven are wrong. They ship with the
sentence, so an analyst can see why.

## When the layout gives nothing

| Reason | Observables |
|---|--:|
| No row and no title names a threat | 195 |
| The report does not hold the value as a whole word | 31 |
| The only name on the row is part of a value | 8 |
| The row or the title names several threats | 5 |

The stage report of each analysis keeps the last two with the line that decided them, so two runs can be compared after
the rows are put in another order. This is the control for the experiment on long lists of values (#1408).

## Known limits

- Two of the wrong rows come from Stage 2: a SHA-256 cut by the end of a line is read as an MD5.
- The 19 right associations now held name their threat away from the value. Six hashes and file names stand in a YARA
  rule, which the rules read as code; two hashes are in a table whose caption does not name the malware; seven domains
  and URLs are in a caption, a script or a paragraph, without the name.
- A title names the threat of its section, not always of each value under it: 9 of its 15 links are wrong.
