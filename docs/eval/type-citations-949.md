# Does the sentence justify the type? (issue #949)

Stage 3t asks the model for the type of each named entity, with the sentence of the report that gives it. A
sentence that exists in the report may still say nothing of the type. This page counts both.

## Run

- 2026-12-27, eight in-house reports, `qwen4-35b-a3b`, seed 13, temperature 0, 16 calls. Gold: `b056074a6a9e1c42`.
- 483 candidates: 258 with the type of the gold, 225 with a wrong type or a name from another report.
- `python -m evaluation entity-type-citation --llm auto --seed 13 --quotes FILE`. The sentences are in the local
  file only.
- One run. The time (283 s) is not a reference: another measurement used the same server.

## Right types

| Outcome | Entities of 258 |
|---|---:|
| Kept, the sentence gives the type | 86 |
| Kept, the sentence names the entity and does not give its type | 11 |
| Retyped as a tool, where the gold says malware | 4 |
| Lost: the model found no type | 103 |
| Lost: the sentence was said not to be in the text | 53 |
| Lost: the sentence does not name the entity | 1 |

So 86 of the 97 kept types are justified by their sentence, and 157 of 258 right types are lost to the check. None
of the 225 wrong candidates is kept. The run of 2026-12-14 kept 35 right types, retyped 2 and lost 221: the pass keeps more
now, but the loss is still 61 %, against the 5 % that [ADR-0121](../adr/0121-entity-type-verification-is-off-by-default.md)
asks for. **The pass stays off by default.**

The 101 sentences were read one by one by an AI assistant, not by an annotator. The 11 that do not give the type:

- a line of a list, with the name and the theme of the lure, for four campaigns;
- a list of names with their script language, or the name that came before, for three tools;
- the project that the code comes from, for one malware and one tool;
- a command line that contains the name of the tool;
- a sentence that calls a tool the entity kept as malware: it speaks for the other type.

In the four retyped cases the sentence does describe a tool. The gold and the report use two vocabularies there: it
is for an annotator to decide.

## The 53 sentences "not in the text"

All 53 are sentences of the report: none is invented. The text extracted from the PDF is broken in the middle.

| What breaks the sentence | Sentences |
|---|---:|
| Only words cut at the end of a line ("com‑" + "panies") | 6 |
| A margin title, a page header, a footnote or its number inside the sentence, or both causes | 47 |

The first cause is corrected by #1759: replayed with the correction and without a new call, these six sentences are
found, whole. The type the model answered for them was not recorded, so this does not say that the six are kept.

It also changes the checks that are on by default. Of the relationships held back with "quote not found in the
text", the replay finds again:

| Run | Found again, of the relationships held for that reason |
|---|---:|
| `inhouse-rel-1.1.0-b60d6d07` | 10 of 136 |
| `qualified-vllm-inhouse-2` | 2 of 173 |
| Main of 2026-12-26, with coreference | 4 of 146 |

Whether these relationships are right was not judged. The second cause stays: a check that accepts a hole in a
sentence would also accept one that leaves out "not".

## One name, four uses

The same everyday word is used in four ways: as that word, as a legitimate tool, as a malware, and as a vendor cited as a
reference. There are three words in English and three in French, so 24 short texts written for the test. Each one is asked in
two separate calls, with the name claimed as a malware, then as a tool.

```bash
LLM_SEED=13 LLM_TEMPERATURE=0 python -m evaluation.type_context_949 --out FILE
```

Two runs on 2026-12-28 with `qwen4-35b-a3b` gave the same 48 answers.

| Use of the name | Expected | Claimed as a malware | Claimed as a tool |
|---|---|---:|---:|
| Everyday word | Held for review | 6 of 6 | 6 of 6 |
| Legitimate tool | Tool | 6 of 6 | 6 of 6 |
| Vendor cited as a reference | Held for review | 6 of 6 | 6 of 6 |
| Malware | Malware | 6 of 6 | 4 of 6 |

- **No everyday word, vendor or legitimate tool leaves as a malware.**
- The two errors are French texts: a malware claimed as a tool stays a tool, although the sentence kept as its proof calls it
  a backdoor. The code checks that the sentence is in the text and names the entity, not that it supports the type.
- The way of asking counts. In a first version, with both claims in one call and other names, 4 of the 6 claims "tool" on a
  malware were held and 1 of 6 was corrected. The pass sends several candidates in one call, so a real report is closer to
  that version.
- The check gives a type, not a part in the incident: a tool that the attackers did not touch still leaves as a tool.
- Some of these words may be the name of a real product that the model knows.

These texts are far easier than a report, as the tables above show: they do not change the default. No measure was made on
AnnoCTR dev.

## Limits

- One arbiter for the gold, one model, eight reports.
- The candidates are built from the gold, so the wrong ones are easier than those of a real extraction.
