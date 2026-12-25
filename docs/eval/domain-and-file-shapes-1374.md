# Domain suffixes and bare filenames, before and after (#1374, #1376)

Measured on 2026-12-25 on `dd70c47d` (before) and on the branch of #1374 (after).
Only the regular expressions of Stage 2 run: no NER model, no LLM. Each report is
read whole, so chunking plays no part. These are values extracted by Stage 2, not
objects of the exported bundle.

## In-house set: 8 reports, against the gold

| Type | | Correct | False | Missed | Precision | Recall |
|---|---|--:|--:|--:|--:|--:|
| domain | before | 28 | 68 | 13 | 0.29 | 0.68 |
| domain | after | 28 | 20 | 13 | 0.58 | 0.68 |
| file | before | 57 | 34 | 57 | 0.63 | 0.50 |
| file | after | 60 | 35 | 54 | 0.63 | 0.53 |

No correct value is lost. The new false file is the first line of a name the PDF
wraps in two. This set explains, it does not tune (ADR-0060); it is small and its
annotation is AI-assisted ([inhouse-set.md](inhouse-set.md)).

The 20 false domains left end in a real top-level domain: legitimate sites
(`pastebin.com`), and code or names (`wscript.shell`, `pa.pay`, `com.ua.map`).

## AnnoCTR: no IoC gold, the refused values were read

| Split | Reports | Domains | Files |
|---|--:|--:|--:|
| dev | 16 | 86 → 21 | 58 → 57 |
| train | 70 | 415 → 277 | 130 → 127 |

The refused domains (65 in dev, 138 in train, counted once per report) were read as a
list, without going back to each report. They are web page names
(`index.html`), detection names (`win32.ransom.revil`), code (`file.close`) and
sentences glued to a number (`2.the`). None was recognised as an indicator. The five
refused files are ends of longer names: `July-SCO.docm`, `Tool.exe`, `Panel.exe`,
`Software.exe`, `Cracked.exe`.

## The files missed, by cause

| Cause | Before | After |
|---|--:|--:|
| Full path | 16 | 16 |
| Extension not in the list (`.pay`, `.dmp`, `.txt`…) | 14 | 14 |
| Extension in the list, name not found as annotated | 11 | 11 |
| Non-Latin script | 9 | 6 |
| No extension | 6 | 6 |
| Space in the name | 1 | 1 |

The six non-Latin names left are written in prose with spaces, or in another form in
the text: nothing says where they start.

## What the rules do not cover

- An internal name written plainly (`dc01.victim.local`) is refused; the same name
  written defanged is kept.
- In a report written in Cyrillic, a Cyrillic filename that follows a Cyrillic word is
  refused as a possible fragment. It was not extracted before either.
- A capitalised filename after a capitalised word is refused unless that word is a
  label (`Dropper`, `File`) or opens the sentence, the line or the quote.
