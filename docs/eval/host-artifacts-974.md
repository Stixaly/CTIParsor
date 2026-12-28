# Host artifact extraction (#974): measure

Measure of the opt-in extraction of mutex names and command lines (ADR-0124),
run on 2026-12-16 at the commit that adds this file.

## What was run

- Setting: `EXTRACT_HOST_ARTIFACTS=true`.
- Corpora: 8 in-house reports (the `data/eval/inhouse` sources), and 16 AnnoCTR
  dev reports (`text/dev`), 24 in all, 698,212 characters.
- Stage: the extractor alone (`extract_host_artifacts` on each report's text, as
  Stage 2 reads it after refanging). No LLM, no network, no database.
- A local script, not in the repository, read-only on `data/`.

## Counts

| Corpus | Reports | Characters | `mutex` kept | `command_line` kept | Left out as ambiguous | Refused for characters |
|---|---|---|---|---|---|---|
| In-house | 8 | 340,001 | 0 | 4 | 6 | 0 |
| AnnoCTR dev | 16 | 358,211 | 0 | 2 | 27 | 6 |
| Total | 24 | 698,212 | 0 | 6 | 33 | 6 |

Kept values are counted per mention: 6 command lines, longest 117 characters.
"Refused for characters" is a value holding a character no host artifact may
carry (`host_artifact_invalid_value`). No value over 2,048 characters occurred.
No report reached the cap of 256 mentions.

## Time (synthetic sizes)

| Input | Mentions | Kept | Refused by the report cap | Time |
|---|---|---|---|---|
| 499 characters | 20 | 20 | 0 | 0.001 s |
| 557,779 characters | 20,000 | 256 | 19,744 | 0.351 s |

The sizes of the hostile-shape tests (10 KB, 100 KB, 1 MB) grow linearly
(`tests/test_host_artifacts_974.py`): the ratio is asserted, not a wall-clock
limit.

## What this measure does not say

Neither type is annotated in the gold standard: no mutex and no command line is
marked there. So this measure gives **no precision and no recall**. The counts
show what the rules keep, leave out and refuse; they do not show whether the
values are right. The six kept values were read by hand against the source
lines around them before this note; two values that an earlier reading found
wrong are no longer produced. This is not a claim of accuracy.

The file holds counts only. No report content is in it.

## Decision

The setting stays off by default (ADR-0124, decision 1) until these types are
annotated and their precision and recall can be measured.

## Precision and recall, by reading (2026-12-27)

The same extractor, alone, on 94 reports: the 8 in-house ones, 16 of AnnoCTR dev and 70 of AnnoCTR train
(1,428,392 characters). AnnoCTR test was not read. A search listed each line with "mutex" or "mutant", and each line
that looks like a command. **An AI assistant read them, not an analyst.**

| Type | In the reports | Kept | Right | Precision | Recall |
|---|--:|--:|--:|--:|--:|
| `mutex`, rules of ADR-0124 as first written | 6 | 2 | 1 | 1/2 | 1/6 |
| `mutex`, after the changes below | 6 | 5 | 5 | 5/5 | 5/6 |
| `command_line` | not counted | 7 | 7 | 7/7 | low, see below |

The changes for `mutex` come from this reading:

- a no-break space at the end of the line had a right value refused;
- "mutex value", "with the name" and the quoted key `"Mutex"` of a configuration were not read;
- `'Use a mutex': True, 'Offline keylogger'` gave a false name, and `nan` is now read as "no value".

The one still missed is `Mutex NAME:`, a bare word with no label.

**`command_line` misses most commands.** 42 candidates are left out over both types, 40 of them in reports with
commands, against 7 kept. One report has 31 of them: `reg` and `schtasks` lines whose layout holds a quote that is
never opened, or a no-break space inside. Programs out of the list (`vssadmin`, `ssh`, `node`) are not candidates
at all.

### What these numbers are worth

- **The new `mutex` rules were written on the reports that measure them.** 5/5 and 5/6 say that they work there, not
  what they do on another report.
- Six mutexes and seven commands are too few for a rate: no interval is given.

### Decision

The setting stays off by default. To turn it on needs an analyst's annotation on reports that were not used here.

## Context of a value in a table

The sentence of a value in a Markdown table is now its row under the header of its table, both as written. A value
given in two tables keeps two sentences, each with its own header. Both are still in `x_ctiparsor_mentions` after the
deduplication, the storage and a rebuild of the bundle (`tests/test_closeout_958_974_975.py`).

The types that this first lot leaves out (wallets, user agents, scheduled tasks, JA3, named pipes) are in #1792.
