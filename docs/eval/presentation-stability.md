# Presentation stability (#1393)

The same report, written in another layout, should give the same bundle. This
bench checks it on synthetic texts: it runs a base text and a variant through the
pipeline and reports, stage by stage, where an entity, a pattern, a relation or a
citation is lost or added.

## Run

From the repository root, with the project interpreter (`.venv`):

```bash
SKIP_HEAVY_MODELS=1 .venv/bin/python -m evaluation.stability
```

The exit code is `0` when no difference is unexpected, no mark is stale, the
negation witness changes its output, and the opposed assertions (#1406) and the
prompt list (#1408) are as they must be. It is `1` otherwise.

The tests are `tests/test_presentation_stability_1393.py`. They load no model and
use no network or database.

## What runs

`evaluation/stability.py` calls `run_document` with Stages 1, 2, 3r and 4 only: no
LLM, no gazetteer, no CyNER or GLiNER, no Stage 5. While it runs, spaCy is switched
off, the host-artifact pass is pinned off, and the analyst overrides are not read
from the database, so the environment does not change the result. Every switch is
put back on exit, also when the run raises.

## What is compared

| Stage | Compared |
|---|---|
| `ingestion` | the value is in the text the pipeline read (`RunResult.text`) |
| `extraction` | the union of the entities found chunk by chunk |
| `merge` | `RunResult.entities` |
| `export` | every observable of the bundle, by value: IPv4, IPv6, domain, URL, e-mail, MAC, AS, file name and hashes, registry key, mutex, command line, user account |

A value the pipeline merged but no observable or pattern of the bundle carries is
lost at the export. Indicator patterns and relationships (type, source value,
target value; never an id) are compared too.

Citations: only an observable that Stage 4 gives an Indicator carries one. A
citation is the sentence of the report that names it. It is kept per observable,
so a shifted sentence is not a loss. A sentence absent from the text read is an
error. An excerpt of a long sentence (400 characters, with "…" where it is cut) is
checked between its cuts. A variant's `named` values must also be named by their citation, that
is, the sentence must hold the value whole.

## Transformations

| Variant | Transformation | Status |
|---|---|---|
| line breaks | newlines replaced by spaces | conforming |
| chunk limit | neutral filler between two lines (4 chunks) | conforming |
| repeated page header | page header before each line | conforming |
| table | one row with separators against one cell per line | conforming |
| observables: hash, IPv6, MAC | the same observables, one per line | conforming |
| #1390 same chunk | two URLs of two chunks put in one chunk | conforming (fixed by #1428) |
| #1391 e-mail before the path | e-mail line added before `demo.example.com/guide` | conforming (fixed by #1428) |
| #1391 e-mail after the path | the same, after the path | conforming (fixed by #1428) |
| #1392 defanged domain | defanged domain added next to `asp.net` in prose | conforming (fixed by #1392) |
| #1374 code names and domains, one per line | `agent.pdb`, `net.webclient` and two real domains, commas replaced by line breaks: the two domains only | conforming |
| #1374 code names and domains in a table | the same, one table row per name | conforming |
| #1376 Cyrillic file name | `Матеріали_конференції_pdf.exe` in a sentence, then on its own line | conforming |
| #1376 spaced file names in code | `Форма заявки.zip` and `K-Lite Codec Pack.exe`, quotes replaced by Markdown code | conforming |
| #1376 spaced file names in table rows | one `File name \| name` row per name | conforming |
| #1376 spaced file names in a table column | the same names under a "File name" heading | conforming (fixed by #1376) |
| #1376 spaced file names without bounds | quotes removed: the names are lost, as decided in #1376, and no fragment such as `Pack.exe` is given | conforming |
| #1408 30+ indicators reversed | 20 IPv4 (RFC 5737), 15 `example.com` hosts and 10 SHA-256, one bullet each, in reverse order | conforming |
| #1408 30+ indicators dealt by type | the same, one value per type in turn | conforming |
| #1413 120 URLs and 120 e-mails reversed | 120 URLs (60 on one host, 20 paths that differ only in case, 40 hosts) and 120 e-mails (some on the hosts of the URLs), reversed | conforming (citations fixed with this bench) |
| #1413 120 URLs and 120 e-mails dealt by kind | the same, one URL and one e-mail in turn | conforming (citations fixed with this bench) |

Negation is a witness, not a variant: "We observed Emotet" and "We did not observe
Emotet" must give different outputs. The witness calls the real
`pipeline.entity_negation.hold_denied_names` on the names the LLM would give.

Two more witnesses, each printed on its own line:

- **Opposed assertions (#1406).** "APT-X used Nacre in 2021." and "APT-X did not
  use Nacre in 2024." are merged by the real `pipeline.stage3_llm._merge_results`,
  in one chunk or in two, the statement first or the denial first. The statement
  must ship with its quote and its 2021 date, the denial must wait for review with
  its quote, its 2024 date and the reason `OPPOSITE_ASSERTION_REASON` (ADR-0156). The
  relationships are given by hand, as the negation witness does.
- **Prompt list (#1408).** `enrich_chunk` is called on the 45 values of the list
  with a provider that keeps the prompt. The prompt must list 30 values (10 per
  type), count the other 15 in `ioc_omitted`, and list every type. The bundle
  of the same list holds all 45 values (the variants above).

Statuses: `conforming`; `known defect` (a value of `known_lost` is missing from the
variant); `stale mark` (a known issue is marked and nothing it loses is lost any
more: remove the mark); `unexpected difference` (a change, a missing value or a
value its citation does not name, that is neither allowed nor known).

## Example diagnostic

Copied from a run of `python -m evaluation.stability` before #1428 fixed #1390
(the same variant now reports `conforming`):

```text
#1390 same chunk  [known defect]  (#1390)
  transformation : the two URLs of two chunks put in one chunk
  base           : 'WellMess was downloaded from https://demo.example.com/A.\n\nThis paragraph only describes the layout of the repo'
  variant        : 'WellMess was downloaded from https://demo.example.com/A and https://demo.example.com/a.'
  chunks         : base 4, variant 1
  lost               url https://demo.example.com/a : first stage extraction  [known]
  motif lost         [url:value = 'https://demo.example.com/a'] : first stage export  [known]
  relation lost      based-on | [url:value = 'https://demo.example.com/a'] | https://demo.example.com/a : first stage export  [known]
  absent  in the variant: url https://demo.example.com/a, first absent at extraction  [known]
```

## Known defects

None is marked now. A marked variant is checked two ways: it must still give
`known defect`, and it must not be `conforming` without its mark. Once the defect
is fixed, both fail: remove the mark.

- **Citations of a long list** (found and fixed with the #1413 variants): a list
  without full stops is one sentence, and its citation was the first 400 characters
  of the list, whatever the indicator. 228 of the 240 values were not in their own
  citation. The excerpt is now taken around the value when the cut would leave it
  out (`MentionIndex.sentence_of`, `pipeline/object_mentions.py`).
- **#1390** (fixed by #1428): `/A` and `/a` in one chunk no longer lose `/a` at
  extraction; the local deduplication used to lowercase the whole value.
- **#1391** (fixed by #1428): an e-mail line beside `demo.example.com/guide`, in
  either order, no longer loses the path; the path pass used to drop any domain
  that an e-mail of the text has as host, wherever it stands.
- **#1376** (fixed): a file name with spaces is read under a "File name" column
  heading, as it was in a row that starts with "File name".
- **#1392** (fixed): `asp[.]net` (defanged) next to `asp.net` in prose is extracted.
  Normalization runs before the extractor, which took both for a technology name;
  the written form now follows each chunk.

## Results by issue

Measured by the run of this branch (`python -m evaluation.stability`, exit code 0,
about 5 seconds after the import):

- **#1392**: the defanged variant is `conforming`: `asp[.]net` is extracted beside
  the prose name `asp.net`.
- **#1406**: the statement and the denial keep their polarity and their dates in all
  four layouts: one chunk or two, the statement first or the denial first.
- **#1408**: the two reorderings of 45 values are `conforming`, with all 45 values in
  the bundle of each. The prompt lists 30 values (10 per type), counts 15 as omitted
  and lists the three types.
- **#1413**: the bundle of 120 URLs and 120 e-mails is the same in both layouts, with
  all 240 values, and each value is in its own citation.

## Limits

- Only synthetic texts, on `example.com` and RFC 5737 addresses (`asp.net` is the
  one exception, as it is the technology name).
- Model variability is not measured here. It belongs to a recorded configuration
  (#1377).
- The prompt is checked on its list only: the provider is a fake that returns
  nothing. The relationships of #1406 are given by hand.
- Not done here: the cost of long lists and any threshold for them (#1413). This
  bench checks that the bundle is the same, not how long it takes.
- The quote content is not compared, only the observable it supports. A quote
  that the pipeline joins across a line break (a page header or a table row) keeps
  its words but changes its text; the bench does not report this yet.
- AS numbers are compared without their `AS` prefix.
- Negation is applied in `api/worker.py` (before Stage 4) through
  `hold_denied_names`, not in `pipeline/decisions.py`. Without a model, the names
  the negation rule acts on can only be supplied by hand, so the witness calls the
  function directly.
- The first import of the pipeline takes most of the run time on a Windows
  filesystem; the bench itself takes a few seconds after that.
