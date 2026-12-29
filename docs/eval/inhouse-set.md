# In-house evaluation set — the reports chosen, and why

The in-house set scores the application on the **original file** (IoCs in
tables, scanned pages, figures), and on what AnnoCTR never annotates (IoCs,
relationships, negative cases). The format and the commands are in
[README.md](README.md) and `evaluation/inhouse.py`; the rules are in
[annotation-guide.md](annotation-guide.md). This page records the selection
made on 2026-10-03, so a second annotator or a later reader knows what each
report is there to measure.

The source files stay in `data/eval/inhouse/<doc_id>/` (git-ignored): the
reports are public, but the folder also holds the annotations in progress,
and a set with a TLP-restricted report must never be committed. The
pre-annotation drafts come from `python -m evaluation preannotate <file>
--doc-id <id>`; **a draft is biased towards what the pipeline already
finds** — read the whole report.

## State on 2026-12-28: version 3

`data/eval/inhouse/` holds **14 files**, all `status: gold` with the 4 layers. Two of them are the same report as another
file, in another form: `greyvibe-withsecure-web`, and `certfr-2026-cti-009-scan`, a scan simulated from the PDF.
`danfoss-cold-chain-2026` and `certfr-2026-cti-009` describe the same attacks, and so do `cert-ua` and
`industroyer2-eset-2022`. That leaves **10 independent events**: a measure that splits the set keeps the files of one event
together (`FAMILIES` in `evaluation/relation_readings_1022.py`).

| | IoCs | Entities | Techniques | Relationships | Negatives | Observables |
|---|--:|--:|--:|--:|--:|--:|
| The 8 files of 2026-11-07, as they were | 249 | 258 | 282 | 320 | 36 | 15 |
| The same 8 files under version 3 | 249 | 258 | 383 | 345 | 34 | 15 |
| The 6 new files | 119 | 47 | 86 | 46 | 5 | 12 |
| **The set, version 3** | **368** | **305** | **469** | **391** | **39** | **27** |

**What version 3 changed.** Four rules of the [guide](annotation-guide.md) and the industrial techniques, accepted by the
maintainer: the group is the source of `uses`; `drops` when the loader drops or runs the payload, else `related-to`;
`indicates` for a hash and for a file name; one technique for each behaviour described, at the most precise level. Two
more rules: `past` means over before the activity described, and a technique that the same report shows in use gets no
negative case. That is why the 8 files have 34 negatives and no longer 36.

**Provenance.** The new files were annotated by a Claude model that read each report whole and saw no output of the
pipeline. The maintainer ruled on 16 points. The changes of version 3 were proposed by an AI and settled by an AI under the
rules above. **The other items were not read one by one by a person.** The second annotation of three reports is made by an
AI too ([annotation-agreement-2026-12.md](annotation-agreement-2026-12.md)).

**A score on version 3 does not compare with a score on the set of 2026-11-07**: the same run changes score when the gold changes.
`inhouse-compare --allow-gold-change` says how much of each. The set of 2026-11-07 is kept in
`data/eval/inhouse-2026-11-07/`, for the measures that used it.

**The same runs under both versions.** Micro precision / recall on the bundle, the 8 files of 2026-11-07. The two runs of
Mistral 5 Nano are those of #944 (2026-12-29).

| | Run 1, set of 11-07 | Run 1, version 3 | Run 2, set of 11-07 | Run 2, version 3 |
|---|---:|---:|---:|---:|
| Techniques | 0.70 / 0.76 | 0.85 / 0.68 | 0.68 / 0.73 | 0.84 / 0.67 |
| Relationships, covered kinds | 0.45 / 0.30 | 0.45 / 0.28 | 0.46 / 0.36 | 0.46 / 0.34 |

IoCs and entities do not move: version 3 left them as they were. The techniques gain precision because version 3 adds
techniques that the reports describe and that counted as wrong. They lose recall for the same reason. **No run has read
the 6 new files yet.**

**Eleven techniques corrected on 2026-12-29**, with the agreement of the maintainer. The level of the 428 techniques of the 12
distinct reports was judged by two AI models that did not see each other's answer (`mistral-5-nano` and Claude Haiku). They
gave the same verdict on 368, 353 of them "supported". A third one, Claude Opus, ruled on the 75 that one of the two
doubted. Six ids became the parent, three became a sub-technique, and two were removed. The counts of the table above are
those of before: the set now has **467** techniques.

| How the quote carries the id, after the corrections | Techniques |
|---|--:|
| a detail supports it | 406 |
| another technique fits as well | 15 |
| only the ATT&CK table of the report gives it | 5 |

The two runs of Mistral lose one right answer each. The scores above do not move at two decimals (0.846 / 0.682 and
0.840 / 0.672). The set of before is kept beside the new one, on the workstation of the maintainer.

The victims (`targets`) are still not annotated: one relationship in the whole set.

## State on 2026-11-07

`data/eval/inhouse/` holds **8 reports**, all `status: gold`, each with the 4
layers of `LAYERS` declared (`iocs`, `entities`, `techniques`, `relations`);
`evaluation.inhouse.load()` loads all 8. Totals: 249 IoCs, 258 entities, 282
techniques, 320 relations, 36 `negatives`, plus 15 `observables`. The table
below is the selection of 2026-10-03; its *Layers* and *Double* columns are the
plan of that date. Every report now carries all 4 layers, and no double
annotation was made.

**Provenance.** ChatGPT (GPT-6) annotated. Claude then reread each report
against its source file: each element checked against the text and the
figures, missing layers completed, quotes ChatGPT invented replaced. The
maintainer then arbitrated 40 disputed points. The undisputed elements were
not reread one by one by a person. This is AI-assisted annotation arbitrated by
one maintainer, not a human-reviewed annotation. Limits to publish with any
figure: 8 reports, AI-assisted annotation arbitrated by one maintainer, a
pilot.

**Rules set by the maintainer, applied to the whole corpus:**

- a system command the attacker uses is a `tool` entity;
- ATT&CK Mobile techniques are included (21 in all). The pipeline produces
  Enterprise only, so technique recall is lower, on purpose;
- a new `observables` list holds legitimate items cited as indicators (a
  Windows binary, say) and values without an IoC type; the scorer reads it
  (`_score_observables` in `evaluation/inhouse.py`: each one is a case, and
  `as_indicator` counts those the bundle gives an Indicator; see
  [annotation-guide.md](annotation-guide.md), section 2.1);
- malware versions are aliases of the family;
- one technique (T1656) is absent from the local ATT&CK index.

## Gold format v2 (issue #933)

Every `gold.json` is read **bounded, before any deserialisation**: `stat`
first, then at most `MAX_GOLD_BYTES + 1` bytes (`evaluation/inhouse.py`). The
cap is **10 485 760 bytes (10 Mio)**; the largest gold of the set measures
**55 419 bytes** (`apt44-mandiant-2024`), a margin of ~189x. Anything larger
is refused with a named error (doc_id, size) — never parsed.

Format v2 adds `"format": 2` and an `assertion` on every relation
(`stated` = the report states it, with quote; `enrichment` = verifiable in an
external base, absent from the report, with `provenance` and never a report
quote — see [annotation-guide.md](annotation-guide.md) section 5). A v1 file
(no `format`) is still accepted; a relation without `assertion` counts as
`stated`. The **primary relation metric is `relations.covered`** since 2026-12-28
(`inhouse-score --from bundle` only): the
stated relations without the victims (`targets`) and the detection rules, which this set does not annotate
([README.md](README.md)). `relations.stated` holds them all, and was the primary metric before. The report
also publishes `relations.with_enrichment` (predictions vs the whole gold),
each with tp/fp/fn and P/R/F1 in micro and macro, per document and per STIX
type of the triple. The score report is format `inhouse-score/3` when both
exist; `inhouse-compare` reads the old `/2` reports too but refuses a `/2`
against a `/3` (exit 2).

Every change to a gold.json is journalled in
`data/eval/inhouse/GOLDCHANGELOG.jsonl` (one JSON line: date, doc_id, couche,
sha256_avant, sha256_apres, resume, auteur). Two commands maintain it:

```bash
python -m evaluation inhouse-migrate-v2   # archive FIRST every v1 gold (byte-identical copy + sha256
                                          # under .archive/<horodatage>/), then rewrite it as v2 and
                                          # journal the change; refreshes manifest.json's gold sha256.
                                          # Idempotent: a second run on v2 golds is a no-op.
python -m evaluation inhouse-check        # verify the set: every gold.json (cap, JSON, format in {1,2},
                                          # assertion everywhere in v2, provenance for every enrichment,
                                          # layers subset of LAYERS), manifest.json's sha256 against the
                                          # files, GOLDCHANGELOG.jsonl (well-formed lines; the current
                                          # sha256 of every gold appears in it). Prints ok, exit 0 —
                                          # otherwise lists the problems, exit non-zero.
```

No script CREATES `data/eval/inhouse/manifest.json` (a search over
`scripts/` and `evaluation/` finds none): it is maintained by hand.
`inhouse-migrate-v2` only rewrites the gold sha256 entries it invalidates
(`evaluation/inhouse.py:update_manifest`), and `inhouse-check` verifies the
manifest against the files. The journal is independent of the manifest and
stays verifiable after any regeneration.

**Double annotation** (technical arrangement only; the `double_annotation`
reinforcement of docs/releases/1.0-readiness.md stays `not_run`): a second
annotator's gold lives in `data/eval/inhouse-second/<doc_id>/gold.json` (same
format, checked by `inhouse-check` too). `python -m evaluation agreement A B`
publishes, alongside the per-layer F1, the **`pair`** deduced from the two
golds' `annotator`: `human/human`, `human/ai`, `ai/ai` (an `annotator`
starting with `ai:` is an AI; a gold with `"prepared_by": "ai"` is `ai-assisted`). The levels are distinct and reported as
such.

`inhouse-compare` refuses (exit 2) two reports whose gold hashes differ;
`--allow-gold-change` compares them anyway and publishes the change:
`gold_changed`, `documents_added` / `documents_removed` /
`documents_unchanged`, the per-document `gold_sha256_a/b` and
`guide_version_a/b` (read from each gold by `inhouse-score`), the per-layer
counts of both sides (`layer_counts_a/b`) and their delta, plus the metric
deltas as before. See [README.md](README.md) for the three comparisons this
enables.

## Selection

| doc_id | Source | Format | What it measures | Layers | Double |
|---|---|---|---|---|---|
| `industroyer2-eset-2022` | ESET, *Industroyer2: Industroyer reloaded* | PDF, 17 p, 7 tables, 7 hashes, figures | IoC tables in an ICS report; the same text is in the measurement DB as `.txt`, so file-vs-text **ingestion yield** can be measured | all | yes |
| `apt44-mandiant-2024` | Mandiant, *APT44: Unearthing Sandworm* | PDF, 40 p, 127 table cells, 18 images | many actors, aliases and malware families over a long document: entities, relationships, chunking | entities, techniques, relations | — |
| `greyvibe-withsecure-2026` | WithSecure, *GREYVIBE* | PDF, 66 p, 83 images, 34 domains, 4 image-only pages | figures as evidence (Stage 1f), domains, a recent AI-assisted campaign | iocs, entities, techniques | — |
| `greyvibe-withsecure-web` | the same report printed from the web page | PDF, 1 page | the same facts in another layout: consistency between formats | iocs, entities | — |
| `cert-polska-energy-2025` | CERT Polska, *Energy sector incident report 2025* | PDF, 46 p, 18 tables, 15 IPs, 23 hashes, 3 near-empty pages | an incident report with IoC tables and mixed pages | all | — |
| `cert-ua` | CERT-UA advisory | PDF, 4 p, 6 tables, 14 hashes, 2 IPs | a compact, table-heavy advisory: the IoC layer alone is a full annotation | iocs, techniques, relations | yes |
| `shinyhunters-gcb-2026` | Google Cloud blog, *ShinyHunters targets education sector* | PDF printed from a blog, 7 IPs | blog layout, inline IoCs, one actor | all | yes |
| `intelsq1-day0-html` | *IntelSQ1-report003: Day0* (HedgeDoc page) | HTML | an HTML source read without a PDF step. **Confirm it is shareable before any second annotator sees it** | iocs, entities | — |
| `domain-collision-caturegli-2025` (**removed 2026-11-07 by the maintainer, who judges it of no interest**) | Caturegli, *Internal domain name collision 2.0* | PDF, 93 p, research paper, 29 image-heavy pages | a **negative** case: dozens of example domains and addresses that are not indicators; annotate `iocs` (the empty set, or near it) and `negatives` only | iocs, negatives | — |
| `desert-hydra-medium-2026` (optional) | Medium, *Operation Desert Hydra — AI-assisted CTI pipeline* | PDF printed from the web, 23 MB, 37 images | a blog **about** a pipeline that quotes MuddyWater indicators as examples: `generic` negatives, and benign IoCs | iocs, negatives | — |

Three reports in double annotation (the shortest three), as the guide asks;
`python -m evaluation agreement <gold_a.json> <gold_b.json>` scores them.

### Added on 2026-12-28

| doc_id | Source | Format | What it measures |
|---|---|---|---|
| `certfr-2026-cti-009` | C4 (France), on Iranian actors, 2026-11-09 | PDF, 5 p, French | a report in French, attribution to named units |
| `certfr-2026-cti-009-scan` | the same report | PDF without text, made from it | reading a scan: the same facts, through OCR |
| `certfr-2026-cti-011` | C4 (France), on offensive agentic tools, 2026-12-21 | PDF, 2 p, French | a short advisory with one IoC and no relationship to find |
| `danfoss-cold-chain-2026` | *The cold chain on fire*, on the attacks of October 2026 | PDF printed from the web, 1 long page | industrial techniques; same event as `certfr-2026-cti-009` |
| `sekoia-apt29-watering-holes-2026` | Sekoia, *Poisoned Source* | PDF made from the web page, 20 p | mobile targets, long IoC lists, hashes cut in the source |
| `wiz-agentic-attacks-2026` | Wiz, *Agentic Attacks: In The Wild* | PDF made from the web page, 12 p | cloud intrusions, 74 IoCs, few relationships |

### What the set covers, by event

A **–** is an empty cell: nothing can be said there.

| | Events | Which |
|---|--:|---|
| State or military group | 4 | APT44, Ukraine 2022, France 2026, APT29 |
| Group that this page does not class | 2 | GREYVIBE, Poland 2025 |
| Crime | 1 | ShinyHunters |
| Attack on industrial equipment | 3 | Poland 2025, Ukraine 2022, France 2026 |
| Cloud or AI agents | 2 | `wiz`, `certfr-2026-cti-011` |
| Cyber exercise | 1 | `intelsq1` |
| Notice of a national CERT or agency | 4 | Poland 2025, Ukraine 2022, France 2026, `certfr-2026-cti-011` |
| Report on one malware | 1 | Ukraine 2022 (ESET) |
| Report on one vulnerability | – | |
| Ransomware | – | |
| English | 9 | all but `certfr-2026-cti-011` |
| French | 2 | France 2026, `certfr-2026-cti-011` |
| Ukrainian | 1 | Ukraine 2022 |
| Two languages in one report | – | |
| A real scan | – | one made from a PDF |
| Two reports that contradict each other | – | |
| A report with no indicator | 1 | France 2026 (two files of three) |
| A report where nothing should be found | – | |
| Named campaigns | 2 | 8 names, in GREYVIBE and `wiz` |

An event can be on several lines. The set is concentrated:

| | Two largest events | Their share |
|---|---|--:|
| Relationships | APT44 (124), GREYVIBE (115) | 239 of 391 (61 %) |
| Entities | APT44 (99), GREYVIBE (80) | 179 of 305 (59 %) |
| Techniques | GREYVIBE (126), Poland 2025 (89) | 215 of 467 (46 %) |
| IoCs | `wiz` (74), GREYVIBE (70) | 144 of 368 (39 %) |

So a micro score on relationships is mostly a score on two events: read the macro score and the intervals by event beside it.

**All 14 files are for measuring.** The manifest puts each one in the partition `final`: none may be used to choose a
threshold, a prompt or an example. AnnoCTR train and dev are for that. The 8 older files are not blind, though: their errors
were studied to decide what to fix.

### Who is targeted, and what the report advises (added on 2026-12-29)

Two lists stand beside the layers ([guide, section 8.1](annotation-guide.md)). No layer and no score moved. They
cover 13 of the 14 files: the 12 distinct reports and the scan, which takes the lists of its PDF. `greyvibe-withsecure-web`
was not annotated.

| Organisations, by part | Entries in the 12 reports |
|---|--:|
| targeted organisation, with a name | 26 |
| targeted sector or kind of organisation | 63 |
| targeted country or region | 39 |
| author of the report | 13 |
| vendor of a product | 34 |
| other source | 27 |

There are 26 pieces of advice, in 6 reports: 13 name what they are against and 13 are general. The other 6 reports give none.
No report cites a GHSA identifier, so the set cannot measure the pair GHSA–CVE.

**No person read these lists again.** Two AI models read each report without seeing the other's answer
(`mistral-5-nano` by passages, Claude Haiku in whole), and a third one, Claude Opus, ruled on the differences. For the
organisations they gave 205 and 162 entries, 105 of them the same (F1 0.57). Most differences are one name for several
("country A and country B"), a longer form of a name, or a vendor that only one of them saw. For the advice, 28 of Mistral's
44 sentences were also in Haiku's list, 23 of them with the same kind.

### An indicator cited several times (added on 2026-12-29)

69 indicators of the 12 distinct reports are written at two places or more. Each place has its own role and dates
([guide, section 8](annotation-guide.md), `places`): 193 places, 32 of them with a date. Only the whole value counts: a longer
host name or path is not a place of the shorter one.

- **No indicator is contradicted.** Two have two different dates, both true: one file on two days, one address used in two
  months. One address is "controlled by the attacker" at one place and "a compromised server" at others.
- So the set has no case of contradiction to measure.

Two AI models read 191 of the places alone (`mistral-5-nano`, Claude Haiku), and gave the same role at 162 and the same date at 182.
Claude Opus read the last two, and ruled:

- on the 29 places where the roles differ. 19 are in one report, a cyber exercise: for 17 of them the text does not say on which
  side the machine is, and the role is `undetermined`. For two sites, one model saw a contradiction, because the extracted text
  had lost a name; the report has none.
- against both models at 19 places: 16 name a vulnerability, which is on no side (`undetermined`), and 3 name the agent of an open
  source tool (`legitimate_abused`).

No person read them again.

### Relationships the annotation missed (measured on 2026-12-29)

An annotator who reads a whole report can forget a link that it states. To count how many, 66 passages of 900 characters were
drawn at random, up to six for each of the 12 distinct reports, among those that write at least two annotated names. The draw did not look at
the relationships of the gold or at any output of the pipeline. Two AI models listed the links that each passage states; the victims
(`targets`) were left out. A pair is counted once for each passage that gives it. Its type and direction are not compared.

| Pairs that at least one reader gave | 106 |
|---|--:|
| already in the gold | 68 |
| **missing from the gold, and stated** | **16** |
| the same fact, annotated on another name (the tool and not its file) | 4 |
| wrong, or not a relationship for the guide | 18 |

**So in these passages the gold misses 16 pairs out of 84 (68 + 16), about one in five.** Counted once in all, they are 16 out of 72. Some relationships that a score counts
as wrong are therefore right, and the precision published on relationships is probably too low.

- Half of the 16 are in the exercise report, six of them a script and the commands that it runs. Without that report, 8 pairs
  are missing.
- Claude Opus ruled on the 38 pairs outside the gold. A link that neither model saw is not counted, so more may be missing.
- Six passages for each report (five and one for the two that have no more), whatever its length: this is not a rate for the
  whole set.
- The 16 were **not added**. Correcting only the passages drawn would make the set uneven.

### Detection rules

Two reports print YARA rules: 54 in `apt44-mandiant-2024` and one in `cert-polska-energy-2025`. For 52 of the 55, the name of the
rule gives its malware. The other three have a general name; a column of the table gives the malware. **The gold holds no
relationship for a rule**, so `relations.covered` leaves out those that the pipeline makes, and no score says whether they are right.

## What is missing

- **French reports: two, short, from one publisher.** They show whether French is read, not how well in general.
- **A dedicated negative case: none since 2026-11-07.** The Caturegli paper
  (a text full of example domains that are not IoCs) was removed. The 39
  `negatives` that remain sit inside the other reports.
- **Independent cases for named campaigns: few.** 8 names, in two events. A score on campaigns says little.
- **A real scan: none.** `certfr-2026-cti-009-scan` is clean, made from the PDF: a page printed, handled and scanned is
  harder to read.
- **A second person.** The second annotation is an AI's. Nobody is available, so the double annotation by a person is
  postponed ([#1827](https://github.com/Stixaly/CTIParsor/issues/1827)).
- The Locked Shields exercise documents on this workstation are TLP:GREEN
  and were left out on purpose.

## Rebuild the set on another machine

### What can be shared

| Part | In the repository | Why |
|---|---|---|
| Titles, publishers, fingerprints, counts, scores | yes | they quote nothing |
| The guide, the format, the scorer | yes | |
| The source files | **no** | the reports belong to their publishers. Get each one from its publisher |
| `gold.json`, `negatives`, the review notes | **no** | they quote the reports. The maintainer can pass them on privately |
| `intelsq1-day0-html`, source and gold | **no, not even privately** until its rights are confirmed | see its line in *Selection* |

### The files the gold was made from

| doc_id | What the file is | Language | Bytes | SHA-256 of the source |
|---|---|---|--:|---|
| `apt44-mandiant-2024` | the publisher's PDF | en | 1639506 | `efa07dc1a453623b70ec432b55bd7e2a61e23331a1d0cd95c7e8c20706166863` |
| `cert-polska-energy-2025` | the publisher's PDF | en | 5865318 | `4a3c3b8977155716a292e642e74e67d9deae0fad07e729349487271c9575b52d` |
| `cert-ua` | a page turned into a PDF | uk | 2250434 | `df3c88785cfba4100fdef508d2503f618e647b9d1c8016c848e00cf7b25dfb0d` |
| `greyvibe-withsecure-2026` | the publisher's PDF | en | 7600676 | `39f18c183c759887da948093f398083899639d4e26c75625f01ef1d367124845` |
| `greyvibe-withsecure-web` | a page printed from a browser | en | 1159088 | `36548d7547e84783bd05886fbb0bc94364887e230fb75803e84c1ceda3f183bd` |
| `industroyer2-eset-2022` | a page turned into a PDF | en | 2408873 | `f2edd67ced058978e49e8fe34ad064bee787ff011457e143240be4b5d1b2628a` |
| `intelsq1-day0-html` | a page saved as HTML | en | 5687686 | `452826965b8bf87b6a1716e3c4127f7815fed914bf359209e6ee67d74117b14c` |
| `shinyhunters-gcb-2026` | a page printed from a browser | en | 878578 | `b75d9fae8c88dd130379d02c6353db4daeae4b82f837a116bf05d5ce57cf2c3b` |
| `certfr-2026-cti-009` | the publisher's PDF | fr | 434553 | `a5d67f6b0c306950a52f48d19d47ea6045abd20adf0c61234429404114216bd9` |
| `certfr-2026-cti-009-scan` | made from the previous file | fr | 1889362 | `a98e12079181faf45148f4e3bcd28e6e3d4c3c1c90c62af957aa74338099072e` |
| `certfr-2026-cti-011` | the publisher's PDF | fr | 340413 | `2fd37b7dbd28923a81cef100f8f423feab5e6d2944cb0db4ae51f4af42df2888` |
| `danfoss-cold-chain-2026` | a page printed from a browser | en | 1691429 | `6a83e1d4cbcf14449fff329d41649065a7c78a9eca722cfad8fb3643f8e4d2da` |
| `sekoia-apt29-watering-holes-2026` | a page turned into a PDF | en | 5771811 | `bfc693ad815c0c1107561c72441a2a301f57e7e76635fecd02b48d15ca83ff69` |
| `wiz-agentic-attacks-2026` | a page turned into a PDF | en | 1537853 | `01fce2f9280529dffe068cc93270b432a9808ac4b327b91cef093d8ef2daf5ee` |

The address each file was fetched from was **not recorded**. *Selection* gives the publisher and the title.

### Steps

1. Get the gold folder from the maintainer: `data/eval/inhouse/`, with `manifest.json` and `GOLDCHANGELOG.jsonl`.
2. Fetch each report from its publisher, and save it as `data/eval/inhouse/<doc_id>/source.<ext>`.
3. `python -m evaluation inhouse-check`: the golds, the manifest and the journal.
4. `python -m evaluation.gold_fields check`: each source file against its fingerprint.
5. `python -m evaluation inhouse-run --name <run>`, then `inhouse-score --name <run> --from bundle`.

**Only the five publisher's PDFs can match their fingerprint**, and only if the publisher has not replaced them. A page
printed again never gives the same bytes. A different file is another set: its text, its tables and its layout
can change what is read, so its scores do not compare with the published ones. For the same bytes, ask the maintainer,
who can pass on a file only if its rights allow it.

Without the gold, a third party can annotate the same reports with [annotation-guide.md](annotation-guide.md), then compare the two
golds with `python -m evaluation agreement`. That tests the annotation, not only the score.

## Commands

```bash
# one draft per report (the LLM server must be reachable; ~5-40 min each)
python -m evaluation preannotate "<file>" --doc-id <doc_id>
# then edit data/eval/inhouse/<doc_id>/gold.json, fill `layers`, set status: gold
# (a draft is never promoted to gold automatically: when the LLM fails or answers
# empty/cut, the draft is written with "partial": true + "partial_reason",
# the status stays "pre-annotation" and the command exits non-zero)

# score a run against the gold reports
python -m evaluation inhouse-run --name inhouse-2026-10
python -m evaluation inhouse-score --name inhouse-2026-10

# migrate the gold files to format v2 (archive + journal first), verify the set
python -m evaluation inhouse-migrate-v2
python -m evaluation inhouse-check
```

`inhouse-migrate-v2` and `inhouse-check` are documented in the *Gold format v2*
section above; the write of a draft is journalled in GOLDCHANGELOG.jsonl like
any gold change.

`inhouse-score` scores the reports that have a `source.*` file and a
`gold.json` with `status: gold`; a run's result for any other report (a draft)
is left out. It writes
`data/eval/inhouse-runs/<name>/score.json` and prints it: `documents` (the
reports scored), `documents_failed` (gold reports the run recorded as an
error), `documents_missing` (gold reports the run has no result for), `micro`
and `negatives`. If one of the two lists is not empty, or if no report was
scored, it then says why on stderr and exits with code 1. `inhouse-run` with
the same `--name` and `--disable` runs the missing reports; it skips a report
it already recorded, even as an error, so delete
`data/eval/inhouse-runs/<name>/docs/<doc_id>.json` to run a failed one again.

### Scoring the exported bundle

`inhouse-run` keeps Stages 4 and 5 on and writes each report's bundle to
`data/eval/inhouse-runs/<name>/bundles/<doc_id>.json` (`<doc_id>_invalid.json`
when the schemas refuse it). The record keeps `validation`, `bundle_file` and
`bundle_sha256`; `run.json` has `"format": 2`.

```bash
python -m evaluation inhouse-score --name inhouse-2026-11 --from bundle
# data/eval/inhouse-runs/inhouse-2026-11/score-bundle.json
python -m evaluation inhouse-compare \
    data/eval/inhouse-runs/<old>/score-bundle.json \
    data/eval/inhouse-runs/<new>/score-bundle.json
```

`--from run` is the default and scores the runner's predictions, as before
(`score.json`). `--from bundle` scores the bundle through
`evaluation/bundle.py`, which reads it and never executes a pattern. A report
is scored only if the run recorded no error, the verdict is `validated`, the
bundle file is in the run's folder with the recorded sha256, it reads as JSON,
and no reference in it is unresolved. Any other report is named in
`documents_unscored` with its reason and the command exits non-zero. A
format-1 run has no bundle.

`inhouse-compare A B` takes two score files. It exits 2 if their format
(`/2` against `/3` is refused), source (`run` or `bundle`) or — by default —
gold hashes differ; `--allow-gold-change` lifts only the gold refusal and
publishes what changed (see the *Gold format v2* section). Otherwise it prints
precision, recall and F1 of A and B and the delta, by layer and by document,
with `micro_common` (documents scored on both sides) and `micro_comparable`.
Both sides must have been run: comparing with the previous release means
running both versions. Rationale: ADR-0096.
