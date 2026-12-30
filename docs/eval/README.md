# Evaluation protocol

How CTIParsor's extraction is measured (ADR-0060). The code is in
`evaluation/`; results are written to `data/eval/` (git-ignored); the numbers
worth keeping are copied into `docs/eval/baseline-*.md`.

## Two gold sets, two questions

| | AnnoCTR (public) | In-house set |
|---|---|---|
| What it measures | reading a clean text: techniques (explicit and implicit), malware, groups, tools, locations, sectors | the application on the original file: IoCs, relationships, ingestion losses, negative cases |
| Size | 120 reports with the cyber layer: 70 train / 16 dev / 34 test | 10 to 20 reports planned to start (a pilot, not a verdict on small gains); 8 gold reports on 2026-11-07, see [inhouse-set.md](inhouse-set.md) |
| Not measured | IoCs, relationships, PDF/OCR/tables | — |
| Guide | the AnnoCTR guidelines (in its repository) | [annotation-guide.md](annotation-guide.md) |

AnnoCTR facts that shape the protocol (checked against the paper, §3.1, §5.1,
tables 3 and 10, and the repository):

* the official split is **temporal**, with every vendor in every split — kept
  as is; a vendor-held-out split would be another protocol, reported apart;
* the 280 general-layer-only reports are **not** reports without techniques
  and are never scored for TTPs (`load(include_general_only=True)` keeps the
  cyber reports of train, dev and test out of them, whichever splits it loads);
* techniques are annotated almost only at the **parent** level (17 sub-technique
  ids among 1,067 document-level labels): the primary TTP score is at parent
  level, exact ids are reported alongside;
* mentions come with context, not offsets; all 3,337 technique mentions are
  located back in the text by `evaluation/annoctr.py`;
* **ids written in a vendor's own ATT&CK table are mostly not annotated**: on
  dev, 15 of the 23 technique ids that appear verbatim in the reports are
  absent from the gold, so predicting them counts as a false positive. `score`
  therefore adds a sensitivity row, "gold + ids written in the report". The
  primary score stays the official gold; read both.

## Setup

```bash
git clone --depth 1 https://github.com/boschresearch/anno-ctr-lrec-coling-2024 data/annoctr-repo
python scripts/download_attack.py --release 19.2   # the bundles of the default track, for the id mapping
python scripts/download_attack.py --release 20.0   # only to map against, or run on, the v20 track
python -m evaluation prepare               # layer registry, ATT&CK mapping, near-duplicates
```

`--release X.Y` downloads the three bundles (Enterprise, Mobile, ICS) of that
release of mitre-attack/attack-stix-data into `data/attack-stix/vX.Y/` and
checks each against the sha256 GitHub publishes. Without `--release` the
script fetches the default track's release the same way and copies its
`enterprise-attack.json` to `data/`. The default track's mapping
looks for the release's Enterprise bundle by sha256
(`data/enterprise-attack.json` at `f7eaf37f…`, or
`data/attack-stix/v19.2/enterprise-attack.json` at `dc1639…`), never by name,
and says what to download when neither is there (ADR-0087).

`prepare` writes, in `data/eval/`:

* `annoctr-registry.json` — per report: split, vendor, date, annotated layers,
  what can be scored;
* `attack-mapping.json` — every gold technique id against the default track's
  ATT&CK release (19.2) and the pipeline's index of that track. Predictions go
  through the same mapping, so a gold T1562 and a predicted T1562 both become
  T1685 (revoked in 2026). `prepare --attack-release 20.0` writes
  `attack-mapping-20.0.json` instead: one file per release;
* `near-duplicates.json` — copies and excerpts across splits (and any
  `--corpus` folder, e.g. a Phase 4 retrieval corpus).

## What `run` scores

`run` disables Stages 1f, 4 and 5 and scores the pipeline's own lists —
`result.entities` for IoCs and the detectors' names, the LLM's
`malware_families` / `threat_actors` / `tools` / `ttps` — not a bundle. So the
October 2026 audit's CLI defect (detector names dropped at Stage 4, fixed by
`pipeline/named_entities.py`) never touched these numbers, and the entity
precision reported here is the union of the detectors before Stage 4 — which
is neither the CLI's bundle nor the worker's. `inhouse-run` is the exception:
Stages 4 and 5 stay on, it writes each report's bundle, and
`inhouse-score --from bundle` scores that bundle (ADR-0096).

## Running and scoring

```bash
# fixed sampling: two runs of the same configuration then give the same result
export LLM_TEMPERATURE=0 LLM_SEED=13

# the application's pipeline (Stages 1-3, LLM required) on the dev split
python -m evaluation run --split dev --name t0-dev
python -m evaluation score --name t0-dev

# a variant: a stage off, another model...
python -m evaluation run --split dev --name t0-no2c-dev --disable 2c
python -m evaluation compare --a t0-dev --b t0-no2c-dev              # paired bootstrap, TTPs
python -m evaluation compare --a t0-dev --b t0-no2c-dev --task malware

# candidate recall (the ceiling of any retrieval-based TTP step), no LLM —
# per passage, per document and per chunk (ADR-0072)
python scripts/build_indexes.py --only retrieval \
    --mobile <mobile-attack.json> --ics <ics-attack.json>   # corpus of the select path
python -m evaluation retrieval --split dev --corpus short,both --method dense,rrf \
    --gate on,off --k 1,5,10,20,25 --chunk 5:25,10:25

# the select path (Stage 2c retrieves, Stage 3f selects with a quote)
TTP_MODE=select python -m evaluation run --split dev --name sel-dev

# where the technique errors arise: never retrieved / retrieved, not selected /
# false positives from the candidates or from outside them -> runs/<name>/ttp-errors.json
python -m evaluation ttp-errors --name sel-dev

# pertes and bruit per stage and layer, for every layer -> runs/<name>/funnel.json
# (--inhouse <name> for an in-house run); --markdown writes the tables for docs/eval/;
# funnel-compare diffs two reports line by line -> data/eval/compare/ (docs/eval/funnel.md)
python -m evaluation funnel --name sel-dev
python -m evaluation funnel-compare --a sel-dev --b sel-dev-v2

# the first published pertes/bruit tables (ADR-0109): [funnel-baseline-dev.md](funnel-baseline-dev.md)
# (AnnoCTR dev) and [funnel-inhouse-bundle-0.6.0.md](funnel-inhouse-bundle-0.6.0.md)
# (in-house set, all four layers)

# 50 quotes for a person to judge (does the passage show the technique used?)
python -m evaluation support-sample --name baseline-dev

# what makes reports hard to ingest (scanned pages, tables, images, two columns),
# PDF and DOCX, hardest first -> data/eval/hard-docs.json; to pick in-house reports
python -m evaluation hard-docs <folder> [<folder> ...]

# the in-house set: preannotate, inhouse-run, inhouse-score and agreement are in
# docs/eval/inhouse-set.md (commands) and docs/eval/annotation-guide.md
python -m evaluation inhouse-run --name inhouse-2026-11        # writes bundles/
python -m evaluation inhouse-score --name inhouse-2026-11 --from bundle
python -m evaluation inhouse-compare <score-bundle.json A> <score-bundle.json B>
python -m evaluation inhouse-negatives <run>   # its bundles on the negative cases, with and without the polarity
python -m evaluation inhouse-migrate-v2     # gold files -> format v2 (archive + GOLDCHANGELOG first)
python -m evaluation inhouse-check         # verify the set: cap, format, manifest sha256, journal
python -m evaluation agreement <gold_a.json> <gold_b.json>   # per-layer F1 + the annotator pair
```

`inhouse-score` publishes the relations twice (gold format v2, issue #933):
`relations.stated` against the stated relations — the historical metric —
and `relations.with_enrichment` against the whole gold (enrichments included),
each with tp/fp/fn and precision/recall/f1 in micro AND macro, per document
AND per STIX type of the triple (how a macro average counts an empty document:
[below](#macro-averages)); the report is format `inhouse-score/3` when
both exist.

With `--from bundle`, it also publishes `relations.covered`, the **primary** metric since
2026-12-28 (#1022): the stated relations without the two kinds the annotation does
not cover, `targets` (the victims) and the `indicates` of a detection rule (YARA,
Sigma…). `relations_covered.set_aside` counts them: how many the run found, and how
many victims are annotated (a rule has no name in the annotation, so its count is always 0). They are neither right nor wrong, so **always give this count next to
the score**: a change that adds hundreds of wrong victims does not move
`relations.covered`. `relations.stated` stays published to compare with older pages.
`inhouse-compare` prints `set_aside` for both runs; a report made before this change has none, so score its run again.

About the comparison: `inhouse-compare` accepts `/3` vs `/3` (and the historical `/2` vs
`/2`), refuses `/2` vs `/3` with exit 2. By default it still refuses two
reports whose gold hashes differ (exit 2); `--allow-gold-change` compares them
anyway and publishes the change: `gold_changed`, `documents_added` /
`documents_removed` / `documents_unchanged`, per-document `gold_sha256_a/b` and
`guide_version_a/b`, `layer_counts_a/b` and their delta, plus the metric deltas.

### Macro averages

A macro average is the mean of the per-document scores (`metrics.macro`, also
`technique_per_document` in `score.json`). When a document has nothing to divide by:

| Document | Precision | Recall |
|---|---|---|
| gold, no prediction | 0 | 0 |
| predictions, no gold | 0 | 0 |
| neither | left out of the mean | left out of the mean |

This is a choice, not a measured value (#1612): precision has no value without a prediction. It is
counted as 0 because leaving the document out would raise the average of a run that finds nothing.
With one document missed and one perfect, macro precision is 0.5, not 1.0. The macro figures are
therefore a lower bound; the micro figures do not depend on this choice.

Three comparisons `inhouse-compare` answers, and what each measures:

1. **same pipeline, different golds, on the documents scored on both sides**
   (`--allow-gold-change`): the effect of the gold corrections — never an
   engine improvement;
2. **different pipelines, same gold**: the engine's progress;
3. **same pipeline, initial corpus vs extended corpus** (`documents_added` /
   `documents_removed`): the effect of the new documents.

Rule: **no gain due to the gold may be presented as an improvement of the
engine** — a comparison of type 1 is reported as a gold correction, with the
per-document gold hashes and layer-count deltas that show it.

`inhouse-score --from bundle` scores the validated bundle of each report, and
names every report it cannot score (exit non-zero). `--from run` (default)
keeps its former meaning. `inhouse-compare` refuses two scores of another
format, source or gold. Details: [inhouse-set.md](inhouse-set.md), ADR-0096.

`retrieval` reports, per corpus × retriever × keyword gate: recall per
passage (the technique is in the top-k of a passage carrying one of its
annotated mentions), per window (that passage or a neighbour), per document,
at parent level and exact id; the distinct candidate ids per document; where
each miss was lost (gate, rank, elsewhere); with `--chunk k:cap`, the recall
of the capped candidate lists the selector actually gets. Procedure examples
MITRE wrote from an AnnoCTR report are left out (`--keep-cited` keeps them);
`run` does the same for the select path through
`TTP_RETRIEVAL_EXCLUDE_CITED`. Results: ADR-0072.

A run is resumable (one file per report) and stops at once if the LLM cannot
run — including when every call fails, e.g. a model name the server does not
serve (Stage 3 is then `failed`, not an empty success).

`score` reports, per run:

* **TTPs** — parent-level micro P/R/F1 (primary), per-document average,
  exact-id micro, recall of explicitly vs only-implicitly annotated techniques;
* **entities** — per type, strict (partial name = FP + FN) and lenient;
* **evidence** — three separate questions: the quote *exists* in the text; for
  a correct technique it lies *on* (or *near*, ≤ 200 characters) a passage the
  annotators marked; whether it *supports* the claim is only answered by the
  human-judged `support-sample`;
* which stages ran, were skipped or failed, and seconds per report.

## The embedding model a run loaded (ADR-0094)

`run` and `inhouse-run` load the Stage 2c encoder before the first document and
stop if it fell back to the legacy model or if the embedding (or retrieval)
cache was built for another encoder: rebuild with
`python scripts/build_indexes.py --only embeddings` (`--only retrieval` in
select mode). The status is in `run.json` (`embedding`), and a run resumed on
another loaded model is refused. With `SKIP_HEAVY_MODELS=1` the check is
skipped and `run.json` says so.

## ATT&CK releases (ADR-0087)

The gold is annotated with the ATT&CK of 2022. It is mapped through the
`revoked-by` chains of one release, and predictions go through the same
mapping; a chain that ends on a revoked or deprecated id maps to nothing and
is reported as out of scope. The release a run's pipeline read is in its manifest
(`run.json`, `manifest.attack.release`; `ATTACK_RELEASE` selects it,
[docs/configuration.md](../configuration.md#attck-release)). A run from before the
manifest recorded it has no `attack` block and is mapped on the default track.

```bash
# the gold mapped against another release (default: the run's own)
python -m evaluation prepare --attack-release 20.0              # attack-mapping-20.0.json
python -m evaluation score --name sel-dev --attack-release 20.0
python -m evaluation ttp-errors --name sel-dev --attack-release 20.0
ATTACK_RELEASE=20.0 python -m evaluation retrieval --split dev   # corpus and mapping of the v20 track

# a run on the v20 track, and the two compared
ATTACK_RELEASE=20.0 python -m evaluation run --split dev --name sel-dev-v20
python -m evaluation compare --a sel-dev --b sel-dev-v20 --attack-release 20.0

# what changed between two releases, then how much of two runs' difference that explains
python -m evaluation attack-diff --old 19.2 --new 20.0
python -m evaluation release-effect --a sel-dev --b sel-dev-v20 --attack-release 20.0
```

* `score` and `ttp-errors` map with the run's release unless `--attack-release`
  names another; then the result goes to `score-attack-<X.Y>.json` or
  `ttp-errors-attack-<X.Y>.json` beside the usual file, and the report carries
  an `attack_mapping` block (release, bundle hash).
* `retrieval` reads the corpus of the track `ATTACK_RELEASE` selects, and maps
  the gold with that release unless `--attack-release` names another.
* **`compare` needs the same mapping on both sides.** Without the option it uses
  the release of the two runs if they share one. If they differ, it stops and
  asks for `--attack-release`. With the option, the output file gets an
  `__attack-<X.Y>` suffix. `release-effect` follows the same rule.
* `run` and `inhouse-run` resume only on the release the run began with. An
  unknown `ATTACK_RELEASE` stops the command before any document, and another
  valid one is refused with a message (a run from before the manifest recorded a
  release is on the default track). `inhouse-score` maps with the run's release.
  `python -m evaluation` reads `.env` first, as `main.py` does.
* When a run's manifest lists `attack.modified_files` (a rebuilt file, or a file
  its track's manifest does not know), `score`, `ttp-errors`, `compare` and
  `release-effect` warn on stderr and put them under `attack_modified_files` in
  the report. The score is still computed.
* The mapping's Enterprise bundle is found by sha256, from `data/`
  (`data/attack-stix/vX.Y/` for a release other than the default's).
* `attack-diff --old --new` reads the three bundles of each release in
  `data/attack-stix/` and writes `data/eval/attack-diff-<old>-<new>.json`. Per
  domain: techniques that became active or stopped being (with the id that
  replaced a revoked one), renamed ones, changed descriptions or tactics,
  procedure examples (a non-revoked `uses` relationship with a description), and
  the same for software, groups and campaigns. 19.2 → 20.0: Enterprise 697 → 706
  active techniques, none revoked, deprecated or renamed, 31 descriptions
  changed.
* `release-effect` works at parent-technique level. `--old` and `--new` default
  to the releases the two runs ran on; an option has to be the release of the run
  it stands for, and two runs on the same release need both. It classes each
  parent on which the two runs differ, the first class that applies:

  | Class | The parent, between `--old` and `--new` |
  |---|---|
  | `new_technique` | was not active, is now |
  | `new_subtechnique` | is active in both; a sub-technique is new |
  | `status_changed` | was revoked or deprecated, or one of its sub-techniques was |
  | `content_changed` | has another name, description or tactics, or more procedure examples, or one of its sub-techniques does |
  | `unchanged` | none of the above |

  Per class it gives the number of ids and of differences, and the **hybrid**:
  run A with only that class's differences taken from run B. ΔTP, ΔFP and ΔFN
  are the hybrid's counts minus run A's, and the hybrid F1 is its micro F1.
  The overall ΔTP, ΔFP and ΔFN are run B minus run A. It also lists the
  documents where the entities the gazetteer found, or the candidate lists,
  differ between the two runs: on those, the difference is not the taxonomy's
  alone. Output: `data/eval/compare/<a>__vs__<b>__release-effect.json`.

Reading a 19.2 / 20.0 comparison on this gold:

* v20 revokes no Enterprise technique, so the gold maps the same under 19.2 and
  under 20.0.
* An id new in v20 cannot be in the gold. A T1698 prediction counts as a false
  positive. A T1685.007 prediction can be a true positive at parent level,
  because its parent T1685 is in the gold.
* The 39 name variants the 20.0 gazetteer has beyond the default track's (14
  of 19.2, 25 of 20.0) appear in none of the 16 dev reports (case-insensitive,
  word boundaries).
* The paired comparison of the two tracks on dev, and how its difference splits:
  [attack-v20-2026-10.md](attack-v20-2026-10.md).

<a id="measuring-the-qualified-configuration-adr-0100-gate-default_provider_measured"></a>

## Measuring the qualified configuration (ADR-0159, gate `default_provider_measured`)

The qualified LLM configuration is a local server of `mistral-5-nano`, for the
text and the figures ([ADR-0159](../adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md),
which replaces the model and settings of
[ADR-0100](../adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md)). Its first
measurement, made while it was a candidate, is
[mistral-5-nano-2026-12.md](mistral-5-nano-2026-12.md). For a release, the gate
`default_provider_measured` needs one recorded measure with figure reading on: two
runs on AnnoCTR test and two on the in-house set, at temperature 0.6 with seeds 13
and 14, with the spread between the two runs of each set published.
`scripts/measure_default_provider.py` runs the four and writes the summary. Its
default, `--provider vllm`, is this configuration; `--provider anthropic` runs
the billed option instead, which is supported and not qualified.

```bash
python scripts/measure_default_provider.py --dry-run     # the checks, then the commands; runs nothing
python scripts/measure_default_provider.py               # the four runs, their scores, the spreads
python scripts/measure_default_provider.py --estimate qualified-mistral-5-nano-inhouse-1 --provider anthropic \
    --price-in <USD per million input tokens> --price-out <USD per million output tokens>
```

* **The vLLM run is not billed.** The script refuses to start unless
  `LLM_PROVIDER=vllm`, `VLLM_BASE_URL` is set, every setting has the value of
  [configuration.md](../configuration.md#qualified-for-10), `VISION_PROVIDER` is
  `vllm` or `auto` (the script sets `vllm`), and none of the four run names exists
  yet. Its runs are named `qualified-mistral-5-nano-*`; the `qualified-vllm-*` runs
  are those of the former model. The summary records the seed of each run, the
  limits and `billed: false`.
* **The anthropic option is billed.** `--provider anthropic` refuses to start
  unless `ANTHROPIC_API_KEY` is set, `LLM_PROVIDER` is `anthropic` (or unset),
  `LLM_TEMPERATURE` is `0`, `VISION_PROVIDER` does not turn figure reading off,
  and `ANTHROPIC_MODEL` is the default. Its runs are named `default-provider-*`.
  Every LLM request of its four runs goes to Anthropic. Anthropic takes no seed.
* **AnnoCTR test is read once per decision** (ADR-0060). A second measurement on
  test is a new decision, not a repetition; the October runs read it with the
  vLLM server.
* **Figure reading is on** in the qualified configuration: the in-house runs read
  the figures of each report with the same vLLM server (`VISION_PROVIDER=vllm`).
  The figures-off runs of 2026-11-08 to 2026-11-10 do not satisfy the gate
  ([inhouse-bundle-2026-11.md](inhouse-bundle-2026-11.md)).
* **`--estimate NAME`** reads a run already made and counts its LLM requests and
  the characters of each report. The records do not store tokens, so input
  tokens are estimated at 4 characters a token (approximate, the prompt template
  per call is not counted). Output tokens are not recorded: they are estimated
  only with `--out-tokens-per-call`. Prices are arguments; none is written in the
  code. A cost is estimated for `--provider anthropic` only: a vLLM run is not
  billed, and the estimate says so.
* **A failed step stops the script** and writes no summary. The script has no
  resume mode: the run directories already written keep their files, so finish
  the remaining commands of the dry run by hand, then read the scores as above.
* **`--candidate MODEL` measures a model that is not qualified**: two runs on the in-house set, never AnnoCTR test, named
  `candidate-<model>-inhouse-1` and `-2`. It keeps the timeout and the seed; above temperature 0 the second
  run takes the next seed, or a server could give the same answers twice. The candidate's own `VLLM_ENABLE_THINKING`,
  `LLM_TEMPERATURE`, `LLM_MAX_OUTPUT_TOKENS` and `LLM_MAX_RESPONSE_LENGTH` must be set, within the range the pipeline
  accepts, and are recorded with the other settings that change the result. The script stops if the server does not list
  the model. Its summary, `data/eval/candidate-<model>-<timestamp>.json`, says that nothing is
  decided. It does not satisfy the gate.
* The summary goes to `data/eval/default-provider-<timestamp>.json` (git-ignored):
  commit, provider, model, temperature, figure-reading setting, the scores of
  each run, the spread of each metric, and the output of the in-house comparison.

## Ablations

One stage off at a time, on **dev only**, fixed sampling (about 1 h 30 per run with the local
Qwen server — see ADR-0060 for the budget):

```bash
for s in 2b 2c 2d 2e 2g 3d 3f; do   # 3e and 3doc are off unless enabled
  python -m evaluation run --split dev --name abl-$s-dev --disable $s
  python -m evaluation compare --a t0-dev --b abl-$s-dev
done
```

Contributions do not add up: two extractors can cover for each other. When
two ablations both look harmless, run them together before concluding either
stage is useless.

## Deciding (fixed before any comparison on test)

A change to the TTP path is adopted when, on **dev**:

1. the paired-bootstrap 95% interval of the parent-level F1 difference
   excludes 0, **and** the observed gain is at least **+0.02 F1**;
2. precision does not drop by more than **0.02** (a recall gain paid for in
   false positives is analyst time);
3. the gain is larger than the run-to-run spread of the baseline (two runs of
   the same configuration, see below). With the provider's default sampling
   that spread was **+0.028 F1** — larger than rule 1's +0.02. With
   `LLM_TEMPERATURE=0 LLM_SEED=13` two runs were identical (spread 0), so
   **evaluation runs use those settings** and one run per configuration is
   enough (docs/eval/baseline-2026-09.md);
4. seconds per report grow by at most **25%**, or the cost is accepted
   explicitly.

Moving the default ATT&CK release (19.2 to 20.0) is a change like any other:
this rule, paired, on dev (ADR-0087). The test split is not consulted for it.

The winning configuration is then frozen and run **once** on test; the test
number is reported, never tuned against. These thresholds are proposals
(ADR-0060) — change them before a comparison, never after.

## Run-to-run spread

Stage 3 sends no temperature unless `LLM_TEMPERATURE` is set, so the provider's
own sampling applies (vLLM: the model's generation config) and two runs of one
report can differ — by 0.028 F1 on dev. **Run evaluations with
`LLM_TEMPERATURE=0 LLM_SEED=13`**: two such runs were identical. With another
provider or model, check it once — run the baseline twice (`--name
baseline-dev-r2`) and `compare` the two; the interval is the noise floor.

## Measurement notes

Measurement pages that the sections above do not link:

- [baseline-2026-09.md](baseline-2026-09.md) — the shipped pipeline on the AnnoCTR dev split (16 reports), the reference that later changes are compared with.
- [baseline-2026-10.md](baseline-2026-10.md) — the LLM selector (`TTP_MODE=select`, ADR-0072) against the best configuration measured so far, on dev; the test split is run once.
- [inhouse-bundle-2026-11.md](inhouse-bundle-2026-11.md) — the exported bundle on the 8 in-house reports, 0.6.0 against the 1.0 candidate at the same configuration (2026-11-09): the same bundles, so the same figures.
- [relation-false-positives-2026-11.md](relation-false-positives-2026-11.md) — where the 2,041 relation false positives of the 1.0 candidate run come from: producing method, inference rule, relationship type, endpoints, gold link, and a 30-sample reading against the text (2026-11-09).
- [release-1.2.0.md](release-1.2.0.md) — the measurement of the release 1.2.0: two runs of the in-house set, against 1.1.0 on the same 8 reports, and all 14 files (2026-12-30).
- [mistral-5-nano-2026-12.md](mistral-5-nano-2026-12.md) — the measurement that qualified `mistral-5-nano` (ADR-0159): AnnoCTR test read once, dev, and two runs of the in-house set (2026-12-29).
- [inhouse-bundle-2026-12-13.md](inhouse-bundle-2026-12-13.md) — the reference re-measure on gold v2 (run `inhouse-ref-20261213-qwen4`, base `739be178`, `qwen4-35b-a3b`, a non-qualified configuration): aggregates, per report, and the same-gold comparison with the rescored `qualified-vllm-inhouse-2` (2026-12-13).
- [relation-fp-taxonomy-2026-12-13.md](relation-fp-taxonomy-2026-12-13.md) — taxonomy of that run's 489 relation false positives into one primary cause each, analysis of its 192 false negatives, and the ordered improvement plan (2026-12-13).
- [relation-readings-1022.md](relation-readings-1022.md) — two AI models read the 346 relationships of a run in their reports: 131 of the 222 counted as wrong are right, and the automatic classes do not say why the others are wrong (2026-12-27). Then the same on four runs and two models: two causes hold most of the errors, the type of a name and the name itself (2026-12-29).
- [review-pilot-results-946.md](review-pilot-results-946.md) — three review sessions by one person, before and after: wrong names drop, nothing missing is added, and held relationships are mostly accepted (2026-12-29, #946).
- [selective-export-934.md](selective-export-934.md) — whether another score would export more relationships at the same risk: no estimator is shown to beat the shipped score, and none can promise 90 % (2026-12-27).
- [ioc-role-2026-12.md](ioc-role-2026-12.md) — where the 258 IoC false positives of the qualified in-house run come from, and the before/after measure of the #958 role rules on the Indicator layer (2026-12-06, ADR-0116).
- [ioc-promotion-958.md](ioc-promotion-958.md) — from the observable to the Indicator on three archived runs: expected IoCs with, without an Indicator or missing, benign observables promoted, links and orphans (2026-12-27, no model call).
- [annotated-fields-2026-12.md](annotated-fields-2026-12.md) — the role rules, the command extractor and the property lexicon against provisional annotations of the 8 in-house reports (2026-12-27, no model call): no default changes (#958, #974, #975).
- [gazetteer-policy-2026-10.md](gazetteer-policy-2026-10.md) — Stage 2b with and without the gazetteer's ordinary-word policy, on AnnoCTR train and dev.
- [ner-precision-2026-10.md](ner-precision-2026-10.md) — the CyNER and spaCy precision filters (ADR-0088), designed on train and measured on dev; two adopted.
- [ner-malware-2026-10.md](ner-malware-2026-10.md) — one malware-precision lead, measured once on AnnoCTR test (2026-10-19): not adopted.
- [ner-swap-2026-11.md](ner-swap-2026-11.md) — Stage 2d (CyNER) against a candidate model in its seat and against no cyber NER, offline and end to end on AnnoCTR dev and the 8 in-house reports (2026-11-10 and 11); the basis of ADR-0099.
- [bundle-lint-963.md](bundle-lint-963.md) — what the consistency checks find on 15 stored bundles, rule by rule, and why none of them blocks an export
- [llm-inference-live-2026-12.md](llm-inference-live-2026-12.md) — one real run of the inference settings comparison on three synthetic texts (2026-12-26): an example of the tool, no setting recommended.
- [llm-inference-settings-dev-2026-12.md](llm-inference-settings-dev-2026-12.md) — passage size, answer ceiling and parallel calls on the 16 AnnoCTR dev reports, extraction alone (2026-12-27); no default changed (#1435)
- [llm-vllm-options-1436.md](llm-vllm-options-1436.md) — what one server does with `top_p`, `top_k` and the thinking budget, and the first two on the 16 AnnoCTR dev reports (2026-12-30): no more effect than another seed, no default changed (#1436)
- [encoder-trial-2026-12.md](encoder-trial-2026-12.md) — ATTACK-BERT and SecureBERT 2.0 against MiniLM as the ATT&CK retrieval encoder, on AnnoCTR train and dev, no LLM (2026-12-22): not adopted, MiniLM stays.
- [type-citations-949.md](type-citations-949.md) — does the sentence that keeps an entity type justify it: 86 of 258 right types kept with such a sentence, 157 lost, and one name in four uses; the check stays off
- [coref-review-951.md](coref-review-951.md) — "the group" and "it" resolved for the verification of the relationships, before and after on the 8 in-house reports: almost no effect
- [coref-pairs-951.md](coref-pairs-951.md) — are "the group" and "ce groupe" resolved to the right name, and what a perfect resolution would bring: 12 more relationships kept out of 68, the one in place brings none (#951)
- [opencti-ranges-claims-2026-12-27.md](opencti-ranges-claims-2026-12-27.md) — IP ranges, claims and denied links imported into a test OpenCTI and read back
- [assertion-status-readback-2026-12.md](assertion-status-readback-2026-12.md) — the status of a claim followed from the sentence to OpenCTI and a TAXII server, and what a true but unrelated quote does (#954)
- [assertion-accuracy-2026-12.md](assertion-accuracy-2026-12.md) — are the shipped statuses right, on five archived runs and provisional annotations: 233 of 270 claims shipped as past are not, and the reports hardly test polarity, certainty and source; with "past" defined in the prompts, the verification marks none of 124 current claims as past (#954)
- [annotation-agreement-2026-12.md](annotation-agreement-2026-12.md) — two annotations of three in-house reports compared, a provisional `human/ai` pair: F1 0.933 on IoCs, 0.639 on relationships, and the rulings that came out of it (2026-12-27, #933).
- [selection-cut-off-2026-10.md](selection-cut-off-2026-10.md) — Stage 3f selection answers cut off at `LLM_MAX_OUTPUT_TOKENS` on dev, and the fix that keeps their complete choices (technique F1 0.584 → 0.610).
- [relation-checks-960.md](relation-checks-960.md) — what the checks 3b, 3d and 3e stop and lose, alone and together, on changed relationships and on judged ones (#960).
- [ttp-barrier-bench-2026-12-27.md](ttp-barrier-bench-2026-12-27.md) — what Stage 3f keeps and refuses, on true and false techniques of the same passages, by kind of error (#960).
- [selection-loop-2026-10.md](selection-loop-2026-10.md) — the Stage 3f selection loop (about one call in 65 on AnnoCTR dev) and three changes measured against it.
- [selection-once-2026-10.md](selection-once-2026-10.md) — a sentence added to the selection prompt, "write that object once, then stop", as a follow-up to selection-loop-2026-10.

## Deferred (second tier)

* a second, independent annotator on 3 to 5 in-house reports (`agreement`);
* active review time in the review page (visible, focused time only, not
  tabs left open), next to the number of edits — a system that extracts
  little would otherwise look cheap to review.
