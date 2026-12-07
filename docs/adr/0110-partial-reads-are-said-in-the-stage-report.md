# ADR-0110: A document a stage read only in part is said in the stage report

**Status:** Accepted (2026-12-05)
**Date:** 2026-12-05
**Deciders:** maintainer
**Relates to:** ADR-0104 (a stage that could not do its work says so — the
`degraded` state), ADR-0059 (the stage report), ADR-0057 (the document-level
relation pass), ADR-0039 (per-stage observability), issue #940

## Context

Issue #940. Several stages read a bounded prefix or sample of a long document:
spaCy parses at most the first 100 000 characters of the text one
`extract_entities()` call is given (the orchestrator calls it once per chunk, of
about 3 000 to 5 400 characters, so at the default the cap does not cut in the
pipeline; it cuts only if set below the chunk size), the document-level relation pass (3doc)
cuts the report inside its `LLM_DOC_MAX_PROMPT_LENGTH` (300 000) prompt
ceiling, Stage 1f reads at most 40 figures per PDF, Stage 2c caps its
candidate sentences (`TTP_MAX_CANDIDATES`) or its retrieved candidates per
chunk (`TTP_CANDIDATES_PER_CHUNK`), and GLiNER's model reads only the first
384 tokens of each chunk. These are cost choices, not faults — but an empty
result at the end of a long document read as "nothing to find" when it meant
"the end was never read".

The inventory of every such bound is in [docs/pipeline.md](../pipeline.md#read-bounds-when-a-stage-does-not-read-the-whole-document-940-adr-0110).

## Decision

**When a bound actually cuts, the stage's entry of the stage report carries a
`partial_reads` list; when nothing was cut, the key is absent.**

1. **The format.** One entry per bound that cut, as a flat dict merged into the
   stage entry (like `details`), e.g.:

   ```json
   {"stage": "3doc", "status": "ran", "relationships": 7,
    "partial_reads": [{"bound": "llm_doc_max_prompt_length",
                       "label": "document-level relations (3doc)",
                       "unit": "characters", "read": 299500, "total": 412300,
                       "limit": 300000, "env": "LLM_DOC_MAX_PROMPT_LENGTH",
                       "message": "document-level relations (3doc) read 299,500 of 412,300 characters (LLM_DOC_MAX_PROMPT_LENGTH=300000)"}]}
   ```

   `bound` is the machine id, `label`/`unit` say what read and what is counted,
   `read`/`total`/`limit` are the quantities, `env` is the variable that sets
   the bound (null when the bound is the model's own), and `message` is the
   readable one-liner the UI shows.  `pipeline/partial_reads.py` holds the
   `PartialRead` type and the `partial_read()` helper, which returns None when
   `read >= total` — so a document under every bound produces no warning.
2. **Not a new stage status.** The stage stays `ran`: it did its work, on a
   bounded input.  `degraded` (ADR-0104) remains for "could not do its work".
   The signal is a warning in the report page, never an error, and it never
   changes the job's status.
3. **Where each bound is detected** (per call, in a `ContextVar`, so parallel
   chunk calls cannot mix runs; the orchestrator reads it right after the call):
   - Stage 2: `_extract_ner_entities` cuts at `SPACY_MAX_TEXT_CHARS` (new
     variable, default 100 000 — the previous hardcoded value) per call; the
     orchestrator calls it once per chunk, so the cap cuts only if set below
     the chunk size (`chunk_size_for`), and the cuts of the per-chunk calls
     are summed into one entry on stage `2`.
   - Stage 3doc: `enrich_document_relations` uses
     `llm_parse.fit_report_kept`, which returns how many characters of the
     report the prompt kept; the cut goes on stage `3doc` (the document-mode 3d
     verify inside the same call shares the bound and the entry).
   - Stage 1f: `read_figures` caps candidates at `FIGURES_MAX_READ` (new
     variable, default 40 — the previous hardcoded value); the cut goes on
     stage `1f`.
   - Stage 2c: the strided candidate cap (`TTP_MAX_CANDIDATES`) in verify mode,
     the per-chunk candidate cap (`TTP_CANDIDATES_PER_CHUNK`) in select mode;
     both go on stage `2c`.
   - Stage 2e: chunks GLiNER cut at its 384-token limit were already counted
     (`truncated_chunks`); they now also appear as a `partial_reads` entry on
     stage `2e` (no env variable: the limit is the model's own).
4. **Where the signal is exposed.**
   - The stage report stored in `jobs.run_config_json` (`stage_report`) and
     served by `GET /api/jobs/{id}` (`stages[].partial_reads`, declared on the
     `StageRecord` response model, recorded in `contract/openapi.json`).
   - The review page: a `PartialReads` panel under the stage refusals, an
     amber warning listing each cut's message ([web-ui.md](../web-ui.md)).
   - `/metrics`: `ctiparsor_jobs_with_partial_reads{stage="…"}`, one sample per
     known stage id (0 included), counting each job once per stage that carries
     an entry ([operations.md](../operations.md)).
5. **The adjustable bounds are in the configuration contract.**
   `SPACY_MAX_TEXT_CHARS` and `FIGURES_MAX_READ` join `.env.example` (commented,
   defaults shown) and therefore `contract/config.json`; the others already
   were.  No default was raised: that is out of scope without a measurement
   (#940 "hors périmètre").

## Alternatives rejected

- **A fifth stage status (`partial`).** ADR-0104's `degraded` already means
  "ran, usable but incomplete, reason mandatory"; a partial read is not an
  incompleteness of the stage's work but a property of its input bound, and
  the issue asks for a warning, not an error.  A status would also make
  `not_run()` and required-stage logic treat it as a failure.
- **Putting the entries in `reason`.** The reason is one string; the UI and
  `/metrics` need the structured quantities (read/total/bound), and parsing a
  sentence would be fragile.
- **A top-level report key instead of per-stage entries.** The granularity is
  the stage (which bound, on which stage); a job-level flag would hide it, as
  ADR-0104 rejected for the same reason.

## Consequences

- A long report now says, per stage, how much of it that stage read: the
  analyst can tell "nothing found at the end" from "the end was never read".
- Old reports (and reports under every bound) have no `partial_reads` key:
  the UI renders nothing, the metric counts them as 0.
- **Windowed spaCy instead of a prefix — evaluated, needs-eval.** Measured
  with `en_core_web_sm` on a 399 484-character document (the sample report
  repeated, with location names only past the 100 000-character mark): the
  prefix reads 6 PRODUCT/GPE entities in 1.6 s; five 100 000-character windows
  with a 5 000-character overlap read 8 in 5.4 s (3.5× the cost, linear in the
  document length) and found the two tail-only GPE entities ("Libya",
  "Pakistan") the prefix never saw.  So windows recover exactly the tail the
  prefix drops, at a proportional CPU cost on a stage that already runs per
  chunk.  The default stays the prefix (raising the bound or switching to
  windows without a corpus-wide measurement is out of scope, #940): marked
  **needs-eval** — if a bundle ever changes because of it, re-measure on the
  evaluation corpus first (`python -m evaluation …`) before changing the
  behaviour.
- Known limits: the 3doc entry reports the characters of the report the
  prompt kept, which is slightly below `LLM_DOC_MAX_PROMPT_LENGTH` because the
  template around the report counts toward the ceiling; the spaCy entry is
  per `extract_entities()` call, summed over the chunks the orchestrator
  makes.

## Amendment 2026-12-05: the per-call state is reset at the head of every entry point

Review of the first cut found a cross-job leak: the `ContextVar` holding the
last cut (`_doc_read`, `_cap_read`, `_figures_read`, `_ner_read`) was reset
inside the function that records the cut, *after* the early returns — so in a
long-lived worker, a job whose 3doc returned early (provider not ready, no
known entities), whose 2c found no model, or whose retrieval raised, could
read the previous job's cut and report a partial read that never happened in
its document.  The reset now sits at the **head of every public entry point**
(`enrich_document_relations`, `detect_ttps_semantic`, `chunk_candidates_with`,
`candidates_for_chunks`, `read_figures`, `extract_entities`), before any
early return or raising call — the same rule `discarded_counts()` already
followed.  Regression tests pin each case (early return, missing model,
retriever exception) to "no stale cut readable afterwards".

## Amendment 2026-12-05 (2): a non-positive bound is clamped to 0

`env_int` passes negative integers through, and a negative `SPACY_MAX_TEXT_CHARS`
would slice a *suffix* (`text[:-1]`) while reporting a misleading count; a
negative `FIGURES_MAX_READ` reported `read=-1`.  The two bounds are therefore
clamped with `max(0, …)` at their consumption point (not in `env_int` itself:
`LLM_SEED=-1` is a meaningful "random" seed for providers, and ~40 other
`env_int` call sites keep their own semantics).  A clamped bound reads as 0 in
the stage report ("spaCy NER read 0 of <chunk length> characters
(SPACY_MAX_TEXT_CHARS=0)", one chunk's length, since the cap applies per call), and `docs/configuration.md` / `.env.example` say a
positive integer is expected.  No contract surface changes: the defaults are
untouched.
