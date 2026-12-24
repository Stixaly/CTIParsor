# ADR-0155: the figures' model, the figure and OCR limits and the OCR language, from the settings

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, delivered with #1452)
**Date:** 2026-12-23
**Deciders:** maintainer
**Amends:** ADR-0148, section 1 (four more settings), ADR-0152 (the same rules for the figures' pair)
**Relates to:** ADR-0033 (figure reading), ADR-0112 (diagnostic), ADR-0148 to ADR-0150 (administrable settings),
#1225 (page cap of the OCR), #1445 (inference test)

## Context

Stage 1f reads the figures of a report with a vision model. Stage 1 reads its scanned pages with Tesseract. The two
have nothing in common but the settings file: a report can need one, both or neither, and each fails for its own
reasons. Both were set in `.env` only, so changing the vision model, its timeout or the language of a scan meant
editing a file and restarting the workers.

## Decision

### 1. Two subjects, shown apart

The figures and the OCR have separate settings, separate states in the diagnostic (`vision`, `ocr`) and separate
blocks on the screen. A missing Tesseract is never reported as a vision problem, nor the reverse.

### 2. Four limits join the registry

| Setting | Bounds | Default |
|---|---|---|
| `VISION_TIMEOUT_S` | 1 to 3,600 s | 120 |
| `VISION_CONCURRENCY` | 1 to 32 | 1 |
| `FIGURES_MAX_READ` | 0 (no figure) to 100,000 | 40 |
| `OCR_MAX_PAGES` | 0 (no limit) to 100,000 | 500 |

The pipeline reads them through the same table of bounds (`ENV_NUMBER_BOUNDS`), so the screen shows the value the code
uses. `VISION_CONCURRENCY` says it has no effect with a provider that does not read it. `VISION_TIMEOUT_S` above
`WORKER_JOB_TIMEOUT` is refused. It is the analysis's timeout; the diagnostic keeps its own
(`VISION_PROBE_TIMEOUT_S`), which is not administrable.

### 3. The figures' provider and model follow ADR-0152

A revision may hold `VISION_PROVIDER`, with `VISION_MODEL`:

| `VISION_PROVIDER` | `VISION_MODEL` |
|---|---|
| `auto`: the figures go where the text goes | optional |
| `none`: no figure is read | refused |
| a provider of `LLM_ADMIN_PROVIDERS` that has a figure reader | required |

A revision that names the figures' provider replaces both names. The deployment's `VISION_MODEL` then never serves a
provider it was not written for. The keys, the addresses and `VISION_ASSUME_CAPABLE` stay in the deployment.

A new pair is saved only after an inference test asked for that pair, whose **vision** step answered `ok` less than 15
minutes ago (migration v0038 stores the pair asked for). A test of the text proves nothing for the figures. A waived
probe is not a proof either: only the read of the test image is. `none`, `auto` without a model and the deployment's own
pair need no test.

One test is kept, so one test can carry both pairs, and the screen always sends the two pairs it shows.

A change of the text provider alone needs no vision test, even under `auto`, where the figures move with it: the
preview says so. This is the behaviour of ADR-0152.

### 4. The OCR language is checked on every worker

`OCR_LANG` is `auto` or a list of at most ten Tesseract language codes. Each worker publishes the state of its OCR
engine and the languages installed. A language that one running worker lacks is refused at the preview and at the save,
because any worker may take the next analysis. When no worker has published its state, or its languages cannot be
listed, the set is accepted with a warning. An analysis never checks it again. Nothing is downloaded.

### 5. An analysis keeps what it was submitted with

These settings are part of the revision frozen with an analysis (ADR-0148, section 3). A save changes the next
analyses only. An analysis whose figure provider the deployment has withdrawn fails and says so. No other provider takes
its place, and the TLP policy applies to the provider chosen.

## Consequences

- **Values out of bounds are read as the default, with a warning.** `VISION_CONCURRENCY` had no upper bound before. In
  `.env`, a negative `FIGURES_MAX_READ` still reads no figure and a negative `OCR_MAX_PAGES` still means no limit: read
  as the default, a deployment that had turned the figures off would send them again.
- **Every worker must run this version before a vision pair is chosen,** as for the text (ADR-0152). A worker of an earlier
  version ignores the pair asked for and tests the active one: its answer names that other pair, and the save is refused.
- **The proof is one generated image.** It shows that the model reads an image, not that it reads figures well.
- **A deployment without vision or without Tesseract keeps working.** The screen says what is missing.

## Alternatives considered

- **Accepting the text test as a proof for the figures** (rejected): a text-only model passes it.
- **Refusing a language when no worker answers** (rejected): the settings could not be prepared while the workers are
  stopped, and a missing language already falls back page by page.
- **Installing Tesseract languages from the screen** (rejected): it would run a package installation on the worker.
