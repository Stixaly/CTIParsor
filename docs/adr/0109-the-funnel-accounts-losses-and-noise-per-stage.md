# ADR-0109: The funnel accounts for losses and noise per stage, on the two journals that already exist

**Status:** Accepted (2026-12-05). Amended 2026-12-05 (review of the first implementation)
**Date:** 2026-12-05
**Deciders:** maintainer
**Relates to:** ADR-0059 (the stage report), ADR-0061 (the mapping ledger), ADR-0072 (ttp-errors), ADR-0082 (held claims), ADR-0091 (a name that denotes several objects), ADR-0104 (a stage that cannot do its work says so), issue #967

## Context

Issue #967. The pipeline's ~15 stages add, merge, verify and remove elements, and when a score drops or stalls the question is *which stage* did it. Until now that answer was a manual investigation every time — except for techniques, where `python -m evaluation ttp-errors` (ADR-0072) splits the misses into never-retrieved and retrieved-not-selected. Tickets #935, #936 and #958 each begin with "diagnose first", i.e. each would redo this work by hand.

The material partly existed. The MappingLedger (ADR-0061) records what Stage 4 adds, rewrites and removes, with a reason — but it lived only in the job store, so no evaluation command could read it. And two stages removed elements without leaving a trace: Stage 3b's hallucination filter dropped names, relationships and IoC associations with a debug log line only, and Stage 2's regex pass recorded only *counts* of refused values, not the values.

## Decision

**1. Reuse the two journals; add no third.** A per-element trace is rebuilt from the stage report (`RunResult.stage_report()`) and the mapping ledger (`RunResult.ledger`) — both now stored in every evaluation run record (`run` and `inhouse-run` records carry `ledger`). `evaluation/funnel.py` computes the with-gold tables; `pipeline/funnel.py` the no-gold volumes. Nothing is journalled twice.

**2. Close the two silent removals, in the stage report.** Stage 3b records each removal in a process-wide trace (`stage3b_validate.dropped_trace()`, lock-guarded like `llm_stats` because Stage 3 validates chunks in worker threads), stored as `dropped_by_3b` in the Stage 3 (and 3doc) report entry — one entry per removed item, with kind and reason (`not_in_text`, `hallucinated_endpoint`, `endpoint_not_in_text`, `malware_name_not_in_text`). Stage 2 stores the refused values beside the existing counts, as `discarded_ioc_examples` (bounded: 20 per reason over the chunks). `pipeline.funnel.audit_removals` names every removal in the two journals that carries no reason; the `funnel` command prints them and a test fails on any.

**3. The outputs.** `python -m evaluation funnel --name <run>` (AnnoCTR split of the run) or `--inhouse <run>` (the in-house set) writes `funnel.json` (`format: funnel/1`) beside the run and prints, per layer (entities, iocs, techniques, relations), two tables:

- **pertes** — a gold element absent from the run's output: `last_stage` (the last stage where it existed), `cause`, `reason`, and the element's `trace` (the stages that proposed, modified, merged, kept or removed it);
- **bruit** — a run element absent from the gold: `introduced_by` (stage) and `source`, the `barriers` it passed, and its `trace`.

`--markdown` writes the same tables as Markdown, for `docs/eval/`. `funnel-compare --a A --b B` writes a `funnel-compare/1` JSON: per layer and table, the rows only in a, only in b, and the rows whose stage, cause, reason, source or barriers changed — line by line what a change moved. That diff is what a `needs-eval` PR attaches before/after.

Matching rules, same as the scores: techniques at parent level through the ATT&CK mapping of the run's release (a gold T1566.001 meets a predicted T1566); entities by normalised surface forms (a gold label or alias meets the prediction, a mere containment is reported as an `écart_de_normalisation`); IoCs by (type, refanged normalised value); relations by the normalised (source, type, target) triple. A perte's `cause` is one of: `jamais_proposé`, `filtré_2`, `filtré_3b`, `non_vérifié_3d`, `non_retenu_3f`, `retiré_adr0091` (the ledger's `ambiguous_name`), `perdu_au_mappage`, `écart_de_normalisation`, `hors_taxonomie`.

**4. Without a gold: volumes per stage, on any report.** `pipeline.funnel.stage_volumes(stages, ledger)` gives one row per stage in pipeline order: status, `out` (the output count when the stage records one) and `removed` by reason — Stage 2's regex refusals, the gazetteer's ordinary-word policy counts, 3b's trace, 3d/3f's holds and refusals, and the ledger's Stage 4 / 4b removals (`alias_merge` attributed to 4b). The API serves it at `GET /api/jobs/{id}/funnel` (recorded in `contract/openapi.json`), and the report page shows it (the `StageVolumes` panel of the Review page). A brutal gap between two versions of the code is a regression signal.

## Amendment (2026-12-05, review of the first implementation)

- The volumes read the counts from the **nested `counts`** of the stored stage report —
  `StageOutcome.as_dict` merges only the *details* flat — and include Stage 3doc's
  `dropped_by_3b` (the orchestrator records it under `3doc`).
- A claim held by Stage 3d is in `rel_review`, **not** in the verified `relations`, so
  `non_vérifié_3d` is tested before "proposed"; before this, that cause was unreachable.
- The `filtré_2` match requires exact normalised equality, or a containment of at least
  8 characters: a discarded "3" must not explain a gold "1.2.3.4".
- The 3b trace beyond its 500-entry limit is **counted** in one synthetic
  `trace_truncated` entry (with its reason), so nothing is dropped silently.
- Markdown cells escape pipes, backslashes, line breaks and the <, >, [, ] characters
  (the values come from report content — defanged IoCs included), and the
  `removal_audit` bullets go through the same escaping.
- Security review: `GET /api/jobs/{id}/funnel` is `reader` in
  `api/auth/permissions.py` (never open); the `--name` / `--inhouse` run names are
  validated as folder names (no `..`, resolved path must stay under `data/eval`)
  before any read or write.
- Matching note: the bidirectional containment behind `écart_de_normalisation` can
  inflate that cause for very short forms (a 1–2 character gold form matches many
  predictions) — read those rows together with the predicted form in `reason`.

## Consequences

- Evaluation run records grow by the ledger (they already store the bundle's relations and indicated values); the stage report grows by `dropped_by_3b` and `discarded_ioc_examples`, both bounded.
- No third journal to keep in sync: the ledger and the stage report stay the single sources, and the audit makes "no removal without a recorded reason" a tested invariant instead of a hope.
- The CLI contract (`contract/cli.json`) is unchanged: it covers `main.py` only, and the `evaluation` commands were never in it.
- Out of scope, as the issue says: fixing what the tables reveal. Each dominant cause becomes its own ticket (#935, #936, #958 already exist).
