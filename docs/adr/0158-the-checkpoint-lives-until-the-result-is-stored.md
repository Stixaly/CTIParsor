# ADR-0158: The Stage 3 checkpoint lives until the result is stored

**Status:** Accepted (2026-12-27)

**Date:** 2026-12-27

**Deciders:** maintainer

**Relates to:** [ADR-0059](0059-one-pipeline-for-every-entry-point.md) (the fingerprint of the checkpoint),
[ADR-0046](0046-worker-container.md) (the lease of a job),
[ADR-0002](0002-concurrent-report-ingestion.md) (why there is a checkpoint)

## Context

The answers of the LLM, passage by passage, are the most expensive part of a report. A checkpoint file keeps them,
so that a worker that takes over a report does not ask again. The orchestrator deleted that file as soon as the last
passage was read. The document-level relations, the mapping, the validation and the write to the database came after:
a worker that died there paid for every passage a second time.

The orchestrator could not do better by itself. It does not know when the result is stored: its caller stores it.

## Decision

1. **The result is stored when the terminal status is committed**, in `_finalize_job`: the bundle, its ledger, the
   status and the `done` event are one transaction. Before it, a dead worker's report is taken again from Stage 1.
   After it, no run of that job starts again: a re-run is a new job, with an id of its own.
2. **The orchestrator writes the checkpoint, the caller deletes it.** The orchestrator saves every
   `CHECKPOINT_EVERY` passages and once more at the end of the stage, so that the last passages are in the file too.
   It never deletes.
3. **The worker deletes it after that commit, and only if the update applied.** A failed job is final too. A worker
   whose job was taken over gets no row back from the update, and leaves the file to its successor.
4. **A worker that lost its job does not write either.** Each save first checks that the row still names this worker
   and is still `processing`.
5. **A cancelled or deleted job keeps no file.** The routes remove it. A run that was saving at that moment removes
   what it wrote when it stops.
6. **A checkpoint answers the same question only.** Same job, same passages, same settings, models and prompts (the
   fingerprint of ADR-0059). The right to send the report to the provider is decided again before the file is read:
   a report that may no longer go there does not run Stage 3, and its checkpoint is not used.
7. **A passage whose extraction failed is work left to do.** It is never in the file, so the next run asks it
   again. A passage that was extracted but not verified is in the file, with its claims held for review.
8. **The file holds the counters and the removals too**: calls made, verifications, what Stage 3b dropped and why.
   The stage report then speaks of the whole report, not only of what the last run had left to do.

## Alternatives

- **Checkpoint the later stages as well.** They cost seconds, except the document-level relations (one call). The
  file would have to follow the shape of every stage.
- **Keep the answers in PostgreSQL.** The lease could then guard them in the same transaction. It is a table, a
  migration and a purge, for a file that lives as long as one run.

## Consequences

- When the worker itself dies (container stopped, machine lost) between the last passage and the stored result, the
  next run repeats the document-level call and the local stages, not the passages.
- When only the subprocess of the report dies (out of memory), its worker marks the job `failed`, as before. That is
  final: the file goes, and a re-run is a new job that asks everything again.
- Passages that were being read when a run died are asked again. Their calls count twice, and what Stage 3b dropped
  from them can be listed twice.
- The check of point 4 and the write are two steps. A worker that loses its job between them can write over its
  successor's file with its own answers to the same question. The successor reads the file once, at the start, and
  writes its own at its next save. No wrong answer can come from it.
- The queue loop can fail a job without a run: after `JOB_MAX_ATTEMPTS`, or when the source file is missing or the
  subprocess cannot start. A checkpoint left by an earlier run then stays on disk until the report is deleted, by
  hand or by `JOB_RETENTION_DAYS`.
