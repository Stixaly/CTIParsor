# ADR-0125: An import can ask before analysing content already imported

**Status:** Accepted (2026-12-16)
**Date:** 2026-12-16
**Deciders:** maintainer
**Relates to:** ADR-0029 (pasted text and captured URLs), ADR-0046 (the `jobs`
table is the queue), ADR-0077 (schema versions), ADR-0090 (enrichment), ADR-0097
(one team, shared data), ADR-0117 (extraction scope), issue #682.

## Context

Every import created a job, and nothing recorded what its source held. Two
analysts importing the same report got two runs and two reviews without being
told. The same bytes do not mean the same request, though: the TLP, the PAP, the
extraction scope and the enrichment mode can differ, so an existing report cannot
simply be returned in place of a new one.

## Decision

1. **The server fingerprints the source.** Migration 31 adds
   `jobs.source_sha256`, with a non-unique index. It is the SHA-256 of the file's
   bytes as received, of the pasted text as stored (UTF-8, LF line ends), or of
   the text rendered from a URL: the archived PDF differs at each capture. A
   fingerprint sent by a client is not accepted.
2. **`on_duplicate` decides, and its default changes nothing.** The three import
   routes take `create`, the default and the behaviour of before, or `ask`. With
   `ask`, content already imported answers 409: no job, no file kept, and a
   `detail` with the five newest matching reports, their total, and their settings
   beside the requested ones. The web page sends `ask` and lets the analyst open a
   report, analyse anyway (`create`) or cancel.
3. **Nothing is reused.** Analysing anyway is an ordinary new job. No review
   decision, bundle or marking is copied.
4. **The check and the insert are one transaction.** A PostgreSQL advisory lock on
   the fingerprint makes two simultaneous `ask` imports give one job and one 409,
   across processes too. The wait is bounded, and a check that cannot be made
   answers 503, never "no duplicate".
5. **A job that never started does not match.** A row left in `uploaded` is run by
   no worker. A failed job does match, and is listed with its status.
6. **A rerun keeps its parent's fingerprint** and is never refused.

A 409 reveals that a report exists. That is accepted: the role check comes first,
and every role that may import may already read every report (ADR-0097).

## Options rejected

- **Return the existing job.** Its markings, scope or review may not be what the
  analyst asked for.
- **A unique constraint on the fingerprint.** Importing the same content again on
  purpose is legitimate.
- **Compute the hash in the browser.** The server would have to trust it.

## Consequences

- Reports imported before migration 31 have no fingerprint and never match.
- The comparison is on exact bytes. A file with CRLF line ends does not match its
  own text pasted, and a URL matches only if its rendered text has not changed.
- Matching depends on the content alone. The settings (TLP, PAP, scope, mode) are
  shown, not compared, and neither is the STIX bundle supplied with an enrichment.
- A `create` import is `uploaded` from its insert until it is queued: an `ask` in
  that instant does not see it.
- When the answer to the COMMIT is lost, the job's row decides: stored, the import
  goes on; absent, 503 and no file; unreadable, 503 and the source is kept, since the
  job may exist.
- Analysing a URL anyway captures the page again.
- The bundle does not change.
