# ADR-0131: Related reports are proposed from the bundle values they share, computed on request and never as attribution

**Status:** Accepted (2026-12-16)
**Date:** 2026-12-16
**Deciders:** maintainer
**Relates to:** issue #694, ADR-0082 (held rows), ADR-0097 (roles, reports shared within the team), ADR-0115 (search), ADR-0125 (source fingerprint)

## Context

Search starts from a value the analyst already has in mind. Starting from a
report, nothing shows which other reports hold the same hash, domain or actor.
A naive answer misleads: common values (`google.com`, a widespread malware)
link everything, several runs of one report look like several reports, and a
shared tool or technique proves little.

## Decision

1. **Computed on request.** `GET /api/jobs/{id}/related` (role `reader`)
   compares the report with the others when the page is opened. Nothing is
   stored, so a review decision changes the next answer. The existing indexes
   are enough; there is no migration.
2. **Only what ships.** Both sides use `pipeline.decisions.SHIPS`: a rejected
   or held row is never evidence.
3. **Whole values of the same type.** ATT&CK aliases link when they resolve to
   one identity of that type. Only ASCII letters fold, and only where case has
   no meaning: the path of a URL, a mutex and a command line are exact.
   PostgreSQL's `lower()` turns some non-ASCII letters into ASCII ones, which
   would link two different domains.
4. **Weak evidence never proposes a report.** IoCs are strong; actors, malware,
   campaigns and CVEs are medium; tools and techniques are weak and are only
   counted beside stronger evidence.
5. **Common values are left out.** From 20 analysed reports, a value is common
   at 10 % of them, with a floor of 10 reports for strong evidence and 5 for
   the rest. The cohort is capped at 1,000 reports. Values recognised as benign
   are left out too.
6. **Documents are counted, not runs.** Reruns and identical imports of the
   source are excluded and counted apart; those of another report count as one
   document through `source_sha256`.
7. **Bounded work, visible limits.** Source rows, spellings, rows per spelling,
   value size and statement time are capped. The answer says when a cap was
   hit, and a comparison that fails is an error (503), never an empty list.
8. **The page says "shares".** It shows the shared values and states that they
   do not establish attribution. No score and no precision are published: no
   human has judged the pairs.

## Alternatives rejected

- **A stored table of links:** it would have to be rebuilt at every review
  decision, and the measured cost on request does not call for it.
- **One frequency floor of 10 for every strength:** on 24 reports it kept 66
  pairs, most of them from a few widespread names; a floor of 5 for medium and
  weak evidence keeps 27. An actor followed in five reports of a small store is
  left out as well, and counted in `common`.

## Consequences

- Measured figures, caps and their reasons are in
  `docs/eval/related-reports-694.md`.
- A true link can be missed: a value over the lookup limit, a common value, or
  a report with more than 256 comparable rows. The page gives the counts, not
  the values.
- Reports imported before schema version 31 have no fingerprint, so each of
  their runs counts as a document. Near the threshold, such a link can then
  show from one report and not from the other.
- A report written to share values with others is proposed beside them.
