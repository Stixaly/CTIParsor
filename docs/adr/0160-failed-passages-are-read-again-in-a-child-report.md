# ADR-0160: The passages the model failed to read are asked again in a child report

**Status:** Accepted (2027-01-02)

**Date:** 2027-01-02

**Deciders:** maintainer

**Relates to:** [ADR-0158](0158-the-checkpoint-lives-until-the-result-is-stored.md) (the checkpoint of a run),
[ADR-0059](0059-one-pipeline-for-every-entry-point.md) (the fingerprint of Stage 3),
[ADR-0097](0097-1-0-is-a-shared-service-for-one-team.md) (which provider may read a report)

## Context

When the provider fails on some passages, the report is still delivered: the review page names the passages that
were not read. The only way to have them read was to re-run the whole report (#690), and so to pay again for every
passage that had been read. The answers of those passages were deleted with the checkpoint.

## Decision

1. **The reviewed report does not change.** The passages are read in a child report, the re-run of #690. The
   parent's rows, decisions and bundle stay as they are, so a review in progress cannot be disturbed.
2. **A passage is named by its place in the text and the hash of its content** (the record of #1381). The child cuts
   the same source again. Only a state `failed` is asked again. A passage that was not sent, or that was read and
   gave nothing, is an answer and is kept.
3. **The answers are kept only when a passage failed.** At the end of Stage 3 the run writes them beside the
   checkpoint, in a file of its own, `<job>_stage3.answers.json`. The checkpoint keeps the life ADR-0158 gives it.
   The file is deleted with the report, and at a cancel. It holds no more than the database already does: names and
   sentences of the report.
4. **The child starts from a copy of that file, as its checkpoint.** The resume of ADR-0158 then asks only for what is
   missing. The counters of the parent's run are added to the child's, as for any resumed run: its stage report speaks
   of the whole report, and `from_checkpoint` says how many passages were not asked again.
5. **Another configuration is refused, not mixed.** The child runs with the overrides of its parent and the settings
   in force. If the fingerprint differs (model, prompt, text, dictionary, limits), the child fails with a message that
   says so, before any call. It never falls back to a whole re-run, which the analyst did not ask for.
6. **The right to send the text is decided again**, by the child, with the marking and the settings of the day.
7. **The review decisions are always inherited** in this mode, by value, and journaled as `inherited`. Everything after
   Stage 3 is computed again on the whole report: merge, document-level relations, mapping.
8. **A second try is the same operation on the child**, which keeps its own answers if passages still fail.

An older report has no such file. Its stage report can name the failed passages, but the answers of the others are
gone: the request is refused and points to the whole re-run.

## Alternatives

- **Write the new rows into the reviewed report.** Every write of a run deletes and inserts the rows, with new ids.
  A second writer would have to merge with decisions, hand-made rows and a bundle being rebuilt. The risk is a lost
  decision.
- **Keep the answers of every report.** They would serve only the reports with a failure, and each file is one more
  copy of the text to purge.
- **Keep the answers in PostgreSQL.** It is a table, a migration and a purge, for a file that few reports have.

## Consequences

- The child costs the failed passages, one document-level call, and the local stages (ingestion, NER, mapping).
- Rows added by hand in the parent are not copied, as for any re-run. The parent keeps them.
- A change of the dictionaries between the two runs changes the fingerprint, and so refuses the partial re-run.
- The text of a figure read by the vision model is part of the report's text. If a figure could not be read in the
  first run and can be in the second, the text differs and the partial re-run is refused: the whole report must be
  run again. An outage that hit both the figures and the passages gives this case.
- If the child may not use the provider, or the provider is down when it starts, it is delivered without Stage 3, as
  any report. Its parent still holds the answers: ask again from the parent.
- A passage whose selection or verification failed is not `failed`: it was read, its claims are held for review.
