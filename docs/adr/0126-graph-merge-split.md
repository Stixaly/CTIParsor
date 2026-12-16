# ADR-0126: Merge and split of entities from the graph (#704)

**Status:** Accepted (2026-12-16)
**Date:** 2026-12-16
**Deciders:** maintainer
**Relates to:** issue #704; ADR-0090 (baseline rows are immuable except accept/reject),
ADR-0086 (`jobs.review_revision` as the bundle-staleness and CAS counter), ADR-0058
(the `review_decisions` journal), ADR-0061 (the graph's two views).

## Context

The graph page could already create, edit, accept/reject and delete relationship rows
and create entities (`api/routes/relationships.py`, `api/routes/entities.py`,
`frontend/src/pages/Graph.tsx`). What it could not do: reconcile two entity rows that
are the same thing ("APT29" and "APT29 Group"), or separate links that were wrongly
grouped under one entity. Issue #704 asks for those two operations, with a preview,
explicit conflict rules, and no silent data loss.

Relationships reference entities **by value** (`source_value` / `target_value`), not by
id — the same model the STIX bundle uses. Stage 4 resolves a row's ends by
`lower(value)` against the entity rows, drops rows whose ends do not resolve
(`unresolved_source` / `unresolved_target`, recorded in the ledger), and drops
self-loops (`self_loop`). So a merge is a rewiring of values plus the deletion of the
absorbed row; a split is the re-pointing of chosen rows at a new value.

## Decision

Two new endpoints on the relationships router (the graph's write surface), both
`analyst` in `api/auth/permissions.py`, both atomic in one transaction under
`api.db._lock`:

- `POST /api/jobs/{job_id}/relationships/merge` — `{keep_id, absorb_id, expected_revision?}`.
  Rewires every non-baseline relationship whose `source_value` or `target_value`
  lower-cases to the absorbed value to the kept value (in and out), deletes the
  rewired rows that became self-loops (reported as `dropped_self_loops`), deletes the
  absorbed entity row, and journals one `review_decisions` row of kind `entity_merge`.
- `POST /api/jobs/{job_id}/relationships/split` — `{entity_id, new_value,
  new_entity_type, move_relationship_ids, expected_revision?}`. Validates every moved
  id (exists in the job, touches the entity) before writing anything; re-points the
  matching end of each moved row at `new_value`; creates the target entity (source
  `manual`, pending) or reuses an existing row with the same value and type; journals
  `entity_split`.

Both answer with what happened — `rewired` / `moved` ids, `dropped_self_loops`,
`duplicates` (groups of shippable rows sharing source/verb/target after the operation,
left in place and reported, never silently deduplicated), `skipped_imported`, and the
new `revision` — so a partial effect is visible, never silent.

**Conflict rules (all 409, all with nothing changed):**

1. *Concurrency.* `expected_revision` is compared to `jobs.review_revision`, read
   `FOR UPDATE` inside the write transaction. The `bump_review_revision` triggers
   (migration v0012) make every write to `entities`/`relationships` bump it, so a
   second session whose write landed in between gets a 409 naming the conflict —
   never a silent overwrite. The UI sends the revision it loaded with the rows
   (`GET /bundle/status`) and shows the 409 in the panel.
2. *Alias collision.* Merging two entities of different types, or splitting onto a
   value already owned by another type, is refused: the analyst edits one row first.
3. *Baseline immuable (ADR-0090).* The absorbed/split entity must not be an imported
   row; shipping baseline relationships referencing the absorbed value block the
   merge (their ids are listed) — rejecting them first lifts the block, and the
   rejected rows are then left untouched and reported as `skipped_imported`.

**Provenance.** Rewired rows keep their own `decision_origin`, `enrichment_status`,
`baseline_stix_id`, dates and assertion: the operation changes identity (the value), not
the row's history, and the journal row records the operation itself. The bundle is
rebuilt from the rows as they stand after the operation (the Graph page schedules the
same debounced quick finalize as any review edit), so the export stays coherent: ends
resolve to the surviving entity, self-loops do not ship, and Stage 4's own dedup
collapses the duplicate triples the response reported.

**Undo.** Not a single "undo" button: the response carries everything needed to invert
(the absorbed id/value/type and the rewired ids), and the inverse operation (split the
surviving entity back, or merge again) is one call away. Deleted self-loop rows are
reported, not hidden. No new column was needed, so no migration: v0032 stays unused.

**UI.** `frontend/src/pages/Graph.tsx`: the node detail panel gains "Merge into…" and
"Split…" (analyst only), and `GraphCanvas` reports a node dropped on another node
(`onNodeDrop`) as a merge of the dragged into the target — the drag-to-connect edge
creation stays out of scope (#704 perimeter). Both open a panel that previews the
effect from the already-loaded rows (`computeMergePreview` / `computeSplitPreview`):
rewired count, self-loops, duplicate groups, conflicts — before the request is sent.

## Options rejected

- **A `merged_into` column / soft-delete of the absorbed row.** A migration (v0032 was
  reserved) plus new lifecycle states for every reader of `entities`; the row's value
  is gone from the graph either way, and the journal keeps the history. Deleting the
  row matches what `DELETE /entities/{id}` already does to its dangling rows (Stage 4
  records `unresolved_*` in the ledger — and here the rewiring means no shippable row
  dangles).
- **Deduplicating duplicate edges inside the merge.** Silently dropping a row the
  analyst can see would be the silent loss the issue forbids; the merge reports the
  groups and Stage 4's existing `seen_rel_keys` dedup ships one edge.
- **Server-side preview endpoint.** The preview is derived from rows the UI already
  has; a dry-run endpoint would double the surface for the same answer.
- **Per-row PATCH loop from the UI as the merge.** N+1 calls, no atomicity: a failure
  mid-loop would leave a half-merged graph — exactly the partial state the issue says
  must be signalled, which the single transaction gives instead.

## Consequences

- New contract entries: the two POST operations appear in `contract/openapi.json`
  (regenerated with `make contract`; additive, not breaking) and two `analyst`
  entries in `api/auth/permissions.py` (`tests/test_auth_permissions.py` requires
  every operation to be classified; a reader gets 403).
- `tests/test_graph_edition.py` covers each acceptance criterion: in/out rewiring,
  self-loops, duplicates, alias collisions, baseline refusal, stale-revision 409,
  double-merge 404, reader 403, a 300-edge merge, and bundle coherence after a rebuild
  (`worker.re_run_final_stages`). `GraphEdition.test.tsx` covers the previews, the
  panels, the CAS token, the alert on 409, the reader, and the canvas drop.
- Known limit: the CAS token is the job-wide `review_revision`, so any concurrent
  review edit (not only a merge) conflicts the operation — deliberate: the analyst
  reloads and retries, losing nothing.
