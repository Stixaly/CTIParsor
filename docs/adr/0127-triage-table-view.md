# ADR-0127: The triage table is a tab of the Review page, with the same rows and the same per-row writes; IoC values are defanged for display and copy only

**Status:** Accepted (2026-12-15)
**Date:** 2026-12-15
**Deciders:** maintainer
**Relates to:** issue #718 (P2, accessible tabular triage view), ADR-0094 item 4 (accessibility), ADR-0082 (held rows), ADR-0090 (enrich), #706/#707 (row writes, reader role).

## Context

Issue #718 asks for a filterable, sortable table view of a report's rows with an
explicit selection and bulk operations, accessible (keyboard, focus, screen
reader, axe), showing the same data and making the same mutations as the review
page (`frontend/src/pages/Review.tsx`). Constraints from the issue: reuse the
existing theme; virtualize only if a profiling justifies it (measurement
published); check the existing shortcuts/copy (`KeyboardHelp.tsx`) before adding
any; no new API route if the existing endpoints suffice; defang for display and
copy only — no silent transformation of the canonical value or of the export.

## Decision

1. **One page, one tab.** The table is the `Table` view of the existing
   `/review/:jobId` page (`viewMode` gains `'table'`), rendered by the new
   `frontend/src/components/TriageTable.tsx`. It reads the page's own
   `localEntities`/`localRels` and calls the page's own handlers — there is no
   second data path to diverge from the review. No new route, no new endpoint:
   `frontend/src/api/client.ts` is untouched.
2. **Same mutations, proven by a comparative test.** A bulk over the table's
   selection runs the exact same per-row writes as the margin's selection bulk
   (`Marginalia.tsx`): `accept(id, true)` / `reject(id, true)` /
   `setAccepted(id, null, true)` — one `PATCH /entities/{id}` per row with
   `decision_origin: 'human_bulk'`, held rows (ADR-0082) excluded from a bulk
   accept. Relationships go through the rail's own `setRelsBulk`
   (`POST /relationships/bulk`). `TriageTable.test.tsx` renders the full Review
   page and asserts the table's bulk produces byte-identical `updateEntity`
   calls to the margin's selection bulk. A failed PATCH reverts the row to the
   server's copy and lands in the page's existing failure banner (role="alert")
   — signalled, never silent.
3. **Defang for display and copy only.** `defangDisplay(value, type)` in
   `TriageTable.tsx` produces the shown/copied form (`evil.com` →
   `evil[.]com`, `http://` → `hxxp://`, `@` → `[@]` for domain/url/email/ipv4/
   ipv6 — the same set the document matcher defangs). The canonical value is
   never rendered in the table (not even in `title`/`aria-label`), never
   written to the clipboard (plain text via `navigator.clipboard.writeText`),
   and never sent: mutations go by row id, and the STIX export is unchanged.
   A clipboard failure is announced (status region shows the defanged value to
   copy by hand), not swallowed.
4. **No virtualization, justified by a measurement.** The table renders every
   filtered row. Measured on the dev machine (WSL, jsdom, 2026-12-15):
   `filterSortRows` over 20 000 rows ≈ 2 ms; a full render of 1 500 rows ≈
   0.6 s (both printed by `TriageTable.test.tsx`, published in
   `docs/review-triage.md`). Well under any freeze threshold, so a virtualized
   list would add complexity without a user-visible gain. Re-measure if reports
   regularly exceed ~5 000 rows.
5. **Accessibility by construction, no new shortcut.** A real `<table>`
   (`caption`, `scope="col"`, `aria-sort` on the sorted column), native
   checkboxes/inputs/buttons so Tab reaches every control, a visible
   `:focus-visible` ring in the theme's accent, state as text (`pending` /
   `accepted` / `rejected`, never colour alone) and a polite live region for
   the selection count and copy feedback. The page's existing keys keep working
   from the table: focusing a row calls `onFocusEntity`, so `j/k/a/r/u` act on
   it exactly as on a margin card; a focused input/select of the table wins
   over the shortcuts (the page's handler ignores `INPUT`/`SELECT`/`TEXTAREA`),
   which is documented in `docs/review-triage.md`. `KeyboardHelp.tsx` is
   unchanged — no shortcut was added.
6. **Reader role.** The table reads `ReadOnlyContext` like the rest of the page:
   a reader gets values, states, provenance, citations and the copy button, and
   no checkbox, bulk bar or action button. The 403 on a direct write stays the
   server's (covered by `e2e/triage.spec.ts` under `--auth local`).

## Consequences

- The table cannot diverge from the review: same component state, same
  handlers, same failure banner; the comparative test fails if anyone adds a
  second mutation path.
- Report-sourced values are rendered escaped by React and defanged when they
  are IoCs; the clipboard only ever receives plain defanged text. No new network
  surface: the bulk goes through the existing per-row PATCHes and the existing
  relationship bulk endpoint, each with its own role check.
- If a report grows past the measured envelope, the virtualization decision is
  revisited with a new measurement (point 4).
