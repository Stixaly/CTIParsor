# The triage table of a report (#718)

The review page (`/review/:jobId`) has a **Table** view next to Text / Preview /
Source / Detections: the report's entities and relationships as one filterable,
sortable table, with an explicit selection and bulk decisions over the filtered
selection. It is the same rows and the same mutations as the rest of the review
page — see [ADR-0127](adr/0127-triage-table-view.md).

- Files: `frontend/src/components/TriageTable.tsx` (the view),
  `frontend/src/pages/Review.tsx` (the `Table` tab and the bulk handlers),
  `frontend/src/components/TriageTable.test.tsx`, `frontend/e2e/triage.spec.ts`.
- No new API route and no change to `frontend/src/api/client.ts`: the bulk goes
  through the same per-row `PATCH /entities/{id}` as the margin's selection bulk,
  and `POST /relationships/bulk` for relationships.

## Behaviour

- **Rows.** Entities (value, type, state, confidence, source, citation) or
  relationships (`source → target`, type, state, confidence, evidence label,
  evidence), switched by the `Entities (n)` / `Relationships (m)` buttons.
- **Filters.** Text (substring over value + type), state (all/pending/accepted/
  rejected), type. "No row matches the current filters." is shown when a filter
  empties the table — distinct from "No rows in this report yet." (no rows at
  all). A load failure is the page's own error screen, never an empty table.
- **Sort.** Click a column header (`Value`, `Type`, `State`, `Conf.`, `Source`)
  to sort ascending, click again for descending; the sorted column carries
  `aria-sort` and the button's `aria-label` says the current direction.
- **Selection is explicit.** Nothing is selected on load. Tick rows one by one, or
  the header checkbox for all *shown* (filtered) rows — it is indeterminate
  when some are ticked. A filter change prunes the selection to the shown rows,
  so a bulk always acts on the filtered selection.
- **Bulk.** `Accept selected` / `Reject selected` / `Reset selected` run the same
  writes as the margin's selection bulk: one PATCH per row with
  `decision_origin: 'human_bulk'`; held rows (ADR-0082) are skipped by a bulk
  accept, as everywhere else. The selection clears after a bulk.
- **Keyboard.** Tab reaches every control (filters, header checkbox, row
  checkboxes, sort buttons, actions, copy). The page's existing keys act on the
  focused row: focusing a row (Tab into it) makes `j/k` walk pending rows and
  `a` / `r` / `u` accept / reject / reset it — the same mutations as on a margin
  card. **A focused filter field wins over the shortcuts**: while the text input
  or a select has the focus, `a` types into it and writes nothing (the page's
  handler ignores `INPUT`/`SELECT`/`TEXTAREA`). No shortcut was added;
  `KeyboardHelp.tsx` is unchanged.
- **Copy.** The ⧉ button copies the **defanged** value as plain text
  (`evil-c2-domain.ru` → `evil-c2-domain[.]ru`, `http://` → `hxxp://`, `@` →
  `[@]`; domain/url/email/ipv4/ipv6 only). The canonical value is never
  displayed, labelled or copied, and never sent: mutations go by row id, and
  the STIX export is untouched. If the clipboard is unavailable, a status line
  shows the defanged value to copy by hand — the failure is never silent.
- **Reader role (#707).** A reader gets the table without checkboxes, bulk bar
  or action buttons; values, states, provenance, citations and copy stay. A
  direct write is refused by the server with 403 (e2e under `--auth local`).

## Errors and limits

- A refused PATCH (e.g. 403): the row is put back on the server's copy, the
  page's failure banner (`role="alert"`) names the row and offers Retry, and an
  alert says the decision was not saved. The server's copy is unchanged.
- Clipboard failure: visible status line with the defanged value (above).
- No virtualization (ADR-0127 decision 4), justified by the measurements below.
- The citation cell clamps to two lines (CSS); the full sentence stays in the
  margin card / relationship rail.
- The text filter is a plain substring match over the raw value and type — it is
  a UI filter, not an entity matcher; entity matching rules (whole words) are
  unaffected.

## Measurements (published, ADR-0127 §4)

Machine: dev workstation, Windows + WSL2, 2026-12-15, printed by
`TriageTable.test.tsx` (`[perf-718]` lines):

- `filterSortRows` over 20 000 rows: **~2 ms**.
- Full jsdom render of **1 500 rows** (one `<table>`, no virtualization): **~0.6–0.9 s**.

Both are far from any freeze threshold, so the table renders every filtered row.
Re-measure if reports regularly exceed ~5 000 rows; the browser-side latency of
the e2e journey is recorded in the PR (Playwright run of `e2e/triage.spec.ts`).

## Commands and results

- `npx vitest run src/components/TriageTable.test.tsx` — **15 passed** (unit:
  defang, filters, sort + `aria-sort`, explicit selection, bulk on the filtered
  selection, copy defanged + clipboard failure, read-only, empty states, perf;
  Review-level: comparative bulk = identical PATCHes to the margin's, refused
  PATCH signalled + row reverted, shortcuts on the focused row, field wins).
- `npm run lint` and `npm run typecheck` (incl. `e2e/`) — clean.
- `npx playwright test e2e/triage.spec.ts` (via `scripts/check_browser_e2e.sh`) —
  see the PR for the run output: axe on `.tt-wrap` with no serious/critical
  violation, keyboard-only bulk over the filtered rows verified through the API,
  refused PATCH (403) signalled with the server copy unchanged, reader
  read-only + direct write 403 under `--auth local`.
- Full `npm test` — no failure (see the PR's GATE section).
