# ADR-0115: Paginated search in reports, with effective permissions and safe excerpts

**Status:** Accepted (2026-12-19; proposed 2026-12-06 — delivered on main: `GET /api/search`, migration v0023, `tests/test_search_api.py`)
**Date:** 2026-12-06
**Deciders:** maintainer
**Relates to:** ADR-0097 (one team, shared data — the permissions the search
respects), ADR-0053 (PostgreSQL only, `to_tsvector` over `pg_trgm`), issue
#688 (the feature), #694 (reuses `refang`, the same normalisation), ADR-0077
(the schema versioning the indexes go through)

## Context

Issue #688 (P2) asks for a paginated search across the reports, respecting
effective permissions, quotas, stable cursor pagination, escaped snippets, no
leak through counts or snippets, indexes justified by profiling, and a latency
target fixed after measurement.

What exists on 2026-12-06: `GET /api/jobs` lists the reports (paginated since
ADR-0097 item 20), each job's entities and relationships are listed per job,
and there is no cross-report search. ADR-0097 decided one team with shared
data: every user sees every report, roles limit what a user may do, and every
route is checked server-side. So the effective permission of a search is the
one of reading a report: `reader`.

The searchable fields are the ones really stored: `jobs.original_filename`,
`jobs.report_text`, `entities.value` / `.context` / `.mitre_id`,
`relationships.source_value` / `.target_value` / `.relationship_type`.
`jobs.bundle_json`, `llm_result_json` and the evidence columns are deliberately
out: they are derived or provenance, not the report's own text, and searching
them would answer with content the analyst never wrote.

Profiling on a disposable dedicated database (never the shared test one;
500 reports holding 40 MB of report text, 10 000 entities, 5 000
relationships, PostgreSQL 17.11, `EXPLAIN ANALYZE`):

- exact IoC `lower(value) = ...` on entities: **2.2 ms** as a sequential scan,
  **0.03 ms** with a btree index on `lower(value)`; the scan grows linearly with
  the entity count, the index does not.
- substring in `report_text` (`strpos`): **412 ms** for the 40 MB — the whole
  cost of a search page, growing with the stored volume.
- the rest of the fields (filenames, contexts, relationship rows): under 3 ms
  at that volume.

Post-index `EXPLAIN ANALYZE` of a full page (query `evil-needle-42[.]example[.]org`,
so two variants, `limit` 21, indexes in place): the page query runs as one
`UNION` arm per source and per match kind, and the full-text arm is a
`Bitmap Index Scan on idx_jobs_report_text_tsv` — **17 ms** for the whole page,
5 hits. The same query written as one big `OR` over the arms does **not** use
the GIN index (the `strpos` arms are not indexable, and an `OR` cannot mix a
bitmap scan with them) and detoasts every stored `report_text`: **6 388 ms**.
That shape is why the route builds the `UNION`, and why the match queries of a
20-hit page cost 12.5 ms (entities), 10.2 ms (relationships) and 35–61 ms per
variant (the `ts_headline` excerpts). Latency target therefore holds with the
indexes at any team-scale volume: a page is tens of milliseconds at 500
reports / 40 MB of text.

## Decisions

1. **The surface: `GET /api/search`, minimum role `reader`**
   (`api/auth/permissions.py`; `tests/test_auth_permissions.py` fails for an
   operation with no entry). It reads nothing `GET /api/jobs` and the job
   routes do not already read, so it adds no visibility: with `AUTH_MODE` on,
   an anonymous caller gets 401 and a reader gets the page; with
   `AUTH_MODE=off` it is open like the other reads.
2. **Matching.** Exact IoC, defanged or not: `lower(value) = lower(q)` or
   `= lower(refang(q))` on the three value columns above (`refang` from
   `pipeline/stage2_extraction.py`, the same normalisation #694 reuses; the
   pipeline stores values live, having refanged them). Full text: token
   full-text on `jobs.report_text` (`to_tsvector('simple', ...) @@
   plainto_tsquery(...)`), and case-insensitive substring (`strpos`, so `%`
   and `_` are literal — a hostile query cannot become a wildcard) on the
   other stored fields listed above.
3. **Pagination: keyset, like `GET /api/jobs`.** `created_at DESC, id DESC`;
   `X-Next-Cursor` holds the base64url JSON `[created_at, id]` of the last hit
   of the page; `limit` 1-100, default 20. A cursor names a position, not an
   offset: a report inserted between two pages is not repeated. A malformed
   cursor (not base64url JSON of two strings, a NUL or a lone surrogate in
   one) is 400.
4. **No leak through counts or snippets.** The answer is the page and the
   header — no total, no per-field count, no per-report match count. Each hit
   carries at most 5 matches; each snippet is at most 240 characters and is an
   excerpt of the stored text (report-text excerpts come from `ts_headline` and
   may omit characters around the matched terms). Snippets are plain text: the
   client renders them escaped (React does); the API never emits markup.
5. **Quotas.** `q` is 1-512 characters (422 beyond, 400 when blank after
   trimming or holding a NUL/lone surrogate). The route is rate-limited to
   **120 requests per minute per client**, keyed by the **socket address**
   (`request.client.host`, slowapi's `get_remote_address`): the key is never
   taken from `X-Forwarded-For` or any other header, so a client cannot
   choose or spoof its bucket. The consequence behind the nginx `proxy`
   profile is documented: every browser client shares the one bucket keyed by
   nginx's address, 120/min for the whole deployment (429 with `Retry-After`);
   direct clients (CLI, scripts, monitoring) each get their own. The limit
   exists because a search scans stored text.
6. **Indexes, migration 23** (`api/migrations/v0023_search_indexes.py`), both
   justified by the measurements above: `idx_entities_value_lower` on
   `entities (lower(value))`, and `idx_jobs_report_text_tsv`, a GIN expression
   index on `to_tsvector('simple', report_text)` — the same expression the
   route queries, so the planner uses it; plain indexes, no extension
   (ADR-0053 chose `to_tsvector` over `pg_trgm`, which would need a superuser
   to `CREATE EXTENSION` on every deployment). They are built with plain
   `CREATE INDEX`, not `CONCURRENTLY`: ADR-0077 applies each version in one
   transaction and PostgreSQL refuses `CONCURRENTLY` in a transaction block, so
   the framework offers no out-of-transaction slot. The build takes a `SHARE`
   lock on its table — reads continue, writes wait for the build, bounded by
   the migration session's `lock_timeout` (`DB_MIGRATION_LOCK_TIMEOUT_S`,
   600 s) and the per-schema advisory lock (`api/migrate.py`). Measured build
   window on the disposable database: 14 ms and 3.3 s (see
   [database-schema.md](../database-schema.md)).
7. **Latency target, fixed after the measurement:** a search page answers in
   under **500 ms** with up to ~1 000 stored reports (~100 MB of report text);
   measured 412 ms for 500 reports / 40 MB before the GIN index, which makes
   the full-text part independent of the stored volume, so the target holds
   with the index at any team-scale volume.
8. **Errors.** 400 blank/unstorable `q`, malformed cursor; 422 missing `q`,
   `q` over 512 characters, `limit` outside 1-100; 401/403 per the permission
   table; 429 past the rate limit. A query that matches nothing is 200 with an
   empty page.

## Alternatives rejected

- **`pg_trgm` GIN indexes for true substring search on `report_text`.** Rejected
  by ADR-0053 already: `CREATE EXTENSION` needs a superuser, which a host
  install's database user is not guaranteed to be; `to_tsvector` needs
  nothing. Token full-text on the report is the house choice (migration 5 did
  the same for rule bodies); exact IoC is the precise path for indicators.
- **Substring (`ILIKE`) on `report_text` with the GIN index.** Would need
  `pg_trgm`; without it the scan is the 412 ms above.
- **`OFFSET` pagination.** Unstable under concurrent inserts (a report arriving
  between pages shifts every later page); the keyset cursor is the pattern
  `GET /api/jobs` and `GET /api/audit` already use.
- **Returning a total count.** Refused by the issue: a count teaches the
  existence of matches beyond the page (and, under any future per-report
  restriction, beyond the caller's rights). The client walks cursors instead.
- **`LIKE` with escaped `%`/`_`.** Works, but `strpos` needs no escaping at all
  and no `%%` doubling for psycopg's placeholder scan; same cost.
- **Searching `bundle_json`, `llm_result_json`, the evidence columns.** Derived
  or provenance content, not the stored report text; out of the documented
  searchable set.

## Consequences

- A reader can find every report that mentions an IoC (defanged spelling
  included) or a word, page by page, with excerpts — the exploration function
  the V1 readiness list asked for after V1 (#688).
- The search is **4–5 queries per page**, whatever the page size: one page
  query (a `UNION` of arms — the shape that lets each arm use its index), one
  entity-match query, one relationship-match query, and one report-excerpt
  query **per query variant** — the defanged spelling of `q` is a second
  variant and adds its own excerpt query. Concurrent searches are independent
  reads (covered by `tests/test_search_api.py`).
- The two indexes add a small write cost at import time (the GIN index on
  `report_text` is maintained on each store) and disk proportional to the
  stored text; both were accepted for the read latency.
- The web UI gets a Search page (`/search`) that renders snippets as text and
  walks `X-Next-Cursor` with a "more" button.
- Not in 1.0's scope, left open: a `type`/`tags` filter (#689 is optional and
  absent), ranking (results are newest first, not by relevance), and search in
  the STIX bundle or the LLM result.
