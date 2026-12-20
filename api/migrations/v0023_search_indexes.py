"""Version 23 — the indexes the report search runs on (ADR-0115, issue #688).

`idx_entities_value_lower` serves the exact IoC match (`lower(value) = ...`):
measured on 10 000 entities, the equality scan is 2.2 ms without the index
and 0.03 ms with it, and the scan grows linearly with the entity count while
the index does not.  `idx_jobs_report_text_tsv` serves the full-text match
(`to_tsvector('simple', report_text) @@ plainto_tsquery(...)`): measured on
500 reports holding 40 MB of report text, the substring scan of that column
alone is 412 ms per query, which is the whole cost of a search page — the
GIN index makes it independent of the stored volume.  Both are plain
expression/btree indexes: no extension (ADR-0053 chose `to_tsvector` over
`pg_trgm`), and `to_tsvector('simple', NULL)` is NULL, which GIN skips, so
jobs without a stored text stay out of the index.  The expression matches
the one the route queries, so the planner uses the index.

Not `CONCURRENTLY`: ADR-0077 applies each version in ONE transaction (rollback
on any failure, checksum of the statements), and PostgreSQL refuses
`CREATE INDEX CONCURRENTLY` inside a transaction block, so the framework has
no out-of-transaction statement slot to offer.  The build therefore takes a
SHARE lock on its table — reads continue, writes wait for the build; measured
on the disposable profiling database (500 reports / 40 MB of report text,
10 000 entities): 14 ms for `idx_entities_value_lower`, 3.3 s for
`idx_jobs_report_text_tsv`.  Since #1085 (PR #1101) `api/migrate.py` keeps
`lock_timeout = DB_MIGRATION_LOCK_TIMEOUT_S` in force across every migration
statement, so this build's wait for an open writer is bounded too: past the
timeout the statement fails with `LockNotAvailable` and this version rolls
back instead of waiting forever.
"""
from api.migrations import Migration, indexes_exist

MIGRATION = Migration(
    version=23,
    name="search_indexes",
    store="jobs",
    description="Search indexes (ADR-0115, #688): entities (lower(value)) for the exact IoC match, "
                "jobs GIN to_tsvector('simple', report_text) for the full-text match",
    is_applied=lambda conn: indexes_exist(conn, "idx_entities_value_lower", "idx_jobs_report_text_tsv"),
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_entities_value_lower ON entities (lower(value))",
        "CREATE INDEX IF NOT EXISTS idx_jobs_report_text_tsv ON jobs USING GIN (to_tsvector('simple', report_text))",
    ),
)
