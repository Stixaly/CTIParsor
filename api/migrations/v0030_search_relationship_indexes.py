"""Version 30 — the indexes the relationship search runs on (issue #1065).

`idx_relationships_source_lower` and `idx_relationships_target_lower` serve the
exact IoC match on a relationship's ends — `lower(source_value) = ...` and
`lower(target_value) = ...`, the predicates api/routes/search.py builds for a
relationship hit.

HASH indexes, not B-tree.  A B-tree index row is limited to 2704 bytes: a
relationship end longer than ~2700 characters fails its insert with
`index row size 2816 exceeds btree version 4 maximum 2704` (ProgramLimitExceeded),
which fails the worker's executemany batch for the whole job (api/worker.py) and
fails the upgrade of a database that already holds such a row, so the service does
not start.  A hash index stores a 4-byte hash of the expression value and has no
size limit: measured on the test database, a 200 000-character value inserts fine.
A hash index serves equality only — which is all the search route uses on these
expressions; the `strpos` substring arm is not index-served either way.

Measured on 10 000 relationships and 10 000 entities (median of 5 EXPLAIN ANALYZE
runs): the exact match on one relationship end is 2.9 ms without the source index
and 0.013 ms with the hash one, 3.4 ms without the target index and 0.011 ms with
it.  ORing the two exact matches — the equality half of the route's relationship
arm — the planner uses a BitmapOr of the two hash indexes: 0.029 ms against 5.6 ms
without.  The entities match is 2.6 ms without `idx_entities_value_lower` and
0.011 ms with its hash rebuild.  On 20 relationships (one small report) the
planner still seq-scans: the table is too small for an index to pay for itself, so
these matter only at scale.

They do NOT serve the search route's substring arm, and that arm still seq-scans:
the relationships arm ORs the two exact matches with `strpos(lower(...), ?) > 0`
substring matches, and no index answers a substring — measured, that arm seq-scans
all 10 000 rows (~11 ms) with these indexes in place, exactly as without them.
Known, accepted limit — the exact-IoC arms are what these indexes are for; the
substring arm keeps its scan until a trigram index is added (ADR-0053 chose
`to_tsvector` over `pg_trgm`).

The same 2704-byte defect sat in `idx_entities_value_lower` (version 23, a B-tree
on `entities (lower(value))`): this version drops it and rebuilds it in place as a
hash index under the same name.  Version 23 is not edited — an applied migration's
statements are checksummed, and editing them breaks deployed databases.  The
remaining known limit: a database still below version 23 that already holds an
entity value over 2704 bytes fails at version 23, before this version can replace
the index.

The issue also asked for `entities (job_id, accepted)` for the review-state counts
(`pipeline/bundle_export.py` `_STATE_COUNT_SQL`, `WHERE job_id = ?`).  It is not
built: measured on 10 000 entities across 500 jobs, that count runs in 0.049 ms on
the existing `idx_entities_job` and 0.052 ms with the composite (median of 5) — the
count also reads `held_reason`, which is not in the index, so there is no
index-only scan to win, and the index would cost every entity write.

Not `CONCURRENTLY`: ADR-0077 applies each version in ONE transaction (rollback on
any failure, checksum of the statements), and PostgreSQL refuses `CREATE INDEX
CONCURRENTLY` inside a transaction block, so the framework has no out-of-transaction
statement slot to offer.  `CREATE INDEX` takes a SHARE lock on its table (reads
continue, writes wait); since #1085 (PR #1101) `api/migrate.py` keeps
`lock_timeout = DB_MIGRATION_LOCK_TIMEOUT_S` in force across every migration
statement, so the build's wait for an open writer is bounded too — past the
timeout the statement fails with `LockNotAvailable` and this version rolls
back instead of waiting forever.  `DROP INDEX idx_entities_value_lower` takes an
ACCESS EXCLUSIVE lock on `entities`: reads AND writes of that table wait until the
version's transaction commits — the DROP and the hash rebuild are in the same
transaction.
"""
from typing import Any

from api.migrations import Migration

# The three search indexes this version owns, all of them hash, each on the
# expression below.  `is_applied` must see the index METHOD and EXPRESSION, not
# just the name: version 23's `idx_entities_value_lower` is a B-tree under the
# same name, and a hand-built index — a B-tree, or a hash on another column —
# would pass a name-only check while the version's real change is absent.
_HASH_INDEXES = {
    "idx_relationships_source_lower": "lower(source_value)",
    "idx_relationships_target_lower": "lower(target_value)",
    "idx_entities_value_lower": "lower(value)",
}


def _all_hash(conn: Any) -> bool:
    """True when every search index exists in the current schema as a hash index
    on the expression this version builds."""
    for name, expression in _HASH_INDEXES.items():
        row = conn.execute(
            "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = ?",
            (name,)).fetchone()
        if row is None or f"USING hash ({expression})" not in row["indexdef"]:
            return False
    return True


MIGRATION = Migration(
    version=30,
    name="search_relationship_indexes",
    store="jobs",
    description="Search indexes (#1065): hash indexes on relationships lower(source_value) / lower(target_value) "
                "for the exact IoC match, idx_entities_value_lower rebuilt as hash (2704-byte B-tree limit)",
    is_applied=_all_hash,
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_relationships_source_lower ON relationships USING hash (lower(source_value))",
        "CREATE INDEX IF NOT EXISTS idx_relationships_target_lower ON relationships USING hash (lower(target_value))",
        "DROP INDEX IF EXISTS idx_entities_value_lower",
        "CREATE INDEX idx_entities_value_lower ON entities USING hash (lower(value))",
    ),
)
