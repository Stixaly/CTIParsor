"""Version 39 — the counters of the API's rate limits (#1577).

`rate_limits` holds one row per limited route and caller while its window is open: the
number of requests and when the window ends, on the database clock.  The counters lived in
the memory of each API process, so a quota was multiplied by the number of processes and a
restart gave it back.  Process state, not report data: UNLOGGED, so a write costs no WAL,
and a crash of PostgreSQL empties it.  `key` holds a user id or a client address; the row
is deleted once its window is over.  One new table, nothing else changes.
"""
from api.migrations import Migration, columns_exist, table_exists

MIGRATION = Migration(
    version=39,
    name="rate_limits",
    store="jobs",
    description="rate_limits: the counters of the rate limits, shared by the API processes",
    is_applied=lambda conn: (
        table_exists(conn, "rate_limits")
        and columns_exist(conn, "rate_limits", "key", "hits", "expires_at")),
    statements=(
        "CREATE UNLOGGED TABLE IF NOT EXISTS rate_limits ("
        " key TEXT PRIMARY KEY, hits INTEGER NOT NULL, expires_at DOUBLE PRECISION NOT NULL)",
    ),
)
