"""Version 34 — each queue loop publishes its LLM diagnostic; the API asks it to refresh (ADR-0112, #1442).

`worker_diagnostics` holds, per queue loop (`worker_id`, as in worker_heartbeats), the
last install diagnostic the loop computed from its own environment and its own probes
(role `worker`, api/queue_loop.py), with the database clock's time (`built_at`), and
`result_json` the answer under its schema number.  GET /api/llm/diagnostic reads it in
role `api`, where the API has no SDK of its own and must not judge the worker's.
`diagnostic_requests` holds the single refresh request of the API (`id` = 1), written
with the database clock; a worker publishes again when it is newer than its last answer.
A loop that stops cleanly deletes its row; a row without a worker_heartbeats row is
purged with the heartbeats.  Process state, not report data: no key to `jobs`.  Two new
tables, nothing else changes, so a worker of the previous revision that is running goes on; it
publishes nothing, and the API then reports it as pending.  Restarted, it refuses the
newer database, as for any version (ADR-0077)."""
from api.migrations import Migration, columns_exist, table_exists

MIGRATION = Migration(
    version=34,
    name="worker_diagnostics",
    store="jobs",
    description="worker_diagnostics and diagnostic_requests: the worker LLM diagnostic, published",
    is_applied=lambda conn: (
        table_exists(conn, "worker_diagnostics")
        and columns_exist(conn, "worker_diagnostics", "worker_id", "result_json", "built_at")
        and table_exists(conn, "diagnostic_requests")
        and columns_exist(conn, "diagnostic_requests", "id", "requested_at")),
    statements=(
        "CREATE TABLE IF NOT EXISTS worker_diagnostics ("
        " worker_id TEXT PRIMARY KEY, result_json TEXT NOT NULL, built_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS diagnostic_requests ("
        " id INTEGER PRIMARY KEY CHECK (id = 1), requested_at TEXT NOT NULL)",
    ),
)
