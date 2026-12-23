"""Version 36 — the on-demand inference test of the worker (ADR-0112 amendment, #1445).

`inference_tests` holds one row (`id` = 1): the API's single request for a test of the
text and the vision model, the worker that took it, when it started and finished, and
`result_json` the answer under its schema number, written after each step.  The request
is made with the database clock; the worker takes it and runs each step in a child
process (api/inference_test.py).  Process state, not report data: no key to `jobs`, and no
row of a report is written by it.  One new table, nothing else changes, so a worker of the
previous revision goes on; it never takes a request, and the API then keeps it queued.
Restarted, it refuses the newer database, as for any version (ADR-0077).
"""
from api.migrations import Migration, columns_exist, table_exists

MIGRATION = Migration(
    version=36,
    name="inference_tests",
    store="jobs",
    description="inference_tests: the on-demand test of the text and vision model, run by a worker",
    is_applied=lambda conn: (
        table_exists(conn, "inference_tests")
        and columns_exist(conn, "inference_tests", "id", "request_id", "requested_at", "worker_id",
                          "started_at", "finished_at", "result_json")),
    statements=(
        "CREATE TABLE IF NOT EXISTS inference_tests ("
        " id INTEGER PRIMARY KEY CHECK (id = 1), request_id TEXT NOT NULL, requested_at TEXT NOT NULL,"
        " worker_id TEXT, started_at TEXT, finished_at TEXT, result_json TEXT)",
    ),
)
