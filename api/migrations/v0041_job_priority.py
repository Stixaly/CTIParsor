"""Version 41 — the priority of a report in the queue (#683).

`jobs.priority` is 0 (low), 1 (normal) or 2 (high).  `jobs.queue_from` is the time the queue
takes the report from, when it is not `created_at`: earlier for a high one, later for a low
one (pipeline/queue_priority.py).  Every existing report is normal and keeps its place.
"""
from api.migrations import Migration, columns_exist

MIGRATION = Migration(
    version=41,
    name="job_priority",
    store="jobs",
    description="jobs.priority and jobs.queue_from: the place of a report in the queue",
    is_applied=lambda conn: columns_exist(conn, "jobs", "priority", "queue_from"),
    statements=(
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS priority SMALLINT NOT NULL DEFAULT 1 "
        "CHECK (priority BETWEEN 0 AND 2)",
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS queue_from TEXT",
    ),
)
