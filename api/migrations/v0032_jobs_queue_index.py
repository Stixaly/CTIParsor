"""Version 32: composite index on jobs(status, created_at) for queue claims (#1062).

`claim_next_queued` and queue depth/oldest-queued queries filter on `status`
and order by `created_at`.  `rebuild_jobs` already has `idx_rebuild_jobs_status`
from version 25; `jobs` had no index on `(status, created_at)` yet.
"""
from api.migrations import Migration, index_exists

MIGRATION = Migration(
    version=32,
    name="jobs_queue_index",
    store="jobs",
    description="jobs(status, created_at) index for queue claims (#1062)",
    is_applied=lambda conn: index_exists(conn, "idx_jobs_status_created"),
    statements=(
        "CREATE INDEX IF NOT EXISTS idx_jobs_status_created ON jobs (status, created_at)",
    ),
)
