"""Version 24 — `rebuild_jobs`, the queue of pending bundle rebuilds (issue #1063).

`POST /api/jobs/{id}/finalize` no longer rebuilds Stages 4+5 inside the request:
it records one row here and answers 202, and the queue loop (api/queue_loop.py,
ADR-0046) claims the row and runs the rebuild in a worker process, exactly as it
claims a `queued` job.  One row per job (`job_id` is the primary key), so a
burst of finalize requests coalesces into one rebuild: the upsert keeps the
highest `requested_revision` and the latest `quick`/`mode`.

| Column | Meaning |
|---|---|
| `job_id` | the job to rebuild (primary key: one pending rebuild per job) |
| `requested_revision` | the job's `review_revision` when the request arrived, at least — `GREATEST` on conflict |
| `status` | `pending` → `running` (claimed, lease held) → `done` or `failed`; a request that arrives while
|            | one runs bumps the row, and the running worker re-queues it when its build finishes |
| `worker_id` / `heartbeat_at` | the lease of the claim, as on `jobs` (ADR-0046): a `running` row whose
|            | heartbeat is older than WORKER_LEASE_TIMEOUT_S is requeued by `requeue_orphan_rebuilds` |
| `attempts` | claims, as on `jobs`; `REBUILD_MAX_ATTEMPTS` of them fail the row |
| `created_at` | when the row was first written |
| `quick` / `mode` | the rebuild to run: `quick` (the auto-finalize leaves the status alone, the Finalize
|            | button completes the job) and the export mode (ADR-0111); the latest request wins |
| `result` | how the last run ended: `published`, `invalid`, `overtaken`, `refused`, `job-deleted` or `error: …` |

`result` is process bookkeeping, not report data: no table of the reports
refers to it, so an older release that does not write it keeps working (it just
never queues a rebuild).  Rows whose job is deleted are removed with it
(`_delete_job`) and by the orphan sweep."""
from api.migrations import Migration, columns_exist, tables_exist

MIGRATION = Migration(
    version=25,
    name="rebuild_jobs",
    store="jobs",
    description="rebuild_jobs: the queue of async bundle rebuilds (POST /finalize answers 202, #1063)",
    is_applied=lambda conn: (
        tables_exist(conn, "rebuild_jobs")
        and columns_exist(conn, "rebuild_jobs", "job_id", "requested_revision", "status", "worker_id",
                          "heartbeat_at", "attempts", "created_at", "quick", "mode", "result")),
    statements=(
        "CREATE TABLE IF NOT EXISTS rebuild_jobs ("
        " job_id TEXT PRIMARY KEY,"
        " requested_revision BIGINT NOT NULL DEFAULT 0,"
        " status TEXT NOT NULL DEFAULT 'pending'"
        "   CHECK (status IN ('pending','running','done','failed')),"
        " worker_id TEXT,"
        " heartbeat_at TEXT,"
        " attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),"
        " created_at TEXT NOT NULL,"
        " quick INTEGER NOT NULL DEFAULT 1 CHECK (quick IN (0,1)),"
        " mode TEXT,"
        " result TEXT)",
        "CREATE INDEX IF NOT EXISTS idx_rebuild_jobs_status ON rebuild_jobs (status, created_at)",
    ),
)
