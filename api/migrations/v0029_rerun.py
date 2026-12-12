"""Version 29 — a rerun is a child job (issue #690 / #687).

`POST /api/jobs/{id}/rerun` does not touch the original job — it stays
consultable, never deleted — it creates a NEW `jobs` row that re-runs the same
sources and keeps the link to its parent:

- `parent_job_id` — the job this one re-runs (NULL for every job created by an
  upload/ingest).  No foreign key on purpose: deleting a parent must NOT delete
  its reruns — the history stays (#690).
- `run_label` — the analyst's label of this run ("baseline v2", …), NULL when
  none was given.
- `run_config_overrides_json` — the validated `run_config_overrides` of the
  rerun request (api/run_config_overrides.py): a JSON object whose keys are all
  in the allow-list, applied to the worker subprocess's environment only.  NULL
  when the rerun changed nothing.
- `inherit_decisions` — 1 when the rerun took the parent's review decisions over
  (the request's explicit `inherit_decisions: true`, never the default): the
  worker re-applies them to the rows it re-extracts, by semantic identity,
  journaled as origin `inherited`.  0 by default.


The index serves "every rerun of this job" (the job page's history)."""
from api.migrations import Migration, columns_exist, index_exists

MIGRATION = Migration(
    version=29,
    name="rerun",
    store="jobs",
    description="jobs.parent_job_id / run_label / run_config_overrides_json / inherit_decisions: a rerun is a "
                "child job of the one it re-runs (#690, #687)",
    is_applied=lambda conn: (
        columns_exist(conn, "jobs", "parent_job_id", "run_label", "run_config_overrides_json", "inherit_decisions")
        and index_exists(conn, "idx_jobs_parent")
    ),
    statements=(
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS parent_job_id TEXT",
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS run_label TEXT",
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS run_config_overrides_json TEXT",
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS inherit_decisions INTEGER NOT NULL DEFAULT 0 "
        "CHECK (inherit_decisions IN (0,1))",
        "CREATE INDEX IF NOT EXISTS idx_jobs_parent ON jobs (parent_job_id)",
    ),
)
