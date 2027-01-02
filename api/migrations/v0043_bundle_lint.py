"""Version 43 — the consistency report of the stored bundle (#963).

`jobs.bundle_lint_json` is the report of pipeline/bundle_lint.py on `bundle_json`, written by the
statement that publishes the bundle, so it never describes another one.  `jobs.bundle_lint_counts`
is its number of findings per rule, which /metrics adds up without reading a report.  A bundle
stored before this version has neither: its report is computed when someone asks for it.
"""
from api.migrations import Migration, columns_exist

MIGRATION = Migration(
    version=43,
    name="bundle_lint",
    store="jobs",
    description="jobs.bundle_lint_json and jobs.bundle_lint_counts: the consistency report of the stored bundle",
    is_applied=lambda conn: columns_exist(conn, "jobs", "bundle_lint_json", "bundle_lint_counts"),
    statements=(
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS bundle_lint_json TEXT",
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS bundle_lint_counts JSONB",
    ),
)
