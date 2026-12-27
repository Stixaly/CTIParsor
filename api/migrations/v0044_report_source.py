"""Version 44 — the source of the report: publisher, address and reliability (#978).

`jobs.source_info_json` holds {"publisher", "url", "reliability", "origin"} (pipeline/report_source.py):
what the Report of the bundle says about the document it comes from.  It is written by a URL capture
(origin "page") or by the analyst on the review page (origin "analyst").  NULL when nothing is known,
and for every job created before this version.
"""
from api.migrations import Migration, column_exists

MIGRATION = Migration(
    version=44,
    name="report_source",
    store="jobs",
    description="jobs.source_info_json: the publisher, address and reliability of the source document",
    is_applied=lambda conn: column_exists(conn, "jobs", "source_info_json"),
    statements=(
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS source_info_json TEXT",
    ),
)
