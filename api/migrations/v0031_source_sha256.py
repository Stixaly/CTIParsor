"""Version 31: fingerprints for exact import matches (#682).

Existing jobs stay NULL. The index is non-unique: an analyst can deliberately
import identical content again, and a rerun keeps its parent's fingerprint.
"""
from api.migrations import Migration, columns_exist, index_exists

MIGRATION = Migration(
    version=31,
    name="source_sha256",
    store="jobs",
    description="jobs.source_sha256: server-computed fingerprint for identical imports (#682)",
    is_applied=lambda conn: (
        columns_exist(conn, "jobs", "source_sha256") and index_exists(conn, "idx_jobs_source_sha256")
    ),
    statements=(
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS source_sha256 TEXT",
        "CREATE INDEX IF NOT EXISTS idx_jobs_source_sha256 "
        "ON jobs (source_sha256, created_at DESC, id DESC) WHERE source_sha256 IS NOT NULL",
    ),
)
