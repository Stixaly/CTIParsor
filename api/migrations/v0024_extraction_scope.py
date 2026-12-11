"""Version 24 — the STIX types a report extracts (ADR-0117, lot 2).

`jobs.extraction_scope_json` is the scope an analyst chose when the report was imported:
NULL, or the JSON `{"preset": "iocs|technical|threat-profile|custom", "types": [sorted STIX
types]}` that `resolve_extraction_scope` (api/routes/_common.py) writes.  The worker reads it
into `Document.extraction_types`, and Finalize reads it to build no Indicator when the scope
leaves it out.

NULL means every type.  The "everything" preset, and a set covering every type offered, are
never stored: they are NULL.  Existing rows stay NULL, since a job of before extracted
everything."""
from api.migrations import Migration, columns_exist

MIGRATION = Migration(
    version=24,
    name="extraction_scope",
    store="jobs",
    description="jobs.extraction_scope_json: the STIX types the report extracts, NULL = every type (ADR-0117)",
    is_applied=lambda conn: columns_exist(conn, "jobs", "extraction_scope_json"),
    statements=(
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS extraction_scope_json TEXT",
    ),
)
