"""Version 28 — the assertion status of a relationship, as AssertionStatus
JSON (ADR-0119, issue #954): polarity (affirmed/denied), modality
(certain/probable/hypothetical + the founding word), epoch (current/past) and
source (report/named_third_party + the named party).  A denied relationship
stays in the bundle, marked — the status is what says so.

Nullable, expand-then-contract (ADR-0077): a row written before this version,
or by a worker whose INSERT does not list the column yet, keeps NULL and is
read as the explicit default (affirmed/certain/current/report) — see
`models.schemas.assertion_from_json`."""
from api.migrations import Migration, column_exists

MIGRATION = Migration(
    version=28,
    name="assertion",
    store="jobs",
    description="relationships.assertion_json",
    is_applied=lambda conn: column_exists(conn, "relationships", "assertion_json"),
    statements=(
        "ALTER TABLE relationships ADD COLUMN IF NOT EXISTS assertion_json TEXT",
    ),
)
