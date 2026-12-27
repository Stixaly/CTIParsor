"""Version 40 — the PAP ceiling of an OpenCTI destination (#677).

`export_destinations.max_pap` is the most restrictive PAP a destination accepts, beside
`max_tlp`.  The destinations that exist get AMBER: before this version the PAP of a report
was not read at all, so a PAP:RED report could leave.  From now on it is refused, unless an
administrator registers the destination again with `max_pap` RED.
"""
from api.migrations import Migration, column_exists

MIGRATION = Migration(
    version=40,
    name="destination_pap",
    store="jobs",
    description="export_destinations.max_pap: the most restrictive PAP a destination accepts",
    is_applied=lambda conn: column_exists(conn, "export_destinations", "max_pap"),
    statements=(
        "ALTER TABLE export_destinations ADD COLUMN IF NOT EXISTS max_pap TEXT NOT NULL DEFAULT 'AMBER' "
        "CHECK (max_pap IN ('WHITE','GREEN','AMBER','RED'))",
    ),
)
