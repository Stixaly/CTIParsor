"""Version 35 — administrable settings and the settings each job was submitted under (issue #1447, ADR-0148).

`admin_setting_revisions` holds one row per revision of the administrable LLM
settings (api/admin_settings.py): `values_json` is the COMPLETE set of
overrides at that point, `{}` meaning the deployment's own values.  The table
is append-only: a trigger refuses an UPDATE or a DELETE, so the history is the
history.  `revision` is an identity, so a number is never reused.

`jobs.settings_revision` and `jobs.settings_json` are the revision a job was
submitted under and its values, written in the job's own INSERT (start_job,
rerun).  Both are NULL for a job created before this version, or while no
revision exists: such a job runs with the deployment's values, as it always did.
No backfill.
"""
from api.migrations import Migration, columns_exist, table_exists, trigger_exists

MIGRATION = Migration(
    version=35,
    name="admin_settings",
    store="jobs",
    description="admin_setting_revisions (append-only revisions of the administrable LLM settings) and "
                "jobs.settings_revision / settings_json (#1447, ADR-0148)",
    is_applied=lambda conn: (
        table_exists(conn, "admin_setting_revisions")
        and columns_exist(conn, "jobs", "settings_revision", "settings_json")
        and trigger_exists(conn, "admin_setting_revisions_append_only")
    ),
    statements=(
        "CREATE TABLE IF NOT EXISTS admin_setting_revisions ("
        "revision BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
        "values_json TEXT NOT NULL, "
        "author_id TEXT, "
        "reason TEXT NOT NULL DEFAULT '', "
        "created_at TEXT NOT NULL)",
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS settings_revision BIGINT",
        "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS settings_json TEXT",
        # The function names the table through the schema of the search_path, like bump_review_revision (v0012).
        """CREATE OR REPLACE FUNCTION forbid_admin_setting_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'admin_setting_revisions is append-only';
END
$$""",
        "CREATE OR REPLACE TRIGGER admin_setting_revisions_append_only BEFORE UPDATE OR DELETE "
        "ON admin_setting_revisions FOR EACH ROW EXECUTE FUNCTION forbid_admin_setting_change()",
    ),
)
