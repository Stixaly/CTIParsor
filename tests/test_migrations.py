"""api.migrate and api/migrations (ADR-0077): a database at any version since
the first PostgreSQL job store is brought to the current one, once, at start.

Every test gets its own empty schema; `_legacy` builds the schema init_db()
produced before versioning (tests/fixtures/schema_before_adr0077.json) or the
schema of an older deployment, version by version, without a version table —
the databases already in the field."""
from __future__ import annotations

import importlib
import json
import os
import re
import threading
from pathlib import Path
from uuid import uuid4

import pytest

from api import migrate
from api import migrations as history
from api.db_backend import PgConnection

_FIXTURE = Path(__file__).parent / "fixtures" / "schema_before_adr0077.json"
# The last version init_db() had built when ADR-0077 froze it; every version
# after it exists only as a migration.
_FROZEN_AT = 9


@pytest.fixture()
def schema():
    """An empty PostgreSQL schema and a connection whose search_path is it."""
    import psycopg

    url = (os.getenv("CTIPARSOR_TEST_DATABASE_URL") or "").strip()
    if not url:
        pytest.fail("CTIPARSOR_TEST_DATABASE_URL is required (ADR-0053)")
    name = "m_" + uuid4().hex[:12]
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{name}"')
    conns: list[PgConnection] = []

    def connect() -> PgConnection:
        c = PgConnection(url, schema=name)
        conns.append(c)
        return c

    yield connect
    for c in conns:
        c.close()
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(f'DROP SCHEMA "{name}" CASCADE')


def _run(conn: PgConnection, statements) -> None:
    for s in statements:
        conn.execute_script(s)


def _legacy_before_adr0077(conn: PgConnection) -> None:
    """What init_db() left in every database created before ADR-0077."""
    frozen = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    _run(conn, frozen["rules"])
    _run(conn, frozen["jobs"])


def _legacy_at(conn: PgConnection, version: int) -> None:
    """A deployment stopped at `version`, as the idempotent DDL list left it."""
    for mg in history.load()[:version]:
        _run(conn, mg.statements)


def _versioned_at(conn: PgConnection, version: int) -> None:
    """A deployment stopped at `version` WITH its schema_migrations records:
    the versioned production upgrade path, as opposed to `_legacy_at`'s
    unversioned one."""
    _legacy_at(conn, version)
    conn.execute_script(migrate._VERSION_TABLE_DDL)
    for mg in history.load()[:version]:
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum, how, applied_at, duration_ms) "
            "VALUES (?,?,?,?,?,?)",
            (mg.version, mg.name, mg.checksum, "applied", "2026-01-01T00:00:00+00:00", 0))


def _shape(conn: PgConnection) -> dict:
    """Tables, columns, constraints and indexes of the schema, order-free."""
    cols = conn.execute(
        "SELECT table_name, column_name, data_type, is_nullable, column_default, is_generated, "
        "generation_expression FROM information_schema.columns WHERE table_schema = current_schema() "
        "AND table_name <> 'schema_migrations'").fetchall()
    cons = conn.execute(
        "SELECT c.relname, x.contype, pg_get_constraintdef(x.oid) FROM pg_constraint x "
        "JOIN pg_class c ON c.oid = x.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = current_schema() AND c.relname <> 'schema_migrations'").fetchall()
    idx = conn.execute(
        "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema() "
        "AND tablename <> 'schema_migrations'").fetchall()
    return {
        "columns": sorted(tuple(r) for r in cols),
        "constraints": sorted(tuple(r) for r in cons),
        # the schema name differs between two test schemas
        "indexes": sorted((r[0], re.sub(r" ON \S+\.", " ON ", r[1])) for r in idx),
    }


def _records(conn: PgConnection) -> list[tuple[int, str]]:
    return [(r["version"], r["how"]) for r in
            conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()]


# ── The history itself ───────────────────────────────────────────────────────

def test_the_history_is_one_unbroken_line_from_the_first_job_store():
    known = history.load()
    assert [m.version for m in known] == list(range(1, len(known) + 1))
    assert known[0].name == "job_store" and len(known) >= 9
    assert len({m.name for m in known}) == len(known)
    assert all(m.statements or m.data for m in known)
    assert history.latest_version() == len(known)


def test_each_migration_docstring_names_its_own_version():
    """A docstring that opens with another version's number sends a reader to the
    wrong migration (v0025 opened with "Version 24", #1065 review)."""
    wrong = []
    for mg in history.load():
        module = importlib.import_module(f"api.migrations.v{mg.version:04d}_{mg.name}")
        first_line = (module.__doc__ or "").split("\n", 1)[0]
        found = re.match(r"Version (\d+)\b", first_line)
        if not found or int(found.group(1)) != mg.version:
            wrong.append((mg.version, first_line))
    assert wrong == []


def test_the_import_scripts_get_each_store_from_the_history():
    rules, jobs = history.store_statements("rules"), history.store_statements("jobs")
    assert any(s.startswith("CREATE TABLE IF NOT EXISTS detection_rules") for s in rules)
    assert any(s.startswith("CREATE TABLE IF NOT EXISTS jobs") for s in jobs)
    assert not any("detection_rules" in s for s in jobs)


# ── From an empty database ───────────────────────────────────────────────────

def test_an_empty_database_gets_every_version_then_nothing(schema):
    conn = schema()
    report = migrate.upgrade(conn)
    target = history.latest_version()
    assert (report.before, report.after) == (0, target)
    assert report.applied == list(range(1, target + 1)) and report.recognised == []
    assert _records(conn) == [(v, "applied") for v in range(1, target + 1)]

    again = migrate.upgrade(conn)
    assert again.applied == [] and again.recognised == [] and again.before == target


def test_the_history_builds_the_schema_init_db_built_before_versioning(schema):
    built, frozen = schema(), schema()
    _legacy_at(built, _FROZEN_AT)
    _legacy_before_adr0077(frozen)
    assert _shape(built) == _shape(frozen)


# ── From a database already in the field ─────────────────────────────────────

def test_a_database_from_before_versioning_is_recognised_not_rebuilt(schema):
    conn = schema()
    _legacy_before_adr0077(conn)
    conn.execute("INSERT INTO jobs (id, original_filename, created_at, updated_at) VALUES ('j1','r.pdf','t','t')")
    report = migrate.upgrade(conn)
    target = history.latest_version()
    assert report.recognised == list(range(1, _FROZEN_AT + 1))
    assert report.applied == list(range(_FROZEN_AT + 1, target + 1))
    assert _records(conn) == ([(v, "recognised") for v in range(1, _FROZEN_AT + 1)]
                              + [(v, "applied") for v in range(_FROZEN_AT + 1, target + 1)])
    assert conn.execute("SELECT count(*) AS n FROM jobs").fetchone()["n"] == 1


@pytest.mark.parametrize("stopped_at", range(1, history.latest_version()))
def test_a_deployment_stopped_at_any_version_is_brought_up_to_date(schema, stopped_at):
    old, fresh = schema(), schema()
    _legacy_at(old, stopped_at)
    # Rows as a deployment at that version wrote them: from version 6 on, every
    # write path stamps who decided.
    origin = "'human'" if stopped_at >= 6 else "NULL"
    with_origin = ", decision_origin" if stopped_at >= 6 else ""
    old.execute("INSERT INTO jobs (id, original_filename, created_at, updated_at) VALUES ('j1','r.pdf','t','t')")
    old.execute(f"INSERT INTO entities (id, job_id, value, entity_type, accepted{with_origin}) "
                f"VALUES ('e1','j1','APT29','threat_actor',1{', ' + origin if with_origin else ''})")
    old.execute(f"INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
                f"accepted{with_origin}) VALUES ('r1','j1','APT29','uses','SUNBURST',1"
                f"{', ' + origin if with_origin else ''})")

    report = migrate.upgrade(old)
    target = history.latest_version()
    assert report.recognised == list(range(1, stopped_at + 1))
    assert report.applied == list(range(stopped_at + 1, target + 1))
    assert _records(old)[-1] == (target, "applied")

    migrate.upgrade(fresh)
    assert _shape(old) == _shape(fresh)
    # The data came through; version 6's backfill reached the decisions made
    # before it, and left alone those that had an origin.
    expected = "human" if stopped_at >= 6 else "legacy"
    assert old.execute("SELECT decision_origin FROM entities WHERE id='e1'").fetchone()["decision_origin"] == expected
    assert old.execute("SELECT decision_origin FROM relationships WHERE id='r1'").fetchone()["decision_origin"] \
        == expected


def test_a_recognised_version_whose_backfill_had_not_run_is_applied(schema):
    """Version 6's check covers its data: columns present but decisions left
    without an origin means the version is not there yet."""
    conn = schema()
    _legacy_at(conn, 6)
    conn.execute("INSERT INTO jobs (id, original_filename, created_at, updated_at) VALUES ('j1','r.pdf','t','t')")
    conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted) "
                 "VALUES ('e1','j1','APT29','threat_actor',1)")
    report = migrate.upgrade(conn)
    assert 6 in report.applied and report.recognised == [1, 2, 3, 4, 5]
    assert conn.execute("SELECT decision_origin FROM entities").fetchone()["decision_origin"] == "legacy"


def test_version_12_starts_every_job_at_revision_0_and_counts_the_writes_after_it(schema):
    conn = schema()
    _legacy_at(conn, 11)
    conn.execute("INSERT INTO jobs (id, original_filename, created_at, updated_at) VALUES ('j1','r.pdf','t','t')")
    conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, decision_origin) "
                 "VALUES ('e1','j1','APT29','threat_actor',1,'human')")
    assert not history.triggers_exist(conn, "entities_review_revision")

    report = migrate.upgrade(conn)

    assert 12 in report.applied and report.recognised == list(range(1, 12))
    assert history.triggers_exist(conn, "entities_review_revision", "relationships_review_revision")
    job = conn.execute("SELECT review_revision, bundle_review_revision, bundle_build_json FROM jobs").fetchone()
    assert tuple(job) == (0, None, None)                             # no backfill: the rows before it are revision 0
    conn.execute("UPDATE entities SET accepted = 0 WHERE id = 'e1'")
    assert conn.execute("SELECT review_revision FROM jobs").fetchone()["review_revision"] == 1


def test_version_13_leaves_every_existing_job_in_full_mode_and_every_row_without_a_baseline_status(schema):
    conn = schema()
    _legacy_at(conn, 12)
    conn.execute("INSERT INTO jobs (id, original_filename, created_at, updated_at) VALUES ('j1','r.pdf','t','t')")
    conn.execute("INSERT INTO entities (id, job_id, value, entity_type) VALUES ('e1','j1','APT29','threat_actor')")
    conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
                 "VALUES ('r1','j1','APT29','uses','SUNBURST')")
    assert not history.table_exists(conn, "job_baselines")

    report = migrate.upgrade(conn)

    assert 13 in report.applied
    assert conn.execute("SELECT pipeline_mode FROM jobs").fetchone()["pipeline_mode"] == "full"
    for table in ("entities", "relationships"):
        row = conn.execute(f"SELECT enrichment_status, baseline_stix_id FROM {table}").fetchone()
        assert tuple(row) == (None, None)
    conn.execute("INSERT INTO job_baselines (job_id, sha256, size_bytes, bundle_json, index_json, intake_json, "
                 "created_at, updated_at) VALUES ('j1','abc',2,'{}','{}','{}','t','t')")
    stored = conn.execute("SELECT report_id, validated FROM job_baselines").fetchone()
    assert tuple(stored) == (None, 0)                                # a worker of the previous revision still inserts
    with pytest.raises(Exception, match="job_baselines_job_id_fkey"):
        conn.execute("INSERT INTO job_baselines (job_id, sha256, size_bytes, bundle_json, index_json, intake_json, "
                     "created_at, updated_at) VALUES ('nobody','abc',2,'{}','{}','{}','t','t')")
    conn.execute("DELETE FROM jobs WHERE id='j1'")
    assert conn.execute("SELECT COUNT(*) AS n FROM job_baselines").fetchone()["n"] == 0     # the key cascades


def test_version_14_adds_an_empty_worker_table_and_leaves_a_running_job_with_its_worker(schema):
    conn = schema()
    _legacy_at(conn, 13)
    conn.execute("INSERT INTO jobs (id, original_filename, status, worker_id, heartbeat_at, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','processing','old-worker:7:a1b2c3','t','t','t')")
    assert not history.table_exists(conn, "worker_heartbeats")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(14, history.latest_version() + 1)) and report.recognised == list(range(1, 14))
    assert conn.execute("SELECT COUNT(*) AS n FROM worker_heartbeats").fetchone()["n"] == 0
    job = conn.execute("SELECT status, worker_id, heartbeat_at FROM jobs").fetchone()
    assert tuple(job) == ("processing", "old-worker:7:a1b2c3", "t")   # the previous revision's worker keeps it
    conn.execute("INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, "
                 "heartbeat_at) VALUES ('w1','worker',1,'0.3.0','t','t')")
    with pytest.raises(Exception, match="worker_heartbeats_pkey"):
        conn.execute("INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, "
                     "heartbeat_at) VALUES ('w1','worker',1,'0.3.0','t','t')")


def test_version_15_adds_a_nullable_column_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 14)
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','completed','t','t')")
    assert not history.column_exists(conn, "jobs", "resolved_types_json")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(15, history.latest_version() + 1)) and report.recognised == list(range(1, 15))
    assert conn.execute("SELECT resolved_types_json FROM jobs").fetchone()["resolved_types_json"] is None
    conn.execute("UPDATE jobs SET resolved_types_json='[]' WHERE id='j1'")
    for statement in history.load()[14].statements:                   # run again: nothing breaks, nothing is lost
        conn.execute(statement)
    assert conn.execute("SELECT resolved_types_json FROM jobs").fetchone()["resolved_types_json"] == "[]"
    assert migrate.upgrade(conn).applied == []


def test_version_16_marks_the_inherited_techniques_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 15)
    conn.execute("INSERT INTO rule_techniques (rule_id, technique_id) VALUES ('r1','T1048')")
    assert not history.column_exists(conn, "rule_techniques", "propagated")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(16, history.latest_version() + 1)) and report.recognised == list(range(1, 16))
    assert conn.execute("SELECT propagated FROM rule_techniques").fetchone()["propagated"] == 0   # an old row: its own
    conn.execute("UPDATE rule_techniques SET propagated=1")
    for statement in history.load()[15].statements:                   # run again: nothing breaks, nothing is lost
        conn.execute(statement)
    assert conn.execute("SELECT propagated FROM rule_techniques").fetchone()["propagated"] == 1
    assert migrate.upgrade(conn).applied == []


def test_version_18_adds_the_account_tables_and_a_nullable_owner_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 17)
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','completed','t','t')")
    assert not history.column_exists(conn, "jobs", "imported_by")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(18, history.latest_version() + 1)) and report.recognised == list(range(1, 18))
    for table in ("users", "sessions", "api_tokens", "login_failures"):
        assert conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"] == 0
    owner = conn.execute("SELECT imported_by FROM jobs").fetchone()["imported_by"]
    assert owner is None                                              # no owner: only an admin deletes it
    conn.execute("INSERT INTO users (id, username, auth_source, role, created_at) "
                 "VALUES ('u1','alice','local','analyst','t')")
    assert tuple(conn.execute("SELECT display_name, disabled FROM users").fetchone()) == ("", 0)
    with pytest.raises(Exception, match="users_username_key"):
        conn.execute("INSERT INTO users (id, username, auth_source, role, created_at) "
                     "VALUES ('u2','alice','local','reader','t')")
    with pytest.raises(Exception, match="users_role_check"):
        conn.execute("INSERT INTO users (id, username, auth_source, role, created_at) "
                     "VALUES ('u3','bob','local','root','t')")
    conn.execute("INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, expires_at, last_seen_at) "
                 "VALUES ('h','u1','c','t','t','t')")
    conn.execute("INSERT INTO api_tokens (id, user_id, name, token_hash, created_at, expires_at) "
                 "VALUES ('k1','u1','ci','h1','t','t')")
    with pytest.raises(Exception, match="api_tokens_token_hash_key"):
        conn.execute("INSERT INTO api_tokens (id, user_id, name, token_hash, created_at, expires_at) "
                     "VALUES ('k2','u1','ci','h1','t','t')")
    conn.execute("DELETE FROM users WHERE id='u1'")                   # the account takes its sessions and tokens
    assert conn.execute("SELECT COUNT(*) AS n FROM sessions").fetchone()["n"] == 0
    assert conn.execute("SELECT COUNT(*) AS n FROM api_tokens").fetchone()["n"] == 0
    for statement in history.load()[17].statements:                   # run again: nothing breaks, nothing is lost
        conn.execute(statement)
    assert conn.execute("SELECT COUNT(*) AS n FROM jobs").fetchone()["n"] == 1


def test_version_20_adds_the_audit_table_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 19)
    assert not history.table_exists(conn, "audit_events")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(20, history.latest_version() + 1)) and report.recognised == list(range(1, 20))
    assert conn.execute("SELECT COUNT(*) AS n FROM audit_events").fetchone()["n"] == 0
    conn.execute("INSERT INTO audit_events (at, auth, route, outcome) VALUES ('t','none','/api/x','refused')")
    with pytest.raises(Exception, match="audit_events_outcome_check"):
        conn.execute("INSERT INTO audit_events (at, auth, route, outcome) VALUES ('t','none','/api/x','maybe')")
    with pytest.raises(Exception, match="audit_events_auth_check"):
        conn.execute("INSERT INTO audit_events (at, auth, route, outcome) VALUES ('t','root','/api/x','ok')")
    for statement in history.load()[19].statements:                   # run again: nothing breaks, nothing is lost
        conn.execute(statement)
    assert conn.execute("SELECT COUNT(*) AS n FROM audit_events").fetchone()["n"] == 1
    assert migrate.upgrade(conn).applied == []


def test_version_23_adds_the_search_indexes_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 22)
    assert not history.index_exists(conn, "idx_entities_value_lower")
    assert not history.index_exists(conn, "idx_jobs_report_text_tsv")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(23, history.latest_version() + 1)) and report.recognised == list(range(1, 23))
    assert report.applied == list(range(23, history.latest_version() + 1)) \
        and report.recognised == list(range(1, 23))
    assert history.index_exists(conn, "idx_entities_value_lower")
    assert history.index_exists(conn, "idx_jobs_report_text_tsv")
    # the full-text index is a GIN one on the same expression the search route queries
    definition = conn.execute(
        "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_jobs_report_text_tsv'"
    ).fetchone()["indexdef"]
    assert "gin" in definition.lower() and "to_tsvector('simple'::regconfig, report_text)" in definition
    for statement in history.load()[22].statements:                   # run again: nothing breaks
        conn.execute(statement)
    assert migrate.upgrade(conn).applied == []


def test_version_24_adds_the_extraction_scope_null_for_every_job_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 23)
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','completed','t','t')")
    assert not history.column_exists(conn, "jobs", "extraction_scope_json")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(24, history.latest_version() + 1)) and report.recognised == list(range(1, 24))
    assert conn.execute("SELECT extraction_scope_json FROM jobs").fetchone()["extraction_scope_json"] is None
def test_version_25_adds_rebuild_jobs_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 24)
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','for_review','t','t')")
    assert not history.table_exists(conn, "rebuild_jobs")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(25, history.latest_version() + 1)) and report.recognised == list(range(1, 25))
    assert history.tables_exist(conn, "rebuild_jobs")
    assert history.columns_exist(conn, "rebuild_jobs", "job_id", "requested_revision", "status", "worker_id",
                                 "heartbeat_at", "attempts", "created_at", "quick", "mode", "result")
    assert history.index_exists(conn, "idx_rebuild_jobs_status")
    # A row as the async finalize writes it (#1063): pending, unclaimed, quick.
    conn.execute(
        "INSERT INTO rebuild_jobs (job_id, requested_revision, status, created_at, quick) "
        "VALUES ('j1', 3, 'pending', 't', 1)")
    row = conn.execute("SELECT * FROM rebuild_jobs WHERE job_id='j1'").fetchone()
    assert row["status"] == "pending" and row["requested_revision"] == 3 and row["quick"] == 1
    assert row["attempts"] == 0 and row["worker_id"] is None and row["result"] is None
    for statement in history.load()[24].statements:                   # run again: nothing breaks
        conn.execute(statement)
    assert migrate.upgrade(conn).applied == []


def test_version_26_adds_export_destinations_and_export_jobs_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 25)
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','for_review','t','t')")
    assert not history.table_exists(conn, "export_destinations")
    assert not history.table_exists(conn, "export_jobs")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(26, history.latest_version() + 1)) and report.recognised == list(range(1, 26))
    assert history.tables_exist(conn, "export_destinations", "export_jobs")
    assert history.columns_exist(conn, "export_jobs", "id", "job_id", "destination", "status", "attempts",
                                 "idempotency_key", "result_json", "error", "created_at", "updated_at")
    assert history.index_exists(conn, "idx_export_jobs_job")
    # A pending export as the route writes it (#677).
    conn.execute(
        "INSERT INTO export_jobs (job_id, destination, status, idempotency_key, created_at, updated_at) "
        "VALUES ('j1', 'opencti-test', 'pending', 'sha256:" + "0" * 64 + "', 't', 't')")
    row = conn.execute("SELECT * FROM export_jobs WHERE job_id='j1'").fetchone()
    assert row["status"] == "pending" and row["attempts"] == 0 and row["result_json"] is None
    for statement in history.load()[25].statements:                   # run again: nothing breaks
        conn.execute(statement)
    assert migrate.upgrade(conn).applied == []


def test_version_27_adds_entity_mentions_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 26)
    assert not history.column_exists(conn, "entities", "mentions_json")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(27, history.latest_version() + 1)) and report.recognised == list(range(1, 27))
    assert history.column_exists(conn, "entities", "mentions_json")
    for statement in history.load()[26].statements:                   # run again: nothing breaks
        conn.execute(statement)
    assert migrate.upgrade(conn).applied == []


def test_version_28_adds_assertion_json_and_is_idempotent(schema):
    """(#954, ADR-0119) The assertion status of a relationship: polarity,
    modality, epoch, source — as AssertionStatus JSON.  Nullable: a row written
    before the version keeps NULL and is read as the explicit default."""
    conn = schema()
    _legacy_at(conn, 27)
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','for_review','t','t')")
    # decision_origin set: a bare row would re-trigger version 6's backfill check.
    conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
                 "decision_origin) VALUES ('r1','j1','A','uses','B','legacy')")
    assert not history.column_exists(conn, "relationships", "assertion_json")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(28, history.latest_version() + 1)) and report.recognised == list(range(1, 28))
    assert history.column_exists(conn, "relationships", "assertion_json")
    assert conn.execute("SELECT assertion_json FROM relationships WHERE id='r1'").fetchone()["assertion_json"] is None
    for statement in history.load()[27].statements:                   # run again: nothing breaks
        conn.execute(statement)
    assert migrate.upgrade(conn).applied == []


def test_version_29_adds_the_rerun_columns_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 28)
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','for_review','t','t')")
    assert not history.column_exists(conn, "jobs", "parent_job_id")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(29, history.latest_version() + 1)) and report.recognised == list(range(1, 29))
    assert history.columns_exist(conn, "jobs", "parent_job_id", "run_label", "run_config_overrides_json",
                                 "inherit_decisions")
    assert history.index_exists(conn, "idx_jobs_parent")
    # A row as the rerun route writes it (#690): a child job of j1, labelled, with
    # validated overrides and the decisions inherited.
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at, parent_job_id, run_label, "
        "run_config_overrides_json, inherit_decisions) "
        "VALUES ('j2','r.pdf','queued','t','t','j1','rerun-1','{\"GLINER_THRESHOLD\": \"0.50\"}',1)")
    row = conn.execute("SELECT * FROM jobs WHERE id='j2'").fetchone()
    assert row["parent_job_id"] == "j1" and row["run_label"] == "rerun-1" and row["inherit_decisions"] == 1
    # Every job the migrations before 29 created is a root job: NULL parent, no label, no overrides, 0.
    root = conn.execute("SELECT parent_job_id, run_label, run_config_overrides_json, inherit_decisions "
                        "FROM jobs WHERE id='j1'").fetchone()
    assert root["parent_job_id"] is None and root["run_label"] is None
    assert root["run_config_overrides_json"] is None and root["inherit_decisions"] == 0
    for statement in history.load()[28].statements:                   # run again: nothing breaks
        conn.execute_script(statement)
    assert migrate.upgrade(conn).applied == []


def test_version_30_adds_the_search_relationship_indexes_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 29)
    assert not history.index_exists(conn, "idx_relationships_source_lower")
    assert not history.index_exists(conn, "idx_relationships_target_lower")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(30, history.latest_version() + 1)) and report.recognised == list(range(1, 30))
    assert history.index_exists(conn, "idx_relationships_source_lower")
    assert history.index_exists(conn, "idx_relationships_target_lower")
    assert not history.index_exists(conn, "idx_entities_job_accepted")   # measured, not kept
    # the three search indexes are hash ones on the expressions the search route queries
    defs = {r["indexname"]: r["indexdef"] for r in conn.execute(
        "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema() "
        "AND indexname IN ('idx_relationships_source_lower', 'idx_relationships_target_lower', "
        "'idx_entities_value_lower')").fetchall()}
    assert "USING hash" in defs["idx_relationships_source_lower"]
    assert "lower(source_value)" in defs["idx_relationships_source_lower"]
    assert "USING hash" in defs["idx_relationships_target_lower"]
    assert "lower(target_value)" in defs["idx_relationships_target_lower"]
    assert "USING hash" in defs["idx_entities_value_lower"]
    assert "lower(value)" in defs["idx_entities_value_lower"]
    for statement in history.load()[29].statements:                   # run again: nothing breaks
        conn.execute(statement)
    assert migrate.upgrade(conn).applied == []


def test_version_30_accepts_relationship_and_entity_values_over_the_btree_limit(schema):
    """(#1065 security review) A B-tree index row is limited to 2704 bytes: an
    entity value or a relationship end over ~2700 characters failed its insert with
    ProgramLimitExceeded.  The hash indexes have no size limit.  Incompressible
    content: a compressible value can slip under the limit."""
    conn = schema()
    migrate.upgrade(conn)
    conn.execute("INSERT INTO jobs (id, original_filename, created_at, updated_at) VALUES ('j1','r.pdf','t','t')")
    entity_value = "https://e.example/" + os.urandom(1500).hex()          # 3018 chars
    conn.execute("INSERT INTO entities (id, job_id, value, entity_type) VALUES ('e1','j1',?,?)",
                 (entity_value, "indicator"))
    source_value = os.urandom(1500).hex()                                  # 3000 chars
    target_value = os.urandom(100000).hex()                                # 200 000 chars
    conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
                 "VALUES ('r1','j1',?,'uses',?)", (source_value, target_value))
    # every insert above succeeded; the equality match finds the long end back
    row = conn.execute("SELECT id FROM relationships WHERE lower(source_value) = lower(?)",
                       (source_value,)).fetchone()
    assert row is not None and row["id"] == "r1"
    erow = conn.execute("SELECT id FROM entities WHERE lower(value) = lower(?)", (entity_value,)).fetchone()
    assert erow is not None and erow["id"] == "e1"


def test_version_30_upgrades_a_database_already_holding_a_long_relationship_end(schema):
    """(#1065 security review) A database at version 29 that already holds a
    relationship end over the B-tree limit must still upgrade: version 30 builds
    hash indexes, which have no size limit, so the CREATE INDEX does not fail and
    the row survives."""
    conn = schema()
    _legacy_at(conn, 29)
    conn.execute("INSERT INTO jobs (id, original_filename, created_at, updated_at) VALUES ('j1','r.pdf','t','t')")
    source_value = os.urandom(1500).hex()                                  # 3000 chars
    # decision_origin set: a bare row would re-trigger version 6's backfill check.
    conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
                 "decision_origin) VALUES ('r1','j1',?,'uses','B','human')", (source_value,))
    report = migrate.upgrade(conn)
    assert report.applied == list(range(30, history.latest_version() + 1))
    row = conn.execute("SELECT source_value FROM relationships WHERE id='r1'").fetchone()
    assert row["source_value"] == source_value


def test_version_30_is_not_recognised_when_a_btree_index_has_the_name(schema):
    """is_applied must see the index method, not just the name: a B-tree index
    under one of the three names — version 23's idx_entities_value_lower, or one
    built by hand — is not this version's change."""
    conn = schema()
    _legacy_at(conn, 29)
    # version 23 left idx_entities_value_lower a B-tree; rebuild the three by hand,
    # but leave the source one a B-tree.
    conn.execute_script("DROP INDEX idx_entities_value_lower")
    conn.execute_script("CREATE INDEX idx_relationships_source_lower ON relationships "
                        "(lower(source_value))")
    conn.execute_script("CREATE INDEX idx_relationships_target_lower ON relationships "
                        "USING hash (lower(target_value))")
    conn.execute_script("CREATE INDEX idx_entities_value_lower ON entities "
                        "USING hash (lower(value))")
    v30 = next(mg for mg in history.load() if mg.version == 30)
    assert not v30.is_applied(conn)


def test_version_30_is_not_recognised_when_a_hash_index_has_the_wrong_expression(schema):
    """is_applied must see the index expression, not just the method: a hash
    index under one of the three names but on another column is not this
    version's change — the index the migration builds is absent, yet a
    name-and-method-only check would recognise and skip the version."""
    conn = schema()
    _legacy_at(conn, 29)
    conn.execute_script("DROP INDEX idx_entities_value_lower")
    # the source index is hash but built on target_value — the WRONG column.
    conn.execute_script("CREATE INDEX idx_relationships_source_lower ON relationships "
                        "USING hash (lower(target_value))")
    conn.execute_script("CREATE INDEX idx_relationships_target_lower ON relationships "
                        "USING hash (lower(target_value))")
    conn.execute_script("CREATE INDEX idx_entities_value_lower ON entities "
                        "USING hash (lower(value))")
    v30 = next(mg for mg in history.load() if mg.version == 30)
    assert not v30.is_applied(conn), (
        "is_applied returned True for a hash index on the wrong expression "
        "(false positive: idx_relationships_source_lower does not index lower(source_value))")


def test_version_30_applies_on_a_versioned_database_at_29(schema):
    """The versioned production upgrade path: records 1..29 present, v30 not —
    the upgrade applies v30 and recognises nothing; a re-run does nothing."""
    conn = schema()
    _versioned_at(conn, 29)
    assert not history.index_exists(conn, "idx_relationships_source_lower")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(30, history.latest_version() + 1)), report
    assert report.recognised == [], report
    assert history.index_exists(conn, "idx_relationships_source_lower")
    assert history.index_exists(conn, "idx_relationships_target_lower")
    assert migrate.upgrade(conn).applied == []          # re-run: nothing to do


@pytest.mark.parametrize("populated", [False, True], ids=["empty", "existing"])
def test_version_31_indexes_fingerprints_and_does_not_backfill(schema, populated):
    conn = schema()
    if populated:
        _versioned_at(conn, 30)
        conn.execute("INSERT INTO jobs (id, original_filename, created_at, updated_at) VALUES ('old','r.txt','t','t')")

    report = migrate.upgrade(conn)
    assert 31 in report.applied
    before = conn.execute("SELECT id, source_sha256 FROM jobs").fetchall()
    assert before == ([("old", None)] if populated else [])
    for job_id in ("new", "another"):
        conn.execute(
            "INSERT INTO jobs (id, original_filename, created_at, updated_at, source_sha256) "
            "VALUES (?,'r.txt','t','t',?)",
            (job_id, "a" * 64),
        )
    index = conn.execute(
        "SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema() AND indexname='idx_jobs_source_sha256'"
    ).fetchone()
    assert index and "(source_sha256," in index[0] and "UNIQUE" not in index[0]
    assert migrate.upgrade(conn).applied == []


def test_version_17_adds_the_attempts_counter_at_zero_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 16)
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','processing','t','t')")
    assert not history.column_exists(conn, "jobs", "attempts")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(17, history.latest_version() + 1)) and report.recognised == list(range(1, 17))
    assert conn.execute("SELECT attempts FROM jobs").fetchone()["attempts"] == 0   # an old job: a full allowance
    conn.execute("UPDATE jobs SET attempts=2 WHERE id='j1'")
    for statement in history.load()[16].statements:                   # run again: nothing breaks, nothing is lost
        conn.execute(statement)
    assert conn.execute("SELECT attempts FROM jobs").fetchone()["attempts"] == 2
    assert migrate.upgrade(conn).applied == []


def test_version_21_takes_the_last_human_decision_as_the_clock_and_is_idempotent(schema):
    """(#723) The backfill reads the decision journal: an analyst's newest decision becomes
    the report's activity, an automatic one does not, and a rerun keeps a newer value."""
    conn = schema()
    _legacy_at(conn, 20)
    for job_id in ("decided", "auto_only", "undecided"):
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                     "VALUES (?,?,?,?,?)", (job_id, "r.pdf", "for_review", "2026-08-01T00:00:00+00:00",
                                           "2026-08-01T00:00:00+00:00"))
    journal = [
        ("decided", "entity", "e1", "2026-09-01T10:00:00+00:00", "human"),
        ("decided", "entity", "e2", "2026-10-01T10:00:00+00:00", "human_bulk"),
        ("auto_only", "entity", "e3", "2026-10-05T10:00:00+00:00", "auto_policy"),
    ]
    for job_id, kind, target, at, origin in journal:
        conn.execute("INSERT INTO review_decisions (job_id, target_kind, target_id, accepted, origin, created_at) "
                     "VALUES (?,?,?,?,?,?)", (job_id, kind, target, 1, origin, at))
    assert not history.column_exists(conn, "jobs", "activity_at")

    report = migrate.upgrade(conn)

    assert report.applied == list(range(21, history.latest_version() + 1)) and report.recognised == list(range(1, 21))
    clock = {r["id"]: r["activity_at"] for r in conn.execute("SELECT id, activity_at FROM jobs").fetchall()}
    assert clock == {"decided": "2026-10-01T10:00:00+00:00", "auto_only": None, "undecided": None}
    conn.execute("UPDATE jobs SET activity_at='2026-10-20T00:00:00+00:00' WHERE id='decided'")
    for statement in history.load()[20].statements:                   # run again: nothing breaks, nothing is lost
        conn.execute(statement)
    assert conn.execute("SELECT activity_at FROM jobs WHERE id='decided'").fetchone()["activity_at"] \
        == "2026-10-20T00:00:00+00:00"
    assert migrate.upgrade(conn).applied == []


# ── Refusals ─────────────────────────────────────────────────────────────────

def test_a_database_newer_than_the_code_is_refused(schema):
    conn = schema()
    migrate.upgrade(conn)
    conn.execute("INSERT INTO schema_migrations (version, name, checksum, how, applied_at) "
                 "VALUES (999, 'from_the_future', 'x', 'applied', 't')")
    with pytest.raises(migrate.DatabaseNewerThanCode, match="schema version 999"):
        migrate.upgrade(conn)
    assert migrate.status(conn)["newer_than_code"] == [999]


def test_an_edited_migration_is_refused(schema):
    conn = schema()
    migrate.upgrade(conn)
    conn.execute("UPDATE schema_migrations SET checksum = 'edited' WHERE version = 3")
    with pytest.raises(migrate.ChecksumMismatch, match="version 3"):
        migrate.upgrade(conn)
    assert migrate.status(conn)["edited"] == [3]


def test_comments_around_a_migration_do_not_change_its_checksum():
    mg = history.load()[7]
    reworded = history.Migration(version=mg.version, name=mg.name, store=mg.store,
                                 statements=tuple(" " + s.replace(" ", "  ") + "\n" for s in mg.statements),
                                 is_applied=mg.is_applied, description="another wording")
    assert reworded.checksum == mg.checksum


# ── One transaction per version ──────────────────────────────────────────────

def _with_extra(monkeypatch, extra: history.Migration) -> None:
    base = history.load()
    monkeypatch.setattr(history, "load", lambda: [*base, extra])


def test_a_failing_version_rolls_back_entirely_and_stops_the_start(schema, monkeypatch):
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    _with_extra(monkeypatch, history.Migration(
        version=target + 1, name="broken", store="jobs",
        statements=("ALTER TABLE jobs ADD COLUMN half_done TEXT", "SELECT 1/0"),
        is_applied=lambda c: history.column_exists(c, "jobs", "half_done")))
    import psycopg
    with pytest.raises(psycopg.errors.DivisionByZero):
        migrate.upgrade(conn)
    assert not history.column_exists(conn, "jobs", "half_done")
    assert migrate.status(conn)["current"] == target


def test_a_version_whose_check_does_not_see_it_is_rolled_back(schema, monkeypatch):
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    _with_extra(monkeypatch, history.Migration(
        version=target + 1, name="unverified", store="jobs",
        statements=("ALTER TABLE jobs ADD COLUMN unverified TEXT",),
        is_applied=lambda c: False))
    with pytest.raises(migrate.VerificationFailed):
        migrate.upgrade(conn)
    assert not history.column_exists(conn, "jobs", "unverified")


def _mark_done(conn) -> None:
    conn.execute("UPDATE jobs SET status = 'migrated'")


def test_a_data_step_runs_once_and_a_destructive_one_keeps_a_snapshot(schema, monkeypatch):
    conn = schema()
    migrate.upgrade(conn)
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','r.pdf','completed','t','t')")
    target = history.latest_version()
    _with_extra(monkeypatch, history.Migration(
        version=target + 1, name="rewrite_status", store="jobs", statements=(), data=_mark_done,
        snapshot_tables=("jobs",),
        is_applied=lambda c: c.execute("SELECT 1 FROM jobs WHERE status <> 'migrated'").fetchone() is None))
    assert migrate.upgrade(conn).applied == [target + 1]
    assert conn.execute("SELECT status FROM jobs").fetchone()["status"] == "migrated"
    assert conn.execute(f"SELECT status FROM _pre_v{target + 1:04d}_jobs").fetchone()["status"] == "completed"

    conn.execute("UPDATE jobs SET status = 'completed'")
    assert migrate.upgrade(conn).applied == []                       # recorded: never again
    assert conn.execute("SELECT status FROM jobs").fetchone()["status"] == "completed"


# ── Several processes at start ───────────────────────────────────────────────

def test_processes_starting_together_migrate_once(schema):
    reports: list[migrate.Report] = []
    errors: list[BaseException] = []
    conns = [schema() for _ in range(4)]

    def start(c):
        try:
            reports.append(migrate.upgrade(c))
        except BaseException as exc:                 # noqa: BLE001 — surfaced by the assert below
            errors.append(exc)

    threads = [threading.Thread(target=start, args=(c,)) for c in conns]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert errors == []
    target = history.latest_version()
    assert sorted(v for r in reports for v in r.applied) == list(range(1, target + 1))
    assert _records(conns[0]) == [(v, "applied") for v in range(1, target + 1)]


# ── Command line ─────────────────────────────────────────────────────────────

def test_status_check_and_up_from_the_command_line(schema, monkeypatch, capsys):
    conn = schema()
    monkeypatch.setattr("api.db._postgres_conn", lambda: conn)
    assert migrate.main(["check"]) == 1
    assert migrate.main(["status"]) == 0
    assert "database at version 0" in capsys.readouterr().out
    assert migrate.main(["up"]) == 0
    assert migrate.main(["check"]) == 0
    assert "up to date" in capsys.readouterr().out


def test_version_19_adds_the_pending_oidc_requests_table_and_is_idempotent(schema):
    conn = schema()
    _legacy_at(conn, 18)

    report = migrate.upgrade(conn)

    assert report.applied == list(range(19, history.latest_version() + 1)) and report.recognised == list(range(1, 19))
    conn.execute("INSERT INTO oidc_logins (state_hash, nonce, code_verifier, next_path, binding_hash, "
                 "created_at, expires_at) VALUES ('h','n','v','/','b','t','t')")
    with pytest.raises(Exception, match="oidc_logins_pkey"):
        conn.execute("INSERT INTO oidc_logins (state_hash, nonce, code_verifier, next_path, binding_hash, "
                     "created_at, expires_at) VALUES ('h','n2','v2','/','b2','t','t')")
    for statement in history.load()[18].statements:                   # run again: nothing breaks, nothing is lost
        conn.execute(statement)
    assert conn.execute("SELECT COUNT(*) AS n FROM oidc_logins").fetchone()["n"] == 1


def test_version_41_is_applied_when_priority_is_missing_and_queue_from_is_there(schema):
    """(#1884) A database holding version 41 but for jobs.priority: its check saw
    jobs.queue_from alone, recognised the version and never added the column."""
    conn = schema()
    _legacy_at(conn, 41)
    conn.execute_script("ALTER TABLE jobs DROP COLUMN priority")

    report = migrate.upgrade(conn)

    assert 41 in report.applied and 41 not in report.recognised, report
    assert history.column_exists(conn, "jobs", "priority")


def test_version_43_is_applied_when_bundle_lint_json_is_missing_and_counts_is_there(schema):
    """(#1884) The same for version 43: its check saw jobs.bundle_lint_counts alone."""
    conn = schema()
    _legacy_at(conn, 43)
    conn.execute_script("ALTER TABLE jobs DROP COLUMN bundle_lint_json")

    report = migrate.upgrade(conn)

    assert 43 in report.applied and 43 not in report.recognised, report
    assert history.column_exists(conn, "jobs", "bundle_lint_json")


def test_version_42_is_not_recognised_when_its_trigger_is_in_another_schema(schema):
    """(#1884) The trigger jobs_webhook_event exists in another schema of the same
    database, the tables and index of version 42 are here, and this schema has no
    trigger: its check read pg_trigger with no schema and recognised the version.
    The other schema is dropped at the end, also when the test fails."""
    import psycopg

    url = (os.getenv("CTIPARSOR_TEST_DATABASE_URL") or "").strip()
    other = "m_" + uuid4().hex[:12]
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{other}"')
    other_conn = None
    try:
        other_conn = PgConnection(url, schema=other)
        _legacy_at(other_conn, 42)
        assert history.trigger_exists(other_conn, "jobs_webhook_event")

        conn = schema()
        _legacy_at(conn, 41)
        v42 = next(mg for mg in history.load() if mg.version == 42)
        _run(conn, [s for s in v42.statements if "CREATE OR REPLACE TRIGGER" not in s])
        assert history.tables_exist(conn, "webhook_destinations", "webhook_deliveries")
        assert history.index_exists(conn, "idx_webhook_deliveries_due")
        assert not history.trigger_exists(conn, "jobs_webhook_event")
        assert not v42.is_applied(conn)

        report = migrate.upgrade(conn)

        assert 42 in report.applied and 42 not in report.recognised, report
        assert history.trigger_exists(conn, "jobs_webhook_event")
    finally:
        if other_conn is not None:
            other_conn.close()
        with psycopg.connect(url, autocommit=True) as admin:
            admin.execute(f'DROP SCHEMA "{other}" CASCADE')
