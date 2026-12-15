"""Issue #1085: migration statements wait for table/row locks without limit.

`migrate.upgrade` used to reset `lock_timeout` right after taking the advisory
lock, before `_VERSION_TABLE_DDL` and `_apply`.  On a database with server
default `lock_timeout = 0`, any `CREATE INDEX`, `DROP INDEX`, `ALTER TABLE`,
snapshot copy or data backfill blocked behind an open transaction hung forever,
holding the migration advisory lock and queuing subsequent readers/writers.

Keeping `DB_MIGRATION_LOCK_TIMEOUT_S` active for the entire migration sequence
bounds every statement, rolls back the failing version, releases the advisory
lock, and resets `lock_timeout` afterwards.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from uuid import uuid4

import psycopg
import psycopg.pq
import pytest

from api import migrate
from api import migrations as history
from api.db_backend import PgConnection


@pytest.fixture()
def schema():
    """An empty PostgreSQL schema and connections whose search_path is it."""
    url = (os.getenv("CTIPARSOR_TEST_DATABASE_URL") or "").strip()
    if not url:
        pytest.fail("CTIPARSOR_TEST_DATABASE_URL is required (ADR-0053)")
    name = "m1085_" + uuid4().hex[:12]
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


def _lock_timeout(conn: PgConnection) -> str:
    return conn.execute("SHOW lock_timeout").fetchone()[0]


def _with_extra(monkeypatch, *extras: history.Migration) -> None:
    base = history.load()
    monkeypatch.setattr(history, "load", lambda: [*base, *extras])


def _run_upgrade_bounded(
    conn: PgConnection,
    blocker: PgConnection,
    *,
    timeout_s: float = 5.0,
) -> tuple[BaseException | None, float]:
    """Run `migrate.upgrade(conn)` in a thread; if it hangs past `timeout_s`,
    roll back `blocker` so the test never stalls forever and report failure."""
    err: list[BaseException] = []
    t0 = time.monotonic()

    def _target() -> None:
        try:
            migrate.upgrade(conn)
        except BaseException as exc:  # noqa: BLE001 — forwarded to caller assertions
            err.append(exc)

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    thread.join(timeout=timeout_s)
    elapsed = time.monotonic() - t0
    if thread.is_alive():
        blocker.rollback()
        thread.join(timeout=10.0)
        pytest.fail(
            f"migrate.upgrade did not fail with LockNotAvailable within {timeout_s:.1f}s "
            f"(blocked on held lock; raised={err!r})"
        )
    return (err[0] if err else None), elapsed


def _assert_clean_after_failure(conn: PgConnection, probe: PgConnection, before_timeout: str) -> None:
    """Advisory lock released, `lock_timeout` reset to server value, no open tx."""
    assert _lock_timeout(conn) == before_timeout
    assert conn._conn is not None
    assert conn._conn.info.transaction_status == psycopg.pq.TransactionStatus.IDLE
    got = probe.execute(f"SELECT pg_try_advisory_lock({migrate._LOCK_KEY})").fetchone()[0]
    assert got is True
    probe.execute(f"SELECT pg_advisory_unlock({migrate._LOCK_KEY})")


def test_create_index_blocked_by_open_writer_fails_with_lock_timeout_issue_1085(
    schema, monkeypatch, caplog,
):
    """Criterion 1 & 2: CREATE INDEX behind an open writer fails in <5s with
    LockNotAvailable, rolls back, leaves version unrecorded, unlocks advisory
    lock, resets lock_timeout, and logs [db]."""
    conn = schema()
    blocker = schema()
    probe = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
        "VALUES ('j-lock', 'r.pdf', 'uploaded', 't', 't')"
    )
    before = _lock_timeout(conn)

    idx_name = "idx_jobs_status_issue_1085"
    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="add_jobs_status_index",
            store="jobs",
            statements=(f"CREATE INDEX {idx_name} ON jobs (status)",),
            is_applied=lambda c: history.index_exists(c, idx_name),
        ),
    )

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("UPDATE jobs SET status = 'processing' WHERE id = 'j-lock'")
    try:
        with caplog.at_level(logging.ERROR, logger="api.migrate"):
            exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    assert not history.index_exists(conn, idx_name)
    assert migrate.status(conn)["current"] == target
    assert conn.execute(
        "SELECT 1 FROM schema_migrations WHERE version = ?", (target + 1,)
    ).fetchone() is None
    _assert_clean_after_failure(conn, probe, before)
    db_errors = [rec.message for rec in caplog.records if rec.levelno == logging.ERROR and "[db]" in rec.message]
    assert len(db_errors) == 1


def test_second_migration_alter_table_blocked_by_open_reader_keeps_lock_timeout_issue_1085(
    schema, monkeypatch,
):
    """A first migration succeeding must not reset lock_timeout before a second
    one that hits a lock held by an open reader (ACCESS SHARE vs ACCESS EXCLUSIVE)."""
    conn = schema()
    blocker = schema()
    probe = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    before = _lock_timeout(conn)

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="first_ok_step",
            store="jobs",
            statements=("ALTER TABLE jobs ADD COLUMN step1_1085 TEXT",),
            is_applied=lambda c: history.column_exists(c, "jobs", "step1_1085"),
        ),
        history.Migration(
            version=target + 2,
            name="blocked_alter_entities",
            store="jobs",
            statements=("ALTER TABLE entities ADD COLUMN step2_1085 TEXT",),
            is_applied=lambda c: history.column_exists(c, "entities", "step2_1085"),
        ),
    )

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("SELECT COUNT(*) FROM entities")
    try:
        exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    assert history.column_exists(conn, "jobs", "step1_1085")
    assert not history.column_exists(conn, "entities", "step2_1085")
    assert migrate.status(conn)["current"] == target + 1
    _assert_clean_after_failure(conn, probe, before)


def test_version_table_ddl_is_also_bounded_by_lock_timeout_issue_1085(schema, monkeypatch, caplog):
    """`_VERSION_TABLE_DDL` runs before `_apply`; it must also respect lock_timeout."""
    conn = schema()
    blocker = schema()
    probe = schema()
    migrate.upgrade(conn)
    before = _lock_timeout(conn)

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE")
    try:
        with caplog.at_level(logging.ERROR, logger="api.migrate"):
            exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    _assert_clean_after_failure(conn, probe, before)
    db_errors = [rec.message for rec in caplog.records if rec.levelno == logging.ERROR and "[db]" in rec.message]
    assert len(db_errors) == 1


def test_lock_timeout_active_during_apply_and_reset_on_success_issue_1085(schema, monkeypatch):
    """Criterion 3: `lock_timeout` stays active inside `_apply` (data step sees '1s')
    and is reset to the server default after a successful upgrade."""
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    before = _lock_timeout(conn)
    observed: list[str] = []

    def _capture_timeout(c) -> None:
        observed.append(c.execute("SHOW lock_timeout").fetchone()[0])

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="observe_lock_timeout",
            store="jobs",
            statements=("ALTER TABLE jobs ADD COLUMN ok_1085 TEXT",),
            data=_capture_timeout,
            is_applied=lambda c: history.column_exists(c, "jobs", "ok_1085"),
        ),
    )

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    report = migrate.upgrade(conn)
    assert report.applied == [target + 1]
    assert observed == ["1s"]
    assert _lock_timeout(conn) == before
    assert conn._conn is not None
    assert conn._conn.info.transaction_status == psycopg.pq.TransactionStatus.IDLE


def test_snapshot_and_data_step_blocked_on_row_lock_rolls_back_snapshot_issue_1085(schema, monkeypatch):
    """If `data(conn)` times out on a row lock after `snapshot_tables` ran, the whole
    version transaction rolls back (snapshot table removed, row untouched)."""
    conn = schema()
    blocker = schema()
    probe = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
        "VALUES ('j-data', 'r.pdf', 'uploaded', 't', 't')"
    )
    before = _lock_timeout(conn)

    def _update_row(c) -> None:
        c.execute("UPDATE jobs SET status = 'migrated' WHERE id = 'j-data'")

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="data_row_lock_timeout",
            store="jobs",
            statements=(),
            data=_update_row,
            snapshot_tables=("jobs",),
            is_applied=lambda c: False,
        ),
    )

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("UPDATE jobs SET status = 'processing' WHERE id = 'j-data'")
    try:
        exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    assert not history.table_exists(conn, f"_pre_v{target + 1:04d}_jobs")
    assert conn.execute("SELECT status FROM jobs WHERE id = 'j-data'").fetchone()["status"] == "uploaded"
    _assert_clean_after_failure(conn, probe, before)


def test_real_v30_drop_index_blocked_by_open_reader_rolls_back_and_recovers_issue_1085(
    schema, monkeypatch,
):
    """Real migration v0030 (`DROP INDEX idx_entities_value_lower`) blocked behind an
    open SELECT on `entities` fails with LockNotAvailable, rolls back all three hash
    indexes, unlocks, resets lock_timeout, and succeeds once the reader ends."""
    conn = schema()
    blocker = schema()
    probe = schema()
    full_history = history.load()
    with monkeypatch.context() as mp:
        mp.setattr(history, "load", lambda: full_history[:29])
        migrate.upgrade(conn)
    before = _lock_timeout(conn)

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("SELECT COUNT(*) FROM entities")
    try:
        exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    assert not history.index_exists(conn, "idx_relationships_source_lower")
    assert not history.index_exists(conn, "idx_relationships_target_lower")
    row = conn.execute(
        "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() "
        "AND indexname = 'idx_entities_value_lower'"
    ).fetchone()
    assert row is not None and "USING btree" in row["indexdef"]
    assert migrate.status(conn)["current"] == 29
    _assert_clean_after_failure(conn, probe, before)

    report = migrate.upgrade(conn)
    assert report.applied == list(range(30, len(full_history) + 1))
    assert migrate.status(conn)["current"] == len(full_history)
    assert _lock_timeout(conn) == before


def test_invalid_lock_timeout_falls_back_to_env_int_default_and_non_int_is_rejected_issue_1085(
    schema, monkeypatch,
):
    """Non-numeric env value falls back via `env_int` to 600s without SQL interpolation
    issues, and a non-integer return from `env_int` is refused before SQL execution."""
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    before = _lock_timeout(conn)
    observed: list[str] = []

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="observe_fallback_timeout",
            store="jobs",
            statements=(),
            data=lambda c: observed.append(c.execute("SHOW lock_timeout").fetchone()[0]),
            is_applied=lambda c: True,
        ),
    )

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1s'; DROP TABLE jobs; --")
    report = migrate.upgrade(conn)
    assert report.applied == [target + 1]
    assert observed == ["10min"]
    assert _lock_timeout(conn) == before

    monkeypatch.setattr(migrate, "env_int", lambda *_a, **_kw: "1s'; DROP TABLE jobs; --")
    with pytest.raises(TypeError, match="must be an int"):
        migrate.upgrade(conn)
    assert _lock_timeout(conn) == before


def test_unversioned_recognition_is_atomic_on_lock_failure_and_recovers_issue_1085(
    schema, monkeypatch, caplog,
):
    """Items B & C: on an unversioned DB, if `is_applied` of version > 1 (e.g. v6 reading
    `entities`) fails with LockNotAvailable after v1..v5 checked true, nothing is recorded
    in `schema_migrations`, retrying without the lock recognises 1..29 without re-applying
    6..29, and exactly one [db] error is logged."""
    conn = schema()
    blocker = schema()
    probe = schema()
    for mg in history.load()[:29]:
        for stmt in mg.statements:
            conn.execute_script(stmt)
    before = _lock_timeout(conn)

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("LOCK TABLE entities IN ACCESS EXCLUSIVE MODE")
    try:
        with caplog.at_level(logging.ERROR, logger="api.migrate"):
            exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    _assert_clean_after_failure(conn, probe, before)
    assert conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall() == []

    report = migrate.upgrade(conn)
    target = history.latest_version()
    assert report.recognised == list(range(1, 30))
    assert report.applied == list(range(30, target + 1))
    rows = conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    assert [(r["version"], r["how"]) for r in rows] == (
        [(v, "recognised") for v in range(1, 30)]
        + [(v, "applied") for v in range(30, target + 1)]
    )
    assert _lock_timeout(conn) == before
    db_errors = [rec.message for rec in caplog.records if rec.levelno == logging.ERROR and "[db]" in rec.message]
    assert len(db_errors) == 1


def test_unversioned_recognition_record_batch_rolls_back_on_write_error_issue_1085(schema, monkeypatch, caplog):
    """If recording the recognised versions fails partway through the batch, the
    transaction rolls back every row so `unversioned` remains True on retry."""
    conn = schema()
    probe = schema()
    for mg in history.load()[:10]:
        for stmt in mg.statements:
            conn.execute_script(stmt)
    before = _lock_timeout(conn)

    real_record = migrate._record
    calls = 0

    def _fail_third(c, mg, how, duration_ms, revision):
        nonlocal calls
        calls += 1
        if calls == 3:
            raise RuntimeError("simulated write failure during recognition")
        return real_record(c, mg, how, duration_ms, revision)

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    with monkeypatch.context() as mp:
        mp.setattr(migrate, "_record", _fail_third)
        with caplog.at_level(logging.ERROR, logger="api.migrate"):
            with pytest.raises(RuntimeError, match="simulated write failure"):
                migrate.upgrade(conn)

    _assert_clean_after_failure(conn, probe, before)
    assert conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall() == []
    db_errors = [rec.message for rec in caplog.records if rec.levelno == logging.ERROR and "[db]" in rec.message]
    assert len(db_errors) == 1

    report = migrate.upgrade(conn)
    assert report.recognised == list(range(1, 11))
    assert report.applied == list(range(11, history.latest_version() + 1))
    assert _lock_timeout(conn) == before


def test_unversioned_apply_failure_rolls_back_all_recognitions_and_recovers_issue_1085(
    schema, monkeypatch, caplog,
):
    """On an unversioned DB at v29, an open reader (`ACCESS SHARE`) lets `v1..v29`
    recognise and then blocks `v30`'s `DROP INDEX` with `LockNotAvailable`: the single
    unversioned transaction rolls back every recognition so `schema_migrations` stays
    empty and a retry recognises `1..29` without re-applying."""
    conn = schema()
    blocker = schema()
    probe = schema()
    for mg in history.load()[:29]:
        for stmt in mg.statements:
            conn.execute_script(stmt)
    before = _lock_timeout(conn)

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("SELECT COUNT(*) FROM entities")
    try:
        with caplog.at_level(logging.ERROR, logger="api.migrate"):
            exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    _assert_clean_after_failure(conn, probe, before)
    assert conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall() == []
    db_errors = [rec.message for rec in caplog.records if rec.levelno == logging.ERROR and "[db]" in rec.message]
    assert len(db_errors) == 1

    report = migrate.upgrade(conn)
    target = history.latest_version()
    assert report.recognised == list(range(1, 30))
    assert report.applied == list(range(30, target + 1))
    assert _lock_timeout(conn) == before


def test_recognise_prescan_crashes_when_later_is_applied_queries_earlier_table(schema, monkeypatch):
    """Original interleaved order: v_{target+1} applies before v_{target+2}.is_applied()
    runs, so v_{target+2}'s check can query the table v_{target+1} just created."""
    conn = schema()
    for mg in history.load():
        for stmt in mg.statements:
            conn.execute_script(stmt)
    target = history.latest_version()

    extra1 = history.Migration(
        version=target + 1,
        name="create_extra_1085",
        store="jobs",
        statements=("CREATE TABLE IF NOT EXISTS extra_1085 (id INTEGER PRIMARY KEY, note TEXT)",),
        is_applied=lambda c: history.table_exists(c, "extra_1085"),
    )
    extra2 = history.Migration(
        version=target + 2,
        name="seed_extra_1085",
        store="jobs",
        statements=("INSERT INTO extra_1085 (id, note) VALUES (1, 'ok') ON CONFLICT DO NOTHING",),
        is_applied=lambda c: c.execute("SELECT 1 FROM extra_1085 WHERE id = 1").fetchone() is not None,
    )
    _with_extra(monkeypatch, extra1, extra2)

    report = migrate.upgrade(conn)
    assert report.applied == [target + 1, target + 2]
    assert conn.execute("SELECT note FROM extra_1085 WHERE id = 1").fetchone()["note"] == "ok"


def test_recognise_prescan_overwrites_later_recognised_migration_when_earlier_gap_applies(
    schema, monkeypatch,
):
    """Original interleaved order: when v_{target+1} applies over an already-present
    v_{target+2}, v_{target+2}.is_applied() sees v_{target+1}'s effect, returns False,
    and re-applies v_{target+2} so fn_1085() stays 2."""
    conn = schema()
    for mg in history.load():
        for stmt in mg.statements:
            conn.execute_script(stmt)
    conn.execute_script("CREATE FUNCTION fn_1085() RETURNS INTEGER LANGUAGE SQL AS $$ SELECT 2 $$")
    target = history.latest_version()

    def _fn_is_two(c) -> bool:
        row = c.execute(
            "SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = current_schema() AND p.proname = 'fn_1085'"
        ).fetchone()
        if row is None:
            return False
        return c.execute("SELECT fn_1085()").fetchone()[0] == 2

    m1 = history.Migration(
        version=target + 1,
        name="legacy_fn_v1",
        store="jobs",
        statements=(
            "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS old_col_1085 TEXT",
            "CREATE OR REPLACE FUNCTION fn_1085() RETURNS INTEGER LANGUAGE SQL AS $$ SELECT 1 $$",
        ),
        is_applied=lambda c: history.column_exists(c, "jobs", "old_col_1085"),
    )
    m2 = history.Migration(
        version=target + 2,
        name="upgrade_fn_v2",
        store="jobs",
        statements=(
            "CREATE OR REPLACE FUNCTION fn_1085() RETURNS INTEGER LANGUAGE SQL AS $$ SELECT 2 $$",
        ),
        is_applied=_fn_is_two,
    )
    _with_extra(monkeypatch, m1, m2)

    migrate.upgrade(conn)
    assert conn.execute("SELECT fn_1085()").fetchone()[0] == 2


def test_recognise_prescan_differs_when_earlier_migration_satisfies_later_check(schema, monkeypatch):
    """Original interleaved order (BASE semantics): when v_{target+1} makes
    v_{target+2}.is_applied() True, v_{target+1} is applied and v_{target+2} is
    recognised without running its data() step."""
    conn = schema()
    for mg in history.load():
        for stmt in mg.statements:
            conn.execute_script(stmt)
    target = history.latest_version()
    data_calls: list[int] = []

    m1 = history.Migration(
        version=target + 1,
        name="create_marker_1085",
        store="jobs",
        statements=("CREATE TABLE IF NOT EXISTS marker_1085 (id INT PRIMARY KEY)",),
        is_applied=lambda c: history.table_exists(c, "marker_1085"),
    )
    m2 = history.Migration(
        version=target + 2,
        name="check_marker_1085",
        store="jobs",
        statements=(),
        data=lambda c: data_calls.append(1),
        is_applied=lambda c: history.table_exists(c, "marker_1085"),
    )
    _with_extra(monkeypatch, m1, m2)

    report = migrate.upgrade(conn)
    assert report.applied == [target + 1]
    assert (target + 2) in report.recognised
    assert data_calls == []


def test_unversioned_rollback_must_not_log_version_as_applied_issue_1085(schema, monkeypatch, caplog):
    """When an unversioned upgrade applies v29 inside the outer transaction and
    then v30 fails (rolling back v29 too), api.migrate must not log v29 as
    applied before commit; on retry without the lock, v29 and v30 apply and log."""
    conn = schema()
    blocker = schema()
    for mg in history.load()[:28]:
        for stmt in mg.statements:
            conn.execute_script(stmt)

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("SELECT COUNT(*) FROM entities")
    try:
        with caplog.at_level(logging.INFO, logger="api.migrate"):
            exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable)
    assert elapsed < 5.0
    assert conn.execute("SELECT version FROM schema_migrations").fetchall() == []
    false_applied = [
        r.message
        for r in caplog.records
        if r.levelno == logging.INFO and "schema version 29 applied" in r.message
    ]
    assert false_applied == [], f"logged applied for rolled-back version 29: {false_applied!r}"

    caplog.clear()
    with caplog.at_level(logging.INFO, logger="api.migrate"):
        report = migrate.upgrade(conn)
    assert report.recognised == list(range(1, 29))
    assert report.applied == list(range(29, history.latest_version() + 1))
    info_msgs = [r.message for r in caplog.records if r.levelno == logging.INFO]
    assert any("schema version 29 applied" in m for m in info_msgs)
    assert any("schema version 30 applied" in m for m in info_msgs)
