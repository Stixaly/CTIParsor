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
from api.logging_config import JSONFormatter, TextFormatter


@pytest.fixture()
def make_schema():
    """Factory that creates disposable PostgreSQL schemas and returns connect() for each."""
    url = (os.getenv("CTIPARSOR_TEST_DATABASE_URL") or "").strip()
    if not url:
        pytest.fail("CTIPARSOR_TEST_DATABASE_URL is required (ADR-0053)")
    created_schemas: list[str] = []
    conns: list[PgConnection] = []

    def new_schema():
        name = "m1085_" + uuid4().hex[:12]
        with psycopg.connect(url, autocommit=True) as admin:
            admin.execute(f'CREATE SCHEMA "{name}"')
        created_schemas.append(name)

        def connect() -> PgConnection:
            c = PgConnection(url, schema=name)
            conns.append(c)
            return c

        return connect

    yield new_schema
    for c in conns:
        c.close()
    with psycopg.connect(url, autocommit=True) as admin:
        for name in created_schemas:
            admin.execute(f'DROP SCHEMA "{name}" CASCADE')


@pytest.fixture()
def schema(make_schema):
    """An empty PostgreSQL schema and connections whose search_path is it."""
    return make_schema()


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


def test_unversioned_recognition_resumes_after_lock_failure_issue_1085(
    schema, monkeypatch, caplog,
):
    """On an unversioned DB, if `is_applied` of version > 1 (e.g. v6 reading
    `entities`) fails with LockNotAvailable after v1..v5 were recorded as
    `recognised`, `1..5` remain in `schema_migrations`, exactly one [db] error
    is logged, locks/timeout are cleaned up, and retrying without the lock resumes
    recognition (`6..29` recognised, none re-applied; `30..latest` applied)."""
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
    partial_rows = conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    assert [(r["version"], r["how"]) for r in partial_rows] == [(v, "recognised") for v in range(1, 6)]

    report = migrate.upgrade(conn)
    target = history.latest_version()
    assert report.recognised == list(range(6, 30))
    assert report.applied == list(range(30, target + 1))
    rows = conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    assert [(r["version"], r["how"]) for r in rows] == (
        [(v, "recognised") for v in range(1, 30)]
        + [(v, "applied") for v in range(30, target + 1)]
    )
    assert _lock_timeout(conn) == before
    db_errors = [rec.message for rec in caplog.records if rec.levelno == logging.ERROR and "[db]" in rec.message]
    assert len(db_errors) == 1


def test_unversioned_recognition_resumes_after_write_error_issue_1085(schema, monkeypatch, caplog):
    """If recording a recognised version fails partway through, already-written
    `recognised` rows stay in `schema_migrations` and the retry resumes
    recognition for the remaining versions instead of re-applying them."""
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
    partial_rows = conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    assert [(r["version"], r["how"]) for r in partial_rows] == [(1, "recognised"), (2, "recognised")]
    db_errors = [rec.message for rec in caplog.records if rec.levelno == logging.ERROR and "[db]" in rec.message]
    assert len(db_errors) == 1

    report = migrate.upgrade(conn)
    assert report.recognised == list(range(3, 11))
    assert report.applied == list(range(11, history.latest_version() + 1))
    assert _lock_timeout(conn) == before


def test_unversioned_recognition_resumes_after_applied_version_and_later_failure_issue_1085(
    schema, monkeypatch, caplog,
):
    """When an unversioned upgrade applies a missing version (v16), recognises
    later ones (v17..v20), and then fails on a lock on v21, `schema_migrations`
    keeps `recognised` + `applied` rows; retrying resumes recognition for
    v22..v29 without re-applying them."""
    conn = schema()
    blocker = schema()
    probe = schema()
    for mg in history.load()[:29]:
        for stmt in mg.statements:
            conn.execute_script(stmt)
    conn.execute_script("ALTER TABLE rule_techniques DROP COLUMN propagated")
    conn.execute_script("ALTER TABLE jobs DROP COLUMN activity_at")
    before = _lock_timeout(conn)

    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("SELECT COUNT(*) FROM jobs")
    try:
        with caplog.at_level(logging.ERROR, logger="api.migrate"):
            exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    _assert_clean_after_failure(conn, probe, before)
    partial = [
        (r["version"], r["how"])
        for r in conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    assert partial == [
        *[(v, "recognised") for v in range(1, 16)],
        (16, "applied_while_recognising"),
        *[(v, "recognised") for v in range(17, 21)],
    ]
    db_errors = [rec.message for rec in caplog.records if rec.levelno == logging.ERROR and "[db]" in rec.message]
    assert len(db_errors) == 1

    report = migrate.upgrade(conn)
    target = history.latest_version()
    assert report.recognised == list(range(22, 30))
    assert report.applied == [21, *range(30, target + 1)]
    final = [
        (r["version"], r["how"])
        for r in conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    assert final == [
        *[(v, "recognised") for v in range(1, 16)],
        (16, "applied"),
        *[(v, "recognised") for v in range(17, 21)],
        (21, "applied"),
        *[(v, "recognised") for v in range(22, 30)],
        *[(v, "applied") for v in range(30, target + 1)],
    ]
    assert _lock_timeout(conn) == before


def test_unversioned_commits_each_version_independently_before_later_failure_issue_1085(
    schema, monkeypatch, caplog,
):
    """Per-version transactions: on an unversioned DB at v28, v1..v28 are recognised,
    v29 commits as `applied_while_recognising` and logs `applied` before v30 hits
    LockNotAvailable and rolls back; retry marks v29 and v30 as `applied`."""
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
    rows = conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    assert [(r["version"], r["how"]) for r in rows] == (
        [(v, "recognised") for v in range(1, 29)] + [(29, "applied_while_recognising")]
    )
    info_msgs = [r.message for r in caplog.records if r.levelno == logging.INFO]
    assert any("schema version 29 applied" in m for m in info_msgs)
    assert not any("schema version 30 applied" in m for m in info_msgs)

    caplog.clear()
    with caplog.at_level(logging.INFO, logger="api.migrate"):
        report = migrate.upgrade(conn)
    assert report.recognised == []
    assert report.applied == list(range(30, history.latest_version() + 1))
    assert any("schema version 30 applied" in r.message for r in caplog.records if r.levelno == logging.INFO)
    final = conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    assert [(r["version"], r["how"]) for r in final] == (
        [(v, "recognised") for v in range(1, 29)]
        + [(v, "applied") for v in range(29, history.latest_version() + 1)]
    )


def test_b_rules_only_real_lock_timeout_on_v4_resumes_recognition_issue_1085(
    make_schema, monkeypatch, capsys,
):
    """Real PostgreSQL LockNotAvailable (no monkeypatch of api.migrate):
    on an unversioned DB with only the rules store (`v5`, `v16`), if `v4` hits
    LockNotAvailable after `v1..v3` applied, `1..3` carry `applied_while_recognising`,
    `status()` and the CLI display it cleanly, and retry produces the exact same
    `schema_migrations` as an uninterrupted upgrade (`v5` and `v16` recognised)."""
    ctrl_conn = make_schema()()
    resumed_connect = make_schema()
    conn = resumed_connect()
    blocker = resumed_connect()

    for c in (ctrl_conn, conn):
        for stmt in history.store_statements("rules"):
            c.execute_script(stmt)

    migrate.upgrade(ctrl_conn)
    ctrl_rows = [
        (r["version"], r["how"])
        for r in ctrl_conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    assert (5, "recognised") in ctrl_rows and (16, "recognised") in ctrl_rows

    base = history.load()
    v3 = base[2]
    locked = threading.Event()

    def _v3_applied_then_block(c):
        ok = v3.is_applied(c)
        if ok and not locked.is_set():
            locked.set()
            blocker.execute("BEGIN")
            blocker.execute("SELECT COUNT(*) FROM relationships")
        return ok

    patched_v3 = history.Migration(
        version=v3.version,
        name=v3.name,
        store=v3.store,
        statements=v3.statements,
        data=v3.data,
        snapshot_tables=v3.snapshot_tables,
        description=v3.description,
        is_applied=_v3_applied_then_block,
    )
    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    try:
        with monkeypatch.context() as mp:
            mp.setattr(history, "load", lambda: [*base[:2], patched_v3, *base[3:]])
            exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        if locked.is_set():
            blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    partial_rows = [
        (r["version"], r["how"])
        for r in conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    assert partial_rows == [
        (1, "applied_while_recognising"),
        (2, "applied_while_recognising"),
        (3, "applied_while_recognising"),
    ]

    st = migrate.status(conn)
    assert st["recognising"] is True
    assert [row["how"] for row in st["history"][:4]] == [
        "applied_while_recognising",
        "applied_while_recognising",
        "applied_while_recognising",
        "pending",
    ]
    saved_handlers = logging.getLogger().handlers[:]
    try:
        with monkeypatch.context() as mp:
            mp.setattr("api.db._postgres_conn", lambda: conn)
            assert migrate.main(["status"]) == 0
    finally:
        root_logger = logging.getLogger()
        for h in root_logger.handlers[:]:
            root_logger.removeHandler(h)
        for h in saved_handlers:
            root_logger.addHandler(h)
    cli_out = capsys.readouterr().out
    assert "applied_while_recognising" in cli_out
    assert "recognising: pending versions will be checked" in cli_out

    migrate.upgrade(conn)
    resumed_rows = [
        (r["version"], r["how"])
        for r in conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    assert resumed_rows == ctrl_rows, f"Mismatch:\nctrl={ctrl_rows}\nresumed={resumed_rows}"


def test_b_unversioned_missing_v1_real_lock_timeout_on_v2_resumes_recognition_issue_1085(
    make_schema, monkeypatch,
):
    """Real PostgreSQL LockNotAvailable (no monkeypatch of api.migrate):
    unversioned DB with pre-ADR-0046 `jobs` missing `heartbeat_at` (`v1` must apply)
    and `v2..v5` already present. After `v1` commits `applied_while_recognising`,
    recording `v2` as `recognised` hits LockNotAvailable; retry without lock resumes
    recognition (`v2..v5` recognised) matching the uninterrupted upgrade."""
    uninterrupted = make_schema()()
    resumed_connect = make_schema()
    resumed = resumed_connect()
    blocker = resumed_connect()

    for c in (uninterrupted, resumed):
        for mg in history.load()[:5]:
            for stmt in mg.statements:
                c.execute_script(stmt)
        c.execute_script("ALTER TABLE jobs DROP COLUMN heartbeat_at")

    r_ctrl = migrate.upgrade(uninterrupted)
    assert 1 in r_ctrl.applied
    assert all(v in r_ctrl.recognised for v in (2, 3, 4, 5))

    base = history.load()
    v2 = base[1]
    locked = threading.Event()

    def _v2_check_then_lock_migrations_table(c):
        ok = v2.is_applied(c)
        if ok and not locked.is_set():
            locked.set()
            blocker.execute("BEGIN")
            blocker.execute("LOCK TABLE schema_migrations IN EXCLUSIVE MODE")
        return ok

    patched_v2 = history.Migration(
        version=v2.version,
        name=v2.name,
        store=v2.store,
        statements=v2.statements,
        data=v2.data,
        snapshot_tables=v2.snapshot_tables,
        description=v2.description,
        is_applied=_v2_check_then_lock_migrations_table,
    )
    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    try:
        with monkeypatch.context() as mp:
            mp.setattr(history, "load", lambda: [base[0], patched_v2, *base[2:]])
            exc, elapsed = _run_upgrade_bounded(resumed, blocker, timeout_s=5.0)
    finally:
        if locked.is_set():
            blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    partial_rows = [
        (r["version"], r["how"])
        for r in resumed.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    assert partial_rows == [(1, "applied_while_recognising")]

    r_resumed = migrate.upgrade(resumed)
    assert all(v in r_resumed.recognised for v in (2, 3, 4, 5))
    ctrl_rows = [
        (r["version"], r["how"])
        for r in uninterrupted.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    resumed_rows = [
        (r["version"], r["how"])
        for r in resumed.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    assert resumed_rows == ctrl_rows, f"Mismatch:\nctrl={ctrl_rows}\nresumed={resumed_rows}"


def test_b_unversioned_v20_applies_v21_v22_then_real_lock_on_v23_resumes_issue_1085(
    make_schema, monkeypatch,
):
    """Real PostgreSQL LockNotAvailable (no monkeypatch of api.migrate):
    unversioned DB at v20 recognises `1..20`, applies `21` and `22` as
    `applied_while_recognising`, then hits LockNotAvailable on `v23` (`CREATE INDEX`
    `SHARE` lock blocked by `ROW EXCLUSIVE` on `entities`); retry converges to the
    exact same `schema_migrations` as an uninterrupted upgrade."""
    ctrl = make_schema()()
    resumed_connect = make_schema()
    conn = resumed_connect()
    blocker = resumed_connect()

    for x in (ctrl, conn):
        for mg in history.load()[:20]:
            for stmt in mg.statements:
                x.execute_script(stmt)

    migrate.upgrade(ctrl)
    ctrl_rows = [
        (r["version"], r["how"])
        for r in ctrl.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]

    base = history.load()
    v22 = base[21]
    locked = threading.Event()

    def _v22_applied_then_block(c):
        ok = v22.is_applied(c)
        if ok and not locked.is_set():
            locked.set()
            blocker.execute("BEGIN")
            blocker.execute("LOCK TABLE entities IN ROW EXCLUSIVE MODE")
        return ok

    patched_v22 = history.Migration(
        version=v22.version,
        name=v22.name,
        store=v22.store,
        statements=v22.statements,
        data=v22.data,
        snapshot_tables=v22.snapshot_tables,
        description=v22.description,
        is_applied=_v22_applied_then_block,
    )
    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    try:
        with monkeypatch.context() as mp:
            mp.setattr(history, "load", lambda: [*base[:21], patched_v22, *base[22:]])
            exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        if locked.is_set():
            blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    mid_rows = [
        (r["version"], r["how"])
        for r in conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    assert mid_rows == (
        [(v, "recognised") for v in range(1, 21)]
        + [(21, "applied_while_recognising"), (22, "applied_while_recognising")]
    )

    r2 = migrate.upgrade(conn)
    assert r2.recognised == []
    assert r2.applied == list(range(23, history.latest_version() + 1))
    got_rows = [
        (r["version"], r["how"])
        for r in conn.execute("SELECT version, how FROM schema_migrations ORDER BY version").fetchall()
    ]
    assert got_rows == ctrl_rows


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


def _wait_until_waiting_on_table(probe: PgConnection, backend_pid: int, table: str, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        row = probe.execute(
            "SELECT 1 FROM pg_locks l "
            "JOIN pg_class c ON c.oid = l.relation "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE l.pid = ? AND n.nspname = current_schema() AND c.relname = ? AND NOT l.granted",
            (backend_pid, table),
        ).fetchone()
        if row is not None:
            return
        time.sleep(0.05)
    pytest.fail(f"pid {backend_pid} never waited on {table} within {timeout_s}s")


def _setup_v28(conn: PgConnection, *, versioned: bool) -> None:
    for mg in history.load()[:28]:
        for stmt in mg.statements:
            conn.execute_script(stmt)
    if versioned:
        conn.execute_script(migrate._VERSION_TABLE_DDL)
        for mg in history.load()[:28]:
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum, how, applied_at, duration_ms) "
                "VALUES (?,?,?,?,?,?)",
                (mg.version, mg.name, mg.checksum, "applied", "2026-01-01T00:00:00+00:00", 0),
            )


def _run_into(conn: PgConnection, out: list[BaseException]) -> None:
    try:
        migrate.upgrade(conn)
    except BaseException as exc:  # noqa: BLE001 — surfaced by caller assertions
        out.append(exc)


def _probe_locks(probe: PgConnection, pid: int, table: str) -> list[str]:
    return [
        r[0]
        for r in probe.execute(
            "SELECT l.mode FROM pg_locks l "
            "JOIN pg_class c ON c.oid = l.relation "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE l.pid = ? AND n.nspname = current_schema() AND c.relname = ? AND l.granted",
            (pid, table),
        ).fetchall()
    ]


def test_versioned_upgrade_releases_jobs_lock_before_later_wait(schema, monkeypatch):
    """D1 control: on a versioned DB at v28, v29 commits before v30 waits on `entities`,
    so `jobs` holds no locks and an unrelated SELECT on `jobs` succeeds immediately."""
    v_conn, v_blocker, v_reader, v_probe = schema(), schema(), schema(), schema()
    _setup_v28(v_conn, versioned=True)
    v_pid = v_conn.execute("SELECT pg_backend_pid()").fetchone()[0]
    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "2")
    v_blocker.execute("BEGIN")
    v_blocker.execute("SELECT COUNT(*) FROM entities")
    v_err: list[BaseException] = []
    t_v = threading.Thread(target=lambda: _run_into(v_conn, v_err), daemon=True)
    t_v.start()
    try:
        _wait_until_waiting_on_table(v_probe, v_pid, "entities", timeout_s=5.0)
        held_v = _probe_locks(v_probe, v_pid, "jobs")
        assert held_v == [], f"versioned DB held unexpected locks on jobs: {held_v!r}"
        v_reader.execute("SET lock_timeout = '200ms'")
        try:
            assert v_reader.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 0
        finally:
            v_reader.execute("RESET lock_timeout")
        t_v.join(timeout=5.0)
        assert not t_v.is_alive(), "versioned upgrade did not time out within 5s"
    finally:
        v_blocker.rollback()
        t_v.join(timeout=10.0)
    assert v_err and isinstance(v_err[0], psycopg.errors.LockNotAvailable)


def test_unversioned_upgrade_holds_jobs_access_exclusive_lock_during_later_wait(schema, monkeypatch):
    """D1: on an unversioned DB at v28, v29 commits before v30 waits on `entities`,
    so `jobs` holds no locks and unrelated readers of `jobs` are not blocked."""
    conn, blocker, reader, probe = schema(), schema(), schema(), schema()
    _setup_v28(conn, versioned=False)
    upgrade_pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "2")

    blocker.execute("BEGIN")
    blocker.execute("SELECT COUNT(*) FROM entities")

    upgrade_err: list[BaseException] = []
    t = threading.Thread(target=lambda: _run_into(conn, upgrade_err), daemon=True)
    t.start()
    try:
        _wait_until_waiting_on_table(probe, upgrade_pid, "entities", timeout_s=5.0)
        held_jobs_locks = _probe_locks(probe, upgrade_pid, "jobs")
        assert held_jobs_locks == [], f"unversioned DB held unexpected locks on jobs: {held_jobs_locks!r}"
        reader.execute("SET lock_timeout = '200ms'")
        try:
            jobs_count = reader.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
        except psycopg.errors.LockNotAvailable as exc:
            pytest.fail(
                f"Unrelated SELECT on `jobs` blocked during v30 wait on `entities`! "
                f"Held locks on jobs by upgrade: {held_jobs_locks!r}; error: {exc}"
            )
        finally:
            reader.execute("RESET lock_timeout")
        assert jobs_count == 0
        t.join(timeout=5.0)
        assert not t.is_alive(), "unversioned upgrade did not time out within 5s"
    finally:
        blocker.rollback()
        t.join(timeout=10.0)
    assert upgrade_err and isinstance(upgrade_err[0], psycopg.errors.LockNotAvailable)


def test_db_with_recognised_rows_runs_future_migration_when_is_applied_exact_issue_1085(
    schema, monkeypatch,
):
    """Documented consequence: a DB with `recognised` rows keeps recognition mode active
    for future versions, so an exact `is_applied` (False before apply) applies the new
    version whereas an imprecise True check marks it `recognised` without applying."""
    conn = schema()
    for mg in history.load()[:9]:
        for stmt in mg.statements:
            conn.execute_script(stmt)
    first = migrate.upgrade(conn)
    assert first.recognised == list(range(1, 10))
    target = history.latest_version()

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="exact_check_1085",
            store="jobs",
            statements=("ALTER TABLE jobs ADD COLUMN exact_1085 TEXT",),
            is_applied=lambda c: history.column_exists(c, "jobs", "exact_1085"),
        ),
        history.Migration(
            version=target + 2,
            name="broad_check_1085",
            store="jobs",
            statements=("ALTER TABLE jobs ADD COLUMN broad_1085 TEXT",),
            is_applied=lambda c: history.table_exists(c, "jobs"),
        ),
    )

    second = migrate.upgrade(conn)
    assert second.applied == [target + 1]
    assert second.recognised == [target + 2]
    assert history.column_exists(conn, "jobs", "exact_1085")
    assert not history.column_exists(conn, "jobs", "broad_1085")


def test_unversioned_upgrade_deadlocks_with_readonly_snapshot_transaction(schema, monkeypatch):
    """D2: on an unversioned DB at v28, a concurrent READ ONLY snapshot transaction
    that reads `entities` then `jobs` must not deadlock with migrate.upgrade()."""
    conn = schema()
    reader = schema()
    probe = schema()
    _setup_v28(conn, versioned=False)

    upgrade_pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "10")

    reader.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
    reader.execute("SELECT COUNT(*) FROM entities")

    upgrade_err: list[BaseException] = []
    t = threading.Thread(target=lambda: _run_into(conn, upgrade_err), daemon=True)
    t.start()
    try:
        _wait_until_waiting_on_table(probe, upgrade_pid, "entities", timeout_s=5.0)
        reader.execute("SELECT COUNT(*) FROM jobs")
    finally:
        reader.rollback()
        t.join(timeout=15.0)

    if upgrade_err and isinstance(upgrade_err[0], psycopg.errors.DeadlockDetected):
        pytest.fail(f"Unversioned upgrade aborted with DeadlockDetected: {upgrade_err[0]}")
    assert upgrade_err == []


def test_db_migration_failed_log_is_single_line_on_lock_timeout(schema, monkeypatch, caplog):
    """D3: `[db] migration failed` must be a single log line even when PostgreSQL
    attaches CONTEXT/DETAIL lines (such as LockNotAvailable on an UPDATE)."""
    conn = schema()
    blocker = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
        "VALUES ('j-log1', 'r.pdf', 'uploaded', 't', 't')"
    )

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="row_lock_log_check",
            store="jobs",
            statements=(),
            data=lambda c: c.execute("UPDATE jobs SET status = 'migrated' WHERE id = 'j-log1'"),
            is_applied=lambda c: False,
        ),
    )
    monkeypatch.setenv("DB_MIGRATION_LOCK_TIMEOUT_S", "1")
    blocker.execute("BEGIN")
    blocker.execute("UPDATE jobs SET status = 'processing' WHERE id = 'j-log1'")
    try:
        with caplog.at_level(logging.ERROR, logger="api.migrate"):
            exc, elapsed = _run_upgrade_bounded(conn, blocker, timeout_s=5.0)
    finally:
        blocker.rollback()

    assert isinstance(exc, psycopg.errors.LockNotAvailable), f"expected LockNotAvailable, got {exc!r}"
    assert elapsed < 5.0
    fmt = TextFormatter()
    db_records = [r for r in caplog.records if r.levelno == logging.ERROR and "[db]" in r.message]
    assert len(db_records) == 1
    rendered = fmt.format(db_records[0])
    assert len(rendered.splitlines()) == 1, f"Expected 1 log line, got:\n{rendered}"
    assert "55P03 LockNotAvailable" in db_records[0].message


def test_db_migration_failed_log_prevents_multiline_injection_from_row_data(schema, monkeypatch, caplog):
    """D3: untrusted report values stored in the DB must not inject forged log lines
    into `[db] migration failed` when a migration fails on a constraint/data error."""
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    forged = "report.pdf\n[2026-12-15 00:00:00] [INFO    ] [none] api.auth: FORGED_LOG_LINE"
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
        "VALUES ('j-inj', ?, 'uploaded', 't', 't')",
        (forged,),
    )

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="copy_jobs_checked",
            store="jobs",
            statements=(
                "CREATE TABLE jobs_checked_1085 ("
                "id TEXT PRIMARY KEY, original_filename TEXT CHECK (id <> 'j-inj'))",
                "INSERT INTO jobs_checked_1085 SELECT id, original_filename FROM jobs",
            ),
            is_applied=lambda c: history.table_exists(c, "jobs_checked_1085"),
        ),
    )

    with caplog.at_level(logging.ERROR, logger="api.migrate"):
        with pytest.raises(psycopg.errors.CheckViolation):
            migrate.upgrade(conn)

    fmt = TextFormatter()
    db_records = [r for r in caplog.records if r.levelno == logging.ERROR and "[db]" in r.message]
    assert len(db_records) == 1
    rendered = fmt.format(db_records[0])
    assert len(rendered.splitlines()) == 1, f"Log injection (multi-line):\n{rendered}"
    assert "\n[2026-12-15" not in rendered
    assert "FORGED_LOG_LINE" not in rendered


def test_db_migration_failed_log_must_not_leak_session_secret(schema, monkeypatch, caplog):
    """D4: `[db] migration failed` must not expose secrets (e.g. sessions.csrf_token
    in a PostgreSQL DETAIL line)."""
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    csrf_secret = "csrf-super-secret-token-98765"
    conn.execute(
        "INSERT INTO users (id, username, auth_source, role, created_at) "
        "VALUES ('u1', 'alice', 'local', 'admin', 't')"
    )
    conn.execute(
        "INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, expires_at, last_seen_at) "
        "VALUES ('h1', 'u1', ?, 't', 't', 't')",
        (csrf_secret,),
    )

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="sessions_check_1085",
            store="jobs",
            statements=(
                "CREATE TABLE sessions_v2_1085 ("
                "id_hash TEXT PRIMARY KEY, csrf_token TEXT, CHECK (id_hash <> 'h1'))",
                "INSERT INTO sessions_v2_1085 SELECT id_hash, csrf_token FROM sessions",
            ),
            is_applied=lambda c: history.table_exists(c, "sessions_v2_1085"),
        ),
    )

    with caplog.at_level(logging.ERROR, logger="api.migrate"):
        with pytest.raises(psycopg.errors.CheckViolation):
            migrate.upgrade(conn)

    db_records = [r for r in caplog.records if r.levelno == logging.ERROR and "[db]" in r.message]
    assert len(db_records) == 1
    assert csrf_secret not in db_records[0].message, f"Secret leaked in [db] log: {db_records[0].message}"


def test_db_migration_failed_log_must_not_leak_dsn_password_on_reconnect(schema, monkeypatch, caplog):
    """D4: if PgConnection._ensure() reconnects inside migrate.upgrade() when url carries
    a password with an invalid percent escape, `[db] migration failed` logs only the
    exception class name and never the DSN password."""
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    secret = "DbSecretPass%ZZ"

    def _break_and_corrupt_url(c: PgConnection) -> None:
        c.url = f"postgresql://ctiparsor:{secret}@127.0.0.1:5433/ctiparsor"
        assert c._conn is not None
        c._conn.close()

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="drop_conn_1085",
            store="jobs",
            statements=(),
            data=_break_and_corrupt_url,
            is_applied=lambda c: True,
        ),
    )

    with caplog.at_level(logging.ERROR, logger="api.migrate"):
        with pytest.raises(psycopg.ProgrammingError):
            migrate.upgrade(conn)

    db_records = [r for r in caplog.records if r.levelno == logging.ERROR and "[db]" in r.message]
    assert len(db_records) == 1
    assert secret not in db_records[0].message, f"DSN password leaked in [db] log: {db_records[0].message}"
    assert db_records[0].message.endswith("ProgrammingError")


def test_sec_log_strips_detail_hint_context_and_keeps_one_line_on_multiline_primary(
    schema, monkeypatch, caplog,
):
    """DETAIL/HINT/CONTEXT and primary message values are never emitted in `[db]` logs."""
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()

    secret_detail = "DETAIL_SECRET_VALUE_111"
    secret_hint = "HINT_SECRET_VALUE_222"
    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="raise_with_detail_hint",
            store="jobs",
            statements=(
                f"""DO $$
                BEGIN
                    RAISE EXCEPTION 'primary line1\nprimary line2\u2028line3\x85line4'
                        USING DETAIL = '{secret_detail}', HINT = '{secret_hint}';
                END $$""",
            ),
            is_applied=lambda c: False,
        ),
    )

    with caplog.at_level(logging.ERROR, logger="api.migrate"):
        with pytest.raises(psycopg.errors.RaiseException):
            migrate.upgrade(conn)

    db_records = [r for r in caplog.records if r.levelno == logging.ERROR and "[db]" in r.message]
    assert len(db_records) == 1
    msg = db_records[0].message
    assert secret_detail not in msg
    assert secret_hint not in msg
    assert "PL/pgSQL" not in msg
    assert "primary line1" not in msg
    assert msg.endswith("P0001 RaiseException")
    assert len(TextFormatter().format(db_records[0]).splitlines()) == 1
    assert len(JSONFormatter().format(db_records[0]).splitlines()) == 1


def test_sec_defect_type_cast_leaks_session_csrf_secret_in_message_primary(
    schema, monkeypatch, caplog,
):
    """PostgreSQL `22P02` (`InvalidTextRepresentation`) cites the failing input value
    in `diag.message_primary`; `[db] migration failed` must log only SQLSTATE and
    exception class name, never `sessions.csrf_token`."""
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    csrf_secret = "csrf-super-secret-token-98765"
    conn.execute(
        "INSERT INTO users (id, username, auth_source, role, created_at) "
        "VALUES ('u1', 'alice', 'local', 'admin', 't')"
    )
    conn.execute(
        "INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, expires_at, last_seen_at) "
        "VALUES ('h1', 'u1', ?, 't', 't', 't')",
        (csrf_secret,),
    )

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="sessions_cast_1085",
            store="jobs",
            statements=(
                "ALTER TABLE sessions ALTER COLUMN csrf_token TYPE uuid USING csrf_token::uuid",
            ),
            is_applied=lambda c: False,
        ),
    )

    with caplog.at_level(logging.ERROR, logger="api.migrate"):
        with pytest.raises(psycopg.errors.InvalidTextRepresentation):
            migrate.upgrade(conn)

    db_records = [r for r in caplog.records if r.levelno == logging.ERROR and "[db]" in r.message]
    assert len(db_records) == 1
    assert csrf_secret not in db_records[0].message, (
        f"Secret leaked via message_primary in [db] log: {db_records[0].message}"
    )
    assert db_records[0].message.endswith("22P02 InvalidTextRepresentation")


def test_sec_defect_type_cast_leaks_row_text_and_url_password_in_message_primary(
    schema, monkeypatch, caplog,
):
    """Type conversion on `jobs.original_filename` (`22007`) quotes the failing URL and
    password in `diag.message_primary`; `[db] migration failed` must log only SQLSTATE
    and exception class name."""
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    url_with_pass = "https://analyst:SuperSecretPass99@cti.internal/report.pdf"
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
        "VALUES ('j-url', ?, 'uploaded', 't', 't')",
        (url_with_pass,),
    )

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="jobs_cast_ts_1085",
            store="jobs",
            statements=(
                "ALTER TABLE jobs ALTER COLUMN original_filename TYPE timestamptz "
                "USING original_filename::timestamptz",
            ),
            is_applied=lambda c: False,
        ),
    )

    with caplog.at_level(logging.ERROR, logger="api.migrate"):
        with pytest.raises(psycopg.errors.InvalidDatetimeFormat):
            migrate.upgrade(conn)

    db_records = [r for r in caplog.records if r.levelno == logging.ERROR and "[db]" in r.message]
    assert len(db_records) == 1
    msg = db_records[0].message
    assert "SuperSecretPass99" not in msg, f"Password leaked via message_primary: {msg}"
    assert "cti.internal" not in msg, f"URL/row text leaked via message_primary: {msg}"
    assert msg.endswith("22007 InvalidDatetimeFormat")


def test_sec_defect_row_text_leaked_on_type_cast_even_when_multiline_escaped(
    schema, monkeypatch, caplog,
):
    """Casting untrusted row data in `jobs.original_filename` (`22P02`) must not print
    the row text in `[db]` logs."""
    conn = schema()
    migrate.upgrade(conn)
    target = history.latest_version()
    forged = "report.pdf\n[2026-12-15 00:00:00] [INFO    ] [none] api.auth: FORGED_LOG_LINE"
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
        "VALUES ('j-row', ?, 'uploaded', 't', 't')",
        (forged,),
    )

    _with_extra(
        monkeypatch,
        history.Migration(
            version=target + 1,
            name="jobs_cast_int_1085",
            store="jobs",
            statements=(
                "ALTER TABLE jobs ALTER COLUMN original_filename TYPE integer "
                "USING original_filename::integer",
            ),
            is_applied=lambda c: False,
        ),
    )

    with caplog.at_level(logging.ERROR, logger="api.migrate"):
        with pytest.raises(psycopg.errors.InvalidTextRepresentation):
            migrate.upgrade(conn)

    db_records = [r for r in caplog.records if r.levelno == logging.ERROR and "[db]" in r.message]
    assert len(db_records) == 1
    rendered = TextFormatter().format(db_records[0])
    assert len(rendered.splitlines()) == 1
    assert "FORGED_LOG_LINE" not in db_records[0].message, (
        f"Row text leaked via message_primary: {db_records[0].message}"
    )
    assert db_records[0].message.endswith("22P02 InvalidTextRepresentation")
