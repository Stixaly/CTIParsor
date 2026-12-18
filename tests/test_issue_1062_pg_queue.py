"""Issue #1062: Native PostgreSQL queue optimizations.

Covers:
1. Migration v0032 (`idx_jobs_status_created`) and query-plan index usage.
2. Server-side PostgreSQL `NOW()` for leases, claims, heartbeats, and pruning
   (immune to +/- 1h worker local clock skew).
3. Atomic `FOR UPDATE SKIP LOCKED` claims on `jobs` and `rebuild_jobs` across
   concurrent worker threads.
4. `LISTEN` / `NOTIFY` wakeup (< 100 ms latency on `jobs` and `rebuild_jobs`)
   with immediate pipe wakeup on `stop()`, and fail-soft fallback to `poll_s`
   when the listener connection fails or drops.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest

import api.migrate as migrate
import api.queue_loop as queue_loop
import api.worker as worker
from api.db import get_conn, now_iso, transaction
from api.migrations import index_exists
from api.paths import output_dir, uploads_dir


@pytest.fixture()
def queue_db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    output_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _insert_job(
    job_id: str,
    status: str,
    created_at: str,
    *,
    worker_id: str | None = None,
    heartbeat_at: str | None = None,
    attempts: int = 0,
) -> None:
    conn = get_conn()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at, worker_id, heartbeat_at, attempts) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (job_id, f"{job_id}.txt", status, created_at, created_at, worker_id, heartbeat_at, attempts),
    )
    conn.commit()


def _touch_upload(job_id: str) -> Path:
    p = uploads_dir() / f"{job_id}.txt"
    p.write_text("sample report text", encoding="utf-8")
    return p


def _pg_server_now() -> datetime:
    row = get_conn().execute("SELECT NOW() AT TIME ZONE 'UTC'").fetchone()
    return row[0].replace(tzinfo=timezone.utc)


# ── 1. Migration v0032 and EXPLAIN index usage ───────────────────────────────

def test_migration_v0032_creates_jobs_queue_index(temp_db):
    conn = get_conn()
    assert index_exists(conn, "idx_jobs_status_created")
    assert index_exists(conn, "idx_rebuild_jobs_status")

    # Idempotent re-run reports no pending migrations.
    report = migrate.upgrade(conn)
    assert report.applied == []


def test_claim_query_plan_uses_idx_jobs_status_created(queue_db):
    conn = get_conn()
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = [
        (f"j-{i:04d}", f"f-{i}.txt", "queued" if i < 20 else "completed",
         (base + timedelta(seconds=i)).isoformat(), (base + timedelta(seconds=i)).isoformat())
        for i in range(200)
    ]
    conn.executemany(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
        rows,
    )
    conn.commit()
    conn.execute("ANALYZE jobs")

    with transaction(conn):
        conn.execute("SET LOCAL enable_seqscan = off")
        plan_rows = conn.execute(
            "EXPLAIN (FORMAT TEXT) "
            "SELECT id FROM jobs WHERE status = 'queued' ORDER BY created_at ASC, id ASC "
            "FOR UPDATE SKIP LOCKED LIMIT 1"
        ).fetchall()
    plan_text = "\n".join(r[0] for r in plan_rows)
    assert "idx_jobs_status_created" in plan_text, f"Expected index scan in plan:\n{plan_text}"


# ── 2. Concurrent FOR UPDATE SKIP LOCKED claims ──────────────────────────────

def test_concurrent_workers_claim_jobs_without_duplicates(queue_db):
    n_jobs = 24
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for i in range(n_jobs):
        jid = f"j-{i:03d}"
        _insert_job(jid, "queued", (base + timedelta(milliseconds=i)).isoformat())
        _touch_upload(jid)

    barrier = threading.Barrier(8)
    claimed_by_worker: list[tuple[int, str]] = []
    guard = threading.Lock()

    def worker_fn(idx: int) -> None:
        barrier.wait(timeout=10)
        wid = f"worker-{idx}"
        while True:
            res = queue_loop.claim_next_queued(wid)
            if res is None:
                break
            with guard:
                claimed_by_worker.append((idx, res[0]))

    threads = [threading.Thread(target=worker_fn, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    claimed_ids = [jid for _, jid in claimed_by_worker]
    assert len(claimed_ids) == n_jobs
    assert len(set(claimed_ids)) == n_jobs
    assert get_conn().execute("SELECT COUNT(*) FROM jobs WHERE status='queued'").fetchone()[0] == 0


def test_concurrent_workers_claim_rebuilds_without_duplicates(queue_db):
    n_rebuilds = 16
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for i in range(n_rebuilds):
        jid = f"rj-{i:03d}"
        ts = (base + timedelta(milliseconds=i)).isoformat()
        _insert_job(jid, "for_review", ts)
        get_conn().execute(
            "INSERT INTO rebuild_jobs (job_id, requested_revision, status, created_at, quick) "
            "VALUES (?, 1, 'pending', ?, 1)",
            (jid, ts),
        )
    get_conn().commit()

    barrier = threading.Barrier(8)
    claimed_ids: list[str] = []
    guard = threading.Lock()

    def worker_fn(idx: int) -> None:
        barrier.wait(timeout=10)
        wid = f"rworker-{idx}"
        while True:
            res = queue_loop.claim_next_rebuild(wid)
            if res is None:
                break
            with guard:
                claimed_ids.append(res[0])

    threads = [threading.Thread(target=worker_fn, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    assert len(claimed_ids) == n_rebuilds
    assert len(set(claimed_ids)) == n_rebuilds
    assert get_conn().execute("SELECT COUNT(*) FROM rebuild_jobs WHERE status='pending'").fetchone()[0] == 0


# ── 3. LISTEN / NOTIFY latency & stop() wakeup ───────────────────────────────

def _start_listening_loop(
    *,
    poll_s: float,
    spawn=None,
    rebuild_runner=None,
) -> tuple[queue_loop.WorkerLoop, threading.Thread]:
    ready = threading.Event()
    loop = queue_loop.WorkerLoop(max_concurrent=2, worker_id=f"w-{uuid4().hex[:6]}", poll_s=poll_s, spawn=spawn)
    if rebuild_runner is not None:
        loop._rebuild_runner = rebuild_runner
    orig_wait = loop._wait_for_work

    def wait_and_signal() -> None:
        ready.set()
        orig_wait()

    loop._wait_for_work = wait_and_signal  # type: ignore[method-assign]
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    assert ready.wait(timeout=5.0), "WorkerLoop did not enter _wait_for_work"
    assert loop._listen_conn is not None, "Listener connection failed to open"
    # Give the thread a brief moment to block inside select().
    time.sleep(0.03)
    return loop, t


def test_listen_notify_wakes_worker_under_100ms_for_jobs(queue_db, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "worker")
    claimed_evt = threading.Event()
    claimed_ids: list[str] = []

    def fake_spawn(job_id: str, file_path: str, name: str, on_exit):
        claimed_ids.append(job_id)
        claimed_evt.set()
        return None

    loop, thread = _start_listening_loop(poll_s=10.0, spawn=fake_spawn)
    try:
        _insert_job("j-notify", "uploaded", now_iso())
        upload = _touch_upload("j-notify")

        t0 = time.monotonic()
        outcome = worker.run_pipeline_async("j-notify", str(upload), "j-notify.txt")
        assert outcome == "queued"
        assert claimed_evt.wait(timeout=1.5), "Job was not claimed via NOTIFY"
        elapsed = time.monotonic() - t0
        assert claimed_ids == ["j-notify"]
        assert elapsed < 0.1, f"LISTEN/NOTIFY job claim took {elapsed * 1000:.1f} ms (>= 100 ms)"
    finally:
        loop.stop()
        thread.join(timeout=5.0)
        loop.close()


def test_listen_notify_wakes_worker_under_100ms_for_checked_import(queue_db, monkeypatch: pytest.MonkeyPatch):
    from api.routes._common import start_job

    monkeypatch.setenv("CTIPARSOR_ROLE", "worker")
    claimed_evt = threading.Event()
    claimed_ids: list[str] = []

    def fake_spawn(job_id: str, file_path: str, name: str, on_exit):
        claimed_ids.append(job_id)
        claimed_evt.set()
        return None

    loop, thread = _start_listening_loop(poll_s=10.0, spawn=fake_spawn)
    try:
        upload = _touch_upload("j-checked")
        t0 = time.monotonic()
        res = start_job(
            "j-checked",
            upload,
            "j-checked.txt",
            "clear",
            "clear",
            source_sha256="a" * 64,
            check_duplicate=True,
        )
        assert res["status"] == "queued"
        assert claimed_evt.wait(timeout=1.5), "Checked import was not claimed via NOTIFY"
        elapsed = time.monotonic() - t0
        assert claimed_ids == ["j-checked"]
        assert elapsed < 0.1, f"LISTEN/NOTIFY checked-import claim took {elapsed * 1000:.1f} ms (>= 100 ms)"
    finally:
        loop.stop()
        thread.join(timeout=5.0)
        loop.close()


def test_listen_notify_wakes_worker_under_100ms_for_rebuilds(
    queue_db, temp_db_client, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("CTIPARSOR_ROLE", "worker")
    rebuilt_evt = threading.Event()
    rebuilt_ids: list[str] = []

    def fake_run_rebuild(job_id: str, requested_revision: int, quick: bool, mode: str | None, *, worker_id: str):
        rebuilt_ids.append(job_id)
        get_conn().execute("UPDATE rebuild_jobs SET status='done', result='published' WHERE job_id=?", (job_id,))
        get_conn().commit()
        rebuilt_evt.set()
        return "published"

    loop, thread = _start_listening_loop(poll_s=10.0, rebuild_runner=fake_run_rebuild)
    try:
        _insert_job("j-reb", "for_review", now_iso())
        t0 = time.monotonic()
        resp = temp_db_client.post("/api/jobs/j-reb/finalize?quick=true")
        assert resp.status_code == 202
        assert rebuilt_evt.wait(timeout=1.5), "Rebuild was not claimed via NOTIFY"
        elapsed = time.monotonic() - t0
        assert rebuilt_ids == ["j-reb"]
        assert elapsed < 0.1, f"LISTEN/NOTIFY rebuild claim took {elapsed * 1000:.1f} ms (>= 100 ms)"
    finally:
        loop.stop()
        thread.join(timeout=5.0)
        loop.close()


def test_stop_wakes_long_poll_worker_immediately(queue_db):
    loop, thread = _start_listening_loop(poll_s=30.0)
    t0 = time.monotonic()
    loop.stop()
    thread.join(timeout=2.0)
    elapsed = time.monotonic() - t0
    assert not thread.is_alive()
    assert elapsed < 0.25, f"stop() took {elapsed * 1000:.1f} ms to wake WorkerLoop"


# ── 4. Fail-soft fallback when listener fails or disconnects ─────────────────

def test_broken_database_url_falls_back_to_poll_without_busyloop(
    queue_db, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
):
    import api.db as db

    monkeypatch.setattr(db, "DATABASE_URL", "postgresql://nobody:nothing@127.0.0.1:1/none?connect_timeout=1")
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-broken", poll_s=0.05)
    pass_count = 0
    orig_run_once = loop.run_once

    def counted_run_once() -> int:
        nonlocal pass_count
        pass_count += 1
        return orig_run_once()

    loop.run_once = counted_run_once  # type: ignore[method-assign]

    with caplog.at_level(logging.WARNING, logger="api.queue_loop"):
        t = threading.Thread(target=loop.run_forever, daemon=True)
        t.start()
        time.sleep(0.25)
        loop.stop()
        t.join(timeout=2.0)
        loop.close()

    assert not t.is_alive()
    assert loop._listen_conn is None
    # With poll_s=0.05 over 0.25s, a clean fallback runs ~4-6 passes (not thousands in a busy loop).
    assert 2 <= pass_count <= 12, f"Unexpected pass count {pass_count} (busy loop or stalled)"
    listen_warnings = [r for r in caplog.records if "LISTEN/NOTIFY connection unavailable" in r.message]
    assert len(listen_warnings) == 1, f"Expected rate-limited single warning, got {len(listen_warnings)}"


def test_terminated_listen_backend_falls_back_gracefully_and_recovers(
    queue_db, caplog: pytest.LogCaptureFixture
):
    import api.db as db

    loop, thread = _start_listening_loop(poll_s=0.05)
    try:
        pid = loop._listen_conn.info.backend_pid
        with caplog.at_level(logging.WARNING, logger="api.queue_loop"):
            with psycopg.connect(db.DATABASE_URL, autocommit=True) as admin:
                admin.execute("SELECT pg_terminate_backend(%s)", (pid,))
            time.sleep(0.25)
        assert thread.is_alive()
        assert loop._listen_conn is None
        listen_warnings = [r for r in caplog.records if "LISTEN/NOTIFY connection unavailable" in r.message]
        assert len(listen_warnings) == 1
    finally:
        loop.stop()
        thread.join(timeout=2.0)
        loop.close()


# ── 5. Clock-skew immunity (PostgreSQL server NOW()) ─────────────────────────

@pytest.mark.parametrize("skew_hours", [1, -1])
def test_leases_heartbeats_and_worker_pruning_use_server_now_under_clock_skew(
    queue_db, monkeypatch: pytest.MonkeyPatch, skew_hours: int
):
    skew = timedelta(hours=skew_hours)
    monkeypatch.setattr(
        queue_loop,
        "now_iso",
        lambda: (datetime.now(timezone.utc) + skew).isoformat(),
    )
    server_now = _pg_server_now()
    fresh_server = (server_now - timedelta(seconds=10)).isoformat()
    expired_server = (server_now - timedelta(seconds=queue_loop.LEASE_TIMEOUT_S + 30)).isoformat()

    # 1) claim_next_queued + heartbeat + terminate_and_requeue stamp PG NOW().
    _insert_job("j-claim", "queued", expired_server)
    _touch_upload("j-claim")
    claimed = queue_loop.claim_next_queued("w-skew")
    assert claimed is not None and claimed[0] == "j-claim"
    row = get_conn().execute("SELECT heartbeat_at, updated_at FROM jobs WHERE id='j-claim'").fetchone()
    assert abs((datetime.fromisoformat(row["heartbeat_at"]) - _pg_server_now()).total_seconds()) < 10
    assert abs((datetime.fromisoformat(row["updated_at"]) - _pg_server_now()).total_seconds()) < 10

    # Set an old heartbeat, then heartbeat() must bring it back to PG NOW().
    get_conn().execute("UPDATE jobs SET heartbeat_at=? WHERE id='j-claim'", (expired_server,))
    assert queue_loop.heartbeat(["j-claim"], "w-skew") == 1
    hb = get_conn().execute("SELECT heartbeat_at FROM jobs WHERE id='j-claim'").fetchone()["heartbeat_at"]
    assert abs((datetime.fromisoformat(hb) - _pg_server_now()).total_seconds()) < 10

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-skew")
    assert loop.terminate_and_requeue(["j-claim"]) == 1
    upd = get_conn().execute("SELECT updated_at FROM jobs WHERE id='j-claim'").fetchone()["updated_at"]
    assert abs((datetime.fromisoformat(upd) - _pg_server_now()).total_seconds()) < 10

    # 2) requeue_orphans compares against PG NOW(), ignoring skewed local clock.
    _insert_job("j-fresh", "processing", fresh_server, worker_id="w1", heartbeat_at=fresh_server)
    _insert_job("j-stale", "processing", expired_server, worker_id="w2", heartbeat_at=expired_server)
    assert queue_loop.requeue_orphans() == 1
    assert get_conn().execute("SELECT status FROM jobs WHERE id='j-fresh'").fetchone()["status"] == "processing"
    assert get_conn().execute("SELECT status FROM jobs WHERE id='j-stale'").fetchone()["status"] == "queued"

    # 3) claim_next_rebuild + heartbeat_rebuilds + requeue_orphan_rebuilds use PG NOW().
    _insert_job("jr-fresh", "for_review", fresh_server)
    _insert_job("jr-stale", "for_review", expired_server)
    _insert_job("jr-claim", "for_review", fresh_server)
    get_conn().executemany(
        "INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, created_at) "
        "VALUES (?, 1, ?, ?, ?, ?)",
        [
            ("jr-fresh", "running", "rw1", fresh_server, fresh_server),
            ("jr-stale", "running", "rw2", expired_server, expired_server),
            ("jr-claim", "pending", None, None, fresh_server),
        ],
    )
    get_conn().commit()

    assert queue_loop.requeue_orphan_rebuilds() == 1
    assert get_conn().execute("SELECT status FROM rebuild_jobs WHERE job_id='jr-fresh'").fetchone()[0] == "running"
    assert get_conn().execute("SELECT status FROM rebuild_jobs WHERE job_id='jr-stale'").fetchone()[0] == "pending"

    # Claim jr-stale or jr-claim and verify heartbeat_at is PG NOW().
    r_claimed = queue_loop.claim_next_rebuild("rw-skew")
    assert r_claimed is not None
    rhb = get_conn().execute(
        "SELECT heartbeat_at FROM rebuild_jobs WHERE job_id=?", (r_claimed[0],)
    ).fetchone()[0]
    assert abs((datetime.fromisoformat(rhb) - _pg_server_now()).total_seconds()) < 10

    get_conn().execute("UPDATE rebuild_jobs SET heartbeat_at=? WHERE job_id=?", (expired_server, r_claimed[0]))
    assert queue_loop.heartbeat_rebuilds("rw-skew") == 1
    rhb2 = get_conn().execute(
        "SELECT heartbeat_at FROM rebuild_jobs WHERE job_id=?", (r_claimed[0],)
    ).fetchone()[0]
    assert abs((datetime.fromisoformat(rhb2) - _pg_server_now()).total_seconds()) < 10

    # 4) stamp_worker stamps PG NOW() and prunes against PG NOW().
    old_worker_hb = (server_now - timedelta(seconds=queue_loop.WORKER_ROW_RETENTION_S + 60)).isoformat()
    recent_worker_hb = (server_now - timedelta(seconds=60)).isoformat()
    get_conn().executemany(
        "INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, heartbeat_at) "
        "VALUES (?, 'worker', 1, '0.1', ?, ?)",
        [("w-old", old_worker_hb, old_worker_hb), ("w-recent", recent_worker_hb, recent_worker_hb)],
    )
    assert queue_loop.stamp_worker("w-skew", role="worker", max_concurrent=1, started_at=fresh_server)
    rows = {
        r["worker_id"]: r["heartbeat_at"]
        for r in get_conn().execute("SELECT worker_id, heartbeat_at FROM worker_heartbeats")
    }
    assert set(rows) == {"w-recent", "w-skew"}
    assert abs((datetime.fromisoformat(rows["w-skew"]) - _pg_server_now()).total_seconds()) < 10


# ── 6. Listener connection lifecycle, FD cleanup, and busy-spin guards ──────

def test_listen_error_after_connect_closes_connection(monkeypatch: pytest.MonkeyPatch):
    import api.db as db

    monkeypatch.setattr(db, "DATABASE_URL", "postgresql://user:pass@127.0.0.1:5432/db")
    opened: list[object] = []

    class HalfBrokenConn:
        closed = False
        broken = False

        def execute(self, sql: str):
            raise RuntimeError("LISTEN refused")

        def close(self) -> None:
            self.closed = True

    def fake_connect(*args, **kwargs):
        conn = HalfBrokenConn()
        opened.append(conn)
        return conn

    monkeypatch.setattr(psycopg, "connect", fake_connect)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-leak", poll_s=0.1)
    try:
        assert loop._ensure_listen_conn() is None
        assert len(opened) == 1
        assert opened[0].closed is True
        assert loop._listen_conn is None
    finally:
        loop.close()


def test_database_url_change_invalidates_cached_listen_conn_and_backoff(
    queue_db, monkeypatch: pytest.MonkeyPatch
):
    import api.db as db

    good_url = db.DATABASE_URL
    monkeypatch.setattr(db, "DATABASE_URL", "postgresql://nobody:nothing@127.0.0.1:1/none?connect_timeout=1")
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-url", poll_s=0.1)
    try:
        # Fails and sets backoff on the broken URL.
        assert loop._ensure_listen_conn() is None
        assert loop._listen_conn is None

        # Switching DATABASE_URL immediately bypasses the old URL's 10s backoff.
        monkeypatch.setattr(db, "DATABASE_URL", good_url)
        conn1 = loop._ensure_listen_conn()
        assert conn1 is not None
        assert conn1.closed is False

        # Switching DATABASE_URL again closes the stale listener connection.
        monkeypatch.setattr(db, "DATABASE_URL", "postgresql://nobody:nothing@127.0.0.1:1/other?connect_timeout=1")
        assert loop._ensure_listen_conn() is None
        assert conn1.closed is True
        assert loop._listen_conn is None
    finally:
        loop.close()


def test_wait_for_work_does_not_busyspin_on_stuck_readable_fd(monkeypatch: pytest.MonkeyPatch):
    r_fd, w_fd = os.pipe()
    os.write(w_fd, b"x")  # permanently readable FD that yields no notifications

    class StuckConn:
        closed = False
        broken = False

        def __init__(self) -> None:
            self.notifies_calls = 0

        def fileno(self) -> int:
            return r_fd

        def notifies(self, *, timeout: float | None = None):
            self.notifies_calls += 1
            return iter(())

        def close(self) -> None:
            self.closed = True

    stuck = StuckConn()
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-spin", poll_s=0.15)
    loop._listen_conn = stuck
    monkeypatch.setattr(loop, "_ensure_listen_conn", lambda: loop._listen_conn)

    try:
        t0 = time.monotonic()
        loop._wait_for_work()
        elapsed = time.monotonic() - t0
        assert stuck.closed is True
        assert loop._listen_conn is None
        # Bailed out after a few reads instead of tight-looping for the full 150 ms.
        assert stuck.notifies_calls < 20
        assert elapsed >= 0.08
    finally:
        loop.close()
        os.close(r_fd)
        os.close(w_fd)


def test_wait_for_work_exits_immediately_if_stop_races_wake_pipe_creation(monkeypatch: pytest.MonkeyPatch):
    r_fd, w_fd = os.pipe()

    class QuietConn:
        closed = False
        broken = False

        def fileno(self) -> int:
            return r_fd

        def notifies(self, *, timeout: float | None = None):
            return iter(())

        def close(self) -> None:
            self.closed = True

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-race", poll_s=5.0)
    conn = QuietConn()
    monkeypatch.setattr(loop, "_ensure_listen_conn", lambda: conn)
    orig_ensure_pipe = loop._ensure_wake_pipe

    def stop_before_pipe() -> tuple[int, int]:
        # Simulate another thread calling stop() before the wake pipe existed.
        loop.stop()
        return orig_ensure_pipe()

    monkeypatch.setattr(loop, "_ensure_wake_pipe", stop_before_pipe)
    try:
        t0 = time.monotonic()
        loop._wait_for_work()
        elapsed = time.monotonic() - t0
        assert elapsed < 0.25, f"_wait_for_work hung for {elapsed:.2f}s after stop()"
    finally:
        loop.close()
        os.close(r_fd)
        os.close(w_fd)


# ── 7. Security regressions: credential redaction & empty NOTIFY payloads ────

@pytest.mark.parametrize(
    ("bad_url", "forbidden_tokens"),
    [
        # backend_from_url embeds {url!r} (with password & host) in ValueError.
        ("mysql://analyst:Sup3rSecretPw@db.internal:5432/ctiparsor", ["Sup3rSecretPw", "db.internal"]),
        # repr-escaped backslash in password: raw URL is not a substring of {url!r}.
        (r"postgres+psycopg://analyst:S3cr3t\X@db.internal:5432/ctiparsor", ["S3cr3t", "db.internal"]),
        # psycopg.connect echoes raw password token in quotes without URL prefix.
        ("postgresql://analyst:my secret@127.0.0.1:5432/ctiparsor", ["my secret"]),
        ("postgresql://analyst:secret%ZZ@127.0.0.1:5432/ctiparsor", ["secret%ZZ"]),
    ],
)
def test_listen_error_never_logs_database_url_or_password(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    bad_url: str,
    forbidden_tokens: list[str],
):
    import api.db as db

    monkeypatch.setattr(db, "DATABASE_URL", bad_url)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-sec", poll_s=0.1)
    try:
        with caplog.at_level(logging.WARNING, logger="api.queue_loop"):
            assert loop._ensure_listen_conn() is None
        warnings = [r for r in caplog.records if "LISTEN/NOTIFY connection unavailable" in r.message]
        assert len(warnings) == 1
        msg = warnings[0].getMessage()
        for token in forbidden_tokens:
            assert token not in msg, f"Secret token {token!r} leaked in warning: {msg!r}"
    finally:
        loop.close()


def test_listen_error_redacts_conninfo_passwords_and_blocks_log_injection(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    import api.db as db

    monkeypatch.setattr(db, "DATABASE_URL", "postgresql://analyst:DbPw1234@db.internal:5432/ctiparsor")

    def boom(*args, **kwargs):
        raise RuntimeError(
            "connect failed for postgresql://other:OtherPw99@host/db "
            "password='QuotedPw88' password=PlainPw77\nFAKE LOG LINE"
        )

    monkeypatch.setattr(psycopg, "connect", boom)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-inj", poll_s=0.1)
    try:
        with caplog.at_level(logging.WARNING, logger="api.queue_loop"):
            assert loop._ensure_listen_conn() is None
        warnings = [r for r in caplog.records if "LISTEN/NOTIFY connection unavailable" in r.message]
        assert len(warnings) == 1
        msg = warnings[0].getMessage()
        for secret in ("DbPw1234", "OtherPw99", "QuotedPw88", "PlainPw77"):
            assert secret not in msg
        assert "\n" not in msg
        assert "\r" not in msg
    finally:
        loop.close()


def test_conninfo_redaction_handles_escapes_and_stays_linear():
    # CodeQL py/redos: a backslash could be read as an escape or as a plain character, so an
    # unterminated quoted password made of `\&` pairs backtracked exponentially.
    redacted = queue_loop._redact_secrets(r"password='Esc\'aped Pw' next", None)
    assert "Esc" not in redacted and "aped" not in redacted
    assert redacted.endswith(" next")
    hostile = "password='" + "\\&" * 20_000
    started = time.perf_counter()
    queue_loop._redact_secrets(hostile, None)
    assert time.perf_counter() - started < 1.0


def test_queue_loop_db_errors_never_log_database_url_or_password(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    import api.db as db

    monkeypatch.setattr(db, "DATABASE_URL", "mysql://analyst:Sup3rSecretPw@db.internal:5432/ctiparsor")
    db.reset_connections()
    try:
        with caplog.at_level(logging.WARNING, logger="api.queue_loop"):
            assert queue_loop.claim_next_queued("w-sec") is None
            assert queue_loop.requeue_orphans() == 0
            assert queue_loop.stamp_worker("w-sec", role="worker", max_concurrent=1, started_at=now_iso()) is False
        text = "\n".join(r.getMessage() for r in caplog.records)
        assert "Exception in claim_next_queued" in text
        assert "Exception in requeue_orphans" in text
        assert "Exception in stamp_worker" in text
        assert "Sup3rSecretPw" not in text
        assert "db.internal" not in text
    finally:
        db.reset_connections()


def test_notify_payload_is_empty_and_channels_are_constant(queue_db):
    import api.db as db

    with psycopg.connect(db.DATABASE_URL, autocommit=True) as listener:
        listener.execute(f"LISTEN {queue_loop.JOB_NOTIFY_CHANNEL}")
        listener.execute(f"LISTEN {queue_loop.REBUILD_NOTIFY_CHANNEL}")

        conn = get_conn()
        with transaction(conn):
            queue_loop.notify_job_queued(conn)
            queue_loop.notify_rebuild_queued(conn)

        received = list(listener.notifies(timeout=1.0, stop_after=2))
    assert [(n.channel, n.payload) for n in received] == [
        (queue_loop.JOB_NOTIFY_CHANNEL, ""),
        (queue_loop.REBUILD_NOTIFY_CHANNEL, ""),
    ]
