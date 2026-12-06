"""Queue-loop contract (ADR-0046).

What these tests lock: the claim is atomic on both engines, the lease-based
orphan requeue, the loop's slot accounting with a fake spawn, the three
answers of `run_pipeline_async` under each role, and the loop's row in
worker_heartbeats (ADR-0094 item 7): written at start and while idle, deleted
on a clean stop and never written back after it, pruned once silent for an
hour, never in the way of a job; while it cannot be written, the liveness
file is left alone.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import api.queue_loop as queue_loop
import api.worker as worker
from api.db import get_conn, now_iso
from api.paths import uploads_dir


@pytest.fixture
def setup_db(temp_db):
    """Isolated database, plus an uploads/ root under tmp_path.

    temp_db (tests/conftest.py) points api.db at a disposable PostgreSQL
    schema and runs the real migrations, so the worker and these tests share
    one schema. A hand-written CREATE TABLE here would silently relax
    constraints the real schema enforces -- jobs.updated_at is NOT NULL --
    and, worse, leave the test bodies talking to a developer's real database.
    """
    uploads_dir().mkdir(parents=True, exist_ok=True)   # under tmp_path (conftest)
    return temp_db


def _insert_job(
    job_id: str, status: str, created_at: str, *,
    worker_id: str | None = None, heartbeat_at: str | None = None,
) -> None:
    conn = get_conn()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at, worker_id, heartbeat_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (job_id, f"{job_id}.txt", status, created_at, created_at, worker_id, heartbeat_at),
    )
    conn.commit()


def _touch_upload(job_id: str) -> None:
    (uploads_dir() / f"{job_id}.txt").touch()


class FakeHandle:
    def __init__(self, job_id: str = "") -> None:
        self.job_id = job_id
        self.terminated = False
        self.joined: float | None = None
        self.status_at_terminate: str | None = None

    def terminate(self) -> None:
        self.terminated = True
        row = get_conn().execute("SELECT status FROM jobs WHERE id=?", (self.job_id,)).fetchone()
        self.status_at_terminate = row["status"]

    def join(self, timeout: float | None = None) -> None:
        self.joined = timeout


class FakeSpawn:
    """Records spawns; the test triggers on_exit itself."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self.on_exit: dict[str, callable] = {}
        self.handles: dict[str, FakeHandle] = {}

    def __call__(self, job_id: str, file_path: str, name: str, on_exit: callable) -> FakeHandle:
        self.calls.append((job_id, file_path, name))
        self.on_exit[job_id] = on_exit
        handle = FakeHandle(job_id)
        self.handles[job_id] = handle
        return handle


def test_role_parsing(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CTIPARSOR_ROLE", raising=False)
    assert queue_loop.role() == "all"

    monkeypatch.setenv("CTIPARSOR_ROLE", "API ")
    assert queue_loop.role() == "api"

    monkeypatch.setenv("CTIPARSOR_ROLE", "worker")
    assert queue_loop.role() == "worker"

    monkeypatch.setenv("CTIPARSOR_ROLE", "bogus")
    assert queue_loop.role() == "all"


def test_claim_next_queued_is_atomic(setup_db):
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _insert_job("j2", "queued", "2024-01-01T00:00:01Z")
    _touch_upload("j1")
    _touch_upload("j2")

    results: list[tuple[str, str, str] | None] = []
    lock = threading.Lock()

    def claim() -> None:
        res = queue_loop.claim_next_queued("w")
        with lock:
            results.append(res)

    threads = [threading.Thread(target=claim) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    successful_claims = [r for r in results if r is not None]
    assert len(successful_claims) <= 2

    claimed_ids = [r[0] for r in successful_claims]
    assert len(claimed_ids) == len(set(claimed_ids)), "Duplicate claims detected"

    conn = get_conn()
    for job_id in claimed_ids:
        row = conn.execute("SELECT status, worker_id, heartbeat_at FROM jobs WHERE id=?", (job_id,)).fetchone()
        assert row["status"] == "processing"
        assert row["worker_id"] == "w"
        assert row["heartbeat_at"] is not None


def test_claim_skips_job_whose_upload_vanished(setup_db, monkeypatch: pytest.MonkeyPatch):
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _insert_job("j2", "queued", "2024-01-01T00:00:01Z")
    _touch_upload("j2")

    emitted: list[tuple[str, str, dict]] = []

    def mock_emit(job_id: str, event_type: str, data: dict) -> None:
        emitted.append((job_id, event_type, data))

    monkeypatch.setattr(queue_loop, "emit_progress", mock_emit)

    result = queue_loop.claim_next_queued("w")

    assert result is not None
    assert result[0] == "j2"

    conn = get_conn()
    row = conn.execute("SELECT status FROM jobs WHERE id='j1'").fetchone()
    assert row["status"] == "failed"

    # The `done` event is stored with the status, not emitted after it.
    done = conn.execute("SELECT data FROM progress_events WHERE job_id='j1' AND event_type='done'").fetchall()
    assert [json.loads(r["data"])["status"] for r in done] == ["failed"]


def test_requeue_orphans_unconditional_resets_all_processing(setup_db):
    _insert_job("j1", "processing", "2024-01-01T00:00:00Z", worker_id="w1")
    _insert_job("j2", "processing", "2024-01-01T00:00:01Z", worker_id="w2")
    _insert_job("j3", "for_review", "2024-01-01T00:00:02Z")

    count = queue_loop.requeue_orphans(unconditional=True)
    assert count == 2

    conn = get_conn()
    row1 = conn.execute("SELECT status, worker_id FROM jobs WHERE id='j1'").fetchone()
    row2 = conn.execute("SELECT status, worker_id FROM jobs WHERE id='j2'").fetchone()
    row3 = conn.execute("SELECT status FROM jobs WHERE id='j3'").fetchone()

    assert row1["status"] == "queued"
    assert row1["worker_id"] is None
    assert row2["status"] == "queued"
    assert row2["worker_id"] is None
    assert row3["status"] == "for_review"


def test_requeue_orphans_honours_the_lease(setup_db):
    fresh = now_iso()
    from datetime import datetime, timedelta, timezone

    old_dt = datetime.now(timezone.utc) - timedelta(seconds=queue_loop.LEASE_TIMEOUT_S + 60)
    old = old_dt.isoformat()

    _insert_job("j1", "processing", "2024-01-01T00:00:00Z", worker_id="w1", heartbeat_at=fresh)
    _insert_job("j2", "processing", "2024-01-01T00:00:01Z", worker_id="w2", heartbeat_at=old)
    _insert_job("j3", "processing", "2024-01-01T00:00:02Z", worker_id="w3", heartbeat_at=None)

    count = queue_loop.requeue_orphans()
    assert count == 2

    conn = get_conn()
    row1 = conn.execute("SELECT status FROM jobs WHERE id='j1'").fetchone()
    row2 = conn.execute("SELECT status FROM jobs WHERE id='j2'").fetchone()
    row3 = conn.execute("SELECT status FROM jobs WHERE id='j3'").fetchone()

    assert row1["status"] == "processing"
    assert row2["status"] == "queued"
    assert row3["status"] == "queued"


def test_requeue_orphans_emits_progress_for_each_requeued_job(setup_db):
    _insert_job("j1", "processing", "2024-01-01T00:00:00Z", worker_id="w1")
    _insert_job("j2", "for_review", "2024-01-01T00:00:01Z")

    count = queue_loop.requeue_orphans(unconditional=True)
    assert count == 1

    conn = get_conn()
    events = conn.execute(
        "SELECT event_type, data FROM progress_events WHERE job_id='j1'"
    ).fetchall()
    assert any(e["event_type"] == "stage" for e in events), (
        "a requeued job's SSE stream must see an event, not just go quiet"
    )
    # j2 was never touched (not 'processing'), so it gets no requeue event.
    assert conn.execute(
        "SELECT COUNT(*) AS n FROM progress_events WHERE job_id='j2'"
    ).fetchone()["n"] == 0


def test_claim_next_queued_emits_progress_on_dequeue(setup_db):
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _touch_upload("j1")

    claimed = queue_loop.claim_next_queued("w1")
    assert claimed is not None

    conn = get_conn()
    events = conn.execute(
        "SELECT event_type FROM progress_events WHERE job_id='j1'"
    ).fetchall()
    assert any(e["event_type"] == "stage" for e in events), (
        "a client watching the queue wait end must see an event, not just "
        "silence until the subprocess's own first stage event"
    )


def test_heartbeat_touches_only_own_processing_rows(setup_db):
    _insert_job("j1", "processing", "2024-01-01T00:00:00Z", worker_id="w")
    _insert_job("j2", "processing", "2024-01-01T00:00:01Z", worker_id="other")
    _insert_job("j3", "queued", "2024-01-01T00:00:02Z")

    count = queue_loop.heartbeat(["j1", "j2", "j3"], "w")
    assert count == 1

    conn = get_conn()
    row1 = conn.execute("SELECT heartbeat_at FROM jobs WHERE id='j1'").fetchone()
    row2 = conn.execute("SELECT heartbeat_at FROM jobs WHERE id='j2'").fetchone()
    row3 = conn.execute("SELECT heartbeat_at FROM jobs WHERE id='j3'").fetchone()

    assert row1["heartbeat_at"] is not None
    assert row2["heartbeat_at"] is None
    assert row3["heartbeat_at"] is None


def test_kick_respects_max_concurrent_and_frees_slots(setup_db):
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _insert_job("j2", "queued", "2024-01-01T00:00:01Z")
    _insert_job("j3", "queued", "2024-01-01T00:00:02Z")
    _touch_upload("j1")
    _touch_upload("j2")
    _touch_upload("j3")

    spawn = FakeSpawn()
    loop = queue_loop.WorkerLoop(max_concurrent=2, spawn=spawn)

    started = loop.kick()
    assert started == 2
    assert loop.running_count == 2

    conn = get_conn()
    row3 = conn.execute("SELECT status FROM jobs WHERE id='j3'").fetchone()
    assert row3["status"] == "queued"

    first_job_id = spawn.calls[0][0]
    spawn.on_exit[first_job_id](first_job_id)

    assert len(spawn.calls) == 3
    assert loop.running_count == 2

    _insert_job("j4", "queued", "2024-01-01T00:00:03Z")
    _insert_job("j5", "queued", "2024-01-01T00:00:04Z")
    _insert_job("j6", "queued", "2024-01-01T00:00:05Z")
    _touch_upload("j4")
    _touch_upload("j5")
    _touch_upload("j6")

    spawn2 = FakeSpawn()
    loop2 = queue_loop.WorkerLoop(max_concurrent=0, spawn=spawn2)
    started2 = loop2.kick()
    assert started2 == 3


def test_kick_marks_job_failed_when_spawn_raises(setup_db):
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _touch_upload("j1")

    def bad_spawn(job_id: str, file_path: str, name: str, on_exit: callable) -> FakeHandle:
        raise RuntimeError("boom")

    loop = queue_loop.WorkerLoop(max_concurrent=1, spawn=bad_spawn)
    started = loop.kick()
    assert started == 0
    assert loop.running_count == 0

    conn = get_conn()
    row = conn.execute("SELECT status FROM jobs WHERE id='j1'").fetchone()
    assert row["status"] == "failed"


def test_run_once_touches_the_alive_file(setup_db, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(queue_loop, "ALIVE_FILE", tmp_path / "alive")
    loop = queue_loop.WorkerLoop(max_concurrent=1, spawn=FakeSpawn())
    loop.run_once()
    assert (tmp_path / "alive").exists()


def test_the_alive_file_is_never_followed_through_a_symlink(tmp_path: Path):
    """On a host install /tmp is shared: another user's symlink at that name
    must not make the worker create (or touch) its target."""
    target = tmp_path / "victim"
    link = tmp_path / "alive"
    link.symlink_to(target)
    queue_loop.touch_alive(link)
    assert not target.exists()

    queue_loop.touch_alive(tmp_path / "real")
    assert (tmp_path / "real").exists()


def test_run_once_does_not_touch_alive_file_while_the_job_store_does_not_answer(
    setup_db, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    """The worker container's HEALTHCHECK watches this file's mtime -- it must
    go stale (and the container report unhealthy) when the DB is actually
    unreachable.  Every DB call of the loop logs its own error and returns, so
    nothing raises: the failed stamp stops the touches, and the first good
    stamp once the job store answers again resumes them."""
    import api.db as db

    monkeypatch.setattr(queue_loop, "ALIVE_FILE", tmp_path / "alive")
    # heartbeat_s=0: every pass stamps, so the pass after the outage shows the recovery.
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-db", heartbeat_s=0, spawn=FakeSpawn())
    reachable = db.DATABASE_URL
    monkeypatch.setattr(db, "DATABASE_URL", "postgresql://nobody:nothing@127.0.0.1:1/none?connect_timeout=2")
    loop.run_once()
    assert not (tmp_path / "alive").exists()

    monkeypatch.setattr(db, "DATABASE_URL", reachable)              # the job store answers again
    loop.run_once()
    assert (tmp_path / "alive").exists()
    assert _loop_row("w-db") is not None


def test_terminate_and_requeue(setup_db):
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _touch_upload("j1")

    spawn = FakeSpawn()
    loop = queue_loop.WorkerLoop(max_concurrent=1, spawn=spawn)
    loop.kick()

    ids = loop.running_ids
    assert len(ids) == 1

    count = loop.terminate_and_requeue(ids)
    assert count == 1

    handle = spawn.handles[ids[0]]
    assert handle.terminated
    assert handle.status_at_terminate == "queued", "requeue must come before the SIGTERM"
    assert handle.joined == 5
    assert ids[0] not in loop.running_ids

    conn = get_conn()
    row = conn.execute("SELECT status, worker_id FROM jobs WHERE id='j1'").fetchone()
    assert row["status"] == "queued"
    assert row["worker_id"] is None

    assert loop.running_count == 0


def test_terminate_leaves_a_job_another_worker_took_over(setup_db):
    """#300: the requeue is conditioned on the lease owner."""
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _touch_upload("j1")

    spawn = FakeSpawn()
    loop = queue_loop.WorkerLoop(max_concurrent=1, spawn=spawn)
    loop.kick()
    (job_id,) = loop.running_ids

    conn = get_conn()
    conn.execute("UPDATE jobs SET worker_id='someone-else' WHERE id=?", (job_id,))
    conn.commit()

    assert loop.terminate_and_requeue([job_id]) == 0

    row = conn.execute("SELECT status, worker_id FROM jobs WHERE id=?", (job_id,)).fetchone()
    assert row["status"] == "processing" and row["worker_id"] == "someone-else"


def test_run_pipeline_async_rejects_when_queue_is_full(setup_db, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(worker, "_QUEUE_MAX_DEPTH", 1)
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _insert_job("j2", "uploaded", "2024-01-01T00:00:01Z")

    emitted: list[tuple[str, str, dict]] = []

    def mock_emit(job_id: str, event_type: str, data: dict) -> None:
        emitted.append((job_id, event_type, data))

    monkeypatch.setattr(worker, "emit_progress", mock_emit)

    result = worker.run_pipeline_async("j2", "/x", "f.txt")
    assert result == "rejected"

    conn = get_conn()
    row = conn.execute("SELECT status FROM jobs WHERE id='j2'").fetchone()
    assert row["status"] == "failed"

    done = conn.execute("SELECT data FROM progress_events WHERE job_id='j2' AND event_type='done'").fetchall()
    assert [json.loads(r["data"])["status"] for r in done] == ["failed"]


def test_run_pipeline_async_only_enqueues_in_role_api(setup_db, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    spawn = FakeSpawn()
    monkeypatch.setattr(queue_loop, "_default_spawn", spawn)

    _insert_job("j1", "uploaded", "2024-01-01T00:00:00Z")
    _touch_upload("j1")

    result = worker.run_pipeline_async("j1", "/x", "f.txt")
    assert result == "queued"

    conn = get_conn()
    row = conn.execute("SELECT status FROM jobs WHERE id='j1'").fetchone()
    assert row["status"] == "queued"

    assert spawn.calls == []


def test_run_pipeline_async_starts_in_role_all(setup_db, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "all")
    spawn = FakeSpawn()
    monkeypatch.setattr(queue_loop, "_default_spawn", spawn)

    _insert_job("j1", "uploaded", "2024-01-01T00:00:00Z")
    _touch_upload("j1")

    try:
        queue_loop.stop_embedded()
        result = worker.run_pipeline_async("j1", "/x", "f.txt")
        assert result == "started"

        conn = get_conn()
        row = conn.execute("SELECT status FROM jobs WHERE id='j1'").fetchone()
        assert row["status"] == "processing"

        assert len(spawn.calls) == 1
        assert queue_loop.embedded() is not None
    finally:
        queue_loop.stop_embedded()


def test_main_once_runs_a_single_pass(setup_db, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(queue_loop, "_default_spawn", FakeSpawn())
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _touch_upload("j1")

    result = queue_loop.main(["--once", "--max-concurrent", "1"])
    assert result == 0

    conn = get_conn()
    row = conn.execute("SELECT status FROM jobs WHERE id='j1'").fetchone()
    assert row["status"] == "processing"


def test_current_owner_reads_the_claimed_worker_id(setup_db):
    _insert_job("j1", "processing", "2024-01-01T00:00:00Z", worker_id="w1")
    _insert_job("j2", "queued", "2024-01-01T00:00:00Z")

    assert worker._current_owner("j1") == "w1"
    assert worker._current_owner("j2") is None
    assert worker._current_owner("does-not-exist") is None


def test_finalize_job_applies_unconditionally_when_owner_is_none(setup_db):
    _insert_job("j1", "processing", "2024-01-01T00:00:00Z")

    assert worker._finalize_job("j1", "for_review", None, bundle_json="{}") is True

    row = get_conn().execute("SELECT status, bundle_json FROM jobs WHERE id='j1'").fetchone()
    assert row["status"] == "for_review"
    assert row["bundle_json"] == "{}"


def test_finalize_job_applies_when_worker_id_still_matches(setup_db):
    _insert_job("j1", "processing", "2024-01-01T00:00:00Z", worker_id="w1")

    assert worker._finalize_job("j1", "failed", "w1") is True

    row = get_conn().execute("SELECT status FROM jobs WHERE id='j1'").fetchone()
    assert row["status"] == "failed"


def test_finalize_job_is_a_noop_when_the_job_was_reclaimed(setup_db):
    """The exact race api/worker.py's _finalize_job exists to close: a stale
    subprocess (worker_id="w1") tries to finalize a job that the lease-based
    requeue_orphans() has since handed to another worker ("w2")."""
    _insert_job("j1", "processing", "2024-01-01T00:00:00Z", worker_id="w2")

    assert worker._finalize_job("j1", "for_review", "w1", bundle_json='{"stale": true}') is False

    row = get_conn().execute("SELECT status, bundle_json FROM jobs WHERE id='j1'").fetchone()
    assert row["status"] == "processing"
    assert row["bundle_json"] != '{"stale": true}'


# ── The loop's row in worker_heartbeats (ADR-0094 item 7) ────────────────────

def _loop_row(worker_id: str):
    return get_conn().execute(
        "SELECT role, max_concurrent, app_version, started_at, heartbeat_at FROM worker_heartbeats "
        "WHERE worker_id=?", (worker_id,)).fetchone()


def test_a_loop_writes_its_row_at_start_and_while_idle(setup_db):
    from pipeline import __version__

    loop = queue_loop.WorkerLoop(max_concurrent=2, worker_id="w-idle", spawn=FakeSpawn())
    loop.run_once()                                   # nothing queued: idle from the start
    row = _loop_row("w-idle")
    assert (row["role"], row["max_concurrent"], row["app_version"], row["started_at"]) == (
        "worker", 2, __version__, loop.started_at)

    get_conn().execute("UPDATE worker_heartbeats SET heartbeat_at='2020-01-01T00:00:00+00:00'")
    assert loop.heartbeat_if_due(time.monotonic() + loop.heartbeat_s + 1)
    assert _loop_row("w-idle")["heartbeat_at"] > "2026"      # stamped again, with no job to heartbeat
    assert _loop_row("w-idle")["started_at"] == loop.started_at


def test_rows_silent_for_an_hour_are_deleted_by_a_running_loop(setup_db):
    def silent_for(seconds: int) -> str:
        return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()

    conn = get_conn()
    for worker_id, heartbeat_at in (("crashed-long-ago", silent_for(queue_loop.WORKER_ROW_RETENTION_S + 60)),
                                    ("crashed-recently", silent_for(queue_loop.LEASE_TIMEOUT_S + 60))):
        conn.execute("INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, "
                     "heartbeat_at) VALUES (?,?,?,?,?,?)", (worker_id, "worker", 1, "0.2.0", heartbeat_at,
                                                            heartbeat_at))

    assert queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-live", spawn=FakeSpawn()).stamp()
    left = {r["worker_id"] for r in conn.execute("SELECT worker_id FROM worker_heartbeats").fetchall()}
    assert left == {"crashed-recently", "w-live"}         # still listed, as stale, until the hour is up


def test_a_failed_stamp_is_logged_and_the_loop_goes_on(setup_db, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         caplog: pytest.LogCaptureFixture):
    monkeypatch.setattr(queue_loop, "ALIVE_FILE", tmp_path / "alive")
    get_conn().execute("DROP TABLE worker_heartbeats")
    _insert_job("j1", "queued", "2024-01-01T00:00:00Z")
    _touch_upload("j1")

    spawn = FakeSpawn()
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w", spawn=spawn)
    assert loop.run_once() == 1                       # the job was claimed and started all the same
    assert [c[0] for c in spawn.calls] == ["j1"]
    assert not (tmp_path / "alive").exists()          # but the worker no longer reports itself alive
    assert "Exception in stamp_worker" in caplog.text
    loop.forget()                                     # never raises either


def test_the_api_s_own_loop_says_role_all_and_leaves_with_the_api(setup_db, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(queue_loop, "_default_spawn", FakeSpawn())
    queue_loop.stop_embedded()
    try:
        loop = queue_loop.start_embedded(max_concurrent=1)
        deadline = time.monotonic() + 10
        while _loop_row(loop.worker_id) is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert _loop_row(loop.worker_id)["role"] == "all"
    finally:
        queue_loop.stop_embedded()
    assert _loop_row(loop.worker_id) is None


def test_a_worker_process_deletes_its_row_when_it_stops(setup_db, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(queue_loop, "_default_spawn", FakeSpawn())
    monkeypatch.setattr(queue_loop.signal, "signal", lambda *args: None)   # pytest keeps its own handlers
    monkeypatch.setattr(queue_loop, "DRAIN_S", 0)
    seen = []

    def one_pass_then_sigterm(self: queue_loop.WorkerLoop) -> None:
        self.run_once()
        seen.append(_loop_row(self.worker_id))
        self.stop()

    monkeypatch.setattr(queue_loop.WorkerLoop, "run_forever", one_pass_then_sigterm)
    assert queue_loop.main(["--max-concurrent", "2"]) == 0
    assert (seen[0]["role"], seen[0]["max_concurrent"]) == ("worker", 2)
    assert _loop_row(queue_loop.WORKER_ID) is None

    assert queue_loop.main(["--once"]) == 0            # a single pass leaves no row either
    assert get_conn().execute("SELECT COUNT(*) AS n FROM worker_heartbeats").fetchone()["n"] == 0


def test_a_stopped_loop_does_not_write_its_row_back(setup_db):
    """stop_embedded() waits 5 s for the thread, then deletes the row: a pass
    still running then must not write it back, or a worker that stopped stays
    listed for an hour."""
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-stopping", spawn=FakeSpawn())
    loop.run_once()
    assert _loop_row("w-stopping") is not None
    loop.stop()
    loop.forget()
    assert loop.heartbeat_if_due(time.monotonic() + loop.heartbeat_s + 1)    # the late pass, still due
    assert _loop_row("w-stopping") is None


def test_a_new_stamp_keeps_the_row_s_started_at(setup_db):
    queue_loop.stamp_worker("w-same", role="worker", max_concurrent=1, started_at="2026-10-31T08:00:00+00:00")
    get_conn().execute("UPDATE worker_heartbeats SET heartbeat_at='2026-10-31T08:00:00+00:00'")
    assert queue_loop.stamp_worker("w-same", role="worker", max_concurrent=1,
                                   started_at="2026-11-01T09:00:00+00:00")
    row = _loop_row("w-same")
    assert row["started_at"] == "2026-10-31T08:00:00+00:00"          # when the loop started, not this stamp
    assert row["heartbeat_at"] > "2026-10-31T08:00:00+00:00"


def test_the_first_pass_stamps_however_young_the_clock(setup_db):
    """time.monotonic() counts from the boot: a worker started a second after
    it still writes its row on its first pass."""
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-young", spawn=FakeSpawn())
    assert loop.heartbeat_if_due(1.0)
    assert _loop_row("w-young") is not None
