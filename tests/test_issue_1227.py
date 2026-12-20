"""#1227 — a loop coming back from a DB outage must not requeue the jobs it runs.

While the database is down, the loop's heartbeats fail, so the rows of the jobs
it is still running look lease-expired.  On the first pass after the outage,
`requeue_orphans` used to requeue those very rows (it did not exclude the
loop's own `running_ids`), and `kick()` then reclaimed them with the same
worker_id: `_kick_locked` overwrote the handle, and a second subprocess ran
on the same job while the first one was lost (no cancel, no terminate).

The fix: `requeue_orphans` / `requeue_orphan_rebuilds` take the loop's running
ids as `exclude_ids`, and `run_once` passes them, so a row this loop runs is
never requeued by this loop — its heartbeat is refreshed instead, on the same
pass.
"""
from __future__ import annotations

import pytest

import api.queue_loop as queue_loop
from api.db import get_conn, now_iso
from api.paths import uploads_dir

_LONG_AGO = "2000-01-01T00:00:00+00:00"


@pytest.fixture()
def db_fixture(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)     # under tmp_path (conftest)
    return temp_db


def _queued(job_id: str) -> None:
    ts = now_iso()
    conn = get_conn()
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES (?,?,?,?,?)", (job_id, f"{job_id}.txt", "queued", ts, ts))
    conn.commit()
    (uploads_dir() / f"{job_id}.txt").touch()


def _job_row(job_id: str) -> dict:
    return dict(get_conn().execute(
        "SELECT status, worker_id, attempts, heartbeat_at FROM jobs WHERE id=?", (job_id,)).fetchone())


class FakeHandle:
    def __init__(self, job_id: str = "") -> None:
        self.job_id = job_id

    def terminate(self) -> None:
        pass

    def join(self, timeout: float | None = None) -> None:
        pass


class FakeSpawn:
    """Records every launch, in order, with its handle."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.handles: list[FakeHandle] = []
        self.on_exit: dict[str, callable] = {}

    def __call__(self, job_id: str, file_path: str, name: str, on_exit: callable) -> FakeHandle:
        self.calls.append(job_id)
        self.on_exit[job_id] = on_exit
        handle = FakeHandle(job_id)
        self.handles.append(handle)
        return handle


def test_a_db_outage_does_not_requeue_the_loops_own_running_job_issue_1227(
    db_fixture, monkeypatch: pytest.MonkeyPatch,
):
    """WORKER_MAX_CONCURRENT>=2, one job running: while the DB is down the
    heartbeat fails and the lease expires; on the first pass after the outage
    the loop must NOT requeue its own job, and kick() must NOT spawn a second
    subprocess for it (before the fix: requeue put it back to `queued`, kick
    reclaimed it with the same worker_id and `_handles[job_id] = handle`
    overwrote the first subprocess's handle — two subprocesses, one job)."""
    monkeypatch.setenv("WORKER_MAX_CONCURRENT", "2")
    _queued("j1")

    spawn = FakeSpawn()
    loop = queue_loop.WorkerLoop(max_concurrent=2, worker_id="w-1227", spawn=spawn)
    assert loop.kick() == 1
    assert spawn.calls == ["j1"]
    row = _job_row("j1")
    assert (row["status"], row["worker_id"], row["attempts"]) == ("processing", "w-1227", 1)
    assert loop.running_ids == ["j1"]
    first_handle = loop._handles["j1"]
    assert first_handle is spawn.handles[0]

    real_get_conn = queue_loop.get_conn
    real_conn = get_conn()
    monkeypatch.setattr(loop, "sweep_if_due", lambda *a, **k: 0)

    # ── The outage: every DB call of the loop fails for a while ────────────
    def db_down():
        raise RuntimeError("database is down")

    monkeypatch.setattr(queue_loop, "get_conn", db_down)
    assert loop.run_once() == 0                 # nothing requeued, nothing claimed
    assert spawn.calls == ["j1"]                # and certainly no second subprocess

    # The heartbeats could not be written during the outage: the lease of the
    # running job has expired as far as the database is concerned.
    real_conn.execute("UPDATE jobs SET heartbeat_at=? WHERE id='j1'", (_LONG_AGO,))
    real_conn.commit()

    # ── The database answers again: one recovery pass ──────────────────────
    monkeypatch.setattr(queue_loop, "get_conn", real_get_conn)
    started = loop.run_once()

    assert started == 0, "kick() reclaimed the loop's own running job"
    assert spawn.calls == ["j1"], "a second subprocess was started for the same job"
    assert loop._handles.get("j1") is first_handle, "the first subprocess's handle was overwritten"
    row = _job_row("j1")
    assert row["status"] == "processing", "the loop's own job was requeued while it runs it"
    assert row["worker_id"] == "w-1227"
    assert row["attempts"] == 1, "a requeue+reclaim counted a spurious attempt"
    assert row["heartbeat_at"] is not None and row["heartbeat_at"] > _LONG_AGO, \
        "the recovery pass must refresh the heartbeat of the jobs it runs"


def test_requeue_orphans_excludes_the_given_ids_issue_1227(db_fixture):
    """Unit level: `exclude_ids` keeps the named rows out of both the requeue
    and the quarantine, whatever their lease."""
    stale = _LONG_AGO
    for jid, wid in (("j1", "w-mine"), ("j2", "w-other")):
        conn = get_conn()
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at, worker_id, "
                     "heartbeat_at) VALUES (?,?,?,?,?,?,?)",
                     (jid, f"{jid}.txt", "processing", "2024-01-01T00:00:00Z", "2024-01-01T00:00:00Z",
                      wid, stale))
        conn.commit()

    assert queue_loop.requeue_orphans(exclude_ids=["j1"]) == 1
    assert _job_row("j1")["status"] == "processing"
    assert _job_row("j1")["worker_id"] == "w-mine"
    assert _job_row("j2")["status"] == "queued"

    # Without the exclusion the lease rule applies to every row, as before.
    get_conn().execute("UPDATE jobs SET status='processing', worker_id='w-mine', heartbeat_at=? "
                       "WHERE id='j1'", (stale,))
    get_conn().commit()
    assert queue_loop.requeue_orphans() == 1
    assert _job_row("j1")["status"] == "queued"


def test_requeue_orphan_rebuilds_excludes_the_loops_own_running_rebuild_issue_1227(db_fixture):
    """Same exclusion for rebuild rows: the loop's own `running` rebuild must
    not go back to `pending` when its heartbeat looks expired (#1227 applies
    to rebuilds too — otherwise kick() would start a second thread on it)."""
    ts = now_iso()
    conn = get_conn()
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j1','j1.txt','for_review',?,?)", (ts, ts))
    conn.execute("INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, "
                 "attempts, created_at, quick) VALUES ('j1', 1, 'running', 'w-mine', ?, 1, ?, 1)",
                 (_LONG_AGO, ts))
    conn.execute("INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, "
                 "attempts, created_at, quick) VALUES ('j2', 1, 'running', 'w-other', ?, 1, ?, 1)",
                 (_LONG_AGO, ts))
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES ('j2','j2.txt','for_review',?,?)", (ts, ts))
    conn.commit()

    assert queue_loop.requeue_orphan_rebuilds(exclude_ids=["j1"]) == 1
    row1 = dict(get_conn().execute(
        "SELECT status, worker_id FROM rebuild_jobs WHERE job_id='j1'").fetchone())
    row2 = dict(get_conn().execute(
        "SELECT status, worker_id FROM rebuild_jobs WHERE job_id='j2'").fetchone())
    assert row1 == {"status": "running", "worker_id": "w-mine"}
    assert row2 == {"status": "pending", "worker_id": None}
