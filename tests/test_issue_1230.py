"""#1230 — a failed `thread.start()` must not leave a rebuild `running` forever.

`_kick_locked` claims a pending rebuild (row → `running`, worker_id ours) and
then starts its thread unprotected.  If `thread.start()` raises (thread limit,
`RuntimeError: can't start new thread`), the row stayed `running`:
`heartbeat_rebuilds` refreshed it forever, so `requeue_orphan_rebuilds` never
took it back, and the handle in `_rebuild_handles` was never removed.

The fix: on a failed start, the handle is popped and the row is put back to
`pending` (conditioned on still being the claim's owner), so the next `kick()`
reclaims it.
"""
from __future__ import annotations

import threading
import time

import pytest

import api.queue_loop as queue_loop
from api.db import get_conn, now_iso


@pytest.fixture()
def db(temp_db):
    return temp_db


def _job(job_id: str) -> None:
    ts = now_iso()
    conn = get_conn()
    conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                 "VALUES (?,?,?,?,?)", (job_id, f"{job_id}.txt", "for_review", ts, ts))
    conn.commit()


def _pending_rebuild(job_id: str) -> None:
    conn = get_conn()
    conn.execute("INSERT INTO rebuild_jobs (job_id, requested_revision, status, attempts, created_at, quick) "
                 "VALUES (?, 1, 'pending', 0, ?, 1)", (job_id, now_iso()))
    conn.commit()


def _rebuild_row(job_id: str) -> dict:
    return dict(get_conn().execute(
        "SELECT status, worker_id, attempts, result FROM rebuild_jobs WHERE job_id=?", (job_id,)).fetchone())


def test_a_failed_thread_start_gives_the_rebuild_row_back_issue_1230(db, monkeypatch: pytest.MonkeyPatch):
    """thread.start() patched to raise: the rebuild row must not stay `running`,
    the handle must be gone, and a following kick() (start working again) must
    reclaim the row and run the rebuild to `done`."""
    _job("j1")
    _pending_rebuild("j1")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-1230", spawn=lambda *a: None)

    def fake_rebuild(job_id, rev, quick, mode, *, worker_id="w-1230", **kw):
        # The real run_rebuild (claim check, events, settle), with only the build replaced.
        return queue_loop.run_rebuild(job_id, rev, quick, mode, worker_id=worker_id,
                                      runner=lambda j, quick, mode: "published")

    loop._rebuild_runner = fake_rebuild

    real_start = threading.Thread.start
    started_threads: list[str] = []

    def boom(self):
        started_threads.append(self.name)
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", boom)
    raised: Exception | None = None
    try:
        loop.kick()
    except RuntimeError as exc:            # BASE: the exception escapes _kick_locked
        raised = exc

    row = _rebuild_row("j1")
    assert row["status"] == "pending", f"the row stayed {row['status']!r}: heartbeat_rebuilds would refresh it forever"
    assert row["worker_id"] is None
    assert loop.running_rebuild_ids == [], "the handle was not removed"
    assert raised is None, "the failed thread.start() must be handled inside kick()"

    # A following kick() reclaims the row and runs the rebuild for real.
    monkeypatch.setattr(threading.Thread, "start", real_start)
    assert loop.kick() == 1
    assert _rebuild_row("j1")["status"] == "running"

    deadline = time.monotonic() + 10
    while loop.running_rebuild_ids and time.monotonic() < deadline:
        time.sleep(0.05)
    assert loop.running_rebuild_ids == []
    row = _rebuild_row("j1")
    assert row["status"] == "done"
    assert row["result"] == "published"


def test_heartbeat_rebuilds_does_not_resurrect_a_row_whose_thread_never_started_issue_1230(db, monkeypatch):
    """After the failed start, the row is `pending` again, so the lease-based
    `requeue_orphan_rebuilds` is not even needed and `heartbeat_rebuilds` no
    longer matches it: the row cannot be refreshed forever."""
    _job("j1")
    _pending_rebuild("j1")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-1230b", spawn=lambda *a: None)

    def boom(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", boom)
    try:
        loop.kick()
    except RuntimeError:
        pass

    assert queue_loop.heartbeat_rebuilds("w-1230b") == 0
    assert _rebuild_row("j1")["status"] == "pending"
