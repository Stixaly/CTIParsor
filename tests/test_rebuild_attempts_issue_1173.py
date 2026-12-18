"""A new finalize restarts a finished rebuild with its attempts counter at zero (#1173).

`rebuild_jobs.attempts` counts the claims of one reconstruction.  When a finalize puts a
`done` or non-quarantined `failed` row back to `pending`, the counter must start again; a
`pending`, `running` or quarantined-`failed` row keeps its count, so a rebuild that keeps
killing workers is re-quarantined after one more crash instead of being given a fresh
three-claim cycle at every finalize.  Without any reset,
the claims of every past reconstruction add up, and one killed worker can quarantine a
rebuild that was never retried (requeue_orphan_rebuilds fails a row whose lease expired
once attempts >= REBUILD_MAX_ATTEMPTS).

The finalize goes through the real route and the claim, the run and the requeue are the real
queue_loop functions on the real PostgreSQL store.  Only the bundle build is replaced by a stub
that reports success: the counter is what this test is about, not the build.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main
import api.queue_loop as queue_loop
from api import db

JOB = "job-1173"
WORKER = "worker-1173"
# A heartbeat far older than any WORKER_LEASE_TIMEOUT_S: the lease of a worker that died.
EXPIRED = "2020-01-01T00:00:00+00:00"


def _seed(job: str) -> None:
    conn = db.get_conn()
    now = db.now_iso()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, tlp_level, created_at, updated_at) VALUES (?,?,?,?,?,?)",
        (job, "report.txt", "for_review", "clear", now, now),
    )
    conn.execute(
        "INSERT INTO entities (id, job_id, value, entity_type, source) VALUES (?,?,?,?,'manual')",
        (f"{job}-malware", job, "SUNBURST", "malware"),
    )
    conn.commit()


def _set_rebuild(job: str, status: str, attempts: int, worker_id: str | None = None,
                 heartbeat_at: str | None = None, result: str | None = None) -> None:
    conn = db.get_conn()
    conn.execute(
        "INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, attempts, "
        "created_at, quick, mode, result) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (job, 1, status, worker_id, heartbeat_at, attempts, db.now_iso(), 1, None, result),
    )
    conn.commit()


def _rebuild(job: str) -> dict:
    row = db.get_conn().execute("SELECT * FROM rebuild_jobs WHERE job_id=?", (job,)).fetchone()
    assert row is not None, "no rebuild_jobs row"
    return dict(row)


@pytest.fixture()
def client(temp_db_client):
    _seed(JOB)
    api.main.limiter.reset()
    # A 500 has to come back as an answer, not as an exception of the test.
    quiet = TestClient(temp_db_client.app, raise_server_exceptions=False)
    quiet.portal = temp_db_client.portal   # one event loop, so no connection is left open per request
    assert quiet.app is api.main.app
    return quiet


def _finalize(client) -> None:
    answer = client.post(f"/api/jobs/{JOB}/finalize?quick=true")
    assert answer.status_code == 202, answer.text


# ── (1) a finished rebuild restarts from zero ────────────────────────────────────

@pytest.mark.parametrize("finished", ["done", "failed"])
def test_a_finalize_restarts_a_finished_rebuild_with_zero_attempts(client, finished):
    _set_rebuild(JOB, finished, attempts=3)

    _finalize(client)

    row = _rebuild(JOB)
    assert (row["status"], row["attempts"]) == ("pending", 0), row


# ── (1b) a quarantined rebuild keeps its count (#1173) ────────

def test_a_finalize_of_a_quarantined_rebuild_keeps_its_attempts(client):
    """The `failed` row requeue_orphan_rebuilds leaves behind carries the quarantine marker
    in `result`.  A finalize relaunches it (pending) but must keep the counter, so one more
    crashed claim re-quarantines it instead of restarting a full cycle of three."""
    _set_rebuild(JOB, "failed", attempts=queue_loop.REBUILD_MAX_ATTEMPTS,
                 result=f"quarantined after {queue_loop.REBUILD_MAX_ATTEMPTS} attempts (REBUILD_MAX_ATTEMPTS)")

    _finalize(client)

    row = _rebuild(JOB)
    assert (row["status"], row["attempts"]) == ("pending", queue_loop.REBUILD_MAX_ATTEMPTS), row


# ── (2) a rebuild still in the queue or running keeps its count ──────────────────

def test_a_finalize_of_a_running_rebuild_keeps_its_attempts(client):
    _set_rebuild(JOB, "running", attempts=2, worker_id="w-live", heartbeat_at=db.now_iso())

    _finalize(client)

    row = _rebuild(JOB)
    assert (row["status"], row["worker_id"], row["attempts"]) == ("running", "w-live", 2), row


def test_a_finalize_of_a_pending_rebuild_keeps_its_attempts(client):
    _set_rebuild(JOB, "pending", attempts=1)

    _finalize(client)

    row = _rebuild(JOB)
    assert (row["status"], row["attempts"]) == ("pending", 1), row


# ── (3) end to end: finished reconstructions, then an expired lease ──────────────

def test_an_expired_lease_after_finished_rebuilds_is_requeued_not_quarantined(client):
    def build_succeeds(job_id, quick, mode):
        return True   # the build is not what this test measures: the store is

    # Three reconstructions that finish: each finalize, claim, run.
    for _ in range(3):
        _finalize(client)
        claimed = queue_loop.claim_next_rebuild(WORKER)
        assert claimed is not None and claimed[0] == JOB, claimed
        assert queue_loop.run_rebuild(*claimed, worker_id=WORKER, runner=build_succeeds) == "published"
        assert _rebuild(JOB)["status"] == "done"

    # A fourth one: its worker is claimed, then dies (the heartbeat stops and ages out).
    _finalize(client)
    claimed = queue_loop.claim_next_rebuild("w-dead")
    assert claimed is not None and claimed[0] == JOB, claimed
    conn = db.get_conn()
    conn.execute("UPDATE rebuild_jobs SET heartbeat_at=? WHERE job_id=?", (EXPIRED, JOB))
    conn.commit()

    assert queue_loop.requeue_orphan_rebuilds() == 1
    row = _rebuild(JOB)
    assert row["status"] == "pending", row
    assert row["attempts"] == 1, row
