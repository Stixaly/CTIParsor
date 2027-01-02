"""#1879: a status set by hand is refused while a rebuild will set the status itself.

A full finalize (`rebuild_jobs` pending or running with quick = 0) ends by marking the
job `completed`, so a PATCH that answered 200 in the meantime was overwritten.  The refusal
is a 409 that names the rebuild.  A quick rebuild never completes the job, so a quick one,
pending or running, is not refused, and neither is a rebuild that is done or failed.
"""
from __future__ import annotations

import pytest

import api.routes.jobs as jobs_route

REBUILDING = "Cannot change the status while the bundle is being rebuilt: wait until the rebuild has finished"


def _add_job(db, job_id: str, *, status: str = "for_review") -> None:
    # A built bundle, so that `completed` is not refused for want of one.
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at, bundle_json, "
                     "bundle_validation) VALUES (?,?,?,?,?,?,?)",
                     (job_id, "r.txt", status, db.now_iso(), db.now_iso(), "{}", "validated"))
        conn.commit()


def _rebuild(db, job_id: str, status: str, quick: int) -> None:
    with db.get_conn() as conn:
        conn.execute("INSERT INTO rebuild_jobs (job_id, requested_revision, status, attempts, quick, created_at) "
                     "VALUES (?,0,?,0,?,?)", (job_id, status, quick, db.now_iso()))
        conn.commit()


def _status(db, job_id: str) -> str:
    with db.get_conn() as conn:
        return conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()["status"]


@pytest.mark.parametrize(("rebuild", "quick"), [("running", 0), ("pending", 0)])
@pytest.mark.parametrize("status", ["reviewing", "completed"])
def test_a_status_change_is_refused_while_a_rebuild_will_set_the_status(temp_db, temp_db_client, rebuild, quick,
                                                                        status):
    _add_job(temp_db, "j1")
    _rebuild(temp_db, "j1", rebuild, quick)

    resp = temp_db_client.patch("/api/jobs/j1", json={"status": status})

    assert resp.status_code == 409, resp.text
    assert resp.json() == {"detail": REBUILDING}
    assert _status(temp_db, "j1") == "for_review"


@pytest.mark.parametrize(("rebuild", "quick"), [
    ("running", 1), ("pending", 1), ("done", 0), ("done", 1), ("failed", 0), ("failed", 1),
])
def test_a_status_change_is_accepted_when_the_rebuild_does_not_set_it(temp_db, temp_db_client, rebuild, quick):
    _add_job(temp_db, "j1")
    _rebuild(temp_db, "j1", rebuild, quick)

    assert temp_db_client.patch("/api/jobs/j1", json={"status": "reviewing"}).json() == {"status": "reviewing"}
    assert _status(temp_db, "j1") == "reviewing"


def test_a_rebuild_queued_between_the_read_and_the_update_is_refused(temp_db, temp_db_client, monkeypatch):
    # Another process queues a full rebuild just before the status UPDATE: the UPDATE's own
    # guard refuses it, and the re-read recognises the rebuild, so the answer is its 409.
    _add_job(temp_db, "j1")
    real_get_conn = jobs_route.get_conn

    class RebuildQueuedBeforeTheUpdate:
        """Forwards to the job store, and queues a full rebuild as another process would just before the UPDATE."""

        def __init__(self, conn):
            self._conn = conn

        def __enter__(self):
            self._conn.__enter__()
            return self

        def __exit__(self, *exc):
            return self._conn.__exit__(*exc)

        def __getattr__(self, name):
            return getattr(self._conn, name)

        def execute(self, sql, params=None):
            if sql.startswith("UPDATE jobs SET status"):
                self._conn.execute("INSERT INTO rebuild_jobs (job_id, requested_revision, status, attempts, quick, "
                                   "created_at) VALUES ('j1',0,'pending',0,0,?)", (temp_db.now_iso(),))
                self._conn.commit()
            return self._conn.execute(sql, params)

    monkeypatch.setattr(jobs_route, "get_conn", lambda: RebuildQueuedBeforeTheUpdate(real_get_conn()))
    resp = temp_db_client.patch("/api/jobs/j1", json={"status": "reviewing"})
    assert resp.status_code == 409, resp.text
    assert resp.json() == {"detail": REBUILDING}
    assert _status(temp_db, "j1") == "for_review"


@pytest.mark.parametrize(("rebuild", "stored", "asked", "kept"), [
    ("running", 0, True, 0), ("pending", 0, True, 0), ("running", 1, False, 0), ("pending", 1, False, 0),
    ("running", 1, True, 1), ("done", 0, True, 1), ("failed", 0, True, 1),
])
def test_a_quick_request_never_weakens_a_full_rebuild_that_waits_or_runs(temp_db, temp_db_client, rebuild, stored,
                                                                         asked, kept):
    _add_job(temp_db, "j1")
    _rebuild(temp_db, "j1", rebuild, stored)

    assert temp_db_client.post(f"/api/jobs/j1/finalize?quick={str(asked).lower()}").status_code == 202

    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT quick FROM rebuild_jobs WHERE job_id='j1'").fetchone()["quick"] == kept
    # The guard of the status change follows: refused while a full rebuild is still to end.
    assert temp_db_client.patch("/api/jobs/j1", json={"status": "reviewing"}).status_code == (200 if kept else 409)
