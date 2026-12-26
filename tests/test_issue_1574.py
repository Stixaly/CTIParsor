"""#1574 — `_enqueue_rebuild` decides its 409 and its revision on a row read before the lock.

The route reads the job's status and revisions outside the transaction, then takes the
row lock and writes the rebuild request.  A claim or a review write that commits in
between must be seen under the lock: a job that became active is a 409, and the request
records the revision the lock reads, not the one read before it.

The interleaving is reproduced by handing the function the row read before the other
connection's commit: the database row is changed through a second connection first.
"""
from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import HTTPException

from api import queue_loop
from api.routes import jobs


@pytest.fixture()
def db(temp_db, monkeypatch):
    # No kick of the queue loop: the test is about the rebuild row, not the worker.
    monkeypatch.setattr(queue_loop, "role", lambda: "api")
    return temp_db


def _add_job(db, status: str = "for_review", review_revision: int = 1) -> str:
    job_id = str(uuid4())
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, pipeline_mode, review_revision, "
            "bundle_review_revision, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (job_id, "apt-report.txt", status, "APT29 used SUNBURST.", "full", review_revision,
             review_revision, ts, ts),
        )
        conn.commit()
    return job_id


def _set_status(db, job_id: str, status: str, review_revision: int | None = None) -> None:
    with db.get_conn() as conn:
        if review_revision is None:
            conn.execute("UPDATE jobs SET status=? WHERE id=?", (status, job_id))
        else:
            conn.execute("UPDATE jobs SET status=?, review_revision=? WHERE id=?",
                         (status, review_revision, job_id))
        conn.commit()


def _rebuild_row(db, job_id: str):
    return db.get_conn().execute("SELECT * FROM rebuild_jobs WHERE job_id=?", (job_id,)).fetchone()


def test_a_job_claimed_after_the_read_is_refused_under_the_lock(db, monkeypatch):
    job_id = _add_job(db)
    stale_row = {"status": "for_review", "review_revision": 1, "bundle_review_revision": 1}
    # A worker claims the job between the route's read and the lock.
    _set_status(db, job_id, "processing")

    with pytest.raises(HTTPException) as refused:
        jobs._enqueue_rebuild(job_id, False, None, stale_row)

    assert refused.value.status_code == 409
    assert _rebuild_row(db, job_id) is None


def test_the_rebuild_request_records_the_revision_read_under_the_lock(db):
    job_id = _add_job(db, review_revision=1)
    stale_row = {"status": "for_review", "review_revision": 1, "bundle_review_revision": 1}
    # A review write moves the revision between the route's read and the lock.
    _set_status(db, job_id, "for_review", review_revision=3)

    jobs._enqueue_rebuild(job_id, False, None, stale_row)

    assert _rebuild_row(db, job_id)["requested_revision"] == 3
