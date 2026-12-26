"""A job that fails leaves no lease behind (#1563).

`_fail_job_if_still_processing` moved the job to `failed` and kept its worker_id and heartbeat_at,
unlike the cancel, the requeue and the other failure paths, which clear both.
"""
from __future__ import annotations

from api import queue_loop


def test_a_failed_job_gives_its_lease_up_issue_1563(temp_db):
    ts = temp_db.now_iso()
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, worker_id, heartbeat_at, created_at, "
                     "updated_at) VALUES ('j1', 'r.pdf', 'processing', 'w1', ?, ?, ?)", (ts, ts, ts))
        conn.commit()
    assert queue_loop._fail_job_if_still_processing("j1", "boom") is True
    row = temp_db.get_conn().execute("SELECT status, worker_id, heartbeat_at FROM jobs WHERE id='j1'").fetchone()
    assert row["status"] == "failed"
    assert row["worker_id"] is None
    assert row["heartbeat_at"] is None
