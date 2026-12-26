"""#1575 — a rerun refused for a full queue leaves no progress event behind.

`run_pipeline_async` writes a `done` event for the child before it answers "rejected", and
the route then discards the child's row and files.  The discard must take the child's
progress events with it: `progress_events` has no foreign key, so nothing else removes them.
"""
from __future__ import annotations

from uuid import uuid4

import pytest

from api.paths import uploads_dir
from api.routes import rerun


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


def _add_parent(db) -> str:
    job_id = str(uuid4())
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, pipeline_mode, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (job_id, "apt-report.txt", "completed", "APT29 used SUNBURST.", "full", ts, ts),
        )
        conn.commit()
    (uploads_dir() / f"{job_id}.txt").write_text("APT29 used SUNBURST.", encoding="utf-8")
    return job_id


def test_a_rejected_rerun_leaves_no_progress_event(temp_db, temp_db_client, monkeypatch):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    parent = _add_parent(temp_db)
    children: list[str] = []

    def queue_full(child_id, file_path, original_filename):
        # The queue writes the child's final event, then refuses it (as run_pipeline_async does).
        children.append(child_id)
        with temp_db.get_conn() as conn:
            temp_db._insert_progress_event(conn, child_id, temp_db.EVENT_DONE, {"status": "failed"})
            conn.commit()
        return "rejected"

    monkeypatch.setattr(rerun, "run_pipeline_async", queue_full)

    refused = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})

    assert refused.status_code == 503, refused.text
    assert len(children) == 1
    left = temp_db.get_conn().execute(
        "SELECT COUNT(*) FROM progress_events WHERE job_id=?", (children[0],)).fetchone()[0]
    assert left == 0
