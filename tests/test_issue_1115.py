"""#1115 — a rerun whose start fails answers 503 and leaves nothing behind.

`POST /api/jobs/{id}/rerun` called `run_pipeline_async` unprotected: when it
raised, the route answered 500 and the child job stayed `uploaded` forever
(no worker takes that status), its copied files orphaned on disk.  The contract
of `start_job` (api/routes/_common.py) is the fix: a child the queue already
holds will run, so it is answered normally; otherwise the child and its files
are discarded and the answer is 503 — the parent is never touched.

Fini quand: a test makes the start of a rerun fail and checks the 503, no
orphan row, no orphan file, an intact parent.
"""
from __future__ import annotations

from uuid import uuid4

import pytest

from api.paths import uploads_dir


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _add_parent(db, report_text: str = "APT29 used SUNBURST against SolarWinds.") -> str:
    job_id = str(uuid4())
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, tlp_level, pap_level, pipeline_mode, "
            "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (job_id, "apt-report.txt", "completed", report_text, "AMBER", "GREEN", "full", ts, ts),
        )
        conn.commit()
    (uploads_dir() / f"{job_id}.txt").write_text(report_text, encoding="utf-8")
    return job_id


def _rows(db, sql: str = "SELECT * FROM jobs"):
    return db.get_conn().execute(sql).fetchall()


def _upload_files() -> set:
    return {p for p in uploads_dir().rglob("*") if p.is_file()}


def test_a_rerun_whose_start_raises_answers_503_and_leaves_no_orphan(db, temp_db_client, monkeypatch):
    parent = _add_parent(db)
    parent_files = _upload_files()

    def boom(job_id, file_path, original_filename):
        raise RuntimeError("queue store unavailable")

    monkeypatch.setattr("api.routes.rerun.run_pipeline_async", boom)
    resp = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})

    assert resp.status_code == 503, resp.text
    # No orphan row: only the parent remains, untouched.
    rows = _rows(db)
    assert [row["id"] for row in rows] == [parent]
    assert rows[0]["status"] == "completed"
    # No orphan file: the child's copy of the source is gone, the parent's stays.
    assert _upload_files() == parent_files
    assert (uploads_dir() / f"{parent}.txt").exists()


def test_a_rerun_whose_start_raised_but_whose_child_is_queued_is_answered_normally(
        db, temp_db_client, monkeypatch):
    parent = _add_parent(db)

    def queued_then_boom(job_id, file_path, original_filename):
        # The queue took the child (status `queued`) before the start failed —
        # e.g. the kick of the embedded loop raised: the child WILL run.
        with db.get_conn() as conn:
            conn.execute("UPDATE jobs SET status='queued', updated_at=? WHERE id=?", (db.now_iso(), job_id))
            conn.commit()
        raise RuntimeError("kick failed")

    monkeypatch.setattr("api.routes.rerun.run_pipeline_async", queued_then_boom)
    resp = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={"run_label": "still-queued"})

    assert resp.status_code == 202, resp.text
    body = resp.json()
    child = body["job_id"]
    assert body["parent_job_id"] == parent and body["status"] == "queued"
    with db.get_conn() as conn:
        child_row = conn.execute("SELECT * FROM jobs WHERE id=?", (child,)).fetchone()
        parent_row = conn.execute("SELECT * FROM jobs WHERE id=?", (parent,)).fetchone()
    assert child_row is not None and child_row["status"] == "queued"
    assert child_row["parent_job_id"] == parent and child_row["run_label"] == "still-queued"
    assert parent_row["status"] == "completed"
    assert (uploads_dir() / f"{child}.txt").exists()


def test_a_rerun_start_failure_logs_no_report_content_and_no_forged_line(
        db, temp_db_client, monkeypatch, caplog):
    # Security: the start failure is logged as `exc` today. A PostgreSQL error
    # quotes the row it refused in its DETAIL (report content included) and
    # can span several lines, which would forge log lines. The log must carry
    # the exception's type, never its text.
    secret = "TOPSECRET-REPORT-CONTENT"
    parent = _add_parent(db, report_text=f"{secret} used implant X.")

    def boom(job_id, file_path, original_filename):
        raise RuntimeError(f"the store refused the row: DETAIL: report_text={secret}\nforged: second log line")

    monkeypatch.setattr("api.routes.rerun.run_pipeline_async", boom)
    with caplog.at_level("ERROR"):
        resp = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})

    assert resp.status_code == 503, resp.text
    assert secret not in caplog.text
    assert "forged" not in caplog.text
    for record in caplog.records:
        assert "\n" not in record.getMessage()
