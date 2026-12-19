"""#1199 — a rerun whose start fails AND whose database is unreachable answers 503
and leaves no child file on disk.

In api/routes/rerun.py the `except` around `run_pipeline_async` re-read the
child's status with a bare `with get_conn() as conn:` — outside any try.  When
the original failure came from PostgreSQL itself (lost connection), that
second `get_conn()` raised too: the route answered 500 instead of the promised
503, and `_discard_child` never ran, so the child's copied files stayed on
disk.  tests/test_issue_1115.py only simulated `run_pipeline_async` raising,
never an unreachable database.

The fix wraps the status re-read and `_discard_child` in a try: if the database
stays unreachable, the route answers 503 and deletes at least the child's
files (its rows cannot be rolled back without a connection).

Fini quand: run_pipeline_async AND get_conn raise — the answer is 503 and no
file of the child remains on disk.  Fails on BASE, passes after.
"""
from __future__ import annotations

from uuid import uuid4

import psycopg
import pytest

import api.routes.rerun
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


def _boom(job_id, file_path, original_filename):
    raise RuntimeError("queue store unavailable")


def _get_conn_down_from(real_get_conn, fail_from: int):
    """A `get_conn` that serves the first `fail_from - 1` calls (the parent read,
    …) and then raises like a lost PostgreSQL connection — the rerun module's
    call #2 is the status re-read in the except, call #3 the discard."""
    calls = {"n": 0}

    def fake_get_conn():
        calls["n"] += 1
        if calls["n"] >= fail_from:
            raise psycopg.OperationalError("server closed the connection unexpectedly")
        return real_get_conn()

    return fake_get_conn


def test_rerun_with_db_down_on_status_reread_answers_503_and_removes_child_files(
        db, temp_db_client, monkeypatch):
    parent = _add_parent(db)
    parent_files = _upload_files()

    monkeypatch.setattr("api.routes.rerun.run_pipeline_async", _boom)
    # The parent read (call #1) works; the re-read inside the except (call #2)
    # raises — the connection was lost with the original failure.
    monkeypatch.setattr(api.routes.rerun, "get_conn", _get_conn_down_from(api.routes.rerun.get_conn, fail_from=2))

    try:
        resp = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})
    except Exception as exc:
        pytest.fail(f"the lost connection escapes the except block instead of answering 503: {type(exc).__name__}")

    assert resp.status_code == 503, resp.text
    # No orphan file: the child's copy of the source is gone, the parent's stays.
    assert _upload_files() == parent_files
    assert (uploads_dir() / f"{parent}.txt").exists()
    # The parent is untouched.
    rows = _rows(db)
    assert any(row["id"] == parent and row["status"] == "completed" for row in rows)


def test_rerun_with_db_down_on_discard_answers_503_and_removes_child_files(
        db, temp_db_client, monkeypatch):
    parent = _add_parent(db)
    parent_files = _upload_files()

    monkeypatch.setattr("api.routes.rerun.run_pipeline_async", _boom)
    # The re-read (call #2) works and sees the child still `uploaded`, so the
    # except goes to discard — whose own get_conn (call #3) now raises.
    monkeypatch.setattr(api.routes.rerun, "get_conn", _get_conn_down_from(api.routes.rerun.get_conn, fail_from=3))

    try:
        resp = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})
    except Exception as exc:
        pytest.fail(f"the lost connection escapes the except block instead of answering 503: {type(exc).__name__}")

    assert resp.status_code == 503, resp.text
    assert _upload_files() == parent_files
    assert (uploads_dir() / f"{parent}.txt").exists()
    rows = _rows(db)
    assert any(row["id"] == parent and row["status"] == "completed" for row in rows)
