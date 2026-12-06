"""A job's `done` event is stored in the same transaction as its terminal status (PR #1019 follow-up)."""

from __future__ import annotations

import json

import pytest

import api.db as db
import api.worker as worker
from api.db import get_conn


def _insert_job(job_id: str, status: str = "processing", worker_id: str | None = None) -> None:
    conn = get_conn()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at, worker_id) "
        "VALUES (?,?,?,?,?,?)",
        (job_id, f"{job_id}.txt", status, "2024-01-01T00:00:00Z", "2024-01-01T00:00:00Z", worker_id),
    )
    conn.commit()


def _status(job_id: str) -> str:
    return get_conn().execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()["status"]


def _done_events(job_id: str) -> list[dict]:
    rows = get_conn().execute(
        "SELECT data FROM progress_events WHERE job_id=? AND event_type='done'", (job_id,)
    ).fetchall()
    return [json.loads(r["data"]) for r in rows]


DONE = {"status": "failed", "error": "boom"}


def test_finalize_job_writes_status_and_done_together(temp_db):
    _insert_job("j1")
    assert worker._finalize_job("j1", "failed", None, done=DONE) is True
    assert _status("j1") == "failed"
    assert _done_events("j1") == [DONE]


def test_finalize_job_with_matching_owner_writes_done(temp_db):
    _insert_job("j1", worker_id="w1")
    assert worker._finalize_job("j1", "failed", "w1", done=DONE) is True
    assert _done_events("j1") == [DONE]


def test_finalize_job_without_done_stores_no_event(temp_db):
    _insert_job("j1")
    assert worker._finalize_job("j1", "failed", None) is True
    assert _done_events("j1") == []


def test_finalize_job_reclaimed_writes_neither_status_nor_done(temp_db):
    _insert_job("j1", worker_id="w2")
    assert worker._finalize_job("j1", "failed", "w1", done=DONE) is False
    assert _status("j1") == "processing"
    assert _done_events("j1") == []


def test_set_job_status_writes_status_and_done_together(temp_db):
    _insert_job("j1", "queued")
    db.set_job_status("j1", "failed", done=DONE)
    assert _status("j1") == "failed"
    assert _done_events("j1") == [DONE]


def test_set_job_status_without_done_stores_no_event(temp_db):
    _insert_job("j1", "queued")
    db.set_job_status("j1", "failed")
    assert _status("j1") == "failed"
    assert _done_events("j1") == []


def _failing_insert(*_args: object, **_kwargs: object) -> None:
    raise RuntimeError("insert failed")


def test_finalize_job_rolls_back_the_status_when_the_event_cannot_be_written(temp_db, monkeypatch):
    _insert_job("j1", worker_id="w1")
    monkeypatch.setattr(worker, "_insert_progress_event", _failing_insert)
    with pytest.raises(RuntimeError):
        worker._finalize_job("j1", "failed", "w1", done=DONE)
    assert _status("j1") == "processing"


def test_set_job_status_rolls_back_the_status_when_the_event_cannot_be_written(temp_db, monkeypatch):
    _insert_job("j1", "queued")
    monkeypatch.setattr(db, "_insert_progress_event", _failing_insert)
    with pytest.raises(RuntimeError):
        db.set_job_status("j1", "failed", done=DONE)
    assert _status("j1") == "queued"
