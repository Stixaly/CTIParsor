"""#690 — two quick `POST /api/jobs/{id}/rerun` create one child, not two.

The route refused only an active PARENT: a finished parent accepted a second
rerun while the first child was still uploaded, queued or processing.  The
parent's row is now locked while the child is written, and an active child is a
409 whose copied files are removed.
"""
from __future__ import annotations

import contextlib
import threading
from uuid import uuid4

import pytest

from api.paths import uploads_dir
from api.routes import rerun


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


@pytest.fixture()
def db(temp_db, monkeypatch):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    # The child stays "uploaded": nothing runs it.
    monkeypatch.setattr(rerun, "run_pipeline_async", lambda *args: "queued")
    return temp_db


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


def _children(db, parent: str) -> list[str]:
    return [row["id"] for row in
            db.get_conn().execute("SELECT id FROM jobs WHERE parent_job_id=?", (parent,)).fetchall()]


def _upload_names() -> set[str]:
    return {p.name for p in uploads_dir().rglob("*") if p.is_file()}


def test_a_second_rerun_is_409_and_leaves_no_file(db, temp_db_client):
    parent = _add_parent(db)

    first = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})
    second = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})

    assert first.status_code == 202, first.text
    assert second.status_code == 409, second.text
    child = first.json()["job_id"]
    assert child in second.json()["detail"]
    assert _children(db, parent) == [child]
    assert _upload_names() == {f"{parent}.txt", f"{child}.txt"}


@pytest.mark.parametrize("status", ["uploaded", "queued", "processing"])
def test_every_active_child_status_refuses(db, temp_db_client, status):
    parent = _add_parent(db)
    child = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={}).json()["job_id"]
    db.get_conn().execute("UPDATE jobs SET status=? WHERE id=?", (status, child))

    assert temp_db_client.post(f"/api/jobs/{parent}/rerun", json={}).status_code == 409


@pytest.mark.parametrize("status", ["for_review", "reviewing", "completed", "failed", "cancelled"])
def test_a_finished_child_does_not_prevent_another_rerun(db, temp_db_client, status):
    parent = _add_parent(db)
    child = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={}).json()["job_id"]
    db.get_conn().execute("UPDATE jobs SET status=? WHERE id=?", (status, child))

    again = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})

    assert again.status_code == 202, again.text
    assert len(_children(db, parent)) == 2


def test_two_concurrent_reruns_without_the_process_lock_create_one_child(db, temp_db_client, monkeypatch):
    # `_lock` is in-process only: without it, the two requests are those of two API processes,
    # and only the database's row lock orders them.
    parent = _add_parent(db)
    monkeypatch.setattr(rerun, "_lock", contextlib.nullcontext())
    both_read = threading.Barrier(2, timeout=20)
    copy = rerun._copy_source_files

    def copy_then_wait(parent_id, child_id):
        files = copy(parent_id, child_id)
        both_read.wait()            # both requests are past their first read before either writes
        return files

    monkeypatch.setattr(rerun, "_copy_source_files", copy_then_wait)
    statuses: list[int] = []

    def post():
        statuses.append(temp_db_client.post(f"/api/jobs/{parent}/rerun", json={}).status_code)

    threads = [threading.Thread(target=post) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert sorted(statuses) == [202, 409]
    children = _children(db, parent)
    assert len(children) == 1
    assert _upload_names() == {f"{parent}.txt", f"{children[0]}.txt"}


def test_a_child_that_never_started_does_not_block_reruns_for_ever(db, temp_db_client):
    """No worker takes an "uploaded" job: one left there by a failed start is not active."""
    parent = _add_parent(db)
    child = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={}).json()["job_id"]
    db.get_conn().execute("UPDATE jobs SET created_at='2026-01-01T00:00:00+00:00' WHERE id=?", (child,))

    assert temp_db_client.post(f"/api/jobs/{parent}/rerun", json={}).status_code == 202
