"""#1150: cancelling a queued or processing job.

What these tests lock: the POST /api/jobs/{id}/cancel route (200/404/409/403, the
`cancelled` status with worker_id and heartbeat cleared, the done event in the same
transaction, the checkpoint cleaned and the source kept); the worker's guards (a
finalize that no longer matches writes nothing over a cancel, a run whose job was
cancelled leaves without writing, the hooks notice a cancel within the check period);
the two stop mechanisms (the subprocess's own hook check, and the loop's terminate /
join / kill safety net with its bounded delay); requeue_orphans never touching a
cancelled job; and the refusals that follow (PATCH, finalize) beside what stays
allowed (rerun, delete).
"""
from __future__ import annotations

import json
import multiprocessing
import os
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

import pytest

import api.queue_loop as queue_loop
import api.worker as worker
from api.db import EVENT_DONE, EVENT_STAGE, _insert_progress_event, transaction
from api.paths import output_dir, uploads_dir

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)        # under tmp_path (conftest)
    output_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _job(db, job_id: str, *, status: str, worker_id: str | None = None,
         heartbeat: str | None = None, attempts: int = 1, created_at: str | None = None) -> str:
    ts = created_at or db.now_iso()
    fields = {"id": job_id, "original_filename": "APT report.txt", "status": status,
              "created_at": ts, "updated_at": ts, "worker_id": worker_id, "attempts": attempts}
    if heartbeat is not None:
        fields["heartbeat_at"] = heartbeat
    with db.get_conn() as conn:
        conn.execute(f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
                     tuple(fields.values()))
        conn.commit()
    return job_id


def _row(db, job_id: str) -> dict:
    with db.get_conn() as conn:
        return dict(conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone())


def _events(db, job_id: str) -> list[tuple[str, dict]]:
    with db.get_conn() as conn:
        rows = conn.execute("SELECT event_type, data FROM progress_events WHERE job_id=? ORDER BY id",
                            (job_id,)).fetchall()
    return [(r["event_type"], json.loads(r["data"])) for r in rows]


def _done_events(db, job_id: str) -> list[dict]:
    return [d for t, d in _events(db, job_id) if t == EVENT_DONE]


def _upload(job_id: str, content: str = "APT29 used spearphishing links.") -> None:
    (uploads_dir() / f"{job_id}.txt").write_text(content, encoding="utf-8")


def _cancel_sql(db, job_id: str) -> None:
    """The cancel route's write, for the tests that are about the worker or the loop and
    not the route (the route itself is tested through the API elsewhere in this file).
    The stage label is fixed — who cancelled stays in the audit log, never in the
    progress stream the readers watch (tour 1, decision)."""
    with db._lock:
        with db.get_conn() as conn:
            with transaction(conn):
                row = conn.execute("SELECT status FROM jobs WHERE id=? FOR UPDATE", (job_id,)).fetchone()
                assert row is not None and row["status"] in ("queued", "processing"), row
                cur = conn.execute(
                    "UPDATE jobs SET status='cancelled', worker_id=NULL, heartbeat_at=NULL, updated_at=? "
                    "WHERE id=? AND status IN ('queued','processing')", (db.now_iso(), job_id))
                assert (cur.rowcount or 0) == 1
                _insert_progress_event(conn, job_id, EVENT_STAGE, {"label": "Cancelled"})
                _insert_progress_event(conn, job_id, EVENT_DONE, {"status": "cancelled"})


def _analyst(auth_client, make_user, sign_in):
    return sign_in(make_user("analyst"))


# ── The route: a queued job ───────────────────────────────────────────────────

def test_a_queued_job_is_cancelled_and_never_claimed(db, auth_client, make_user, sign_in):
    jid = str(uuid4())
    _job(db, jid, status="queued")
    _upload(jid)
    response = auth_client.post(f"/api/jobs/{jid}/cancel", headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 200, response.text
    assert response.json() == {"job_id": jid, "status": "cancelled"}
    row = _row(db, jid)
    assert row["status"] == "cancelled" and row["worker_id"] is None and row["heartbeat_at"] is None
    assert _done_events(db, jid) == [{"status": "cancelled"}]
    # The stage label is fixed ("Cancelled"): the progress stream is read by readers, so
    # it never carries the name of whoever cancelled (tour 1 decision; the audit log keeps it).
    labels = [d.get("label") for t, d in _events(db, jid) if t == EVENT_STAGE]
    assert labels == ["Cancelled"]
    # The real claim never takes it back, and the queue machinery still works:
    assert queue_loop.claim_next_queued("w-claim") is None
    assert _row(db, jid)["status"] == "cancelled"


def test_the_claim_still_takes_an_uncancelled_job(db, auth_client, make_user, sign_in):
    older, newer = str(uuid4()), str(uuid4())
    _job(db, older, status="queued", created_at="2026-01-01T00:00:00+00:00")
    _job(db, newer, status="queued")
    _upload(older)
    _upload(newer)
    response = auth_client.post(f"/api/jobs/{older}/cancel", headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 200, response.text
    claimed = queue_loop.claim_next_queued("w-claim")
    assert claimed is not None and claimed[0] == newer
    assert _row(db, older)["status"] == "cancelled"


# ── The route: the refusals ───────────────────────────────────────────────────

@pytest.mark.parametrize("status", ["uploaded", "for_review", "completed", "failed", "cancelled"])
def test_cancelling_a_job_that_is_not_running_is_a_409(db, auth_client, make_user, sign_in, status):
    jid = str(uuid4())
    _job(db, jid, status=status)
    before = _row(db, jid)
    response = auth_client.post(f"/api/jobs/{jid}/cancel", headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 409, response.text
    assert status in response.json()["detail"]
    after = _row(db, jid)
    assert after["status"] == status and after["updated_at"] == before["updated_at"]
    assert _done_events(db, jid) == []


def test_cancelling_an_unknown_job_is_a_404(auth_client, make_user, sign_in):
    response = auth_client.post(f"/api/jobs/{uuid4()}/cancel",
                                headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 404


def test_a_reader_cannot_cancel(db, auth_client, make_user, sign_in):
    jid = str(uuid4())
    _job(db, jid, status="queued")
    response = auth_client.post(f"/api/jobs/{jid}/cancel", headers=sign_in(make_user("reader")))
    assert response.status_code == 403
    assert _row(db, jid)["status"] == "queued"


def test_cancel_is_limited_to_ten_per_minute(db, auth_client, make_user, sign_in):
    # One path for all twelve: slowapi counts per (user, url path) here -- the same
    # job id every time, as test_bundle_lint_routes' limit test does.
    headers = _analyst(auth_client, make_user, sign_in)
    jid = str(uuid4())
    codes = [auth_client.post(f"/api/jobs/{jid}/cancel", headers=headers).status_code
             for _ in range(12)]
    assert codes == [404] * 10 + [429] * 2


# ── The route: what it keeps and what it removes ─────────────────────────────

def test_cancel_keeps_the_source_and_removes_the_checkpoint(db, auth_client, make_user, sign_in):
    jid = str(uuid4())
    _job(db, jid, status="processing", worker_id="w1")
    _upload(jid)
    checkpoint = output_dir() / f"{jid}_stage3.ckpt.json"
    checkpoint_tmp = output_dir() / f"{jid}_stage3.ckpt.tmp"
    checkpoint.write_text("{}", encoding="utf-8")
    checkpoint_tmp.write_text("{", encoding="utf-8")
    response = auth_client.post(f"/api/jobs/{jid}/cancel", headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 200, response.text
    assert (uploads_dir() / f"{jid}.txt").exists()          # the source is kept
    assert not checkpoint.exists() and not checkpoint_tmp.exists()
    with db.get_conn() as conn:
        pending = conn.execute("SELECT COUNT(*) AS n FROM job_file_cleanups WHERE job_id=?", (jid,)).fetchone()
    assert pending["n"] == 0                                # every record was carried out


# ── One terminal state: the cancel and the finalize race ─────────────────────

def test_finalize_writes_nothing_over_a_cancelled_job(db):
    # The row keeps its worker_id on purpose: this pins the `AND status<>'cancelled'`
    # guard of _finalize_job on its own, beyond the worker_id=NULL the route writes.
    _job(db, "j1", status="cancelled", worker_id="w1")
    assert worker._finalize_job("j1", "for_review", "w1", bundle_json='{"type": "bundle"}',
                                done={"status": "for_review"}) is False
    row = _row(db, "j1")
    assert row["status"] == "cancelled" and row["bundle_json"] is None
    assert _done_events(db, "j1") == []


def test_cancel_then_finalize_leaves_one_terminal_state(db, auth_client, make_user, sign_in):
    jid = str(uuid4())
    _job(db, jid, status="processing", worker_id="w1")
    response = auth_client.post(f"/api/jobs/{jid}/cancel", headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 200, response.text
    # The subprocess finishes its run afterwards and tries to publish its result.
    assert worker._finalize_job(jid, "for_review", "w1", bundle_json='{"type": "bundle"}',
                                done={"status": "for_review"}) is False
    row = _row(db, jid)
    assert row["status"] == "cancelled" and row["bundle_json"] is None
    assert _done_events(db, jid) == [{"status": "cancelled"}]


def test_finalize_then_cancel_leaves_one_terminal_state(db, auth_client, make_user, sign_in):
    jid = str(uuid4())
    _job(db, jid, status="processing", worker_id="w1")
    assert worker._finalize_job(jid, "for_review", "w1", bundle_json='{"type": "bundle"}',
                                done={"status": "for_review"}) is True
    response = auth_client.post(f"/api/jobs/{jid}/cancel", headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 409, response.text
    assert "for_review" in response.json()["detail"]
    row = _row(db, jid)
    assert row["status"] == "for_review" and row["bundle_json"] == '{"type": "bundle"}'
    assert _done_events(db, jid) == [{"status": "for_review"}]


# ── After the worker died: the cancelled job is never taken back ─────────────

@pytest.mark.parametrize("attempts", [1, queue_loop.JOB_MAX_ATTEMPTS])
def test_a_cancelled_dead_job_is_never_requeued(db, auth_client, make_user, sign_in, attempts):
    jid = str(uuid4())
    _job(db, jid, status="processing", worker_id="dead-worker",
         heartbeat="2000-01-01T00:00:00+00:00", attempts=attempts)
    response = auth_client.post(f"/api/jobs/{jid}/cancel", headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 200, response.text
    assert queue_loop.requeue_orphans() == 0
    assert _row(db, jid)["status"] == "cancelled"
    assert queue_loop.requeue_orphans(unconditional=True) == 0
    row = _row(db, jid)
    assert row["status"] == "cancelled" and row["worker_id"] is None
    assert _done_events(db, jid) == [{"status": "cancelled"}]


# ── The hooks: the subprocess notices the cancel ──────────────────────────────

def test_the_hooks_notice_a_cancel_within_the_check_period(db, monkeypatch):
    _job(db, "j1", status="processing", worker_id="w1")
    queries: list[int] = []
    real_get_conn = worker.get_conn

    def counting_get_conn():
        queries.append(1)
        return real_get_conn()

    monkeypatch.setattr(worker, "get_conn", counting_get_conn)
    clock = [worker.time.monotonic()]
    monkeypatch.setattr(worker.time, "monotonic", lambda: clock[0])

    hooks = worker._WorkerHooks("j1", "w1", clock[0])
    hooks.check_timeout()                                    # still processing: nothing raised
    assert len(queries) == 1
    _cancel_sql(db, "j1")
    hooks.check_timeout()                                    # inside the period: not read again
    assert len(queries) == 1
    clock[0] += worker._CANCEL_CHECK_S + 1                   # the period passed: the row is read
    with pytest.raises(worker.JobCancelled):
        hooks.check_timeout()
    assert len(queries) == 2


def test_the_hooks_stop_a_run_whose_row_was_deleted(db, monkeypatch):
    """Tour 1 point 1 (D1): the report was deleted while its subprocess ran.  A gone row
    is no longer this run's job -- the hook raises JobCancelled like for a cancel, and
    the run leaves without writing anything."""
    _job(db, "j1", status="processing", worker_id="w1")
    clock = [worker.time.monotonic()]
    monkeypatch.setattr(worker.time, "monotonic", lambda: clock[0])

    hooks = worker._WorkerHooks("j1", "w1", clock[0])
    hooks.check_timeout()                                    # still processing: nothing raised
    with db.get_conn() as conn:
        conn.execute("DELETE FROM jobs WHERE id='j1'")
        conn.commit()
    clock[0] += worker._CANCEL_CHECK_S + 1
    with pytest.raises(worker.JobCancelled):
        hooks.check_timeout()


def test_the_hooks_stop_a_run_whose_lease_was_taken_over(db, monkeypatch):
    """Tour 1 point 2 (fiche decision 4a): the hook checks ownership too -- a `processing`
    row held by another worker is no longer this run's job, exactly as the parent's safety
    net reads it (queue_loop.py: reclaimed)."""
    _job(db, "j1", status="processing", worker_id="w1")
    clock = [worker.time.monotonic()]
    monkeypatch.setattr(worker.time, "monotonic", lambda: clock[0])

    hooks = worker._WorkerHooks("j1", "w-old", clock[0])     # this worker is w-old, not w1
    clock[0] += worker._CANCEL_CHECK_S + 1
    with pytest.raises(worker.JobCancelled):
        hooks.check_timeout()


def test_a_cancelled_run_leaves_without_writing(db, monkeypatch):
    _job(db, "j1", status="processing")

    def run_document(document, options, hooks):
        raise worker.JobCancelled()

    monkeypatch.setattr(worker, "run_document", run_document)
    worker._run_pipeline("j1", str(uploads_dir() / "j1.txt"), "APT report.txt")

    assert _row(db, "j1")["status"] == "processing"          # untouched: the run wrote nothing
    assert _events(db, "j1") == []


def test_the_run_never_starts_over_a_cancelled_job(db, monkeypatch):
    """Tour 1 point 4 (mutant e of the bugs audit): the stamp that turns the job
    `processing` at startup keeps a cancel committed between the claim and the launch --
    the conditional UPDATE matches no row, the subprocess leaves, and nothing is written.
    Removing the guard `AND status <> 'cancelled'` must make this test fail (shown on a
    disposable copy)."""
    jid = str(uuid4())
    _job(db, jid, status="cancelled")
    _upload(jid)

    def never_runs(document, options, hooks):
        raise AssertionError("the run must not start over a cancelled job")

    monkeypatch.setattr(worker, "run_document", never_runs)
    worker._run_pipeline(jid, str(uploads_dir() / f"{jid}.txt"), "APT report.txt")

    assert _row(db, jid)["status"] == "cancelled"            # the stamp never turned it back
    assert _events(db, jid) == []                            # no stage event, no done event
    with db.get_conn() as conn:
        n = conn.execute("SELECT COUNT(*) AS n FROM entities WHERE job_id=?", (jid,)).fetchone()["n"]
    assert n == 0
    assert not (output_dir() / f"{jid}_stage3.ckpt.json").exists()


# A real subprocess runs the real hooks against the real database: it imports api.worker
# (48 to 52 s measured on this machine, #1050), loops on check_timeout, and exits 0 only
# through JobCancelled -- any other outcome exits 1 with its traceback.
_CHILD_LOOP = '''
import os, sys, time
import api.db as db
db.DATABASE_URL = os.environ["CTIPARSOR_TEST_DATABASE_URL"]
db._PG_SCHEMA = os.environ["CANCEL_TEST_SCHEMA"]
from api.worker import _WorkerHooks, JobCancelled
job_id, owner, marker = sys.argv[1], sys.argv[2], sys.argv[3]
open(marker, "w").close()
hooks = _WorkerHooks(job_id, owner, time.monotonic())
try:
    while True:
        hooks.check_timeout()
        time.sleep(0.05)
except JobCancelled:
    sys.exit(0)
except BaseException:
    import traceback
    traceback.print_exc()
    sys.exit(1)
'''

_IMPORT_DEADLINE_S = 300.0
_STOP_BOUND_S = 30.0


def test_a_cancelled_run_stops_its_subprocess(db, auth_client, make_user, sign_in, tmp_path):
    jid = str(uuid4())
    _job(db, jid, status="processing", worker_id="w-child")
    env = dict(os.environ, CANCEL_TEST_SCHEMA=db._PG_SCHEMA,
               CTIPARSOR_TEST_DATABASE_URL=os.environ.get("CTIPARSOR_TEST_DATABASE_URL") or db.DATABASE_URL)
    marker = tmp_path / "looping.marker"
    proc = subprocess.Popen([sys.executable, "-u", "-c", _CHILD_LOOP, jid, "w-child", str(marker)],
                            cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + _IMPORT_DEADLINE_S
        while not marker.exists():
            assert proc.poll() is None, f"the child died before looping: {proc.stderr.read() if proc.stderr else ''}"
            assert time.monotonic() < deadline, "the child did not reach its hook loop in time"
            time.sleep(0.2)
        response = auth_client.post(f"/api/jobs/{jid}/cancel", headers=_analyst(auth_client, make_user, sign_in))
        assert response.status_code == 200, response.text
        started = time.monotonic()
        while proc.poll() is None:
            assert time.monotonic() - started < _STOP_BOUND_S, "the subprocess did not stop within the bound"
            time.sleep(0.05)
        elapsed = time.monotonic() - started
        print(f"[cancel-1150] subprocess stopped {elapsed:.2f} s after the cancel answer")
        assert proc.returncode == 0, "the child must leave through JobCancelled, not an error"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
    row = _row(db, jid)
    assert row["status"] == "cancelled" and row["worker_id"] is None and row["bundle_json"] is None
    assert _done_events(db, jid) == [{"status": "cancelled"}]   # the child wrote nothing
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) AS n FROM entities WHERE job_id=?", (jid,)).fetchone()["n"] == 0


# ── The loop's safety net: terminate, join, kill ─────────────────────────────

def _spawn_sleeper(job_id: str, file_path: str, original_filename: str, on_exit):
    """A stand-in for _spawn_job: a real subprocess that never reaches a hook, so only
    the loop's safety net can stop it."""
    ctx = multiprocessing.get_context("spawn")
    proc = ctx.Process(target=time.sleep, args=(600,), daemon=True, name=f"sleeper-{job_id}")
    proc.start()
    return proc


_NET_BOUND_S = 10.0


def test_the_loop_stops_a_subprocess_whose_job_was_cancelled(db, auth_client, make_user, sign_in):
    jid = str(uuid4())
    _job(db, jid, status="queued")
    _upload(jid)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-loop", role="worker", spawn=_spawn_sleeper)
    assert loop.kick() == 1
    handle = loop._handles[jid]
    assert handle is not None and loop.running_count == 1
    assert _row(db, jid)["status"] == "processing"

    response = auth_client.post(f"/api/jobs/{jid}/cancel", headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 200, response.text

    started = time.monotonic()
    assert loop.stop_cancelled_if_due() == 1
    stopped = time.monotonic() - started
    deadline = time.monotonic() + _NET_BOUND_S
    while handle.is_alive():
        assert time.monotonic() < deadline, "the subprocess outlived terminate/join/kill"
        time.sleep(0.05)
    print(f"[cancel-1150] safety net stopped the subprocess in {stopped:.2f} s (slot freed: "
          f"{loop.running_count == 0})")
    assert loop.running_count == 0                            # the slot is free
    row = _row(db, jid)
    assert row["status"] == "cancelled"                       # the loop wrote no terminal state
    assert _done_events(db, jid) == [{"status": "cancelled"}]


def test_the_loop_also_stops_a_subprocess_whose_lease_was_reclaimed(db):
    jid = str(uuid4())
    _job(db, jid, status="queued")
    _upload(jid)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-loop", role="worker", spawn=_spawn_sleeper)
    assert loop.kick() == 1
    handle = loop._handles[jid]
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET worker_id='other-loop' WHERE id=?", (jid,))
        conn.commit()
    assert loop.stop_cancelled_if_due() == 1
    deadline = time.monotonic() + _NET_BOUND_S
    while handle.is_alive():
        assert time.monotonic() < deadline
        time.sleep(0.05)
    assert loop.running_count == 0
    assert _row(db, jid)["worker_id"] == "other-loop"         # untouched by the loop
    # The claim wrote its "Processing started" stage event; stopping writes nothing:
    assert _done_events(db, jid) == []                        # no done event over a reclaimed job


def test_the_loop_stops_a_subprocess_whose_job_was_deleted(db, auth_client, make_user, sign_in):
    """Tour 1 point 1 (D1 of the security review, probe probe_orphan_1150.py scenario B):
    a cancelled report deleted while its subprocess runs must not leave that subprocess
    going -- DELETE accepts a cancelled job, and the gone row means "no longer ours", so
    the net terminates it like a cancel and frees the slot."""
    jid = str(uuid4())
    _job(db, jid, status="queued")
    _upload(jid)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-loop", role="worker", spawn=_spawn_sleeper)
    assert loop.kick() == 1
    handle = loop._handles[jid]
    assert handle is not None and loop.running_count == 1

    assert auth_client.post(f"/api/jobs/{jid}/cancel",
                            headers=_analyst(auth_client, make_user, sign_in)).status_code == 200
    # An admin deletes the report while the subprocess lives (#724 may_delete).
    deleted = auth_client.delete(f"/api/jobs/{jid}", headers=sign_in(make_user("admin")))
    assert deleted.status_code == 200, deleted.text

    started = time.monotonic()
    assert loop.stop_cancelled_if_due() == 1                  # RED before the fix: the gone row was skipped
    stopped = time.monotonic() - started
    deadline = time.monotonic() + _NET_BOUND_S
    while handle.is_alive():
        assert time.monotonic() < deadline, "the subprocess outlived terminate/join/kill"
        time.sleep(0.05)
    print(f"[cancel-1150] deleted job's subprocess stopped in {stopped:.2f} s (slot freed: "
          f"{loop.running_count == 0})")
    assert loop.running_count == 0                            # the slot is free, the report is gone


# ── The spawn-failure path keeps a cancel ─────────────────────────────────────

def test_a_spawn_failure_after_a_cancel_leaves_the_job_cancelled(db):
    jid = str(uuid4())
    _job(db, jid, status="queued")
    _upload(jid)

    def spawn_booms_after_cancel(job_id, file_path, original_filename, on_exit):
        _cancel_sql(db, job_id)
        raise RuntimeError("spawn exploded")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-loop", role="worker", spawn=spawn_booms_after_cancel)
    assert loop.kick() == 0
    row = _row(db, jid)
    assert row["status"] == "cancelled"
    assert _done_events(db, jid) == [{"status": "cancelled"}]


def test_a_spawn_failure_still_fails_its_job(db):
    jid = str(uuid4())
    _job(db, jid, status="queued")
    _upload(jid)

    def spawn_booms(job_id, file_path, original_filename, on_exit):
        raise RuntimeError("spawn exploded")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-loop", role="worker", spawn=spawn_booms)
    assert loop.kick() == 0
    assert _row(db, jid)["status"] == "failed"
    (data,) = _done_events(db, jid)
    assert "could not start the pipeline process" in data["error"]


# ── What stays allowed on a cancelled job ─────────────────────────────────────

def test_patch_of_a_cancelled_job_is_refused(db, auth_client, make_user, sign_in):
    jid = str(uuid4())
    _job(db, jid, status="processing", worker_id="w1")
    assert auth_client.post(f"/api/jobs/{jid}/cancel",
                            headers=_analyst(auth_client, make_user, sign_in)).status_code == 200
    response = auth_client.patch(f"/api/jobs/{jid}", json={"status": "failed"},
                                 headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 409, response.text
    assert _row(db, jid)["status"] == "cancelled"


def test_finalize_of_a_cancelled_job_is_refused(db, auth_client, make_user, sign_in):
    jid = str(uuid4())
    _job(db, jid, status="processing", worker_id="w1")
    assert auth_client.post(f"/api/jobs/{jid}/cancel",
                            headers=_analyst(auth_client, make_user, sign_in)).status_code == 200
    headers = _analyst(auth_client, make_user, sign_in)
    async_answer = auth_client.post(f"/api/jobs/{jid}/finalize", headers=headers)
    sync_answer = auth_client.post(f"/api/jobs/{jid}/finalize?sync=1", headers=headers)
    assert async_answer.status_code == 409, async_answer.text
    assert sync_answer.status_code == 409, sync_answer.text
    assert _row(db, jid)["status"] == "cancelled"
    with db.get_conn() as conn:
        rebuilt = conn.execute("SELECT COUNT(*) AS n FROM rebuild_jobs WHERE job_id=?", (jid,)).fetchone()
    assert rebuilt["n"] == 0


def test_a_cancelled_job_can_be_run_again(db, auth_client, make_user, sign_in, monkeypatch):
    jid = str(uuid4())
    _job(db, jid, status="processing", worker_id="w1")
    _upload(jid)
    assert auth_client.post(f"/api/jobs/{jid}/cancel",
                            headers=_analyst(auth_client, make_user, sign_in)).status_code == 200
    monkeypatch.setattr("api.routes.rerun.run_pipeline_async", lambda *a, **k: "queued")
    response = auth_client.post(f"/api/jobs/{jid}/rerun", json={},
                                headers=_analyst(auth_client, make_user, sign_in))
    assert response.status_code == 202, response.text
    assert _row(db, jid)["status"] == "cancelled"             # the parent is untouched
    assert _row(db, response.json()["job_id"])["status"] == "uploaded"


def test_a_cancelled_job_can_be_deleted(db, auth_client, make_user, sign_in):
    jid = str(uuid4())
    _job(db, jid, status="processing", worker_id="w1")
    _upload(jid)
    assert auth_client.post(f"/api/jobs/{jid}/cancel",
                            headers=_analyst(auth_client, make_user, sign_in)).status_code == 200
    # An admin deletes any report; the job below has no importer (#724 may_delete).
    response = auth_client.delete(f"/api/jobs/{jid}", headers=sign_in(make_user("admin")))
    assert response.status_code == 200, response.text
    assert response.json()["deleted"] == jid
