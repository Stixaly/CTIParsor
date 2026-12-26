"""POST /api/jobs/{id}/finalize is asynchronous (#1063): the request records a row in
`rebuild_jobs` and answers 202, and the queue loop (api/queue_loop.py) claims the row
and runs `re_run_final_stages` in the worker, emitting `bundle_building` /
`bundle_ready` SSE events around the build.  `?sync=1` keeps the old in-request
rebuild.  GET /api/jobs/{id}/bundle/status tells the client when the stored bundle is
the one the current rows build.

The loop is driven by hand (claim + run_rebuild) instead of its thread, so each test
sees exactly the rebuild it queued.
"""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

import api.queue_loop as queue_loop
import api.worker as worker
from api.paths import output_dir, uploads_dir


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)     # under tmp_path (conftest)
    output_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _add_job(db, job_id: str = "j1", *, status: str = "for_review", **cols) -> None:
    ts = db.now_iso()
    fields = {"id": job_id, "original_filename": "APT report.txt", "status": status,
              "created_at": ts, "updated_at": ts, "report_text": "APT29 used SUNBURST.", **cols}
    with db.get_conn() as conn:
        conn.execute(f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
                     tuple(fields.values()))
        conn.commit()


def _entity(db, job_id: str = "j1", value: str = "SUNBURST", etype: str = "malware") -> str:
    entity_id = f"{job_id}-{etype}-{value}"
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, source) "
                     "VALUES (?,?,?,?,1,?)", (entity_id, job_id, value, etype, "llm"))
        conn.commit()
    return entity_id


def _job_row(db, job_id: str = "j1") -> dict | None:
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    return dict(row) if row else None


def _rebuild_row(db, job_id: str = "j1") -> dict | None:
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM rebuild_jobs WHERE job_id=?", (job_id,)).fetchone()
    return dict(row) if row else None


def _events(db, job_id: str = "j1") -> list[tuple[str, dict]]:
    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT event_type, data FROM progress_events WHERE job_id=? ORDER BY id", (job_id,)
        ).fetchall()
    return [(r["event_type"], json.loads(r["data"])) for r in rows]


def _spy_on_builds(monkeypatch) -> list[int]:
    """Counts the bundle builds; the build itself runs unchanged."""
    real = worker.build_bundle
    calls: list[int] = []

    def build(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(worker, "build_bundle", build)
    return calls


def _claim_and_run(db, worker_id: str = "worker-test") -> tuple[str, str]:
    """Claim the pending rebuild and run it, as the loop's rebuild thread would."""
    claimed = queue_loop.claim_next_rebuild(worker_id)
    assert claimed is not None, "no pending rebuild to claim"
    job_id, requested_revision, quick, mode = claimed
    result = queue_loop.run_rebuild(job_id, requested_revision, quick, mode, worker_id=worker_id)
    return job_id, result


# ── (a) POST finalize → 202 + a pending rebuild_jobs row ─────────────────────

def test_finalize_queues_a_rebuild_and_answers_202(db, temp_db_client):
    _add_job(db)
    _entity(db)                                        # review_revision = 1

    with patch("api.routes.jobs.re_run_final_stages") as rerun:
        resp = temp_db_client.post("/api/jobs/j1/finalize?quick=true")

    assert resp.status_code == 202
    assert resp.json() == {"status": "for_review", "review_revision": 1, "bundle_review_revision": None,
                          "bundle_stale": True}
    rerun.assert_not_called()                           # nothing was built in the request
    assert _job_row(db)["bundle_json"] is None
    row = _rebuild_row(db)
    assert row is not None and row["status"] == "pending"
    assert row["requested_revision"] == 1 and row["quick"] == 1 and row["mode"] is None
    assert row["attempts"] == 0 and row["worker_id"] is None


def test_the_async_finalize_keeps_the_guards_of_the_sync_one(db, temp_db_client):
    _add_job(db, "j1", status="processing")
    _add_job(db, "j2", status="queued")
    for jid in ("j1", "j2"):
        resp = temp_db_client.post(f"/api/jobs/{jid}/finalize")       # #757: the worker owns the job
        assert resp.status_code == 409 and jid and "wait until its run" in resp.json()["detail"]
        assert _rebuild_row(db, jid) is None                          # refused before anything is queued
    assert temp_db_client.post("/api/jobs/nope/finalize").status_code == 404
    assert temp_db_client.post("/api/jobs/j1/finalize?mode=bogus").status_code == 400
    assert temp_db_client.post("/api/jobs/j1/finalize?quick=true&mode=reviewed_only").status_code == 409


def test_a_done_row_is_reset_to_pending_by_a_new_request(db, temp_db_client):
    _add_job(db)
    _entity(db)
    temp_db_client.post("/api/jobs/j1/finalize?quick=true")
    _claim_and_run(db)
    assert _rebuild_row(db)["status"] == "done"

    _entity(db, value="WellMess", etype="malware")                  # review_revision = 2
    resp = temp_db_client.post("/api/jobs/j1/finalize?quick=true")
    assert resp.status_code == 202 and resp.json()["review_revision"] == 2
    row = _rebuild_row(db)
    assert row["status"] == "pending" and row["requested_revision"] == 2 and row["result"] is None


# ── (b) 10 rapid PATCHes + finalize requests → one rebuild (coalescing) ──────

def test_ten_rapid_edits_and_finalizes_run_one_rebuild(db, temp_db_client, monkeypatch):
    _add_job(db)
    entity_id = _entity(db)
    builds = _spy_on_builds(monkeypatch)

    for i in range(10):
        r = temp_db_client.patch(f"/api/jobs/j1/entities/{entity_id}", json={"accepted": bool(i % 2)})
        assert r.status_code == 200
        resp = temp_db_client.post("/api/jobs/j1/finalize?quick=true")  # the debounced auto-finalize
        assert resp.status_code == 202

    assert _job_row(db)["review_revision"] == 11        # the INSERT + the 10 PATCHes
    with db.get_conn() as conn:                                        # one row per job (PK)
        assert conn.execute("SELECT COUNT(*) FROM rebuild_jobs WHERE job_id='j1'").fetchone()[0] == 1
    row = _rebuild_row(db)
    assert row["status"] == "pending" and row["requested_revision"] == 11

    _claim_and_run(db)

    assert builds == [1]                                               # a single build
    row = _rebuild_row(db)
    assert row["status"] == "done" and row["result"] == "published"
    assert _job_row(db)["bundle_review_revision"] == 11                # published at the latest rows


def test_a_finalize_during_a_running_rebuild_requeues_the_row(db, temp_db_client, monkeypatch):
    """A request that arrives while a worker builds bumps the row; the running worker
    notices at settle time and puts the row back to pending, so the loop runs it again."""
    _add_job(db)
    _entity(db)                                            # review_revision = 1
    temp_db_client.post("/api/jobs/j1/finalize?quick=true")             # requested_revision = 1
    claimed = queue_loop.claim_next_rebuild("worker-test")
    assert claimed is not None
    job_id, requested_revision, quick, mode = claimed

    entered = threading.Event()
    release = threading.Event()
    real = worker.build_bundle

    def held(*args, **kwargs):
        entered.set()
        assert release.wait(60)
        return real(*args, **kwargs)

    monkeypatch.setattr(worker, "build_bundle", held)
    t = threading.Thread(target=queue_loop.run_rebuild,
                         args=(job_id, requested_revision, quick, mode), kwargs={"worker_id": "worker-test"},
                         daemon=True)
    t.start()
    assert entered.wait(60)                                            # the build is running

    _entity(db, value="WellMess", etype="malware")                     # review_revision = 2
    resp = temp_db_client.post("/api/jobs/j1/finalize?quick=true")       # bumps the running row to 2
    assert resp.status_code == 202 and resp.json()["review_revision"] == 2
    assert _rebuild_row(db)["status"] == "running"                      # still the same claim
    assert _rebuild_row(db)["requested_revision"] == 2

    release.set()
    t.join(60)
    assert not t.is_alive()
    row = _rebuild_row(db)
    assert row["status"] == "pending" and row["result"] is None         # requeued, not done

    _claim_and_run(db)                                                 # the loop runs it again
    row = _rebuild_row(db)
    assert row["status"] == "done" and row["result"] == "published"
    assert _job_row(db)["bundle_review_revision"] == 2


# ── (c) GET /bundle/status ─────────────────────────────────────────────────

def test_bundle_status_reports_the_revisions_and_the_staleness(db, temp_db_client):
    _add_job(db)
    _entity(db)                                                        # review_revision = 1

    resp = temp_db_client.get("/api/jobs/j1/bundle/status")
    assert resp.status_code == 200
    assert resp.json() == {"review_revision": 1, "bundle_review_revision": None, "bundle_stale": True}
    assert temp_db_client.get("/api/jobs/nope/bundle/status").status_code == 404

    temp_db_client.post("/api/jobs/j1/finalize?quick=true")            # a rebuild pending: still stale
    assert temp_db_client.get("/api/jobs/j1/bundle/status").json()["bundle_stale"] is True

    _claim_and_run(db)
    assert temp_db_client.get("/api/jobs/j1/bundle/status").json() == {
        "review_revision": 1, "bundle_review_revision": 1, "bundle_stale": False}

    _entity(db, value="WellMess", etype="malware")                    # an edit: stale again
    assert temp_db_client.get("/api/jobs/j1/bundle/status").json() == {
        "review_revision": 2, "bundle_review_revision": 1, "bundle_stale": True}


def test_a_running_finalize_is_not_reported_current(db, temp_db_client):
    """The auto-finalize (quick) already built the current rows, then the reviewer
    completes the report: no revision moves, so while the full finalize runs only its
    row says it is not over.  Answering "current" there made the review page announce
    a completed report that was still `reviewing`."""
    _add_job(db, status="reviewing")
    _entity(db)
    temp_db_client.post("/api/jobs/j1/finalize?quick=true")
    _claim_and_run(db)
    stale = lambda: temp_db_client.get("/api/jobs/j1/bundle/status").json()["bundle_stale"]  # noqa: E731
    assert stale() is False

    temp_db_client.post("/api/jobs/j1/finalize")
    assert stale() is True                                             # pending
    job_id, revision, quick, mode = queue_loop.claim_next_rebuild()
    assert _rebuild_row(db)["status"] == "running" and _job_row(db)["status"] == "reviewing"
    assert stale() is True                                             # running: not over yet

    queue_loop.run_rebuild(job_id, revision, quick, mode)
    assert stale() is False
    assert _job_row(db)["status"] == "completed"


# ── (d) the SSE events around the rebuild ───────────────────────────────────

def test_the_rebuild_emits_bundle_building_and_bundle_ready(db, temp_db_client):
    _add_job(db)
    _entity(db)
    temp_db_client.post("/api/jobs/j1/finalize?quick=true")
    _claim_and_run(db)

    events = dict(_events(db))
    assert events["bundle_building"] == {"review_revision": 1, "bundle_review_revision": None}
    assert events["bundle_ready"] == {"review_revision": 1, "bundle_review_revision": 1}

    # The stream replays the stored events under their own names (contract/formats.json).
    body = temp_db_client.get("/api/jobs/j1/progress").text
    assert "event: bundle_building" in body and "event: bundle_ready" in body


# ── (e) after the rebuild, the served bundle is the current one ────────────

def test_after_the_rebuild_the_bundle_is_served_at_the_current_revision(db, temp_db_client):
    _add_job(db)
    _entity(db)
    assert temp_db_client.get("/api/jobs/j1/bundle").status_code == 404   # nothing built yet

    temp_db_client.post("/api/jobs/j1/finalize?quick=true")
    _claim_and_run(db)

    row = _job_row(db)
    assert row["bundle_review_revision"] == row["review_revision"] == 1
    resp = temp_db_client.get("/api/jobs/j1/bundle")
    assert resp.status_code == 200
    assert "SUNBURST" in row["bundle_json"]                            # the entity made it into the bundle
    assert any(o.get("name") == "SUNBURST" for o in resp.json()["objects"])


# ── (f) two loops racing for the same rebuild: one claim wins ──────────────

def test_concurrent_claims_of_one_rebuild_leave_a_single_winner(db, temp_db_client):
    """The claim is the same conditional UPDATE as a job's (ADR-0046): of eight loops
    racing for one pending row, exactly one wins it.  The publication itself stays
    conditional in `re_run_final_stages` (ADR-0086): if two builds of a job ever race
    (e.g. one ?sync=1 and one queued), only the build from the newest rows publishes,
    the loser returns the stored bundle — that behaviour is unchanged and is covered by
    tests/test_bundle_builds.py."""
    _add_job(db)
    _entity(db)
    temp_db_client.post("/api/jobs/j1/finalize?quick=true")

    results: list = []
    guard = threading.Lock()

    def claim(n: int) -> None:
        r = queue_loop.claim_next_rebuild(f"worker-{n}")
        with guard:
            results.append((f"worker-{n}", r))

    threads = [threading.Thread(target=claim, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)

    winners = [(w, r) for w, r in results if r is not None]
    assert len(winners) == 1
    row = _rebuild_row(db)
    assert row["status"] == "running" and row["attempts"] == 1
    assert row["worker_id"] == winners[0][0]


# ── (g) an orphaned rebuild is requeued; a quarantined one fails ───────────

def _rebuild(job_id, status, *, worker_id=None, heartbeat_at=None, attempts=0, revision=1):
    return (job_id, revision, status, worker_id, heartbeat_at, attempts)


def test_requeue_orphan_rebuilds(db):
    _add_job(db, "j1")
    _add_job(db, "j2")
    _add_job(db, "j3")
    old = (datetime.now(timezone.utc) - timedelta(seconds=400)).isoformat()
    now = db.now_iso()
    rows = [
        _rebuild("j1", "running", worker_id="dead-worker", heartbeat_at=old, attempts=1),
        _rebuild("j2", "running", worker_id="dead-worker", heartbeat_at=old, attempts=queue_loop.REBUILD_MAX_ATTEMPTS),
        _rebuild("j3", "running", worker_id="live-worker", heartbeat_at=now, attempts=1),
        _rebuild("no-such-job", "pending"),
    ]
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, attempts, "
            "created_at) VALUES (?,?,?,?,?,?,?)",
            [(*r, now) for r in rows],
        )
        conn.commit()

    assert queue_loop.requeue_orphan_rebuilds() == 1

    row = _rebuild_row(db, "j1")
    assert row["status"] == "pending" and row["worker_id"] is None and row["heartbeat_at"] is None
    row = _rebuild_row(db, "j2")
    assert row["status"] == "failed" and "quarantined" in row["result"]
    row = _rebuild_row(db, "j3")
    assert row["status"] == "running" and row["worker_id"] == "live-worker"   # lease still valid
    assert _rebuild_row(db, "no-such-job") is None                            # the job is gone: row dropped

    # The heartbeat keeps a running rebuild alive.
    assert queue_loop.heartbeat_rebuilds("live-worker") == 1
    with db.get_conn() as conn:
        stamped = conn.execute(
            "SELECT heartbeat_at FROM rebuild_jobs WHERE job_id='j3'").fetchone()[0]
    assert stamped > old


# ── (h) ?sync=1 is the old in-request rebuild ──────────────────────────────

def test_sync_mode_runs_the_rebuild_in_the_request(db, temp_db_client):
    _add_job(db, status="reviewing")

    with patch("api.routes.jobs.re_run_final_stages", return_value='{"type": "bundle"}') as rerun:
        resp = temp_db_client.post("/api/jobs/j1/finalize?sync=1")

    assert resp.status_code == 200
    assert resp.json() == {"status": "reviewing", "bundle_size": 18, "validation": "unknown", "export_mode": "all"}
    rerun.assert_called_once_with("j1", quick=False, mode=None)
    assert _rebuild_row(db) is None                          # the sync mode queues nothing


# ── A PATCH stays fast while a rebuild is running (the request no longer waits) ──

def test_a_patch_entity_is_fast_while_a_rebuild_runs(db, temp_db_client, monkeypatch):
    _add_job(db)
    entity_id = _entity(db)
    temp_db_client.post("/api/jobs/j1/finalize?quick=true")
    claimed = queue_loop.claim_next_rebuild("worker-test")
    assert claimed is not None
    job_id, requested_revision, quick, mode = claimed

    entered = threading.Event()
    release = threading.Event()
    real = worker.build_bundle

    def held(*args, **kwargs):
        entered.set()
        assert release.wait(60)
        return real(*args, **kwargs)

    monkeypatch.setattr(worker, "build_bundle", held)
    t = threading.Thread(target=queue_loop.run_rebuild,
                         args=(job_id, requested_revision, quick, mode), kwargs={"worker_id": "worker-test"},
                         daemon=True)
    t.start()
    assert entered.wait(60)                                 # the rebuild is mid-build

    t0 = time.perf_counter()
    resp = temp_db_client.patch(f"/api/jobs/j1/entities/{entity_id}", json={"accepted": True})
    elapsed = time.perf_counter() - t0

    assert resp.status_code == 200
    # The rebuild is held until `release`: a PATCH that waited for it would answer after the 60 s
    # of `held`.  The bound is far below that, and far above what a loaded runner adds (0.5 s seen).
    assert t.is_alive()
    assert elapsed < 10, f"the PATCH took {elapsed:.3f}s while a rebuild was running"
    release.set()
    t.join(60)
    assert not t.is_alive()
    # The decision landed during the build: the rebuild re-read the rows and published at it.
    row = _job_row(db)
    assert row["bundle_review_revision"] == row["review_revision"] == 2
