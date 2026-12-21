"""Issue #1271 — three concurrency / state-handling defects, one regression file.

1. `api/queue_loop.py::run_rebuild`: a successful build (`result='published'`) that a
   finalize request arriving *while it ran* superseded (`requested_revision` bumped)
   was settled as `status='failed', result='published'` once `attempts >=
   REBUILD_MAX_ATTEMPTS` — the coalescing re-queue (`changed`) was conflated with the
   crash-lease retry counter (`attempts`).  It must be re-queued cleanly instead.
2. `api/routes/export.py::export_opencti`: the `INSERT INTO export_jobs` caught only
   `ForeignKeyViolation` (404).  A concurrent insert (API_WORKERS > 1 or another
   replica — `_lock` is in-process only) hitting `uq_export_jobs_job_dest_key`
   (v0026) raised `UniqueViolation` -> HTTP 500 instead of 409.
3. `api/routes/relationships.py::merge_entities` / `split_entity`: the `entities`
   rows were read BEFORE `_require_revision` took the `jobs ... FOR UPDATE` lock, so
   with `expected_revision=None` a concurrent edit could slip between the read and
   the lock.

Each test fails on the unfixed base for the reason above and passes once fixed.
"""
from __future__ import annotations

import hashlib
import threading
import time

import psycopg
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import api.db as db
import api.queue_loop as queue_loop
from api.routes import export, relationships
from tests.test_opencti_export import BUNDLE_JSON, _add_destination, _add_job, token_file  # noqa: F401

WORKER = "worker-1271"


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


# ── Shared helpers ───────────────────────────────────────────────────────────

def _add_review_job(dbmod, job_id: str, *, status: str = "reviewing") -> None:
    with dbmod.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "report.txt", status, "APT29 used SUNBURST.", dbmod.now_iso(), dbmod.now_iso()),
        )
        conn.commit()


def _add_entity(dbmod, job_id: str, eid: str, value: str, etype: str) -> None:
    with dbmod.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, accepted, source, enrichment_status) "
            "VALUES (?,?,?,?,1,'llm',NULL)",
            (eid, job_id, value, etype),
        )
        conn.commit()


def _set_rebuild(dbmod, job_id: str, *, status: str, attempts: int, requested_revision: int = 1,
                 quick: int = 1, worker_id: str | None = None) -> None:
    with dbmod.get_conn() as conn:
        conn.execute(
            "INSERT INTO rebuild_jobs (job_id, requested_revision, status, worker_id, heartbeat_at, attempts, "
            "created_at, quick, mode, result) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (job_id, requested_revision, status, worker_id, dbmod.now_iso(), attempts,
             dbmod.now_iso(), quick, None, None),
        )
        conn.commit()


def _rebuild_row(dbmod, job_id: str) -> dict:
    with dbmod.get_conn() as conn:
        row = conn.execute("SELECT * FROM rebuild_jobs WHERE job_id=?", (job_id,)).fetchone()
    assert row is not None, "no rebuild_jobs row"
    return dict(row)


def _bump_during_build(job_id: str, quick: bool, mode) -> bool:
    """A POST /finalize landing while the build runs: the row moves ahead of it."""
    with db.get_conn() as conn:
        conn.execute(
            "UPDATE rebuild_jobs SET requested_revision=2, quick=0 "
            "WHERE job_id=? AND status='running' AND worker_id=?",
            (job_id, WORKER),
        )
        conn.commit()
    return True  # the build itself succeeds -> result 'published'


# ── (1) run_rebuild: a superseded success is not 'failed'/'published' ─────────

def test_superseded_published_rebuild_at_max_attempts_is_requeued_not_failed(temp_db):
    """attempts=REBUILD_MAX_ATTEMPTS, a finalize bumps requested_revision during the
    build, the build succeeds: the row must be re-queued cleanly (pending), never
    settled as status='failed', result='published'."""
    job = "job-1271-a"
    _add_review_job(temp_db, job)
    _set_rebuild(temp_db, job, status="running", attempts=queue_loop.REBUILD_MAX_ATTEMPTS,
                 requested_revision=1, quick=1, worker_id=WORKER)

    result = queue_loop.run_rebuild(job, 1, True, None, worker_id=WORKER,
                                    runner=_bump_during_build)

    assert result == "published"
    row = _rebuild_row(temp_db, job)
    # the bug on the unfixed base: ('failed', 'published')
    assert (row["status"], row["result"]) != ("failed", "published"), row
    assert (row["status"], row["result"]) == ("pending", None), row


def test_superseded_published_rebuild_below_max_attempts_is_requeued(temp_db):
    """Same coalescing one claim below the bound: pending on base and fix alike."""
    job = "job-1271-b"
    _add_review_job(temp_db, job)
    _set_rebuild(temp_db, job, status="running", attempts=queue_loop.REBUILD_MAX_ATTEMPTS - 1,
                 requested_revision=1, quick=1, worker_id=WORKER)

    result = queue_loop.run_rebuild(job, 1, True, None, worker_id=WORKER,
                                    runner=_bump_during_build)

    assert result == "published"
    assert (_rebuild_row(temp_db, job)["status"], _rebuild_row(temp_db, job)["result"]) == ("pending", None)


def test_published_rebuild_without_new_request_at_max_attempts_is_done(temp_db):
    """No request arrived during the build: done/published even at the attempt bound."""
    job = "job-1271-c"
    _add_review_job(temp_db, job)
    _set_rebuild(temp_db, job, status="running", attempts=queue_loop.REBUILD_MAX_ATTEMPTS,
                 requested_revision=1, quick=1, worker_id=WORKER)

    result = queue_loop.run_rebuild(job, 1, True, None, worker_id=WORKER,
                                    runner=lambda job_id, quick, mode: True)

    assert result == "published"
    row = _rebuild_row(temp_db, job)
    assert (row["status"], row["result"]) == ("done", "published"), row


def test_error_rebuild_at_max_attempts_stays_failed(temp_db):
    """The crash bound is untouched: a build that raises is failed at the bound."""
    job = "job-1271-d"
    _add_review_job(temp_db, job)
    _set_rebuild(temp_db, job, status="running", attempts=queue_loop.REBUILD_MAX_ATTEMPTS,
                 requested_revision=1, quick=1, worker_id=WORKER)

    def crash(job_id, quick, mode):
        raise RuntimeError("boom")

    result = queue_loop.run_rebuild(job, 1, True, None, worker_id=WORKER, runner=crash)

    assert result.startswith("error:")
    row = _rebuild_row(temp_db, job)
    assert row["status"] == "failed" and row["result"] == result, row


def test_refused_rebuild_at_max_attempts_stays_bounded(temp_db):
    """'refused' is a retry signal, not a success: the attempts bound still applies."""
    from api.worker import FinalizeRefused

    job = "job-1271-e"
    _add_review_job(temp_db, job)
    _set_rebuild(temp_db, job, status="running", attempts=queue_loop.REBUILD_MAX_ATTEMPTS,
                 requested_revision=1, quick=1, worker_id=WORKER)

    def refused(job_id, quick, mode):
        raise FinalizeRefused(job_id, "processing")

    result = queue_loop.run_rebuild(job, 1, True, None, worker_id=WORKER, runner=refused)

    assert result == "refused"
    row = _rebuild_row(temp_db, job)
    assert (row["status"], row["result"]) == ("failed", "refused"), row


# ── (2) export_opencti: UniqueViolation on uq_export_jobs_job_dest_key -> 409 ─

class _RaceConn:
    """Wraps the route's connection; when the dedup SELECT on export_jobs runs,
    another "process" (in-process _lock does not span workers) commits the same
    ledger row before the route's INSERT."""

    _MARKER = "FROM export_jobs WHERE job_id=? AND destination=? AND idempotency_key=?"

    def __init__(self, real, inject):
        object.__setattr__(self, "_real", real)
        object.__setattr__(self, "_inject", inject)
        object.__setattr__(self, "_done", False)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)

    def execute(self, sql, params=None):
        cur = self._real.execute(sql, params)
        if not self._done and self._MARKER in sql:
            object.__setattr__(self, "_done", True)
            self._inject()
        return cur

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_concurrent_export_insert_hits_unique_index_as_409(temp_db, temp_db_client, token_file,  # noqa: F811
                                                             monkeypatch):
    job = "job-1271-x"
    _add_job(temp_db, job, status="completed", bundle_json=BUNDLE_JSON,
             bundle_validation="validated", tlp_level="AMBER")
    _add_destination(temp_db, "opencti", "https://opencti.example.org", "RED")
    key = hashlib.sha256(BUNDLE_JSON.encode("utf-8")).hexdigest()

    def inject_other_process():
        conn = psycopg.connect(db.DATABASE_URL, autocommit=True,
                               options=f"-c search_path={db._PG_SCHEMA}")
        try:
            conn.execute(
                "INSERT INTO export_jobs (job_id, destination, status, attempts, idempotency_key, "
                "created_at, updated_at) VALUES (%s,%s,'pending',0,%s,%s,%s) "
                "ON CONFLICT (job_id, destination, idempotency_key) DO NOTHING",
                (job, "opencti", key, db.now_iso(), db.now_iso()),
            )
        finally:
            conn.close()

    real_get_conn = export.get_conn
    monkeypatch.setattr(export, "get_conn", lambda: _RaceConn(real_get_conn(), inject_other_process))

    # A 500 must come back as an answer, not as an exception of the test.
    quiet = TestClient(temp_db_client.app, raise_server_exceptions=False)
    quiet.portal = temp_db_client.portal  # one event loop, so no connection is left open per request

    r = quiet.post(f"/api/jobs/{job}/export/opencti", json={"destination": "opencti"})

    assert r.status_code == 409, (r.status_code, r.text)   # 500 on the unfixed base
    # Only the other process's row is in the ledger: ours was rolled back.
    with temp_db.get_conn() as conn:
        rows = conn.execute("SELECT id, status FROM export_jobs WHERE job_id=?", (job,)).fetchall()
    assert len(rows) == 1 and rows[0]["status"] == "pending", rows

    # A retry now sees that row on the dedup read: the same 409 as the in-process path.
    r2 = quiet.post(f"/api/jobs/{job}/export/opencti", json={"destination": "opencti"})
    assert r2.status_code == 409, (r2.status_code, r2.text)


# ── (3) merge / split: the jobs lock is taken BEFORE the entities are read ────

class _LogConn:
    """Wraps the route's connection and records every statement."""

    def __init__(self, real, log):
        object.__setattr__(self, "_real", real)
        object.__setattr__(self, "_log", log)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)

    def execute(self, sql, params=None):
        self._log.append(sql)
        return self._real.execute(sql, params)

    def __getattr__(self, name):
        return getattr(self._real, name)


def _raw_lock_conn(dbmod):
    """A second connection holding the job's row lock, uncommitted."""
    return psycopg.connect(dbmod.DATABASE_URL, autocommit=False,
                           options=f"-c search_path={dbmod._PG_SCHEMA}")


def _run_route_in_thread(fn, *args):
    outcome: dict = {}

    def call():
        try:
            outcome["result"] = fn(*args)
        except HTTPException as exc:
            outcome["status"] = exc.status_code
        except Exception as exc:  # noqa: BLE001
            outcome["error"] = repr(exc)
        finally:
            db.reset_connections()

    t = threading.Thread(target=call)
    t.start()
    return t, outcome


def _wait_for_lock(log, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline and not any("FOR UPDATE" in s for s in log):
        time.sleep(0.05)
    assert any("FOR UPDATE" in s for s in log), "the route never took the jobs lock"


def test_merge_locks_the_job_before_reading_entities(temp_db, monkeypatch):
    job = "job-1271-m"
    _add_review_job(temp_db, job)
    _add_entity(temp_db, job, "e-k", "KeepMe", "malware")
    _add_entity(temp_db, job, "e-a", "AbsorbMe", "malware")

    log: list[str] = []
    real_get_conn = relationships.get_conn
    monkeypatch.setattr(relationships, "get_conn", lambda: _LogConn(real_get_conn(), log))

    # A concurrent session holds the job's lock and changes keep's type, uncommitted.
    blocker = _raw_lock_conn(temp_db)
    blocker.execute("SELECT review_revision FROM jobs WHERE id=%s FOR UPDATE", (job,))
    blocker.execute("UPDATE entities SET entity_type='threat_actor' WHERE id='e-k' AND job_id=%s", (job,))

    t, outcome = _run_route_in_thread(
        relationships.merge_entities, job,
        relationships.GraphMergeIn(keep_id="e-k", absorb_id="e-a", expected_revision=None),
    )
    try:
        _wait_for_lock(log)
        assert t.is_alive(), "the route finished while the lock was held"
        # THE fix: the lock is taken before any entities read (fails on the base,
        # where keep/absorb are SELECTed before _require_revision blocks).
        assert not any("FROM entities" in s for s in log), log
    finally:
        blocker.commit()
        blocker.close()
    t.join(timeout=10)
    assert not t.is_alive()

    # With the lock first, the route reads the committed type change: alias collision.
    assert outcome.get("status") == 409, outcome
    assert "result" not in outcome, outcome


def test_split_locks_the_job_before_reading_the_entity(temp_db, monkeypatch):
    job = "job-1271-s"
    _add_review_job(temp_db, job)
    _add_entity(temp_db, job, "e-s", "SplitMe", "malware")

    log: list[str] = []
    real_get_conn = relationships.get_conn
    monkeypatch.setattr(relationships, "get_conn", lambda: _LogConn(real_get_conn(), log))

    # A concurrent session holds the job's lock and marks the entity as a baseline
    # row (ADR-0090), uncommitted.
    blocker = _raw_lock_conn(temp_db)
    blocker.execute("SELECT review_revision FROM jobs WHERE id=%s FOR UPDATE", (job,))
    blocker.execute(
        "UPDATE entities SET enrichment_status='baseline_in_text' WHERE id='e-s' AND job_id=%s", (job,)
    )

    t, outcome = _run_route_in_thread(
        relationships.split_entity, job,
        relationships.GraphSplitIn(entity_id="e-s", new_value="Brand New", new_entity_type="malware",
                                   move_relationship_ids=[], expected_revision=None),
    )
    try:
        _wait_for_lock(log)
        assert t.is_alive(), "the route finished while the lock was held"
        # THE fix: no entities read before the lock (fails on the base).
        assert not any("FROM entities" in s for s in log), log
    finally:
        blocker.commit()
        blocker.close()
    t.join(timeout=10)
    assert not t.is_alive()

    # With the lock first, the route reads the committed baseline marker: 409.
    assert outcome.get("status") == 409, outcome
    assert "result" not in outcome, outcome
