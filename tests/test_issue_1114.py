"""#1114 — the queue limit holds under simultaneous imports of both sorts.

`run_pipeline_async` (an ordinary import) counted the queued jobs and then
passed the job to `queued` in two separate operations with no common lock, so
two imports starting together could both see the same free slots and both queue
past API_QUEUE_MAX_DEPTH.  The checked (`ask`) imports already take the
PostgreSQL advisory lock (682, 1) of #682 around their count and their queue
(`_checked_queue_position`); `run_pipeline_async` must take the same lock
around its own count and passage to `queued`.

Fini quand: a test with simultaneous imports of the two sorts never exceeds
the limit.
"""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi import HTTPException

import api.queue_loop as queue_loop
import api.worker as worker
from api.db import get_conn
from api.paths import uploads_dir
from api.routes._common import start_job

_LIMIT = 3
_ORDINARY = 6        # imports going through run_pipeline_async
_ASKED = 6           # checked (`ask`) imports, queued by start_job itself
_COUNT = _ORDINARY + _ASKED


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _insert_uploaded(job_id: str, created_at: str) -> None:
    conn = get_conn()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
        (job_id, f"{job_id}.txt", "uploaded", created_at, created_at),
    )
    conn.commit()


def test_simultaneous_imports_of_both_sorts_never_exceed_the_limit(db, monkeypatch):
    # Role `api`: run_pipeline_async only queues (no kick, no spawn), and the
    # checked import returns "queued" without kicking either.
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    monkeypatch.setattr(worker, "_QUEUE_MAX_DEPTH", _LIMIT)

    # Widen the race window of the OLD code (count, then queue, unlocked): every
    # counter sleeps a moment after reading, so concurrent counters all read the
    # same free slots.  The fixed code counts under the advisory lock, so the
    # sleep (if it is still called anywhere) serialises instead of racing.
    real_count = queue_loop.count_queued

    def slow_count() -> int:
        import time
        n = real_count()
        time.sleep(0.05)
        return n

    monkeypatch.setattr(queue_loop, "count_queued", slow_count)

    for i in range(_ORDINARY):
        _insert_uploaded(f"j{i:02d}", f"2026-01-01T00:00:{i:02d}Z")

    barrier = threading.Barrier(_COUNT)
    errors: list[Exception] = []

    def ordinary(i: int) -> None:
        try:
            barrier.wait(timeout=15)
            worker.run_pipeline_async(f"j{i:02d}", "/x", f"j{i:02d}.txt")
        except Exception as exc:  # noqa: BLE001 — collected, asserted below
            errors.append(exc)

    def asked(i: int) -> None:
        # The `ask` sort: a checked import, queued in its own transaction under
        # the (682, 1) lock; 503 when the queue is full.
        try:
            barrier.wait(timeout=15)
            start_job(f"a{i:02d}", Path(uploads_dir()) / f"a{i:02d}.txt", f"a{i:02d}.txt",
                      None, None, source_sha256=f"{i:064x}", check_duplicate=True)
        except HTTPException as exc:
            if exc.status_code != 503:
                errors.append(exc)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=_COUNT) as pool:
        futures = [pool.submit(ordinary, i) for i in range(_ORDINARY)]
        futures += [pool.submit(asked, i) for i in range(_ASKED)]
        for future in futures:
            future.result(timeout=60)

    assert not errors, errors
    conn = get_conn()
    queued = int(conn.execute("SELECT COUNT(*) FROM jobs WHERE status='queued'").fetchone()[0])
    assert queued <= _LIMIT, f"{queued} jobs queued with a limit of {_LIMIT}"
    # Nothing is lost in `uploaded` either: an ordinary import that did not fit is
    # failed, a checked one rolled its row back entirely.
    uploaded = int(conn.execute("SELECT COUNT(*) FROM jobs WHERE status='uploaded'").fetchone()[0])
    assert uploaded == 0
    statuses = {row["status"]: int(row["count"]) for row in
                conn.execute("SELECT status, COUNT(*) AS count FROM jobs GROUP BY status").fetchall()}
    assert statuses.get("queued", 0) <= _LIMIT
    assert set(statuses) <= {"queued", "failed"}
