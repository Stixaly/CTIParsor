"""A report deleted while POST /api/jobs/{id}/finalize is queueing its rebuild (#1140).

The route records the rebuild in `rebuild_jobs` and answers 202.  `rebuild_jobs` has no
foreign key to `jobs` (migration v0025), so nothing refuses a row whose report is gone:
a deletion validated after the route's last read leaves a 202 and an orphan row.  These
tests drive the real route against the real PostgreSQL store and check that no
`rebuild_jobs` row is left behind.

Test 2 calls the REAL `_delete_job` in a separate process — its own `_lock`, exactly as a
second uvicorn worker would have — while the finalize transaction is held open by wrapping
the module's `get_conn` (the #1040 proof's `_install_hook`); `pg_blocking_pids` shows
whether the deletion really waits.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import psycopg
import pytest
from fastapi.testclient import TestClient

import api.main
from api import db
from api.routes import jobs

JOB = "job-finalized"

# The worktree root: the child process runs with this as cwd so `import api...` resolves.
_ROOT = Path(__file__).resolve().parents[1]


def _seed(job: str) -> None:
    conn = db.get_conn()
    now = db.now_iso()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, tlp_level, created_at, updated_at) VALUES (?,?,?,?,?,?)",
        (job, "report.txt", "for_review", "clear", now, now),
    )
    conn.execute(
        "INSERT INTO entities (id, job_id, value, entity_type, source) VALUES (?,?,?,?,'manual')",
        (f"{job}-malware", job, "SUNBURST", "malware"),
    )


def _rebuild_rows(job: str) -> int:
    return db.get_conn().execute("SELECT COUNT(*) FROM rebuild_jobs WHERE job_id=?", (job,)).fetchone()[0]


@pytest.fixture()
def client(temp_db_client):
    _seed(JOB)
    api.main.limiter.reset()
    # A 500 has to come back as an answer, not as an exception of the test.
    quiet = TestClient(temp_db_client.app, raise_server_exceptions=False)
    quiet.portal = temp_db_client.portal   # one event loop, so no connection is left open per request
    assert quiet.app is api.main.app
    return quiet


# ── Stopping the route at a chosen statement (the #1040 proof's hook) ──────────────

_HOOK: dict[str, object] = {}


def _install_hook(monkeypatch, module) -> None:
    real_get_conn = module.get_conn

    def hooked_get_conn():
        conn = real_get_conn()
        if not getattr(conn, "_proof_wrapped", False):
            real_execute = conn.execute

            def execute(sql, params=None):
                for prefix in [p for p in _HOOK if sql.lstrip().startswith(p)]:
                    action = _HOOK.pop(prefix)
                    action()
                return real_execute(sql, params)

            conn.execute = execute
            conn._proof_wrapped = True
        return conn

    monkeypatch.setattr(module, "get_conn", hooked_get_conn)


@pytest.fixture()
def hooks(monkeypatch):
    _HOOK.clear()
    yield monkeypatch
    _HOOK.clear()


# ── The concurrent deletion: the real _delete_job, in its own process ──────────────
#
# A separate process has its own `_lock` (api.db._lock is a per-process RLock), so it is
# not serialised with the finalize running here — exactly the production case the DB locks
# (FOR KEY SHARE / FOR UPDATE) exist for.  The database URL travels in the child's
# environment (CTIPARSOR_TEST_DATABASE_URL), never in argv where the process list would
# show it; schema, application_name and job id go in as argv, never interpolated into
# the code.

_CHILD_CODE = """
import os
import sys
import api.db as db
db.DATABASE_URL = os.environ["CTIPARSOR_TEST_DATABASE_URL"]
db._PG_SCHEMA = sys.argv[1]
from api.routes.jobs import _delete_job
conn = db.get_conn()
conn.execute("SELECT set_config('application_name', ?, false)", (sys.argv[2],))
print(_delete_job(sys.argv[3]), flush=True)
"""


def _child_env() -> dict[str, str]:
    """os.environ — the conftest autouse fixture has put the CTIPARSOR_* file directories
    there — plus the two switches so the child loads no .env and no heavy model."""
    env = dict(os.environ)
    env["SKIP_HEAVY_MODELS"] = "1"
    env["PYTHON_DOTENV_DISABLED"] = "1"
    return env


def _waited_for_app(app_name: str, observer, proc, timeout: float = 90.0) -> bool:
    """Whether the child's PostgreSQL backend is waiting on a lock (pg_blocking_pids
    non-empty).  The child identifies itself in pg_stat_activity by its application_name;
    a child that has already exited (crashed, or never had to wait) ends the wait.

    The wait must outlast the child's start-up, not just the lock: importing
    `api.routes.jobs` pulls in torch/spacy, ~50s on this filesystem, so the child only
    reaches `_delete_job` (and can only block) about 50s after it is spawned."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proc.poll() is not None:
            return False
        row = observer.execute(
            "SELECT pid FROM pg_stat_activity WHERE application_name = %s", (app_name,)
        ).fetchone()
        if row is not None and observer.execute("SELECT pg_blocking_pids(%s)", (row[0],)).fetchone()[0]:
            return True
        time.sleep(0.01)
    return False


# ── (1) the report is gone before the enqueue writes ───────────────────────────────

def test_a_report_deleted_between_the_check_and_the_enqueue_is_a_404(client, monkeypatch):
    # The real DELETE commits after the route read the job and before _enqueue_rebuild writes.
    real_enqueue = jobs._enqueue_rebuild
    calls = []

    def delete_then_enqueue(job_id, quick, mode, row):
        calls.append(job_id)
        if len(calls) == 1:
            assert client.delete(f"/api/jobs/{JOB}").status_code == 200
        return real_enqueue(job_id, quick, mode, row)

    monkeypatch.setattr(jobs, "_enqueue_rebuild", delete_then_enqueue)
    answer = client.post(f"/api/jobs/{JOB}/finalize?quick=true")

    assert (answer.status_code, answer.json()) == (404, {"detail": "Job not found"}), answer.text
    assert _rebuild_rows(JOB) == 0, "a 404 must not leave a rebuild_jobs row"


# ── (2) the real _delete_job, in another process, while the finalize transaction commits ──

def test_a_deletion_during_the_finalize_transaction_leaves_no_rebuild_row(client, hooks):
    _install_hook(hooks, jobs)
    observer = psycopg.connect(db.DATABASE_URL, autocommit=True)
    app_name = f"deleter-1140-{db._PG_SCHEMA}"
    seen: dict[str, object] = {}

    def delete_while_the_transaction_is_open():
        proc = subprocess.Popen(
            [sys.executable, "-c", _CHILD_CODE, db._PG_SCHEMA, app_name, JOB],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=_child_env(), cwd=_ROOT,
        )
        seen["proc"] = proc
        # The deletion must wait for the finalize transaction that holds the report's row.
        seen["blocked"] = _waited_for_app(app_name, observer, proc)

    # Fires after the INSERT and the re-read, before the transaction commits.
    _HOOK["SELECT (j.review_revision IS DISTINCT FROM"] = delete_while_the_transaction_is_open
    try:
        answer = client.post(f"/api/jobs/{JOB}/finalize?quick=true")
    finally:
        proc = seen.get("proc")
        if proc is not None:
            try:
                out, err = proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
                seen["error"] = "the child _delete_job process did not finish within 60s"
            else:
                seen["out"], seen["err"] = out, err
        observer.close()

    assert "error" not in seen, f"the deletion failed: {seen['error']!r}"
    assert seen.get("blocked"), "the deletion never waited for the finalize transaction: the race did not happen"
    assert answer.status_code == 202, answer.text
    assert str(seen["out"]).strip() == "True", \
        f"the child _delete_job returned {str(seen['out']).strip()!r}, stderr: {str(seen['err'])[:400]}"
    orphans = _rebuild_rows(JOB)
    assert orphans == 0, f"rebuild rows left for the deleted report: {orphans}"
    assert db.get_conn().execute("SELECT COUNT(*) FROM jobs WHERE id=?", (JOB,)).fetchone()[0] == 0, \
        "the report is still in jobs after the deletion"


# ── (4) no deletion: the normal finalize still queues its rebuild ──────────────────

def test_finalize_without_a_deletion_still_queues_a_rebuild(client):
    answer = client.post(f"/api/jobs/{JOB}/finalize?quick=true")
    assert answer.status_code == 202, answer.text
    assert _rebuild_rows(JOB) == 1
    status = db.get_conn().execute("SELECT status FROM rebuild_jobs WHERE job_id=?", (JOB,)).fetchone()[0]
    assert status == "pending"


# ── (5) the retention sweep meets a finalize that holds the report's row ──────────

_OLD = "2020-01-01T00:00:00+00:00"   # updated_at long before any retention cutoff

_SWEEP_CHILD_CODE = """
import os
import sys
import api.db as db
db.DATABASE_URL = os.environ["CTIPARSOR_TEST_DATABASE_URL"]
db._PG_SCHEMA = sys.argv[1]
from api.routes.jobs import sweep_expired_jobs
conn = db.get_conn()
conn.execute("SELECT set_config('application_name', ?, false)", (sys.argv[2],))
print(sweep_expired_jobs(retention_days=1), flush=True)
"""


def test_the_retention_sweep_waits_for_a_finalize_then_deletes_the_report(client, hooks):
    conn = db.get_conn()
    conn.execute("UPDATE jobs SET updated_at=? WHERE id=?", (_OLD, JOB))
    conn.commit()
    _install_hook(hooks, jobs)
    observer = psycopg.connect(db.DATABASE_URL, autocommit=True)
    app_name = f"sweeper-1140-{db._PG_SCHEMA}"
    seen: dict[str, object] = {}

    def sweep_while_the_transaction_is_open():
        proc = subprocess.Popen(
            [sys.executable, "-c", _SWEEP_CHILD_CODE, db._PG_SCHEMA, app_name],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=_child_env(), cwd=_ROOT,
        )
        seen["proc"] = proc
        seen["blocked"] = _waited_for_app(app_name, observer, proc)

    _HOOK["SELECT (j.review_revision IS DISTINCT FROM"] = sweep_while_the_transaction_is_open
    try:
        answer = client.post(f"/api/jobs/{JOB}/finalize?quick=true")
    finally:
        proc = seen.get("proc")
        if proc is not None:
            try:
                out, err = proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
                seen["error"] = "the child sweep process did not finish within 60s"
            else:
                seen["out"], seen["err"] = out, err
        observer.close()

    assert "error" not in seen, f"the sweep failed: {seen['error']!r}"
    assert seen.get("blocked"), "the sweep never waited for the finalize transaction: the race did not happen"
    assert answer.status_code == 202, answer.text
    # The logger writes to stdout too: the count is the last line the child prints.
    last = str(seen["out"]).strip().splitlines()[-1:]
    assert last == ["1"], f"the sweep returned {last!r}, stderr: {str(seen['err'])[:400]}"
    assert _rebuild_rows(JOB) == 0, f"rebuild rows left for the swept report: {_rebuild_rows(JOB)}"
    assert db.get_conn().execute("SELECT COUNT(*) FROM jobs WHERE id=?", (JOB,)).fetchone()[0] == 0
