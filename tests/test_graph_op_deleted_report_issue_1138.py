"""A report deleted while POST /api/jobs/{id}/relationships/split or /merge runs (#1138).

Both routes read the job plainly (`require_job`), read the entity, then lock the
job's row (`_revision_for_update`, SELECT ... FOR UPDATE) before writing.  When the
report is deleted in that window, the lock finds no row: the code took that as
revision 0 — a 500 (ForeignKeyViolation on the INSERT into a deleted report's
tables) without `expected_revision`, and a misleading 409 "current 0" with one.
The decided fix answers 404 "Job not found", the same text `require_job` uses.

The deletion is the REAL `_delete_job`, in a separate process — its own `_lock`
(api.db._lock is a per-process RLock), exactly as a second uvicorn worker would
have.  The race is injected at the one point the fiche allows:
`api.routes.relationships._require_revision` is replaced by a wrapper that FIRST
runs the child deletion and waits for it to finish (the graph op holds no lock
yet at that point — only plain reads have run), THEN calls the real
`_require_revision` on the now-missing job.  Nothing else is replaced.

The last test is the guard: without a deletion, split and merge still answer 200,
and their journal rows prove `review_decisions` is the table `_journal_graph_op`
writes — so the zero-journal assertions of the other tests mean something.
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
from api.routes import relationships

JOB = "job-graph-op-deleted"

# The worktree root: the child process runs with this as cwd so `import api...` resolves.
_ROOT = Path(__file__).resolve().parents[1]

# The child imports api.routes.jobs, which pulls torch/spacy: ~50s on this
# filesystem.  300s is the ceiling; a child still alive after it is killed.
_CHILD_TIMEOUT = 300.0


def _seed(job: str) -> None:
    """One report with two actors of the same type (a merge pair), one malware
    (a split source) and two edges.  The review_revision triggers bump the
    revision on every seeded row, so an expected_revision carries a real value."""
    conn = db.get_conn()
    now = db.now_iso()
    conn.execute(
        "INSERT INTO jobs (id, original_filename, status, tlp_level, created_at, updated_at) VALUES (?,?,?,?,?,?)",
        (job, "report.txt", "reviewing", "clear", now, now),
    )
    for eid, value, etype in (("e-keep", "APT29", "threat_actor"),
                              ("e-absorb", "APT29 Group", "threat_actor"),
                              ("e-split", "WELLMESS", "malware")):
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, source) VALUES (?,?,?,?,'manual')",
            (eid, job, value, etype),
        )
    conn.execute(
        "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
        "VALUES (?,?,?,?,?)",
        ("r1", job, "APT29", "uses", "WELLMESS"),
    )
    conn.execute(
        "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
        "VALUES (?,?,?,?,?)",
        ("r2", job, "APT29 Group", "related-to", "APT29"),
    )
    conn.commit()


@pytest.fixture()
def client(temp_db_client):
    _seed(JOB)
    api.main.limiter.reset()
    # A 500 has to come back as an answer, not as an exception of the test.
    quiet = TestClient(temp_db_client.app, raise_server_exceptions=False)
    quiet.portal = temp_db_client.portal   # one event loop, so no connection is left open per request
    assert quiet.app is api.main.app
    return quiet


# ── The concurrent deletion: the real _delete_job, in its own process ──────────────
#
# A separate process has its own `_lock` (api.db._lock is a per-process RLock), so
# it is not serialised with the graph op running here — exactly the production case
# the DB locks exist for.  The database URL travels in the child's environment
# (CTIPARSOR_TEST_DATABASE_URL), never in argv where the process list would show
# it; schema, application_name and job id go in as argv, never interpolated into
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


@pytest.fixture()
def deleting(monkeypatch):
    """Inject the deletion at the one point the fiche allows: wrap
    `relationships._require_revision` so it FIRST runs the real `_delete_job` in a
    child process and waits for it to finish (the graph op has taken no lock yet —
    only plain reads ran), THEN calls the real `_require_revision` on the
    now-missing job.  No other part is replaced."""
    real_require = relationships._require_revision
    app_name = f"deleter-1138-{db._PG_SCHEMA}"
    seen: dict[str, object] = {}

    def wrapped(conn, job_id, expected):
        proc = subprocess.Popen(
            [sys.executable, "-c", _CHILD_CODE, db._PG_SCHEMA, app_name, JOB],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=_child_env(), cwd=_ROOT,
        )
        seen["proc"] = proc
        try:
            try:
                out, err = proc.communicate(timeout=_CHILD_TIMEOUT)
                seen["out"], seen["err"] = out, err
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
                seen["error"] = f"the child _delete_job process did not finish within {_CHILD_TIMEOUT:.0f}s"
                seen["out"], seen["err"] = out, err
        finally:
            if proc.poll() is None:
                proc.kill()
        return real_require(conn, job_id, expected)

    monkeypatch.setattr(relationships, "_require_revision", wrapped)
    return seen


def _assert_deleted(seen: dict) -> None:
    """The child really deleted the report: it exited cleanly and returned True."""
    assert "error" not in seen, f"the deletion failed: {seen['error']!r}"
    last = str(seen["out"]).strip().splitlines()[-1:]
    assert last == ["True"], \
        f"the child _delete_job returned {last!r}, stderr: {str(seen['err'])[:400]}"


def _assert_nothing_left(job: str) -> None:
    """After the answer: no row of the report anywhere — neither the report itself
    nor its entities, relationships, nor a graph-op journal entry (_journal_graph_op
    writes review_decisions)."""
    conn = db.get_conn()
    assert conn.execute("SELECT COUNT(*) FROM jobs WHERE id=?", (job,)).fetchone()[0] == 0, \
        "the report is still in jobs after the deletion"
    for table in ("entities", "relationships", "review_decisions"):
        n = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE job_id=?", (job,)).fetchone()[0]
        assert n == 0, f"{n} row(s) of {table} left for the deleted report"


def _revision(client) -> int:
    resp = client.get(f"/api/jobs/{JOB}/bundle/status")
    assert resp.status_code == 200, resp.text
    return resp.json()["review_revision"]


# ── (1) split without expected_revision: today a 500 (ForeignKeyViolation) ────────

def test_a_split_of_a_report_deleted_midflight_is_a_404_without_expected_revision(client, deleting):
    answer = client.post(f"/api/jobs/{JOB}/relationships/split", json={
        "entity_id": "e-split", "new_value": "WELLMESS-C2", "new_entity_type": "malware",
        "move_relationship_ids": [],
    })

    _assert_deleted(deleting)
    assert (answer.status_code, answer.json()) == (404, {"detail": "Job not found"}), answer.text
    _assert_nothing_left(JOB)


# ── (2) split WITH expected_revision: today a 409 "current 0" ─────────────────────

def test_a_split_of_a_report_deleted_midflight_is_a_404_with_expected_revision(client, deleting):
    rev = _revision(client)          # read while the report still exists
    answer = client.post(f"/api/jobs/{JOB}/relationships/split", json={
        "entity_id": "e-split", "new_value": "WELLMESS-C2", "new_entity_type": "malware",
        "move_relationship_ids": [], "expected_revision": rev,
    })

    _assert_deleted(deleting)
    assert (answer.status_code, answer.json()) == (404, {"detail": "Job not found"}), answer.text
    _assert_nothing_left(JOB)


# ── (3) merge WITH expected_revision: today a 409 "current 0" ─────────────────────

def test_a_merge_of_a_report_deleted_midflight_is_a_404_with_expected_revision(client, deleting):
    rev = _revision(client)
    answer = client.post(f"/api/jobs/{JOB}/relationships/merge", json={
        "keep_id": "e-keep", "absorb_id": "e-absorb", "expected_revision": rev,
    })

    _assert_deleted(deleting)
    assert (answer.status_code, answer.json()) == (404, {"detail": "Job not found"}), answer.text
    _assert_nothing_left(JOB)


# ── (5) guard: without a deletion both operations still answer 200 ───────────────

def test_without_a_deletion_split_and_merge_still_answer_200(client):
    split = client.post(f"/api/jobs/{JOB}/relationships/split", json={
        "entity_id": "e-split", "new_value": "WELLMESS-C2", "new_entity_type": "malware",
        "move_relationship_ids": [],
    })
    assert split.status_code == 200, split.text
    merge = client.post(f"/api/jobs/{JOB}/relationships/merge", json={
        "keep_id": "e-keep", "absorb_id": "e-absorb",
    })
    assert merge.status_code == 200, merge.text
    # The report is untouched by the guard, and each operation journaled itself:
    # this is the proof that review_decisions is the table _journal_graph_op
    # writes, so the zero-journal assertions above mean something.
    kinds = sorted(row["target_kind"] for row in db.get_conn().execute(
        "SELECT target_kind FROM review_decisions WHERE job_id=?", (JOB,)).fetchall())
    assert kinds == ["entity_merge", "entity_split"]
    assert db.get_conn().execute("SELECT COUNT(*) FROM jobs WHERE id=?", (JOB,)).fetchone()[0] == 1


# ── A deletion arriving AFTER the lock: it must WAIT for the operation ─────────────
#
# Model: tests/test_finalize_deleted_report_issue_1140.py test 2 — the real _delete_job in
# its own process, watched through pg_stat_activity / pg_blocking_pids by an observer. Here
# the graph op takes its lock FIRST (the real _require_revision runs inside the wrapper), so
# the deletion's own `SELECT ... FOR UPDATE` on the jobs row must BLOCK until the operation
# commits. Removing FOR UPDATE (mutation b of the bug hunt) lets the deletion through
# instead: it never blocks, and the operation then writes into an already-deleted report.

def _waited_for_app(app_name: str, observer, proc, timeout: float) -> bool:
    """Whether the child's PostgreSQL backend is waiting on a lock (pg_blocking_pids
    non-empty). The child identifies itself in pg_stat_activity by its application_name; a
    child that has already exited (crashed, or never had to wait) ends the wait. The wait
    must outlast the child's start-up: importing api.routes.jobs pulls torch/spacy, ~50s."""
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


@pytest.fixture()
def deleting_after_lock(monkeypatch):
    """Injection allowed by the fiche 1138-suite: wrap `relationships._require_revision` so
    it (1) calls the REAL one — the FOR UPDATE lock on the jobs row is then held by the open
    transaction — (2) spawns the real `_delete_job` in a child process WITHOUT waiting for
    it, (3) waits through an observer connection until that child's backend is BLOCKED on a
    lock (120 s, covering the ~50 s start-up; otherwise the deletion never waited), then
    returns so the operation can finish. Nothing else is replaced."""
    real_require = relationships._require_revision
    app_name = f"deleter-after-lock-1138-{db._PG_SCHEMA}"
    seen: dict[str, object] = {}

    def wrapped(conn, job_id, expected):
        real_require(conn, job_id, expected)  # (1) the lock is taken here
        proc = subprocess.Popen(  # (2) spawn, do NOT wait
            [sys.executable, "-c", _CHILD_CODE, db._PG_SCHEMA, app_name, JOB],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=_child_env(), cwd=_ROOT,
        )
        seen["proc"] = proc
        observer = psycopg.connect(db.DATABASE_URL, autocommit=True)  # (3) watch the block
        try:
            seen["blocked"] = _waited_for_app(app_name, observer, proc, timeout=120.0)
        finally:
            observer.close()

    monkeypatch.setattr(relationships, "_require_revision", wrapped)
    return seen


def _join_child(proc, timeout: float = 300.0) -> tuple[str, str]:
    """Wait for the child to finish (`kill` if it overruns the timeout); give back what it
    printed."""
    try:
        return proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        raise AssertionError(
            f"the child _delete_job process did not finish within {timeout:.0f}s: "
            f"stdout {out!r}, stderr {str(err)[:400]}") from None
    finally:
        if proc.poll() is None:
            proc.kill()


@pytest.mark.parametrize("op", ["split", "merge"])
def test_a_deletion_arriving_after_the_lock_waits_for_the_operation(client, deleting_after_lock, op):
    """A DELETE that arrives once the graph op HOLDS its FOR UPDATE lock must WAIT for the
    operation's transaction to commit, then delete: the operation answers 200, the child
    returns True, and the report, its entities and its relationships are gone. Without FOR
    UPDATE the child would never block (mutation b) and the operation would write into an
    already-deleted report (500).

    On the journal — a deviation from the fiche's literal postcondition, forced by the
    product: migration v0007 (ADR-0059) dropped review_decisions' foreign key to jobs, and
    _delete_job does not delete review_decisions, so a journal row SURVIVES the deletion (a
    live probe confirms: 1 before, 1 after). Asserting its survival with the operation's kind
    is the stronger proof that the operation COMMITTED before the deletion ran. See the
    status file for the evidence."""
    if op == "split":
        answer = client.post(f"/api/jobs/{JOB}/relationships/split", json={
            "entity_id": "e-split", "new_value": "WELLMESS-C2", "new_entity_type": "malware",
            "move_relationship_ids": [],
        })
        expected_kind = "entity_split"
    else:
        answer = client.post(f"/api/jobs/{JOB}/relationships/merge", json={
            "keep_id": "e-keep", "absorb_id": "e-absorb",
        })
        expected_kind = "entity_merge"

    assert deleting_after_lock.get("blocked"), \
        "the deletion never waited for the graph op's lock: without FOR UPDATE the race did not happen"
    assert answer.status_code == 200, answer.text
    out, err = _join_child(deleting_after_lock["proc"])
    last = str(out).strip().splitlines()[-1:]
    assert last == ["True"], f"the child _delete_job returned {last!r}, stderr: {str(err)[:400]}"

    conn = db.get_conn()
    assert conn.execute("SELECT COUNT(*) FROM jobs WHERE id=?", (JOB,)).fetchone()[0] == 0, \
        "the report is still in jobs after the deletion"
    for table in ("entities", "relationships"):
        n = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE job_id=?", (JOB,)).fetchone()[0]
        assert n == 0, f"{n} row(s) of {table} left for the deleted report"
    # The journal entry SURVIVES the deletion by design (v0007 / ADR-0059): its presence,
    # with the operation's kind, proves the operation committed before the deletion ran.
    kinds = [row["target_kind"] for row in conn.execute(
        "SELECT target_kind FROM review_decisions WHERE job_id=?", (JOB,)).fetchall()]
    assert kinds == [expected_kind], \
        f"the committed operation's journal entry is missing or altered: {kinds}"
