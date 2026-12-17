"""A report deleted while another request writes to its review (#1040).

The write has passed its existence check when the DELETE commits. It must answer
404, like an unknown report: not a success that decided nothing, and not a 500.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from fastapi.testclient import TestClient

import api.main
from api import db
from api.routes import entities, relationships

JOB = "job-under-review"
OTHER = "another-job"

WRITES = [
    pytest.param(entities, "entities/accept-pending", None, id="accept-pending"),
    pytest.param(entities, "entities/bulk", {"entity_type": "malware", "action": "accept"}, id="entity-bulk"),
    pytest.param(relationships, "relationships/bulk", {"ids": ["edge"], "action": "accept"}, id="relationship-bulk"),
    pytest.param(relationships, "relationships", {
        "source_value": "APT29", "target_value": "SUNBURST", "relationship_type": "uses",
    }, id="create-relationship"),
]


def _seed(job: str, edge: str) -> None:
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
    conn.execute(
        "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, accepted) "
        "VALUES (?,?,?,?,?,NULL)",
        (edge, job, "APT29", "uses", "SUNBURST"),
    )


def _rows(job: str) -> list[tuple]:
    conn = db.get_conn()
    return [tuple(row) for table in ("entities", "relationships")
            for row in conn.execute(f"SELECT id, accepted FROM {table} WHERE job_id=? ORDER BY id", (job,)).fetchall()]


@pytest.fixture()
def client(temp_db_client):
    _seed(JOB, "edge")
    _seed(OTHER, "other-edge")
    # A 500 has to come back as an answer, not as an exception of the test.
    quiet = TestClient(temp_db_client.app, raise_server_exceptions=False)
    quiet.portal = temp_db_client.portal   # one event loop, so no connection is left open per request
    assert quiet.app is api.main.app
    return quiet


@pytest.mark.parametrize(("module", "path", "body"), WRITES)
def test_a_write_overtaken_by_the_deletion_is_a_404(client, monkeypatch, module, path, body):
    check = module.require_job
    calls = []

    def delete_after_the_first_check(conn, job_id):
        check(conn, job_id)
        calls.append(job_id)
        if len(calls) == 1:
            # The real DELETE of the application, committed between the check and the write.
            assert client.delete(f"/api/jobs/{JOB}").status_code == 200

    monkeypatch.setattr(module, "require_job", delete_after_the_first_check)
    others = _rows(OTHER)
    answer = client.post(f"/api/jobs/{JOB}/{path}", json=body)

    assert (answer.status_code, answer.json()) == (404, {"detail": "Job not found"})
    assert _rows(JOB) == []
    journal = db.get_conn().execute("SELECT COUNT(*) FROM review_decisions").fetchone()[0]
    assert journal == 0, "nothing was decided, so nothing is journaled"
    assert _rows(OTHER) == others, "the other report is untouched"


@pytest.mark.parametrize(("path", "body", "expected"), [
    ("entities/accept-pending", None, {"accepted": 0}),
    ("entities/bulk", {"entity_type": "tool", "action": "accept"},
     {"updated": 0, "entity_type": "tool", "action": "accept", "scope": "pending"}),
    ("relationships/bulk", {"ids": ["not-an-edge"], "action": "accept"}, {"updated": 0, "action": "accept"}),
])
def test_nothing_to_decide_on_an_existing_report_stays_a_success(client, path, body, expected):
    db.get_conn().execute("UPDATE entities SET accepted=1 WHERE job_id=?", (JOB,))
    answer = client.post(f"/api/jobs/{JOB}/{path}", json=body)
    assert (answer.status_code, answer.json()) == (200, expected)


@pytest.mark.parametrize(("module", "path", "body"), WRITES)
def test_the_write_without_a_deletion_still_works(client, module, path, body):
    answer = client.post(f"/api/jobs/{JOB}/{path}", json=body)
    assert answer.status_code == 200
    assert db.get_conn().execute("SELECT COUNT(*) FROM review_decisions WHERE job_id=?", (JOB,)).fetchone()[0] == 1


# ── The deletion is still open, in another connection, when the write arrives ──

def _until_a_write_waits_for(deleter, observer) -> None:
    for _ in range(2000):
        if observer.execute("SELECT count(*) FROM pg_stat_activity WHERE %s = ANY(pg_blocking_pids(pid))",
                            (deleter.info.backend_pid,)).fetchone()[0]:
            return
        time.sleep(0.01)
    raise AssertionError("the write never waited for the deletion: the scenario did not happen")


@pytest.mark.parametrize("undone", [False, True], ids=["committed", "rolled-back"])
@pytest.mark.parametrize(("path", "body", "before"), [
    # The statements of _delete_job (api/routes/jobs.py) that run before the write arrives.
    pytest.param("relationships", WRITES[3].values[2], ["entities", "relationships"], id="create-relationship"),
    pytest.param("relationships/bulk", WRITES[2].values[2], ["entities"], id="relationship-bulk"),
])
def test_a_write_cancelled_by_a_deadlock_runs_again(client, caplog, monkeypatch, path, body, before, undone):
    # The write must be the one PostgreSQL cancels, also on a slow machine: the side that looks for a
    # deadlock first is cancelled, and it looks once, so the cycle has to be closed within its 5 s.
    real_get_conn = relationships.get_conn

    def patient_get_conn():
        conn = real_get_conn()
        conn.execute("SET deadlock_timeout = '5s'")
        return conn

    monkeypatch.setattr(relationships, "get_conn", patient_get_conn)
    connect = {"options": f"-c search_path={db._PG_SCHEMA}"}
    with psycopg.connect(db.DATABASE_URL, **connect) as deleter, \
            psycopg.connect(db.DATABASE_URL, autocommit=True) as observer, ThreadPoolExecutor(1) as pool:
        deleter.execute("SET deadlock_timeout = '30s'")
        for table in before:
            deleter.execute(f"DELETE FROM {table} WHERE job_id=%s", (JOB,))
        pending = pool.submit(client.post, f"/api/jobs/{JOB}/{path}", json=body)
        try:
            _until_a_write_waits_for(deleter, observer)
            deleter.execute("DELETE FROM relationships WHERE job_id=%s", (JOB,))
            deleter.execute("DELETE FROM jobs WHERE id=%s", (JOB,))
        finally:
            deleter.rollback() if undone else deleter.commit()
        answer = pending.result(timeout=60)

    assert "deadlock, attempt 1/3" in caplog.text, "no deadlock happened: this test proved nothing"
    journal = db.get_conn().execute("SELECT COUNT(*) FROM review_decisions WHERE job_id=?", (JOB,)).fetchone()[0]
    if undone:
        assert (answer.status_code, journal) == (200, 1), answer.text
    else:
        assert (answer.status_code, answer.json(), journal) == (404, {"detail": "Job not found"}, 0)


@pytest.mark.parametrize(("path", "body"), [(w.values[1], w.values[2]) for w in WRITES[2:]],
                         ids=["relationship-bulk", "create-relationship"])
def test_a_write_cancelled_three_times_is_a_503(client, monkeypatch, path, body):
    attempts = []

    def cancelled(*_args, **_kwargs):
        attempts.append(1)
        raise psycopg.errors.DeadlockDetected("deadlock detected")

    # Both routes do this inside their transaction, the creation after its INSERT.
    monkeypatch.setattr(relationships.decisions, "record", cancelled)
    monkeypatch.setattr(relationships, "renew_retention", cancelled)
    before = _rows(JOB)
    answer = client.post(f"/api/jobs/{JOB}/{path}", json=body)
    assert (answer.status_code, answer.json()) == (
        503, {"detail": "The report is being changed by another request. Retry."})
    assert len(attempts) == 3
    assert _rows(JOB) == before, "a cancelled attempt leaves nothing behind"
