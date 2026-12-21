"""#1273 — role-gated controls must not be offered where the server would refuse.

GET /api/jobs carries `imported_by` and `can_delete` on every entry, so the
dashboard can show Delete only where DELETE /api/jobs/{job_id} would answer 200
instead of 403 (`may_delete`, api/routes/jobs.py: an admin any report, an analyst
only the report they imported, a report with no owner an admin's).  With
AUTH_MODE=off there is no user and everything is deletable, as every write is.
"""
from __future__ import annotations

from uuid import uuid4


def _job(db, job_id: str, imported_by: str | None, status: str = "completed") -> None:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, created_at, updated_at, imported_by) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, f"report-{job_id[:8]}.txt", status, ts, ts, imported_by),
        )
        conn.commit()


def _summaries(client, headers: dict[str, str] | None = None) -> dict[str, dict]:
    response = client.get("/api/jobs", headers=headers or {})
    assert response.status_code == 200, response.text
    return {entry["id"]: entry for entry in response.json()}


def test_summary_exposes_imported_by_and_can_delete_per_role(temp_db, auth_client, make_user, sign_in):
    analyst_a = make_user("analyst", "analyst_a")
    analyst_b = make_user("analyst", "analyst_b")
    admin = make_user("admin", "admin1")
    reader = make_user("reader", "reader1")
    job_a, job_b, job_orphan = str(uuid4()), str(uuid4()), str(uuid4())
    _job(temp_db, job_a, imported_by=analyst_a.id)
    _job(temp_db, job_b, imported_by=analyst_b.id)
    _job(temp_db, job_orphan, imported_by=None)     # stored before migration 18

    # analyst_b may delete only their own import.
    entries = _summaries(auth_client, sign_in(analyst_b))
    assert entries[job_a]["imported_by"] == analyst_a.id
    assert entries[job_a]["can_delete"] is False
    assert entries[job_b]["imported_by"] == analyst_b.id
    assert entries[job_b]["can_delete"] is True
    assert entries[job_orphan]["imported_by"] is None
    assert entries[job_orphan]["can_delete"] is False

    # An admin may delete every report.
    entries = _summaries(auth_client, sign_in(admin))
    assert entries[job_a]["can_delete"] is True
    assert entries[job_b]["can_delete"] is True
    assert entries[job_orphan]["can_delete"] is True

    # A reader reads the list (the route is `reader`), but deletes nothing.
    entries = _summaries(auth_client, sign_in(reader))
    assert entries[job_a]["imported_by"] == analyst_a.id
    assert all(entry["can_delete"] is False for entry in entries.values())


def test_can_delete_is_true_when_auth_is_off(temp_db_client, temp_db):
    job = str(uuid4())
    _job(temp_db, job, imported_by=None)
    entries = _summaries(temp_db_client)
    assert entries[job]["imported_by"] is None
    assert entries[job]["can_delete"] is True


def test_can_delete_matches_the_delete_route_verdict(temp_db, auth_client, make_user, sign_in):
    """The flag the list serves is the one DELETE enforces: analyst_b gets 403 on
    analyst_a's report and 200 on their own."""
    analyst_a = make_user("analyst", "analyst_a")
    analyst_b = make_user("analyst", "analyst_b")
    job_a, job_b = str(uuid4()), str(uuid4())
    _job(temp_db, job_a, imported_by=analyst_a.id)
    _job(temp_db, job_b, imported_by=analyst_b.id)

    entries = _summaries(auth_client, sign_in(analyst_b))
    assert entries[job_a]["can_delete"] is False
    response = auth_client.delete(f"/api/jobs/{job_a}", headers=sign_in(analyst_b))
    assert response.status_code == 403, response.text

    assert entries[job_b]["can_delete"] is True
    response = auth_client.delete(f"/api/jobs/{job_b}", headers=sign_in(analyst_b))
    assert response.status_code == 200, response.text
