"""A PATCH that renames an entity (value) must not orphan its relationships (#1254).

Relationships name their ends by VALUE (source_value / target_value), so a rename
re-points every edge of the old value in the same transaction, the way /merge and
/split rewire them.  A rename onto a value another entity of the same report
already owns is refused (409 alias collision), and a blank value stays a 400
(#438).  Nothing is changed on a refusal.
"""
from __future__ import annotations

import pytest


@pytest.fixture()
def job(temp_db) -> str:
    ts = temp_db.now_iso()
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                     "VALUES ('j1', 'r.pdf', 'for_review', ?, ?)", (ts, ts))
        conn.commit()
    return "j1"


def _entity(client, job: str, eid: str, value: str, entity_type: str = "malware") -> None:
    import api.db as db
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, source) VALUES (?,?,?,?,'manual')",
            (eid, job, value, entity_type),
        )
        conn.commit()


def _rel(client, job: str, rid: str, source: str, target: str) -> None:
    import api.db as db
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, accepted) "
            "VALUES (?,?,?,?,?,NULL)",
            (rid, job, source, "uses", target),
        )
        conn.commit()


def _rels(job: str) -> list[tuple]:
    import api.db as db
    with db.get_conn() as conn:
        return [tuple(r) for r in conn.execute(
            "SELECT id, source_value, target_value FROM relationships WHERE job_id=? ORDER BY id", (job,)
        ).fetchall()]


def _entity_row(job: str, eid: str) -> tuple:
    import api.db as db
    with db.get_conn() as conn:
        return tuple(conn.execute(
            "SELECT id, value, entity_type FROM entities WHERE id=? AND job_id=?", (eid, job)
        ).fetchone())


def test_a_rename_repoints_the_relationships_of_the_old_value(temp_db_client, job):
    _entity(temp_db_client, job, "e-src", "APT29", "threat_actor")
    _entity(temp_db_client, job, "e-tgt", "WellMess", "malware")
    _rel(temp_db_client, job, "r1", "APT29", "WellMess")   # APT29 uses WellMess
    _rel(temp_db_client, job, "r2", "WellMess", "APT29")   # WellMess drops APT29

    resp = temp_db_client.patch(f"/api/jobs/{job}/entities/e-tgt", json={"value": "WellMess v2"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["value"] == "WellMess v2"
    # Both ends of both edges follow the rename — none is left on the old value.
    assert _rels(job) == [("r1", "APT29", "WellMess v2"), ("r2", "WellMess v2", "APT29")]
    assert _entity_row(job, "e-tgt") == ("e-tgt", "WellMess v2", "malware")


def test_a_rename_onto_an_existing_value_is_a_409_and_changes_nothing(temp_db_client, job):
    _entity(temp_db_client, job, "e1", "WellMess", "malware")
    _entity(temp_db_client, job, "e2", "SUNBURST", "malware")
    _rel(temp_db_client, job, "r1", "SUNBURST", "WellMess")

    resp = temp_db_client.patch(f"/api/jobs/{job}/entities/e1", json={"value": "SUNBURST"})
    assert resp.status_code == 409, resp.text
    assert "alias collision" in resp.json()["detail"]
    assert _entity_row(job, "e1") == ("e1", "WellMess", "malware")
    assert _rels(job) == [("r1", "SUNBURST", "WellMess")]   # nothing was rewired


def test_a_blank_value_stays_a_400_and_changes_nothing(temp_db_client, job):
    _entity(temp_db_client, job, "e1", "WellMess", "malware")
    _rel(temp_db_client, job, "r1", "APT29", "WellMess")

    for blank in ("", "   "):
        resp = temp_db_client.patch(f"/api/jobs/{job}/entities/e1", json={"value": blank})
        assert resp.status_code == 400, resp.text
        assert "value" in resp.json()["detail"]
    assert _entity_row(job, "e1") == ("e1", "WellMess", "malware")
    assert _rels(job) == [("r1", "APT29", "WellMess")]


def test_a_rename_without_relationships_still_works_and_a_retype_is_untouched(temp_db_client, job):
    _entity(temp_db_client, job, "e1", "spearphish", "technique")

    resp = temp_db_client.patch(f"/api/jobs/{job}/entities/e1", json={"value": "Spearphishing", "entity_type": "tool"})
    assert resp.status_code == 200, resp.text
    assert (resp.json()["value"], resp.json()["entity_type"]) == ("Spearphishing", "tool")
    assert _entity_row(job, "e1") == ("e1", "Spearphishing", "tool")


def test_a_rename_on_an_unknown_entity_or_job_is_still_a_404(temp_db_client, job):
    _entity(temp_db_client, job, "e1", "WellMess", "malware")
    assert temp_db_client.patch(f"/api/jobs/{job}/entities/nope", json={"value": "x"}).status_code == 404
    assert temp_db_client.patch("/api/jobs/no-job/entities/e1", json={"value": "x"}).status_code == 404
    assert _entity_row(job, "e1") == ("e1", "WellMess", "malware")
