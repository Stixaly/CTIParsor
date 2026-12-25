"""POST /relationships returns the stripped source_value and target_value it stores (#1536)."""

import pytest


def _make_job(temp_db, job_id="job-1536"):
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "r.txt", "reviewing", "APT29 used WellMess.", temp_db.now_iso(), temp_db.now_iso()),
        )
        conn.commit()
    return job_id


def test_create_relationship_returns_and_stores_stripped_values(temp_db, temp_db_client):
    job_id = _make_job(temp_db)
    resp = temp_db_client.post(
        f"/api/jobs/{job_id}/relationships",
        json={
            "source_value": " \t APT29\t ",
            "relationship_type": "uses",
            "target_value": "\t  WellMess \t",
            "evidence_label": "observed",
        },
    )
    assert resp.status_code == 200, resp.text
    created = resp.json()
    assert created["source_value"] == "APT29"
    assert created["target_value"] == "WellMess"

    with temp_db.get_conn() as conn:
        row = conn.execute(
            "SELECT id, source_value, target_value, relationship_type, evidence_label, accepted "
            "FROM relationships WHERE id=?",
            (created["id"],),
        ).fetchone()
    assert row is not None
    assert (
        row["id"],
        row["source_value"],
        row["target_value"],
        row["relationship_type"],
        row["evidence_label"],
        bool(row["accepted"]),
    ) == (
        created["id"],
        created["source_value"],
        created["target_value"],
        created["relationship_type"],
        created["evidence_label"],
        created["accepted"],
    )

    listed = temp_db_client.get(f"/api/jobs/{job_id}/relationships")
    assert listed.status_code == 200, listed.text
    rows = listed.json()
    assert len(rows) == 1
    fields = ("id", "source_value", "target_value", "relationship_type", "evidence_label", "accepted")
    assert {k: rows[0][k] for k in fields} == {k: created[k] for k in fields}


@pytest.mark.parametrize(
    ("field", "value", "expected_detail"),
    [
        ("source_value", "   \t  ", "source_value must not be empty"),
        ("target_value", "\t   \n ", "target_value must not be empty"),
    ],
)
def test_create_relationship_rejects_whitespace_only_ends(temp_db, temp_db_client, field, value, expected_detail):
    job_id = _make_job(temp_db, job_id=f"job-1536-{field}")
    payload = {
        "source_value": "APT29",
        "relationship_type": "uses",
        "target_value": "WellMess",
    }
    payload[field] = value
    resp = temp_db_client.post(f"/api/jobs/{job_id}/relationships", json=payload)
    assert resp.status_code == 400, resp.text
    assert resp.json()["detail"] == expected_detail
