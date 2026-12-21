"""Issue #1272: GET /api/jobs must expose entity_count / relationship_count.

The Dashboard KPI (`Dashboard.tsx`: `jobs.reduce((s, j) => s + (j.entity_count ?? 0), 0)`)
and every Kanban card (`KanbanCard.tsx`: `entity_count !== undefined ? ... : "awaiting
extraction"`) read those two fields on the LIST endpoint, but only GET /api/jobs/{id}
returned them — so the KPI always showed 0 and the cards "awaiting extraction".

GET /api/jobs now carries the same counts as GET /api/jobs/{id} for every job of the
page (grouped COUNT restricted to the page's ids — additive fields, no contract break:
the response model passes undeclared keys through, `extra="allow"`).
"""
from __future__ import annotations

import pytest


def _add_job(db, job_id: str, *, status: str = "for_review", created_at: str | None = None) -> None:
    ts = created_at or db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
            (job_id, f"{job_id}.txt", status, ts, ts),
        )
        conn.commit()


def _add_entities(db, job_id: str, values: list[tuple[str, str]]) -> None:
    with db.get_conn() as conn:
        for i, (value, entity_type) in enumerate(values):
            conn.execute(
                "INSERT INTO entities (id, job_id, value, entity_type) VALUES (?,?,?,?)",
                (f"{job_id}_e{i}", job_id, value, entity_type),
            )
        conn.commit()


def _add_relationships(db, job_id: str, triples: list[tuple[str, str, str]]) -> None:
    with db.get_conn() as conn:
        for i, (source, rel_type, target) in enumerate(triples):
            conn.execute(
                "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
                "VALUES (?,?,?,?,?)",
                (f"{job_id}_r{i}", job_id, source, rel_type, target),
            )
        conn.commit()


@pytest.fixture()
def two_jobs(temp_db):
    """One job with rows, one without; distinct created_at so the order is stable."""
    _add_job(temp_db, "j-full", status="completed", created_at="2026-02-01T00:00:00+00:00")
    _add_entities(temp_db, "j-full", [("APT29", "threat-actor"), ("198.51.100.42", "ipv4-addr"),
                                      ("CVE-2024-99999", "vulnerability")])
    _add_relationships(temp_db, "j-full", [("APT29", "uses", "SUNBURST"),
                                           ("APT29", "targets", "198.51.100.42")])
    _add_job(temp_db, "j-empty", status="uploaded", created_at="2026-01-01T00:00:00+00:00")
    return temp_db


def _detail(client, job_id: str) -> dict:
    resp = client.get(f"/api/jobs/{job_id}")
    assert resp.status_code == 200
    return resp.json()


def test_list_jobs_exposes_the_same_counts_as_get_job(temp_db_client, two_jobs):
    listing = temp_db_client.get("/api/jobs").json()
    assert [j["id"] for j in listing] == ["j-full", "j-empty"]

    for entry in listing:
        detail = _detail(temp_db_client, entry["id"])
        assert "entity_count" in entry, f"GET /api/jobs must expose entity_count for {entry['id']} (#1272)"
        assert "relationship_count" in entry, f"GET /api/jobs must expose relationship_count for {entry['id']} (#1272)"
        assert entry["entity_count"] == detail["entity_count"]
        assert entry["relationship_count"] == detail["relationship_count"]

    by_id = {j["id"]: j for j in listing}
    assert (by_id["j-full"]["entity_count"], by_id["j-full"]["relationship_count"]) == (3, 2)
    # A job with no rows yet reports 0 — the same 0 GET /api/jobs/{id} reports, not an absent field.
    assert (by_id["j-empty"]["entity_count"], by_id["j-empty"]["relationship_count"]) == (0, 0)
    assert isinstance(by_id["j-full"]["entity_count"], int)


def test_paginated_list_exposes_the_same_counts_on_every_page(temp_db_client, two_jobs):
    seen: list[dict] = []
    params: dict = {"limit": 1}
    pages = 0
    while True:
        resp = temp_db_client.get("/api/jobs", params=params)
        assert resp.status_code == 200
        pages += 1
        seen += resp.json()
        cursor = resp.headers.get("X-Next-Cursor")
        if cursor is None:
            break
        params = {"limit": 1, "cursor": cursor}
    assert pages == 2 and [j["id"] for j in seen] == ["j-full", "j-empty"]

    for entry in seen:
        detail = _detail(temp_db_client, entry["id"])
        assert entry["entity_count"] == detail["entity_count"]
        assert entry["relationship_count"] == detail["relationship_count"]


def test_counts_are_per_job_not_global(temp_db_client, two_jobs):
    """The grouped COUNT is restricted to the page's job ids: j-empty must not inherit j-full's rows."""
    first = temp_db_client.get("/api/jobs", params={"limit": 1})
    assert first.json()[0]["id"] == "j-full"
    # Second page holds only j-empty: its counts are its own (0), not the whole table's.
    second = temp_db_client.get("/api/jobs", params={"limit": 1, "cursor": first.headers["X-Next-Cursor"]})
    entry = second.json()[0]
    assert entry["id"] == "j-empty"
    assert (entry["entity_count"], entry["relationship_count"]) == (0, 0)
