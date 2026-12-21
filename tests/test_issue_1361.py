"""Issue #1361: the list schema JobSummary must declare the two counters.

GET /api/jobs has carried entity_count / relationship_count since #1272 — the response
model passes undeclared keys through (extra="allow") — but JobSummary never declared
them and contract/openapi.json had no entry for the list (only JobDetail did).  A
client built from the list schema could not discover the two fields, and a removal
could slip past the contract check alone.

The first two tests pin the SCHEMA served by /openapi.json, not the HTTP values: they
fail on the revision that returned the counters without declaring them.
"""
from __future__ import annotations

import api.main
from api.routes import jobs as jobs_routes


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


def _two_jobs(db) -> None:
    """One job with rows, one without; distinct created_at so the order is stable."""
    _add_job(db, "j-full", status="completed", created_at="2026-02-01T00:00:00+00:00")
    _add_entities(db, "j-full", [("APT29", "threat-actor"), ("198.51.100.42", "ipv4-addr"),
                                ("CVE-2024-99999", "vulnerability")])
    _add_relationships(db, "j-full", [("APT29", "uses", "SUNBURST"), ("APT29", "targets", "198.51.100.42")])
    _add_job(db, "j-empty", status="uploaded", created_at="2026-01-01T00:00:00+00:00")


def _assert_the_two_counters_are_declared(summary: dict) -> None:
    for name in ("entity_count", "relationship_count"):
        assert name in summary["properties"], f"JobSummary must declare {name} in the list schema (#1361)"
        assert summary["properties"][name].get("type") == "integer", (name, summary["properties"][name])
        assert name in summary.get("required", []), f"{name} must be required on JobSummary (#1361)"


def test_the_list_schema_declares_the_two_counters_as_required_integers():
    """The schema of GET /api/jobs' items.  ROUGE on the old code: the values were in
    the JSON but JobSummary did not declare them (#1361).  JobDetail keeps them too."""
    openapi = api.main.app.openapi()
    _assert_the_two_counters_are_declared(openapi["components"]["schemas"]["JobSummary"])
    detail = openapi["components"]["schemas"]["JobDetail"]
    for name in ("entity_count", "relationship_count"):
        assert name in detail["properties"], name
        assert name in detail.get("required", []), name


def test_served_openapi_json_declares_the_counters_on_the_list_items(temp_db_client):
    """Same assertion through the served /openapi.json: the 200 items of GET /api/jobs
    are JobSummary, and that schema carries both counters."""
    resp = temp_db_client.get("/openapi.json")
    assert resp.status_code == 200
    openapi = resp.json()
    items = openapi["paths"]["/api/jobs"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["items"]
    assert items["$ref"].endswith("/JobSummary"), items
    _assert_the_two_counters_are_declared(openapi["components"]["schemas"]["JobSummary"])


def test_every_list_entry_carries_the_counters_of_its_own_report(temp_db_client, temp_db):
    """HTTP values: the same as GET /api/jobs/{id}; 0, never null, for a report without rows."""
    _two_jobs(temp_db)
    listing = temp_db_client.get("/api/jobs").json()
    assert [j["id"] for j in listing] == ["j-full", "j-empty"]

    for entry in listing:
        resp = temp_db_client.get(f"/api/jobs/{entry['id']}")
        assert resp.status_code == 200
        detail = resp.json()
        assert entry["entity_count"] == detail["entity_count"]
        assert entry["relationship_count"] == detail["relationship_count"]
        assert isinstance(entry["entity_count"], int) and not isinstance(entry["entity_count"], bool)
        assert isinstance(entry["relationship_count"], int) and not isinstance(entry["relationship_count"], bool)

    by_id = {j["id"]: j for j in listing}
    assert (by_id["j-full"]["entity_count"], by_id["j-full"]["relationship_count"]) == (3, 2)
    # A job with no rows yet reports 0 — the same 0 GET /api/jobs/{id} reports, not an absent field.
    assert (by_id["j-empty"]["entity_count"], by_id["j-empty"]["relationship_count"]) == (0, 0)


def test_an_empty_list_answers_an_empty_array(temp_db_client):
    resp = temp_db_client.get("/api/jobs")
    assert resp.status_code == 200
    assert resp.json() == []


def test_two_pages_each_carry_the_counters(temp_db_client, temp_db):
    """Pagination over two pages: every entry of every page has both counters."""
    _two_jobs(temp_db)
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

    by_id = {j["id"]: j for j in seen}
    assert (by_id["j-full"]["entity_count"], by_id["j-full"]["relationship_count"]) == (3, 2)
    assert (by_id["j-empty"]["entity_count"], by_id["j-empty"]["relationship_count"]) == (0, 0)


class _RecordingConn:
    """Wraps the route's connection and records every SQL it executes."""

    def __init__(self, real, log: list[str]):
        self._real = real
        self._log = log

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)

    def execute(self, sql, params=None):
        self._log.append(sql)
        return self._real.execute(sql, params)


def test_the_page_counts_come_from_one_grouped_count_per_table(temp_db_client, temp_db, monkeypatch):
    """#1272's design: one grouped COUNT per table restricted to the page's ids — never one
    count query per report.  Three jobs on one page must run exactly two count queries."""
    for i in range(3):
        _add_job(temp_db, f"j-{i}", created_at=f"2026-02-0{i + 1}T00:00:00+00:00")
    _add_entities(temp_db, "j-0", [("APT29", "threat-actor")])

    log: list[str] = []
    real_get_conn = jobs_routes.get_conn
    monkeypatch.setattr(jobs_routes, "get_conn", lambda: _RecordingConn(real_get_conn(), log))

    resp = temp_db_client.get("/api/jobs")
    assert resp.status_code == 200
    assert len(resp.json()) == 3

    count_queries = [s for s in log if "COUNT(*)" in s and ("FROM entities" in s or "FROM relationships" in s)]
    assert len(count_queries) == 2, count_queries       # one per table, not one per job
    for sql in count_queries:
        assert "GROUP BY job_id" in sql and "IN (" in sql, sql
