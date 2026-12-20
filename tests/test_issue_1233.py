"""#1233: the three list routes load a bounded page, not the whole store.

GET /api/jobs without `limit` used to SELECT every job row; it now returns the
first page of 500 — the same ceiling as the explicit `limit` — with the header
X-Next-Cursor when more jobs follow (`limit` stays optional, `cursor` without
`limit` stays a 400).  GET /api/jobs/{id}/entities and /relationships used to
SELECT * with no LIMIT; they are now capped at 5000 rows, and the header
X-Truncated: true says when rows were left out.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

JOBS_DEFAULT_PAGE = 500     # the default page of GET /api/jobs without `limit` (#1233)
ROWS_CAP = 5000             # the cap of the entities / relationships lists (#1233)


def _add_job(db, job_id: str, created_at: str | None = None) -> None:
    created_at = created_at or db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
            (job_id, f"{job_id}.pdf", "for_review", created_at, created_at),
        )
        conn.commit()


def _add_jobs(db, count: int) -> None:
    """`count` jobs, one second apart, so created_at alone orders them."""
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = [
        (f"job-{i:04d}", f"{i}.pdf", "for_review",
         (base + timedelta(seconds=i)).isoformat(), (base + timedelta(seconds=i)).isoformat())
        for i in range(count)
    ]
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
            rows,
        )
        conn.commit()


def _add_entities(db, job_id: str, count: int) -> None:
    rows = [(f"e-{i:05d}", job_id, f"value-{i:05d}", "malware") for i in range(count)]
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO entities (id, job_id, value, entity_type) VALUES (?,?,?,?)", rows)
        conn.commit()


def _add_relationships(db, job_id: str, count: int) -> None:
    rows = [(f"r-{i:05d}", job_id, f"src-{i:05d}", "related-to", f"dst-{i:05d}") for i in range(count)]
    with db.get_conn() as conn:
        conn.executemany(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
            "VALUES (?,?,?,?,?)", rows)
        conn.commit()


# ── GET /api/jobs without limit ────────────────────────────────────────────────


def test_jobs_without_limit_return_one_default_page_with_a_cursor(temp_db, temp_db_client):
    _add_jobs(temp_db, JOBS_DEFAULT_PAGE + 5)

    resp = temp_db_client.get("/api/jobs")

    assert resp.status_code == 200
    assert len(resp.json()) == JOBS_DEFAULT_PAGE
    assert "X-Next-Cursor" in resp.headers


def test_the_default_page_can_be_followed_until_the_list_is_exhausted(temp_db, temp_db_client):
    _add_jobs(temp_db, JOBS_DEFAULT_PAGE + 5)

    seen: list[str] = []
    params: dict = {}
    while True:
        resp = temp_db_client.get("/api/jobs", params=params)
        assert resp.status_code == 200
        page = resp.json()
        assert len(page) <= JOBS_DEFAULT_PAGE
        seen += [job["id"] for job in page]
        cursor = resp.headers.get("X-Next-Cursor")
        if cursor is None:
            break
        params = {"limit": JOBS_DEFAULT_PAGE, "cursor": cursor}

    assert len(seen) == JOBS_DEFAULT_PAGE + 5
    assert len(set(seen)) == len(seen)


def test_a_job_list_shorter_than_the_default_page_is_whole_and_has_no_cursor(temp_db, temp_db_client):
    _add_jobs(temp_db, 3)

    resp = temp_db_client.get("/api/jobs")

    assert resp.status_code == 200
    assert len(resp.json()) == 3
    assert "X-Next-Cursor" not in resp.headers


# ── GET /api/jobs/{id}/entities ────────────────────────────────────────────────


def test_entities_over_the_cap_are_capped_and_the_header_says_so(temp_db, temp_db_client):
    _add_job(temp_db, "j1")
    _add_entities(temp_db, "j1", ROWS_CAP + 2)

    resp = temp_db_client.get("/api/jobs/j1/entities")

    assert resp.status_code == 200
    assert len(resp.json()) == ROWS_CAP
    assert resp.headers.get("X-Truncated") == "true"


def test_entities_below_the_cap_are_all_listed_without_the_header(temp_db, temp_db_client):
    _add_job(temp_db, "j1")
    _add_entities(temp_db, "j1", 3)

    resp = temp_db_client.get("/api/jobs/j1/entities")

    assert resp.status_code == 200
    assert len(resp.json()) == 3
    assert "X-Truncated" not in resp.headers
    assert temp_db_client.get("/api/jobs/nope/entities").status_code == 404


# ── GET /api/jobs/{id}/relationships ───────────────────────────────────────────


def test_relationships_over_the_cap_are_capped_and_the_header_says_so(temp_db, temp_db_client):
    _add_job(temp_db, "j1")
    _add_relationships(temp_db, "j1", ROWS_CAP + 2)

    resp = temp_db_client.get("/api/jobs/j1/relationships")

    assert resp.status_code == 200
    assert len(resp.json()) == ROWS_CAP
    assert resp.headers.get("X-Truncated") == "true"


def test_relationships_below_the_cap_are_all_listed_without_the_header(temp_db, temp_db_client):
    _add_job(temp_db, "j1")
    _add_relationships(temp_db, "j1", 3)

    resp = temp_db_client.get("/api/jobs/j1/relationships")

    assert resp.status_code == 200
    assert len(resp.json()) == 3
    assert "X-Truncated" not in resp.headers
    assert temp_db_client.get("/api/jobs/nope/relationships").status_code == 404
