"""#1239 — a graph merge/split sent WITHOUT expected_revision.

The graph page loads jobs.review_revision lazily (bundle-status, retry: false) and, when
that request failed, used to send merge/split with no token at all: the server's
_require_revision then checked nothing, so the write silently overwrote another analyst's
changes (no 409).

The chosen fix is client-first and non-breaking on the API contract: expected_revision
stays optional (other API clients rely on it), the UI refuses to send a merge/split while
the revision is unknown, and the server LOGS a warning for every tokenless merge/split so
the silent-overwrite window is at least visible in the logs.  A stale token remains a 409.
"""
from __future__ import annotations

import logging

RELATIONSHIPS_LOGGER = "api.routes.relationships"


# ── Helpers (same seeding style as tests/test_graph_edition.py) ────────────────

def _make_job(temp_db, job_id="job-1239"):
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "r.txt", "reviewing", "APT29 used WellMess; the APT29 Group used it too.",
             temp_db.now_iso(), temp_db.now_iso()),
        )
        conn.commit()
    return job_id


def _entity(temp_db, job_id, eid, value, etype):
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, accepted, source, enrichment_status) "
            "VALUES (?,?,?,?,1,'llm',NULL)",
            (eid, job_id, value, etype),
        )
        conn.commit()


def _rel(temp_db, job_id, rid, src, rtype, tgt):
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
            "accepted, enrichment_status) VALUES (?,?,?,?,?,1,NULL)",
            (rid, job_id, src, rtype, tgt),
        )
        conn.commit()


def _ents(temp_db, job_id):
    with temp_db.get_conn() as conn:
        return {r["id"]: dict(r) for r in conn.execute(
            "SELECT * FROM entities WHERE job_id=?", (job_id,)).fetchall()}


def _rels(temp_db, job_id):
    with temp_db.get_conn() as conn:
        return {r["id"]: dict(r) for r in conn.execute(
            "SELECT * FROM relationships WHERE job_id=?", (job_id,)).fetchall()}


def _revision(client, job_id) -> int:
    resp = client.get(f"/api/jobs/{job_id}/bundle/status")
    assert resp.status_code == 200, resp.text
    return resp.json()["review_revision"]


def _seed(temp_db):
    job = _make_job(temp_db)
    _entity(temp_db, job, "e-a", "APT29", "threat_actor")
    _entity(temp_db, job, "e-b", "APT29 Group", "threat_actor")
    _entity(temp_db, job, "e-x", "WellMess", "malware")
    _rel(temp_db, job, "r1", "APT29", "uses", "WellMess")
    _rel(temp_db, job, "r2", "APT29 Group", "uses", "WellMess")
    return job


def _tokenless_warnings(caplog) -> list[str]:
    return [
        r.getMessage() for r in caplog.records
        if r.name == RELATIONSHIPS_LOGGER and r.levelno == logging.WARNING
        and "expected_revision" in r.getMessage()
    ]


# ── Tokenless merge/split: allowed (contract unchanged) but logged ─────────────

def test_a_merge_without_expected_revision_still_works_but_is_logged(temp_db, temp_db_client, caplog):
    job = _seed(temp_db)
    with caplog.at_level(logging.WARNING, logger=RELATIONSHIPS_LOGGER):
        resp = temp_db_client.post(f"/api/jobs/{job}/relationships/merge",
                                   json={"keep_id": "e-a", "absorb_id": "e-b"})
    # The contract is unchanged: no 422, the write lands (other API clients rely on this).
    assert resp.status_code == 200, resp.text
    assert resp.json()["rewired"] == ["r2"]
    assert "e-b" not in _ents(temp_db, job)
    # …but the tokenless write is visible in the logs, not silent (#1239).
    warnings = _tokenless_warnings(caplog)
    assert warnings, "a merge without expected_revision must log a warning"
    assert any("merge" in w and job in w for w in warnings)


def test_a_split_without_expected_revision_still_works_but_is_logged(temp_db, temp_db_client, caplog):
    job = _seed(temp_db)
    with caplog.at_level(logging.WARNING, logger=RELATIONSHIPS_LOGGER):
        resp = temp_db_client.post(f"/api/jobs/{job}/relationships/split",
                                   json={"entity_id": "e-a", "new_value": "APT29 Cluster",
                                         "new_entity_type": "threat_actor",
                                         "move_relationship_ids": ["r1"]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["moved"] == ["r1"]
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29 Cluster"
    warnings = _tokenless_warnings(caplog)
    assert warnings, "a split without expected_revision must log a warning"
    assert any("split" in w and job in w for w in warnings)


def test_the_job_id_cannot_forge_a_second_log_line(caplog):
    """The id comes from the URL (CodeQL py/log-injection)."""
    from api.routes import relationships

    class _Conn:
        def execute(self, *_args):
            return self

        def fetchone(self):
            return {"review_revision": 3}

    with caplog.at_level(logging.WARNING, logger=RELATIONSHIPS_LOGGER):
        relationships._require_revision(_Conn(), "job-1\nERROR forged", None)
    [warning] = _tokenless_warnings(caplog)
    assert "\n" not in warning
    assert "job-1\\nERROR forged" in warning


def test_a_merge_with_the_current_revision_is_not_logged_as_a_warning(temp_db, temp_db_client, caplog):
    job = _seed(temp_db)
    rev = _revision(temp_db_client, job)
    with caplog.at_level(logging.WARNING, logger=RELATIONSHIPS_LOGGER):
        resp = temp_db_client.post(f"/api/jobs/{job}/relationships/merge",
                                   json={"keep_id": "e-a", "absorb_id": "e-b",
                                         "expected_revision": rev})
    assert resp.status_code == 200, resp.text
    assert _tokenless_warnings(caplog) == []


# ── The CAS itself is untouched: a stale token is still a visible 409 ──────────

def test_a_merge_with_a_stale_expected_revision_is_a_409_and_changes_nothing(temp_db, temp_db_client, caplog):
    job = _seed(temp_db)
    stale = _revision(temp_db_client, job)
    # Another session writes in between (an accept bumps review_revision).
    assert temp_db_client.patch(f"/api/jobs/{job}/entities/e-x", json={"accepted": True}).status_code == 200
    assert _revision(temp_db_client, job) > stale

    with caplog.at_level(logging.WARNING, logger=RELATIONSHIPS_LOGGER):
        resp = temp_db_client.post(f"/api/jobs/{job}/relationships/merge",
                                   json={"keep_id": "e-a", "absorb_id": "e-b",
                                         "expected_revision": stale})
    assert resp.status_code == 409
    assert "conflict" in resp.text
    # Nothing changed, and the refusal is a 409, not a logged-and-applied write.
    assert set(_ents(temp_db, job)) == {"e-a", "e-b", "e-x"}
    assert _rels(temp_db, job)["r2"]["source_value"] == "APT29 Group"
    assert _tokenless_warnings(caplog) == []


def test_a_split_with_a_stale_expected_revision_is_a_409_and_creates_nothing(temp_db, temp_db_client):
    job = _seed(temp_db)
    stale = _revision(temp_db_client, job)
    temp_db_client.patch(f"/api/jobs/{job}/entities/e-x", json={"accepted": True})
    resp = temp_db_client.post(f"/api/jobs/{job}/relationships/split",
                               json={"entity_id": "e-a", "new_value": "APT29 Cluster",
                                     "new_entity_type": "threat_actor",
                                     "move_relationship_ids": ["r1"],
                                     "expected_revision": stale})
    assert resp.status_code == 409
    assert len(_ents(temp_db, job)) == 3
    assert _rels(temp_db, job)["r1"]["source_value"] == "APT29"
