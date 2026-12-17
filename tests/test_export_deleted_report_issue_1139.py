"""Issue #1139 — OpenCTI export: 404, not 500, when the report is deleted mid-request.

POST /api/jobs/{job_id}/export/opencti (api/routes/export.py) can lose the report
while the request is in flight.  Every such window must answer 404 — the same
answer as an unknown job — never a 500, and OpenCTI must not be called once the
report is gone:

(a) between `require_job` and the read of the job row: `job` is None and
    `job["bundle_json"]` raises TypeError -> 500;
(b) after that read, before the `INSERT INTO export_jobs`: PostgreSQL raises
    ForeignKeyViolation -> 500;
(c) after the INSERT, during the push to OpenCTI: the ledger row goes by FK
    cascade, and the route re-reads it as None -> TypeError -> 500.

The means are those of tests/test_opencti_export.py: the same bundle, the same job
and destination creation helpers, the same loopback server.  No real network call.
"""
# ruff: noqa: F811 - token_file, dev_allowlist and make_server are the fixtures of
# tests/test_opencti_export.py, imported below and used as arguments here
from __future__ import annotations

import logging

import pytest

from tests.test_opencti_export import (  # noqa: F401 - pytest fixtures, used as arguments below
    BUNDLE_JSON,
    _add_destination,
    _add_job,
    _graphql_ok,
    dev_allowlist,
    make_server,
    token_file,
)


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


def _add_validated_job(temp_db, job_id: str = "j1") -> None:
    _add_job(temp_db, job_id, status="completed", bundle_json=BUNDLE_JSON,
             bundle_validation="validated", tlp_level="AMBER")


def _ledger_rows(temp_db, job_id: str) -> list:
    with temp_db.get_conn() as conn:
        return conn.execute(
            "SELECT id, status FROM export_jobs WHERE job_id=?", (job_id,)
        ).fetchall()


# ── (a) and (b): the report is gone before the push ──────────────────────────

def test_report_deleted_between_require_job_and_read(temp_db, temp_db_client, token_file, dev_allowlist,
                                                     make_server, monkeypatch):
    """(a) The report disappears after require_job, before the read of the job row."""
    from api.routes import export

    server = make_server({"/graphql": _graphql_ok()})
    _add_validated_job(temp_db)
    _add_destination(temp_db, "opencti", server.url, "RED")
    real_require_job = export.require_job

    def require_job_then_delete(conn, job_id):
        real_require_job(conn, job_id)
        r = temp_db_client.delete(f"/api/jobs/{job_id}")
        assert r.status_code == 200, r.text

    monkeypatch.setattr(export, "require_job", require_job_then_delete)

    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 404, r.text
    assert r.json()["detail"] == "Job not found"
    # OpenCTI is never called and the ledger stays empty
    assert len(server.hits) == 0
    assert _ledger_rows(temp_db, "j1") == []


def test_report_deleted_after_read_before_insert(temp_db, temp_db_client, token_file, dev_allowlist,
                                                 make_server, monkeypatch):
    """(b) The report disappears after the read of the job row, before the INSERT."""
    from api.routes import export

    server = make_server({"/graphql": _graphql_ok()})
    _add_validated_job(temp_db)
    _add_destination(temp_db, "opencti", server.url, "RED")

    def read_token_then_delete():
        r = temp_db_client.delete("/api/jobs/j1")
        assert r.status_code == 200, r.text
        return "test-token-0123456789"

    monkeypatch.setattr(export, "read_token", read_token_then_delete)

    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 404, r.text
    assert r.json()["detail"] == "Job not found"
    assert len(server.hits) == 0
    assert _ledger_rows(temp_db, "j1") == []


def test_normal_export_still_delivers(temp_db, temp_db_client, token_file, dev_allowlist, make_server):
    """Without any deletion, the export still succeeds: 200, one `delivered` row."""
    server = make_server({"/graphql": _graphql_ok()})
    _add_validated_job(temp_db)
    _add_destination(temp_db, "opencti", server.url, "RED")

    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "delivered"
    rows = _ledger_rows(temp_db, "j1")
    assert len(rows) == 1 and rows[0]["status"] == "delivered"


# ── (c): the report is gone during the push ──────────────────────────────────

def test_report_deleted_during_a_successful_push(temp_db, temp_db_client, token_file, dev_allowlist,
                                                 make_server, caplog):
    """(c) The report is deleted DURING the push, which succeeds: the ledger row goes
    by FK cascade.  The route must answer 404 with the deleted-during-export detail,
    log one warning, and leave no export_jobs row."""
    from api.routes import export

    def route_delete_then_ok(handler):
        # The push deletes the report mid-push: the ledger row goes by FK cascade.
        # A valid answer, so the client believes the push succeeded.
        from api.db import get_conn
        with get_conn() as conn:
            conn.execute("DELETE FROM jobs WHERE id=?", ("j1",))
            conn.commit()
        out = b'{"data":{"stixDomainObjectAdd":{"id":"ok-1"}}}'
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(out)))
        handler.end_headers()
        handler.wfile.write(out)

    server = make_server({"/graphql": route_delete_then_ok})
    _add_validated_job(temp_db)
    _add_destination(temp_db, "opencti", server.url, "RED")

    with caplog.at_level(logging.WARNING):
        r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})

    assert r.status_code == 404, r.text
    assert r.json()["detail"] == export._DELETED_DURING_EXPORT
    # one warning in the log, from the export route
    warnings = [rec.getMessage() for rec in caplog.records
                if rec.levelno == logging.WARNING and rec.name == "api.routes.export"]
    assert len(warnings) == 1
    assert "deleted during the export; attempt 1 was delivered" in warnings[0]
    assert "test-token" not in warnings[0] and server.url not in warnings[0]
    # no export_jobs row
    assert _ledger_rows(temp_db, "j1") == []


def test_report_deleted_during_a_failing_push_stops_retrying(temp_db, temp_db_client, token_file,
                                                             dev_allowlist, make_server, monkeypatch, caplog):
    """(c) The report is deleted during a push that FAILS, with attempts left: the route
    must answer 404 with the deleted-during-export detail, and the destination must
    receive NO new attempt after the deletion."""
    from api.routes import export

    monkeypatch.setenv("OPENCTI_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("OPENCTI_RETRY_BACKOFF_S", "0")

    def route_delete_then_fail(handler):
        # The push deletes the report mid-push, then refuses it: the ledger row goes
        # by FK cascade and the client sees a failed attempt.
        from api.db import get_conn
        with get_conn() as conn:
            conn.execute("DELETE FROM jobs WHERE id=?", ("j1",))
            conn.commit()
        out = b'{"errors":[{"message":"nope"}]}'
        handler.send_response(500)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(out)))
        handler.end_headers()
        handler.wfile.write(out)

    server = make_server({"/graphql": route_delete_then_fail})
    _add_validated_job(temp_db)
    _add_destination(temp_db, "opencti", server.url, "RED")

    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 404, r.text
    assert r.json()["detail"] == export._DELETED_DURING_EXPORT
    # the destination received exactly the one attempt that deleted the report, no more
    assert len(server.hits) == 1
    assert "deleted during the export; attempt 1 failed, no other attempt is made" in caplog.text
    assert _ledger_rows(temp_db, "j1") == []


def test_report_deleted_during_the_last_failing_push_is_404_not_502(temp_db, temp_db_client, token_file,
                                                                    dev_allowlist, make_server, monkeypatch, caplog):
    """(c) The report is deleted during the LAST failing push (OPENCTI_MAX_ATTEMPTS=1):
    the route must answer 404 with the deleted-during-export detail, not 502."""
    from api.routes import export

    monkeypatch.setenv("OPENCTI_MAX_ATTEMPTS", "1")

    def route_delete_then_fail(handler):
        from api.db import get_conn
        with get_conn() as conn:
            conn.execute("DELETE FROM jobs WHERE id=?", ("j1",))
            conn.commit()
        out = b'{"errors":[{"message":"nope"}]}'
        handler.send_response(500)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(out)))
        handler.end_headers()
        handler.wfile.write(out)

    server = make_server({"/graphql": route_delete_then_fail})
    _add_validated_job(temp_db)
    _add_destination(temp_db, "opencti", server.url, "RED")

    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 404, r.text
    assert r.json()["detail"] == export._DELETED_DURING_EXPORT
    assert len(server.hits) == 1
    assert "attempt 1, the last, failed" in caplog.text
    assert _ledger_rows(temp_db, "j1") == []


def test_report_deleted_after_insert_before_first_push(temp_db, temp_db_client, token_file, dev_allowlist,
                                                       make_server, monkeypatch):
    """(c) The report is deleted after the INSERT and before the first push: the route
    must answer 404 "Job not found" and make 0 calls to OpenCTI."""
    from api.opencti_client import OpenCTIClient as RealOpenCTIClient
    from api.routes import export

    server = make_server({"/graphql": _graphql_ok()})
    _add_validated_job(temp_db)
    _add_destination(temp_db, "opencti", server.url, "RED")

    def client_factory_deletes_then_returns_real(url, token=None):
        # The report is deleted once the client is built (after the INSERT, before the
        # first push): the ledger row goes by FK cascade.
        from api.db import get_conn
        with get_conn() as conn:
            conn.execute("DELETE FROM jobs WHERE id=?", ("j1",))
            conn.commit()
        return RealOpenCTIClient(url, token=token)

    monkeypatch.setattr(export, "OpenCTIClient", client_factory_deletes_then_returns_real)

    r = temp_db_client.post("/api/jobs/j1/export/opencti", json={"destination": "opencti"})
    assert r.status_code == 404, r.text
    assert r.json()["detail"] == "Job not found"
    # OpenCTI is never called
    assert len(server.hits) == 0
    assert _ledger_rows(temp_db, "j1") == []
