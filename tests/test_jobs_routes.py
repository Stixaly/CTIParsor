"""api/routes/jobs.py — job listing, status, finalize, delete, retention sweep,
source file and bundle endpoints, against a disposable PostgreSQL schema."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from api.paths import output_dir, uploads_dir
from api.routes import jobs as jobs_routes
from api.worker import BundleInvalidError


@pytest.fixture()
def dirs():
    """uploads/ and output/, both under tmp_path (tests/conftest.py)."""
    uploads, output = uploads_dir(), output_dir()
    uploads.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=True)
    return uploads, output


def _add_job(db, job_id: str, *, filename: str = "report.pdf", status: str = "for_review",
             updated_at: str | None = None, **cols) -> None:
    ts = updated_at or db.now_iso()
    fields = {"id": job_id, "original_filename": filename, "status": status,
              "created_at": ts, "updated_at": ts, **cols}
    with db.get_conn() as conn:
        conn.execute(
            f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
            tuple(fields.values()),
        )
        conn.commit()


def _add_rows(db, job_id: str) -> None:
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type) VALUES (?,?,?,?)",
                     (f"{job_id}_e", job_id, "APT29", "threat-actor"))
        conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value) "
                     "VALUES (?,?,?,?,?)", (f"{job_id}_r", job_id, "APT29", "uses", "SUNBURST"))
        conn.execute("INSERT INTO progress_events (job_id, event_type, data, created_at) VALUES (?,?,?,?)",
                     (job_id, "stage", "{}", db.now_iso()))
        conn.commit()


def _count(db, table: str, job_id: str) -> int:
    column = "id" if table == "jobs" else "job_id"
    with db.get_conn() as conn:
        return conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {column}=?", (job_id,)).fetchone()[0]


# ── List / get / patch ───────────────────────────────────────────────────────

def test_jobs_are_listed_newest_first(temp_db_client, temp_db):
    _add_job(temp_db, "old", updated_at="2026-01-01T00:00:00+00:00")
    _add_job(temp_db, "new", tlp_level="AMBER", updated_at="2026-02-01T00:00:00+00:00")

    jobs = temp_db_client.get("/api/jobs").json()

    assert [j["id"] for j in jobs] == ["new", "old"]
    assert jobs[0]["tlp_level"] == "AMBER" and jobs[0]["pipeline_mode"] == "full" and set(jobs[0]) == {
        "id", "original_filename", "status", "tlp_level", "pap_level", "pipeline_mode", "extraction_scope",
        "created_at", "updated_at", "entity_count", "relationship_count",
        "imported_by", "priority", "can_delete"}  # counts #1272, delete verdict of the caller #1273


def test_a_job_reports_its_entity_and_relationship_counts(temp_db_client, temp_db):
    _add_job(temp_db, "j1", report_text="the text")
    _add_rows(temp_db, "j1")

    body = temp_db_client.get("/api/jobs/j1").json()

    assert body["report_text"] == "the text"
    assert (body["entity_count"], body["relationship_count"]) == (1, 1)
    assert temp_db_client.get("/api/jobs/nope").status_code == 404


def test_the_status_can_be_set_to_a_known_value_only(temp_db_client, temp_db):
    _add_job(temp_db, "j1")

    # A job with no STIX bundle yet (or still running) cannot be completed.
    resp = temp_db_client.patch("/api/jobs/j1", json={"status": "completed"})
    assert resp.status_code == 409
    assert temp_db_client.get("/api/jobs/j1").json()["status"] == "for_review"
    # With a built bundle, completing works.
    _add_job(temp_db, "j2", bundle_json="{}", bundle_validation="valid")
    assert temp_db_client.patch("/api/jobs/j2", json={"status": "completed"}).json() == {"status": "completed"}
    assert temp_db_client.get("/api/jobs/j2").json()["status"] == "completed"
    assert temp_db_client.patch("/api/jobs/j1", json={"status": "done"}).status_code == 400
    assert temp_db_client.patch("/api/jobs/nope", json={"status": "failed"}).status_code == 404


@pytest.mark.parametrize("status", ["processing", "uploaded"])
def test_the_worker_owns_the_processing_and_uploaded_states(temp_db_client, temp_db, status):
    _add_job(temp_db, "j1")

    assert temp_db_client.patch("/api/jobs/j1", json={"status": status}).status_code == 400
    assert temp_db_client.get("/api/jobs/j1").json()["status"] == "for_review"


def test_a_job_whose_bundle_was_refused_cannot_be_completed(temp_db_client, temp_db):
    _add_job(temp_db, "j1", status="for_review", bundle_json="{}", bundle_validation="invalid",
             bundle_validation_errors=json.dumps(["bad id", "bad ref"]))

    resp = temp_db_client.patch("/api/jobs/j1", json={"status": "completed"})

    assert resp.status_code == 409
    assert resp.json() == {"detail": {"validation": "invalid", "errors": ["bad id", "bad ref"]}}
    assert temp_db_client.get("/api/jobs/j1").json()["status"] == "for_review"
    # Any other status is still the analyst's to set; so is completing a bundle that passed.
    assert temp_db_client.patch("/api/jobs/j1", json={"status": "reviewing"}).json() == {"status": "reviewing"}
    _add_job(temp_db, "j2", status="reviewing", bundle_json="{}", bundle_validation="unverified")
    assert temp_db_client.patch("/api/jobs/j2", json={"status": "completed"}).json() == {"status": "completed"}


# ── Finalize ─────────────────────────────────────────────────────────────────

def test_finalize_rebuilds_the_bundle_and_reports_its_size(temp_db_client, temp_db):
    _add_job(temp_db, "j1", status="reviewing")

    with patch("api.routes.jobs.re_run_final_stages", return_value='{"type": "bundle"}') as rerun:
        resp = temp_db_client.post("/api/jobs/j1/finalize?quick=true&sync=true")

    assert resp.json() == {"status": "reviewing", "bundle_size": 18, "validation": "unknown",
                          "export_mode": "all"}
    rerun.assert_called_once_with("j1", quick=True, mode=None)


def test_finalize_reports_the_validation_of_the_bundle_it_built(temp_db_client, temp_db):
    _add_job(temp_db, "j1", status="completed", bundle_validation="unverified")

    with patch("api.routes.jobs.re_run_final_stages", return_value="{}"):
        resp = temp_db_client.post("/api/jobs/j1/finalize?sync=true")

    assert resp.json() == {"status": "completed", "bundle_size": 2, "validation": "unverified",
                          "export_mode": "all"}


@pytest.mark.parametrize("quick", ["true", "false"])
def test_a_finalize_the_schemas_refuse_is_a_409_with_the_errors(temp_db_client, temp_db, quick):
    _add_job(temp_db, "j1", status="reviewing")
    errors = [f"{i}: " + "x" * 600 for i in range(30)]

    with patch("api.routes.jobs.re_run_final_stages", side_effect=BundleInvalidError(errors)):
        resp = temp_db_client.post(f"/api/jobs/j1/finalize?quick={quick}&sync=true")

    assert resp.status_code == 409
    detail = resp.json()["detail"]
    assert detail["validation"] == "invalid"
    assert len(detail["errors"]) == 20 and all(len(e) <= 500 for e in detail["errors"])    # as stored
    assert detail["errors"][0] == errors[0][:500]


def test_the_refusal_is_declared_in_the_openapi_schema_as_a_409(temp_db_client):
    paths = temp_db_client.get("/openapi.json").json()["paths"]
    for path, method in [("/api/jobs/{job_id}/bundle", "get"), ("/api/jobs/{job_id}/finalize", "post"),
                         ("/api/jobs/{job_id}", "patch")]:
        assert "refused the bundle" in paths[path][method]["responses"]["409"]["description"]


def test_a_failed_finalize_is_a_500(temp_db_client, temp_db):
    _add_job(temp_db, "j1")
    with patch("api.routes.jobs.re_run_final_stages", return_value=None) as rerun:
        assert temp_db_client.post("/api/jobs/j1/finalize?sync=true").status_code == 500
    rerun.assert_called_once_with("j1", quick=False, mode=None)


def test_finalizing_an_unknown_job_is_a_404(temp_db_client):
    with patch("api.routes.jobs.re_run_final_stages") as rerun:
        assert temp_db_client.post("/api/jobs/nope/finalize").status_code == 404
    rerun.assert_not_called()


# ── Delete ───────────────────────────────────────────────────────────────────

def test_delete_removes_the_rows_and_every_file_of_the_job(temp_db_client, temp_db, dirs):
    uploads, output = dirs
    _add_job(temp_db, "j1", filename="APT report (v2).pdf")
    _add_job(temp_db, "j2", filename="APT report (v2).pdf")
    _add_rows(temp_db, "j1")
    (uploads / "meta").mkdir()
    files = [
        uploads / "j1.pdf", uploads / "j1.txt", uploads / "meta" / "j1.json",
        output / "APT_report__v2__j1_bundle.json", output / "APT_report__v2__j1_bundle_invalid.json",
        output / "APT_report__v2__bundle.json",                 # legacy, pre-job-scoped name
        output / "j1_stage3.ckpt.json", output / "j1_stage3.ckpt.tmp",
    ]
    keep = [uploads / "j2.pdf", output / "APT_report__v2__j2_bundle.json"]
    for f in files + keep:
        f.write_text("x")
    with temp_db.get_conn() as conn:        # the legacy file is j1's by its content only (#1219)
        conn.execute("UPDATE jobs SET bundle_json='x' WHERE id='j1'")
        conn.commit()

    assert temp_db_client.delete("/api/jobs/j1").json() == {"deleted": "j1"}

    assert [f for f in files if f.exists()] == []
    assert all(f.exists() for f in keep)
    assert [_count(temp_db, t, "j1") for t in ("jobs", "entities", "relationships", "progress_events")] == [0] * 4
    assert _count(temp_db, "jobs", "j2") == 1


def test_deleting_an_unknown_job_is_a_404(temp_db_client, dirs):
    assert temp_db_client.delete("/api/jobs/nope").status_code == 404


# ── Retention sweep ──────────────────────────────────────────────────────────

def _days_ago(n: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=n)).isoformat()


def test_the_sweep_is_off_by_default(temp_db, dirs):
    _add_job(temp_db, "ancient", updated_at=_days_ago(900))
    assert jobs_routes.sweep_expired_jobs() == 0
    assert jobs_routes.sweep_expired_jobs(retention_days=0) == 0
    assert _count(temp_db, "jobs", "ancient") == 1


def test_the_sweep_deletes_stale_jobs_but_never_active_ones(temp_db, dirs):
    uploads, _ = dirs
    _add_job(temp_db, "stale", status="completed", updated_at=_days_ago(40))
    _add_job(temp_db, "stuck", status="uploaded", updated_at=_days_ago(40))
    _add_job(temp_db, "running", status="processing", updated_at=_days_ago(40))
    _add_job(temp_db, "waiting", status="queued", updated_at=_days_ago(40))
    _add_job(temp_db, "fresh", status="completed", updated_at=_days_ago(2))
    (uploads / "stale.pdf").write_text("x")

    assert jobs_routes.sweep_expired_jobs(retention_days=30) == 2

    remaining = {j for j in ("stale", "stuck", "running", "waiting", "fresh") if _count(temp_db, "jobs", j)}
    assert remaining == {"running", "waiting", "fresh"}
    assert not (uploads / "stale.pdf").exists()


def test_the_sweep_survives_a_job_that_cannot_be_deleted(temp_db, dirs, monkeypatch):
    _add_job(temp_db, "a", status="failed", updated_at=_days_ago(10))
    _add_job(temp_db, "b", status="failed", updated_at=_days_ago(10))
    real_delete = jobs_routes._delete_job

    def flaky(job_id):
        if job_id == "a":
            raise OSError("disk gone")
        return real_delete(job_id)

    monkeypatch.setattr(jobs_routes, "_delete_job", flaky)
    assert jobs_routes.sweep_expired_jobs(retention_days=1) == 1
    assert _count(temp_db, "jobs", "a") == 1 and _count(temp_db, "jobs", "b") == 0


def test_the_sweep_uses_the_configured_retention(temp_db, dirs, monkeypatch):
    _add_job(temp_db, "stale", status="completed", updated_at=_days_ago(8))
    monkeypatch.setattr(jobs_routes, "JOB_RETENTION_DAYS", 7)
    assert jobs_routes.sweep_expired_jobs() == 1


def test_the_sweep_survives_an_unreachable_store(monkeypatch):
    def down():
        raise ConnectionError("database is down")

    monkeypatch.setattr(jobs_routes, "get_conn", down)
    assert jobs_routes.sweep_expired_jobs(retention_days=1) == 0


# ── Source file ──────────────────────────────────────────────────────────────

def test_the_source_prefers_the_pdf_and_never_serves_a_partial_capture(temp_db_client, temp_db, dirs):
    uploads, _ = dirs
    _add_job(temp_db, "j1", filename="https://example.com/a")
    (uploads / "j1.txt").write_text("ingested text")
    (uploads / "j1.pdf").write_bytes(b"%PDF-1.4 rendered page")

    resp = temp_db_client.get("/api/jobs/j1/source")

    assert resp.status_code == 200 and resp.content == b"%PDF-1.4 rendered page"
    assert resp.headers["content-type"] == "application/pdf"
    assert resp.headers["content-disposition"] == 'inline; filename="j1.pdf"'

    (uploads / "j1.pdf").unlink()
    (uploads / "j1.pdf.part").write_bytes(b"half")
    resp = temp_db_client.get("/api/jobs/j1/source")
    assert resp.content == b"ingested text" and resp.headers["content-type"].startswith("text/plain")


@pytest.mark.parametrize("suffix,body", [
    (".html", b'<html><img src="https://tracker.example/p.gif"></html>'),
    (".svg", b'<svg xmlns="http://www.w3.org/2000/svg"/>'),
    (".xml", b'<?xml-stylesheet href="https://tracker.example/s.xsl"?><r/>'),
])
def test_a_source_page_is_served_under_a_policy_that_loads_nothing_remote(temp_db_client, temp_db, dirs,
                                                                         suffix, body):
    uploads, _ = dirs
    _add_job(temp_db, "j1", filename=f"report{suffix}")
    (uploads / f"j1{suffix}").write_bytes(body)

    resp = temp_db_client.get("/api/jobs/j1/source")

    assert resp.status_code == 200
    assert "default-src 'none'" in resp.headers["content-security-policy"]
    assert "img-src data:" in resp.headers["content-security-policy"]


def test_a_pdf_source_gets_no_content_security_policy(temp_db_client, temp_db, dirs):
    uploads, _ = dirs
    _add_job(temp_db, "j1")
    (uploads / "j1.pdf").write_bytes(b"%PDF-1.4 rendered page")

    resp = temp_db_client.get("/api/jobs/j1/source")

    assert resp.status_code == 200 and "content-security-policy" not in resp.headers


def test_an_unknown_suffix_is_served_as_octet_stream(temp_db_client, temp_db, dirs):
    uploads, _ = dirs
    _add_job(temp_db, "j1")
    (uploads / "j1.zzunknown").write_bytes(b"\0\1")
    assert temp_db_client.get("/api/jobs/j1/source").headers["content-type"] == "application/octet-stream"


def test_a_missing_or_partial_source_is_a_404(temp_db_client, temp_db, dirs):
    uploads, _ = dirs
    _add_job(temp_db, "j1")
    assert temp_db_client.get("/api/jobs/j1/source").status_code == 404
    (uploads / "j1.part").write_bytes(b"half")
    assert temp_db_client.get("/api/jobs/j1/source").status_code == 404
    assert temp_db_client.get("/api/jobs/nope/source").status_code == 404


# ── Bundle and ledger ────────────────────────────────────────────────────────

def test_the_bundle_is_returned_as_json(temp_db_client, temp_db):
    bundle = {"type": "bundle", "id": "bundle--1", "objects": []}
    _add_job(temp_db, "j1", bundle_json=json.dumps(bundle))
    assert temp_db_client.get("/api/jobs/j1/bundle").json() == bundle


@pytest.mark.parametrize("stored,header", [
    ("validated", "validated"),
    ("unverified", "unverified"),
    (None, "unknown"),                    # built before the verdict was stored
])
def test_the_bundle_carries_its_validation_in_a_header(temp_db_client, temp_db, stored, header):
    bundle = {"type": "bundle", "id": "bundle--1", "objects": []}
    _add_job(temp_db, "j1", bundle_json=json.dumps(bundle), bundle_validation=stored)

    resp = temp_db_client.get("/api/jobs/j1/bundle")

    assert resp.status_code == 200 and resp.json() == bundle
    assert resp.headers["x-bundle-validation"] == header


@pytest.mark.parametrize("stored,errors", [
    (json.dumps(["bad id", "bad ref"]), ["bad id", "bad ref"]),
    (None, []),
    ("{oops", []),
])
def test_an_invalid_bundle_is_not_served(temp_db_client, temp_db, stored, errors):
    _add_job(temp_db, "j1", status="for_review", bundle_json=json.dumps({"type": "bundle"}),
             bundle_validation="invalid", bundle_validation_errors=stored)

    resp = temp_db_client.get("/api/jobs/j1/bundle")

    assert resp.status_code == 409
    assert resp.json() == {"detail": {"validation": "invalid", "errors": errors}}
    assert "x-bundle-validation" not in resp.headers


def test_the_ledger_route_ignores_the_validation(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle_json="{}", bundle_ledger_json='{"entities": []}',
             bundle_validation="invalid")
    assert temp_db_client.get("/api/jobs/j1/bundle/ledger").json() == {"entities": []}


@pytest.mark.parametrize("cols,status", [
    ({}, 404),                                  # not built yet
    ({"bundle_json": "{broken"}, 500),
])
def test_a_missing_or_corrupt_bundle(temp_db_client, temp_db, cols, status):
    _add_job(temp_db, "j1", **cols)
    assert temp_db_client.get("/api/jobs/j1/bundle").status_code == status
    assert temp_db_client.get("/api/jobs/nope/bundle").status_code == 404


def test_the_ledger_is_returned_as_json(temp_db_client, temp_db):
    _add_job(temp_db, "j1", bundle_json="{}", bundle_ledger_json='{"entities": []}')
    assert temp_db_client.get("/api/jobs/j1/bundle/ledger").json() == {"entities": []}


@pytest.mark.parametrize("cols,status", [
    ({}, 404),                                                  # no bundle
    ({"bundle_json": "{}"}, 404),                               # bundle without a ledger
    ({"bundle_json": "{}", "bundle_ledger_json": "{oops"}, 500),
])
def test_a_missing_or_corrupt_ledger(temp_db_client, temp_db, cols, status):
    _add_job(temp_db, "j1", **cols)
    assert temp_db_client.get("/api/jobs/j1/bundle/ledger").status_code == status
    assert temp_db_client.get("/api/jobs/nope/bundle/ledger").status_code == 404


def test_a_job_claimed_between_the_check_and_the_delete_is_kept_whole(temp_db, dirs, monkeypatch):
    """The status test is part of the DELETE, not a separate SELECT: a worker that
    claims the job in between must find its rows, and the caller gets the 409."""
    from fastapi import HTTPException

    from api.db import transaction

    _add_job(temp_db, "racy", status="for_review")
    _add_rows(temp_db, "racy")

    def claimed_first(conn, **kw):
        conn.execute("UPDATE jobs SET status='processing' WHERE id='racy'")
        return transaction(conn, **kw)

    monkeypatch.setattr(jobs_routes, "transaction", claimed_first)
    with pytest.raises(HTTPException) as exc:
        jobs_routes._delete_job("racy")
    assert exc.value.status_code == 409
    assert (_count(temp_db, "jobs", "racy"), _count(temp_db, "entities", "racy"),
            _count(temp_db, "relationships", "racy"), _count(temp_db, "progress_events", "racy")) == (1, 1, 1, 1)
