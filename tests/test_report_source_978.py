"""The source of a report: its publisher, its address and its reliability, as the Report states them (#978).

A URL capture stores the address it read the page from, and the publisher only when the page declares it
(og:site_name).  The analyst sets the three values on the review page (PUT /api/jobs/{id}/source-info); the
next finalize puts them on the Report.  Nothing is guessed, and a bundle without a source is unchanged.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

import api.worker as worker
from api.auth.permissions import required_role
from pipeline import baseline_stix as bs
from pipeline import report_source as rs
from pipeline import stage4_stix_mapping as s4
from pipeline import web_capture
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
from tests import stage4_reference as ref
from tests import test_stage4_baseline as baseline_tests
from tests.test_rerun_compare import _add_job

SOURCE = {"publisher": "ACME Intel", "url": "https://example.org/r", "reliability": "B", "origin": "page"}


def _llm() -> LLMEnrichmentResult:
    return LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["WellMess"],
        relationships=[RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                             target_value="WellMess", confidence=0.9)],
    )


def _report(bundle) -> dict:
    return next(json.loads(o.serialize()) for o in bundle.objects if o.type == "report")


def _build(report_source=None, **kw) -> object:
    return s4.build_stix_bundle([], _llm(), "r", report_text="APT29 used WellMess.", ledger=MappingLedger(),
                                report_source=report_source, **kw)


def _row(db, job_id: str):
    with db.get_conn() as conn:
        return conn.execute("SELECT source_info_json, review_revision, status FROM jobs WHERE id=?",
                            (job_id,)).fetchone()


# ── the value object: validation, storage, reading back ────────────────────────────────────────

def test_the_reliability_labels_are_opencti_s_vocabulary():
    assert rs.RELIABILITY == {
        "A": "A - Completely reliable", "B": "B - Usually reliable", "C": "C - Fairly reliable",
        "D": "D - Not usually reliable", "E": "E - Unreliable", "F": "F - Reliability cannot be judged",
    }


def test_a_publisher_is_stripped_bounded_and_one_line():
    assert rs.clean_publisher("  ACME Intel  ") == "ACME Intel"
    assert rs.clean_publisher("   ") is None and rs.clean_publisher(None) is None
    assert rs.clean_publisher("x" * 200) == "x" * 200
    for bad in ("x" * 201, "two\nlines", "tab\there", "nul\x00byte"):
        with pytest.raises(ValueError):
            rs.clean_publisher(bad)


@pytest.mark.parametrize("bad", ["ftp://example.org/a", "https://", "https://user:secret@example.org/",
                                 "javascript:alert(1)", "https://example.org/" + "a" * 2048, "https://a\nb.org/"])
def test_an_address_must_be_http_with_a_host_and_no_credentials(bad):
    with pytest.raises(ValueError):
        rs.clean_url(bad)


def test_an_address_that_is_valid_is_kept_as_typed():
    assert rs.clean_url(" http://example.org/a?b=1 ") == "http://example.org/a?b=1"
    assert rs.clean_url("") is None


def test_a_captured_address_loses_its_credentials_and_fragment_and_keeps_its_query():
    assert rs.scrub_url("https://u:p@example.org:8443/a/?q=1#frag") == "https://example.org:8443/a/?q=1"


def test_the_reliability_is_one_letter_from_a_to_f_or_nothing():
    assert rs.clean_reliability("B") == "B" and rs.clean_reliability(" C ") == "C"
    assert rs.clean_reliability("") is None and rs.clean_reliability(None) is None
    for bad in ("G", "b", "AB"):
        with pytest.raises(ValueError):
            rs.clean_reliability(bad)


def test_nothing_known_stores_nothing_and_an_unknown_origin_is_refused():
    assert rs.make(None, "", " ", "analyst") is None
    assert rs.make("ACME", None, None, "analyst") == {"publisher": "ACME", "url": None, "reliability": None,
                                                     "origin": "analyst"}
    with pytest.raises(ValueError):
        rs.make("ACME", None, None, "guessed")


def test_a_stored_source_is_read_back_and_a_bad_field_is_dropped_not_fatal():
    assert rs.loads(None) is None and rs.loads("") is None
    assert rs.loads("not json") is None and rs.loads("[1]") is None
    assert rs.loads('{"publisher": 5, "url": "javascript:x", "reliability": "B", "origin": "page"}') == {
        "publisher": None, "url": None, "reliability": "B", "origin": "page"}
    assert rs.loads('{"publisher": "ACME", "origin": "robot"}') == {
        "publisher": "ACME", "url": None, "reliability": None, "origin": None}
    assert rs.loads('{"origin": "page"}') is None


def test_a_capture_keeps_the_address_and_names_a_publisher_only_when_declared():
    declared = rs.from_capture("https://u@example.org/a/?q=1#x", "ACME Intel")
    assert declared == {"publisher": "ACME Intel", "url": "https://example.org/a/?q=1", "reliability": None,
                        "origin": "page"}
    undeclared = rs.from_capture("https://thedfirreport.com/a/", None)
    assert undeclared == {"publisher": None, "url": "https://thedfirreport.com/a/", "reliability": None,
                          "origin": "page"}
    too_long = rs.from_capture("https://example.org/", "x" * 300)
    assert too_long["publisher"] is None and too_long["url"] == "https://example.org/"


def test_the_external_reference_names_the_publisher_or_the_page():
    assert rs.external_reference(None) is None
    assert rs.external_reference(rs.make(None, None, "C", "analyst")) is None
    assert rs.external_reference(rs.make("ACME", "https://example.org/r", None, "analyst")) == {
        "source_name": "ACME", "url": "https://example.org/r", "description": "Publisher of the source report"}
    assert rs.external_reference(rs.make("ACME", None, None, "analyst")) == {
        "source_name": "ACME", "description": "Publisher of the source report"}
    assert rs.external_reference(rs.make(None, "https://example.org/r", None, "page")) == {
        "source_name": "source_page", "url": "https://example.org/r",
        "description": "Page the report was captured from"}
    assert rs.external_reference(rs.make(None, "https://example.org/r", None, "analyst")) == {
        "source_name": "source_page", "url": "https://example.org/r",
        "description": "Address of the source report"}


def test_the_reliability_label_is_opencti_s_or_none():
    assert rs.reliability_label(rs.make(None, None, "C", "analyst")) == "C - Fairly reliable"
    assert rs.reliability_label(rs.make("ACME", None, None, "analyst")) is None
    assert rs.reliability_label(None) is None


# ── the capture: the address, and the publisher the page declares ──────────────────────────────

class _Page:
    def __init__(self, answer=None, error: Exception | None = None):
        self.answer, self.error = answer, error

    def evaluate(self, script):
        if self.error is not None:
            raise self.error
        return self.answer


def test_the_page_s_declared_site_name_is_read_and_nothing_else_is():
    assert web_capture.site_name_from_page(_Page(["  ACME Intel ", ""])) == "ACME Intel"
    assert web_capture.site_name_from_page(_Page(["", ""])) is None
    assert web_capture.site_name_from_page(_Page([])) is None
    assert web_capture.site_name_from_page(_Page(error=RuntimeError("page closed"))) is None


@pytest.fixture()
def capture_client(temp_db_client, tmp_path, monkeypatch):
    import api.main

    api.main.limiter.reset()
    monkeypatch.setenv("CTIPARSOR_UPLOADS_DIR", str(tmp_path))
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")
    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "validate_url", lambda u: u)
    with patch("api.worker.run_pipeline_async"):
        yield temp_db_client


def _capture_as(monkeypatch, final_url: str, site_name: str | None):
    def _fake(url, dest, **kwargs):
        dest.write_bytes(b"%PDF-1.4 fake")
        return web_capture.CaptureResult(
            pdf_path=dest, final_url=final_url, title="Report", bytes_written=13, js_enabled=False,
            blocked_requests=0, rendered_chars=60,
            dom_text="APT29 contacted 185.220.101.45 for command and control, as the report says.",
            site_name=site_name)
    monkeypatch.setattr(web_capture, "capture_url_to_pdf", _fake)


def test_a_capture_stores_its_address_and_the_publisher_the_page_declares(capture_client, temp_db, monkeypatch):
    _capture_as(monkeypatch, "https://user:pw@example.org/a/?q=1#top", "ACME Intel")
    resp = capture_client.post("/api/ingest/url", json={"url": "https://example.org/a/"})
    assert resp.status_code == 200, resp.text
    stored = rs.loads(_row(temp_db, resp.json()["job_id"])["source_info_json"])
    assert stored == {"publisher": "ACME Intel", "url": "https://example.org/a/?q=1", "reliability": None,
                      "origin": "page"}


def test_a_capture_names_no_publisher_the_page_does_not_declare(capture_client, temp_db, monkeypatch):
    _capture_as(monkeypatch, "https://thedfirreport.com/a/", None)
    resp = capture_client.post("/api/ingest/url", json={"url": "https://thedfirreport.com/a/"})
    assert resp.status_code == 200, resp.text
    stored = rs.loads(_row(temp_db, resp.json()["job_id"])["source_info_json"])
    assert stored == {"publisher": None, "url": "https://thedfirreport.com/a/", "reliability": None,
                      "origin": "page"}


# ── the review page's write: GET and PUT /api/jobs/{id}/source-info ────────────────────────────

def test_the_source_of_an_unknown_job_is_404_and_of_a_job_without_one_is_empty(temp_db_client, temp_db):
    assert temp_db_client.get("/api/jobs/nope/source-info").status_code == 404
    _add_job(temp_db, "j978", status="for_review")
    assert temp_db_client.get("/api/jobs/j978/source-info").json() == {
        "publisher": None, "url": None, "reliability": None, "origin": None}


def test_put_replaces_the_three_values_as_the_analyst_and_moves_the_review_revision(temp_db_client, temp_db):
    _add_job(temp_db, "j978", status="for_review")
    before = _row(temp_db, "j978")["review_revision"]
    resp = temp_db_client.put("/api/jobs/j978/source-info",
                              json={"publisher": " ACME Intel ", "url": "https://example.org/r", "reliability": "B"})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"publisher": "ACME Intel", "url": "https://example.org/r", "reliability": "B",
                           "origin": "analyst"}
    row = _row(temp_db, "j978")
    assert rs.loads(row["source_info_json"])["origin"] == "analyst"
    assert row["review_revision"] == before + 1
    assert temp_db_client.get("/api/jobs/j978/source-info").json() == resp.json()

    # Empty values clear the source: NULL is stored, and the revision moves again.
    cleared = temp_db_client.put("/api/jobs/j978/source-info", json={"publisher": "", "url": None, "reliability": ""})
    assert cleared.json() == {"publisher": None, "url": None, "reliability": None, "origin": None}
    assert _row(temp_db, "j978")["source_info_json"] is None
    assert _row(temp_db, "j978")["review_revision"] == before + 2


@pytest.mark.parametrize("body", [
    {"publisher": "x" * 201},
    {"publisher": "two\nlines"},
    {"url": "https://user:secret@example.org/"},
    {"url": "ftp://example.org/"},
    {"reliability": "G"},
])
def test_a_refused_value_is_422_and_stores_nothing(temp_db_client, temp_db, body):
    _add_job(temp_db, "j978", status="for_review")
    resp = temp_db_client.put("/api/jobs/j978/source-info", json=body)
    assert resp.status_code == 422, resp.text
    assert _row(temp_db, "j978")["source_info_json"] is None
    assert _row(temp_db, "j978")["review_revision"] == 0


@pytest.mark.parametrize("status", ["uploaded", "queued", "processing"])
def test_a_job_that_is_waiting_or_running_refuses_the_write_with_409(temp_db_client, temp_db, status):
    _add_job(temp_db, "j978", status=status)
    resp = temp_db_client.put("/api/jobs/j978/source-info", json={"publisher": "ACME"})
    assert resp.status_code == 409 and status in resp.json()["detail"]
    assert _row(temp_db, "j978")["source_info_json"] is None


def test_an_unknown_job_is_404_on_write(temp_db_client):
    assert temp_db_client.put("/api/jobs/nope/source-info", json={"publisher": "ACME"}).status_code == 404


def test_the_source_routes_are_read_by_readers_and_written_by_analysts():
    assert required_role("GET", "/api/jobs/{job_id}/source-info") == "reader"
    assert required_role("PUT", "/api/jobs/{job_id}/source-info") == "analyst"


# ── the Report of the bundle ─────────────────────────────────────────────────────────────────

def test_the_report_names_its_source_after_the_original_document_and_its_reliability():
    bundle = _build(SOURCE, original_filename="report.pdf", source_hash="ab" * 32)
    report = _report(bundle)
    refs = report["external_references"]
    assert [r["source_name"] for r in refs] == ["original_document", "ACME Intel"]
    assert refs[1] == {"source_name": "ACME Intel", "url": "https://example.org/r",
                       "description": "Publisher of the source report"}
    assert report["x_opencti_reliability"] == "B - Usually reliable"


def test_an_address_alone_is_named_after_the_page_or_the_analyst():
    page = _report(_build({"publisher": None, "url": "https://example.org/r", "reliability": None,
                           "origin": "page"}))
    assert page["external_references"] == [{"source_name": "source_page", "url": "https://example.org/r",
                                            "description": "Page the report was captured from"}]
    analyst = _report(_build({"publisher": None, "url": "https://example.org/r", "reliability": None,
                              "origin": "analyst"}))
    assert analyst["external_references"][0]["description"] == "Address of the source report"
    assert "x_opencti_reliability" not in analyst


def test_without_a_source_the_bundle_is_the_one_an_absent_argument_builds():
    t0 = datetime.now(timezone.utc)
    absent = _build()
    none = _build(None)
    t1 = datetime.now(timezone.utc)
    assert ref.canonical(absent.serialize(pretty=True), MappingLedger().to_dict(), t0, t1) == \
        ref.canonical(none.serialize(pretty=True), MappingLedger().to_dict(), t0, t1)
    report = _report(none)
    assert "x_opencti_reliability" not in report and "external_references" not in report


def test_a_reissued_baseline_report_is_not_changed_by_the_source(monkeypatch):
    def reissue(original, kept, added, enrichment, source_ref, now):
        d = json.loads(json.dumps(original))
        d["object_refs"] = [r for r in original["object_refs"] if r in kept] + list(added)
        return d

    monkeypatch.setattr(bs, "merge_baseline", baseline_tests._fake_merge)
    monkeypatch.setattr(bs, "reissue_report", reissue)
    bundle = _build(SOURCE, baseline=baseline_tests._baseline(), original_filename="report.pdf")
    report = next(o for o in bundle.objects if o.type == "report")
    assert report.id == baseline_tests.REPORT_ID
    assert "x_opencti_reliability" not in report
    assert all(r.get("source_name") != "ACME Intel" for r in report.get("external_references", []))


# ── the stored bundle follows the source: stale after a write, current after a finalize ─────

def test_the_bundle_is_stale_after_the_source_is_set_and_carries_it_after_the_finalize(temp_db_client, temp_db):
    job_id = "j978-bundle"
    _add_job(temp_db, job_id, status="reviewing", bundle_json=None, bundle_validation=None)
    worker._save_entities(job_id, [], _llm())
    assert worker.re_run_final_stages(job_id, quick=True)
    assert temp_db_client.get(f"/api/jobs/{job_id}/bundle/status").json()["bundle_stale"] is False

    assert temp_db_client.put(f"/api/jobs/{job_id}/source-info",
                              json={"publisher": "ACME Intel", "url": None, "reliability": "B"}).status_code == 200
    assert temp_db_client.get(f"/api/jobs/{job_id}/bundle/status").json()["bundle_stale"] is True

    assert worker.re_run_final_stages(job_id, quick=True)
    assert temp_db_client.get(f"/api/jobs/{job_id}/bundle/status").json()["bundle_stale"] is False
    bundle = temp_db_client.get(f"/api/jobs/{job_id}/bundle").json()
    report = next(o for o in bundle["objects"] if o["type"] == "report")
    assert report["x_opencti_reliability"] == "B - Usually reliable"
    assert report["external_references"][-1]["source_name"] == "ACME Intel"


def test_a_rerun_takes_the_source_of_its_parent(temp_db_client, temp_db):
    parent = _add_job(temp_db, source_info_json=rs.dumps(SOURCE))
    resp = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={"run_label": "again"})
    assert resp.status_code == 202, resp.text
    assert _row(temp_db, resp.json()["job_id"])["source_info_json"] == rs.dumps(SOURCE)


def test_the_first_run_writes_the_source_too(mock_llm, sample_cti_text, tmp_path):
    from pipeline.orchestrator import Document, RunOptions, run_document

    out = tmp_path / "bundle.json"
    run_document(Document(text=sample_cti_text, original_filename="r.txt", output_path=str(out), report_source=SOURCE),
                 RunOptions(disabled=frozenset({"2c", "2d", "2e", "2f", "3"}), consensus=False,
                            document_relations=False, llm_parallelism=1))
    report = next(o for o in json.loads(out.read_text(encoding="utf-8"))["objects"] if o["type"] == "report")
    assert report["external_references"][-1]["source_name"] == SOURCE["publisher"]
