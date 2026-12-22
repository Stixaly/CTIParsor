"""ADR-0117, lot 2: the extraction scope through the API — the three entry points, the listing of what is
offered, the job's own fields, the worker and Finalize.

The end-to-end tests run the real worker on a job created through the API, with the LLM mocked (`mock_llm`)
and the heavy models out, as tests/test_orchestrator.py does.
"""
from __future__ import annotations

import io
import json
from unittest.mock import patch

import pytest
from fastapi import HTTPException

import api.worker as worker
from api.paths import uploads_dir
from api.routes._common import resolve_extraction_scope
from pipeline.extraction_scope import PRESETS, SCO_TYPES_OFFERED, SDO_TYPES_OFFERED, offered_types

ALL_TYPES = [*SDO_TYPES_OFFERED, *SCO_TYPES_OFFERED]
IOCS = sorted(PRESETS["iocs"])
_TEXT = ("APT29 deployed SUNBURST malware against SolarWinds targets and contacted 185.220.101.45 and "
         "update.solarwinds[.]com for command and control. CVE-2020-10148 was exploited for initial access. "
         "SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


@pytest.fixture(autouse=True)
def _no_heavy_models(monkeypatch):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)


@pytest.fixture()
def client(temp_db_client, monkeypatch):
    """TestClient whose jobs are created and not started."""
    import api.main

    api.main.limiter.reset()
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")
    with patch("api.worker.run_pipeline_async", return_value="started") as spawn:
        temp_db_client.spawn = spawn        # type: ignore[attr-defined]
        yield temp_db_client


def _scope_of(db, job_id: str) -> str | None:
    with db.get_conn() as conn:
        return conn.execute("SELECT extraction_scope_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0]


def _jobs(db) -> int:
    with db.get_conn() as conn:
        return conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]


def _ingest(client, **scope) -> object:
    return client.post("/api/ingest/text", json={"text": _TEXT, **scope})


def _400(*args) -> str:
    with pytest.raises(HTTPException) as exc:
        resolve_extraction_scope(*args)
    assert exc.value.status_code == 400
    return exc.value.detail


# ── resolve_extraction_scope ─────────────────────────────────────────────────

def test_no_preset_and_no_types_is_every_type():
    assert resolve_extraction_scope(None, None) is None


def test_a_preset_alone_stores_its_name_and_its_sorted_types():
    assert resolve_extraction_scope("iocs", None) == {"preset": "iocs", "types": IOCS}
    assert resolve_extraction_scope("threat-profile", None)["types"] == sorted(PRESETS["threat-profile"])


def test_the_everything_preset_is_none():
    assert resolve_extraction_scope("everything", None) is None


def test_types_equal_to_a_preset_are_named_after_it():
    assert resolve_extraction_scope(None, list(reversed(IOCS)))["preset"] == "iocs"
    assert resolve_extraction_scope("iocs", IOCS) == {"preset": "iocs", "types": IOCS}


def test_other_types_are_custom_and_duplicates_are_one():
    assert resolve_extraction_scope(None, ["malware", "tool", "malware"]) == {
        "preset": "custom", "types": ["malware", "tool"]}


def test_every_type_offered_is_none():
    assert resolve_extraction_scope(None, ALL_TYPES) is None
    assert resolve_extraction_scope(None, [*ALL_TYPES, "url"]) is None


def test_a_preset_that_does_not_exist_is_refused_and_custom_is_not_one_a_client_sends():
    assert "nonsense" in _400("nonsense", None)
    assert "custom" in _400("custom", ["malware"])


def test_empty_and_unknown_types_are_refused_naming_the_problem():
    assert "at least one" in _400(None, [])
    assert "mutex" in _400(None, ["malware", "mutex"])


def test_infrastructure_is_refused_where_it_is_not_offered_and_accepted_where_it_is(monkeypatch):
    assert "not offered on this installation: infrastructure" in _400(None, ["infrastructure", "malware"])
    monkeypatch.setattr("api.routes._common.offered_types", lambda: (*offered_types(), "infrastructure"))
    assert resolve_extraction_scope(None, ["infrastructure"]) == {"preset": "custom", "types": ["infrastructure"]}
    # Every type of the 19 is no longer every type offered.
    assert resolve_extraction_scope(None, ALL_TYPES) == {"preset": "custom", "types": sorted(ALL_TYPES)}


def test_a_preset_and_types_that_disagree_are_refused():
    assert "disagree" in _400("iocs", ["malware"])
    assert "disagree" in _400("everything", ["malware"])


# ── The three entry points ───────────────────────────────────────────────────

def test_text_stores_the_scope(client, temp_db):
    job_id = _ingest(client, extraction_preset="iocs").json()["job_id"]
    assert json.loads(_scope_of(temp_db, job_id)) == {"preset": "iocs", "types": IOCS}
    job_id = _ingest(client, extraction_types=["malware", "tool"]).json()["job_id"]
    assert json.loads(_scope_of(temp_db, job_id)) == {"preset": "custom", "types": ["malware", "tool"]}


def test_a_job_without_a_scope_has_a_null_column(client, temp_db):
    assert _scope_of(temp_db, _ingest(client).json()["job_id"]) is None
    assert _scope_of(temp_db, _ingest(client, extraction_preset="everything").json()["job_id"]) is None


@pytest.mark.parametrize("scope", [{"extraction_preset": "nonsense"}, {"extraction_types": []},
                                   {"extraction_types": ["mutex"]},
                                   {"extraction_preset": "iocs", "extraction_types": ["malware"]}])
def test_text_refuses_a_bad_scope_and_writes_nothing(client, temp_db, scope):
    resp = _ingest(client, **scope)
    assert resp.status_code == 400
    assert _jobs(temp_db) == 0 and not list(uploads_dir().glob("*")) and client.spawn.call_count == 0


def test_url_stores_the_scope(client, temp_db, monkeypatch):
    from pipeline import web_capture

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "validate_url", lambda url: url)

    def capture(url, staging, **kw):
        staging.write_bytes(b"%PDF-1.4 stub")
        return web_capture.CaptureResult(
            pdf_path=staging, final_url=url, title="t", bytes_written=13, js_enabled=False, blocked_requests=0,
            rendered_chars=len(_TEXT), dom_text=_TEXT)

    monkeypatch.setattr(web_capture, "capture_url_to_pdf", capture)
    resp = client.post("/api/ingest/url", json={"url": "https://example.test/a", "extraction_preset": "technical"})
    assert resp.status_code == 200, resp.text
    assert json.loads(_scope_of(temp_db, resp.json()["job_id"])) == {
        "preset": "technical", "types": sorted(PRESETS["technical"])}


def test_url_refuses_a_bad_scope_before_it_captures_anything(client, temp_db, monkeypatch):
    from pipeline import web_capture

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    with patch.object(web_capture, "capture_url_to_pdf") as capture:
        resp = client.post("/api/ingest/url", json={"url": "https://example.test/a", "extraction_types": ["mutex"]})
    assert resp.status_code == 400 and "mutex" in resp.json()["detail"]
    assert capture.call_count == 0 and _jobs(temp_db) == 0 and not list(uploads_dir().glob("*"))


def _upload(client, **form):
    return client.post("/api/upload", files={"file": ("r.txt", io.BytesIO(_TEXT.encode()), "text/plain")}, data=form)


def test_upload_stores_the_scope_from_a_preset_and_from_repeated_types(client, temp_db):
    resp = _upload(client, extraction_preset="iocs")
    assert resp.status_code == 200, resp.text
    assert json.loads(_scope_of(temp_db, resp.json()["job_id"])) == {"preset": "iocs", "types": IOCS}
    resp = _upload(client, extraction_types=["tool", "malware"])
    assert json.loads(_scope_of(temp_db, resp.json()["job_id"])) == {"preset": "custom", "types": ["malware", "tool"]}
    assert _scope_of(temp_db, _upload(client).json()["job_id"]) is None


@pytest.mark.parametrize("form", [{"extraction_preset": "nonsense"}, {"extraction_types": ["mutex"]},
                                  {"extraction_preset": "iocs", "extraction_types": ["malware"]}])
def test_upload_refuses_a_bad_scope_and_writes_nothing(client, temp_db, form):
    resp = _upload(client, **form)
    assert resp.status_code == 400
    assert _jobs(temp_db) == 0 and not list(uploads_dir().glob("*")) and client.spawn.call_count == 0


# ── GET /api/extraction-scope ────────────────────────────────────────────────

def test_the_listing_gives_the_types_their_kind_and_the_presets(client):
    resp = client.get("/api/extraction-scope")
    assert resp.status_code == 200
    body = resp.json()
    assert [t["type"] for t in body["types"]] == list(offered_types()) and len(body["types"]) == 20
    assert {t["type"]: t["kind"] for t in body["types"]}["url"] == "sco"
    assert {t["type"]: t["kind"] for t in body["types"]}["malware"] == "sdo"
    # ADR-0141: intrusion-set is offered as an SDO alongside threat-actor.
    assert {t["type"]: t["kind"] for t in body["types"]}["intrusion-set"] == "sdo"
    assert body["presets"][0] == {"name": "everything", "types": None}
    assert {p["name"]: p["types"] for p in body["presets"]} == {
        "everything": None, "iocs": IOCS, "technical": sorted(PRESETS["technical"]),
        "threat-profile": sorted(PRESETS["threat-profile"])}
    assert body["default"] == "everything"


def test_the_listing_adds_infrastructure_as_an_sdo_where_it_is_offered(client, monkeypatch):
    monkeypatch.setattr("api.routes.extraction_scope.offered_types", lambda: (*ALL_TYPES, "infrastructure"))
    types = client.get("/api/extraction-scope").json()["types"]
    assert types[-1] == {"type": "infrastructure", "kind": "sdo"} and len(types) == len(ALL_TYPES) + 1


# ── GET /api/jobs, GET /api/jobs/{id} ────────────────────────────────────────

def test_the_job_listing_and_detail_carry_the_scope_or_null(client, temp_db):
    plain = _ingest(client).json()["job_id"]
    scoped = _ingest(client, extraction_preset="iocs").json()["job_id"]
    listed = {j["id"]: j for j in client.get("/api/jobs").json()}
    assert listed[plain]["extraction_scope"] is None
    assert listed[scoped]["extraction_scope"] == {"preset": "iocs", "types": IOCS}
    assert client.get(f"/api/jobs/{plain}").json()["extraction_scope"] is None
    assert client.get(f"/api/jobs/{scoped}").json()["extraction_scope"] == {"preset": "iocs", "types": IOCS}


@pytest.mark.parametrize("stored", ["not json", "[1]", '{"preset": "iocs"}', '{"preset": "iocs", "types": [1]}',
                                    '{"preset": "iocs", "types": []}'])
def test_a_malformed_stored_scope_is_served_as_null(client, temp_db, stored):
    job_id = _ingest(client).json()["job_id"]
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET extraction_scope_json=? WHERE id=?", (stored, job_id))
        conn.commit()
    assert client.get(f"/api/jobs/{job_id}").json()["extraction_scope"] is None
    assert {j["id"]: j for j in client.get("/api/jobs").json()}[job_id]["extraction_scope"] is None


# ── The worker and Finalize ──────────────────────────────────────────────────

class _Result:
    bundle = None
    ledger = None
    validation = None
    validation_errors: list[str] = []

    def stage_report(self):
        return []


def _documents(monkeypatch) -> list:
    """`run_document`, replaced: the Documents it received."""
    received: list = []

    def run_document(document, options, hooks):
        received.append(document)
        return _Result()

    monkeypatch.setattr(worker, "run_document", run_document)
    return received


def _run(job_id: str) -> None:
    worker._run_pipeline(job_id, str(uploads_dir() / f"{job_id}.txt"), "report.txt")


def test_the_document_gets_the_scope_as_a_frozenset_and_none_without_one(client, temp_db, monkeypatch):
    documents = _documents(monkeypatch)
    _run(_ingest(client, extraction_preset="iocs").json()["job_id"])
    _run(_ingest(client).json()["job_id"])
    assert documents[0].extraction_types == frozenset(IOCS)
    assert documents[1].extraction_types is None


def test_a_malformed_stored_scope_fails_the_job_and_runs_nothing(client, temp_db, monkeypatch):
    documents = _documents(monkeypatch)
    job_id = _ingest(client).json()["job_id"]
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET extraction_scope_json='{\"preset\": \"iocs\"}' WHERE id=?", (job_id,))
        conn.commit()
    _run(job_id)
    with temp_db.get_conn() as conn:
        status = conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()[0]
    assert status == "failed" and documents == []


def _bundle_of(db, job_id: str) -> list[dict]:
    with db.get_conn() as conn:
        return json.loads(conn.execute("SELECT bundle_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0])["objects"]


def _assert_inside(objects: list[dict], types: set[str]) -> None:
    """Nothing in the bundle but the scope's types, the report with its author and markings, and edges between
    what is there."""
    report = next(o for o in objects if o["type"] == "report")
    ids = {o["id"] for o in objects}
    for o in objects:
        if o["type"] == "identity":
            assert o["id"] == report["created_by_ref"], o
        elif o["type"] == "relationship":
            assert o["source_ref"] in ids and o["target_ref"] in ids, o
        else:
            assert o["type"] in types | {"report", "marking-definition", "artifact"}, o
    assert {o["type"] for o in objects} & types, "the scope kept nothing: the test proves little"


def _full_run(client, temp_db, monkeypatch, **scope) -> str:
    monkeypatch.setenv("CVE_ENRICHMENT", "false")
    for var in ("ENABLE_CONSENSUS", "ENABLE_DOCUMENT_LEVEL_RELATIONS", "PIPELINE_DISABLED_STAGES"):
        monkeypatch.delenv(var, raising=False)
    job_id = _ingest(client, **scope).json()["job_id"]
    _run(job_id)
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()[0] == "for_review"
    return job_id


def test_the_iocs_preset_holds_only_iocs_before_and_after_finalize(client, temp_db, mock_llm, monkeypatch):
    job_id = _full_run(client, temp_db, monkeypatch, extraction_preset="iocs")
    before = _bundle_of(temp_db, job_id)
    _assert_inside(before, set(IOCS))
    assert {"indicator", "ipv4-addr"} <= {o["type"] for o in before}

    assert worker.re_run_final_stages(job_id, quick=True) is not None
    after = _bundle_of(temp_db, job_id)
    _assert_inside(after, set(IOCS))
    assert {"indicator", "ipv4-addr"} <= {o["type"] for o in after}

    with temp_db.get_conn() as conn:
        rc = json.loads(conn.execute("SELECT run_config_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0])
    assert rc["extraction_scope"] == {"preset": "iocs", "types": IOCS}
    assert client.get(f"/api/jobs/{job_id}").json()["run_config"]["extraction_scope"] == rc["extraction_scope"]


def test_host_artifact_scope_and_literal_process_survive_review_and_rebuild(client, temp_db, monkeypatch):
    monkeypatch.setenv("EXTRACT_HOST_ARTIFACTS", "true")
    monkeypatch.setenv("CVE_ENRICHMENT", "false")
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "0")
    command = 'cmd /c echo "Report ready"'
    text = f'The sample ran `{command}` and created mutex "ReportLock".'
    response = client.post("/api/ingest/text", json={
        "text": text, "extraction_types": ["process", "indicator"],
    })
    assert response.status_code == 200, response.text
    job = response.json()["job_id"]
    _run(job)
    [original] = [o for o in _bundle_of(temp_db, job) if o["type"] == "process"]
    assert original["command_line"] == command
    with temp_db.get_conn() as conn:
        stored = conn.execute("SELECT value, mentions_json FROM entities WHERE entity_type=? AND job_id=?",
                              ("command_line", job)).fetchone()
    assert stored["value"] == command
    [m] = json.loads(stored["mentions_json"])
    assert text[m["start"]:m["end"]] == command
    monkeypatch.setenv("EXTRACT_HOST_ARTIFACTS", "false")
    worker.re_run_final_stages(job, quick=True)
    [rebuilt] = [o for o in _bundle_of(temp_db, job) if o["type"] == "process"]
    assert {k: v for k, v in rebuilt.items() if k != "x_ctiparsor_review_status"} == original
    assert rebuilt["x_ctiparsor_review_status"] == "automatic"


def test_a_scope_without_indicator_builds_none_before_or_after_finalize(client, temp_db, mock_llm, monkeypatch):
    types = sorted(PRESETS["technical"] - {"indicator"})
    job_id = _full_run(client, temp_db, monkeypatch, extraction_types=types)
    assert json.loads(_scope_of(temp_db, job_id))["preset"] == "custom"
    before = _bundle_of(temp_db, job_id)
    _assert_inside(before, set(types))
    assert "indicator" not in {o["type"] for o in before}

    worker.re_run_final_stages(job_id, quick=True)
    after = _bundle_of(temp_db, job_id)
    _assert_inside(after, set(types))
    assert "indicator" not in {o["type"] for o in after}


def test_everything_with_every_offered_type_is_none_and_empty_form_values_are_no_choice():
    assert resolve_extraction_scope("everything", list(offered_types())) is None
    assert resolve_extraction_scope("", None) is None
    assert resolve_extraction_scope(None, [""]) is None
    assert resolve_extraction_scope("", [""]) is None


def test_finalize_keeps_what_an_analyst_added_outside_the_scope(client, temp_db, mock_llm, monkeypatch):
    job_id = _full_run(client, temp_db, monkeypatch, extraction_preset="iocs")
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, source) VALUES (?,?,?,?,?,?)",
                     (f"{job_id}-manual", job_id, "Sandworm Team", "threat_actor", 1, "manual"))
        conn.commit()
    worker.re_run_final_stages(job_id, quick=True)
    after = _bundle_of(temp_db, job_id)
    # ADR-0141: Sandworm Team is a gazetteer group (G0034), so the manual row
    # ships as an intrusion-set, not a threat-actor.
    assert [o["name"] for o in after if o["type"] == "intrusion-set"] == ["Sandworm Team"]
    assert "threat-actor" not in {o["type"] for o in after}
    assert "indicator" in {o["type"] for o in after}


def test_finalize_refuses_a_malformed_stored_scope(client, temp_db, mock_llm, monkeypatch):
    job_id = _full_run(client, temp_db, monkeypatch, extraction_preset="iocs")
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET extraction_scope_json=? WHERE id=?", ('{"preset": "iocs", "types": []}', job_id))
        conn.commit()
    with pytest.raises(ValueError, match="malformed extraction scope"):
        worker.re_run_final_stages(job_id, quick=True)


def test_a_job_without_a_scope_keeps_its_indicators_and_its_run_config_has_no_scope(client, temp_db, mock_llm,
                                                                                    monkeypatch):
    job_id = _full_run(client, temp_db, monkeypatch)
    assert "indicator" in {o["type"] for o in _bundle_of(temp_db, job_id)}
    worker.re_run_final_stages(job_id, quick=True)
    assert "indicator" in {o["type"] for o in _bundle_of(temp_db, job_id)}
    with temp_db.get_conn() as conn:
        rc = json.loads(conn.execute("SELECT run_config_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0])
    assert "extraction_scope" not in rc
