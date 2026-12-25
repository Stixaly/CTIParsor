"""POST /api/jobs/{id}/rerun (#690) and GET /api/jobs/{a}/compare/{b} (#687).

A rerun creates a CHILD job with the same sources (the upload file is linked
under the child's id, `report_text` is kept) and links it through
`jobs.parent_job_id` (migration 29); the parent is never touched or deleted.
`run_config_overrides` is validated against the allow-list of
api/run_config_overrides.py before anything is written — a path, command or
URL-named key is a 400 naming the rejected keys.  `inherit_decisions` is
explicit (default false): the worker re-applies the parent's human decisions
to the child's rows by semantic identity, journaled as origin `inherited`.

The comparison matches objects by semantic identity (api/bundle_compare.py) —
type plus normalized values, references resolved — never by technical STIX id,
so the same content under different ids diffs to zero.
"""
from __future__ import annotations

import json
import os
from uuid import uuid4

import pytest

import api.worker as worker
from api.auth.permissions import required_role
from api.paths import uploads_dir
from api.run_config_overrides import OverridesRejected, parse_stored_overrides, validate_run_config_overrides


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _add_job(db, job_id: str | None = None, *, status: str = "completed", with_source: bool = True,
             bundle_json: str | None = None, bundle_validation: str | None = "validated",
             report_text: str = "APT29 used SUNBURST against SolarWinds.", **cols) -> str:
    job_id = job_id or str(uuid4())
    ts = db.now_iso()
    fields = {"id": job_id, "original_filename": "apt-report.txt", "status": status,
              "report_text": report_text, "bundle_json": bundle_json, "bundle_validation": bundle_validation,
              "tlp_level": "AMBER", "pap_level": "GREEN", "pipeline_mode": "full",
              "created_at": ts, "updated_at": ts, **cols}
    with db.get_conn() as conn:
        conn.execute(f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
                     tuple(fields.values()))
        conn.commit()
    if with_source:
        (uploads_dir() / f"{job_id}.txt").write_text(report_text, encoding="utf-8")
    return job_id


def _job_row(db, job_id: str) -> dict | None:
    with db.get_conn() as conn:
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    return dict(row) if row else None


def _entity(db, job_id: str, value: str, etype: str, *, accepted: int | None, origin: str | None) -> None:
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, accepted, source, decision_origin) "
            "VALUES (?,?,?,?,?,'llm',?)",
            (f"{job_id}-{etype}-{value}", job_id, value, etype, accepted, origin))
        conn.commit()


def _bundle(objects: list[dict]) -> str:
    return json.dumps({"type": "bundle", "id": f"bundle--{uuid4()}", "objects": objects})


def _obj(stix_type: str, **props) -> dict:
    return {"type": stix_type, "spec_version": "2.1", "id": f"{stix_type}--{uuid4()}",
            "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-02T00:00:00.000Z", **props}


# ── rerun: the child job ─────────────────────────────────────────────────────

def test_rerun_creates_a_child_job_with_the_same_sources(db, temp_db_client):
    parent = _add_job(db, report_text="APT29 used SUNBURST against SolarWinds.")

    resp = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={"run_label": "rerun-1"})

    assert resp.status_code == 202, resp.text
    body = resp.json()
    child = body["job_id"]
    assert body["parent_job_id"] == parent and body["run_label"] == "rerun-1"
    assert body["status"] in ("queued", "processing") and body["inherit_decisions"] is False
    assert body["overrides"] == []
    row = _job_row(db, child)
    assert row is not None and row["parent_job_id"] == parent and row["run_label"] == "rerun-1"
    assert row["report_text"] == "APT29 used SUNBURST against SolarWinds."
    assert row["original_filename"] == "apt-report.txt" and row["tlp_level"] == "AMBER"
    assert row["pipeline_mode"] == "full" and row["inherit_decisions"] == 0
    assert row["run_config_overrides_json"] is None
    assert row["status"] in ("queued", "processing")
    # The source is copied under the child's id; the parent's row is untouched.
    copied = uploads_dir() / f"{child}.txt"
    assert copied.exists() and copied.read_text(encoding="utf-8") == "APT29 used SUNBURST against SolarWinds."
    assert (uploads_dir() / f"{parent}.txt").exists()
    assert _job_row(db, parent)["status"] == "completed"
    # GET /api/jobs/{id} carries the lineage.
    detail = temp_db_client.get(f"/api/jobs/{child}").json()
    assert detail["parent_job_id"] == parent and detail["run_label"] == "rerun-1"


def test_rerun_with_valid_overrides_stores_them_whitelisted(db, temp_db_client):
    parent = _add_job(db)
    resp = temp_db_client.post(f"/api/jobs/{parent}/rerun",
                               json={"run_config_overrides": {"GLINER_THRESHOLD": 0.5, "CYNER_ENABLED": False}})
    assert resp.status_code == 202, resp.text
    assert resp.json()["overrides"] == ["CYNER_ENABLED", "GLINER_THRESHOLD"]
    row = _job_row(db, resp.json()["job_id"])
    stored = json.loads(row["run_config_overrides_json"])
    assert stored == {"CYNER_ENABLED": "0", "GLINER_THRESHOLD": "0.5"}
    # The worker applies them to its own environment only, and re-validates the stored value.
    old = os.environ.get("GLINER_THRESHOLD")
    try:
        worker._apply_run_overrides(row["id"])
        assert os.environ["GLINER_THRESHOLD"] == "0.5" and os.environ["CYNER_ENABLED"] == "0"
    finally:
        if old is None:
            os.environ.pop("GLINER_THRESHOLD", None)
        else:
            os.environ["GLINER_THRESHOLD"] = old


def test_rerun_with_hostile_overrides_is_400_and_names_the_rejected_keys(db, temp_db_client):
    parent = _add_job(db)
    hostile = {
        "CTIPARSOR_UPLOADS_DIR": "/tmp/evil",          # a path
        "SHELL": "/bin/sh",                            # a command
        "CTIPARSOR_CAPTURE_PROXY": "http://evil.example",  # a URL
        "DATABASE_URL": "postgresql://evil",           # an address
        "ANTHROPIC_API_KEY": "sk-ant-...",             # a credential
        "SOME_UNKNOWN_KNOB": "1",
        "GLINER_THRESHOLD": {"nested": "not a scalar"},
    }
    resp = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={"run_config_overrides": hostile})
    assert resp.status_code == 400, resp.text
    detail = resp.json()["detail"]
    assert set(detail["rejected_keys"]) == set(hostile)          # every hostile key is named
    assert "GLINER_THRESHOLD" in detail["allowed_keys"]
    # Nothing was created: no child job, no copied file.
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1
    assert list(uploads_dir().glob("*.txt")) == [uploads_dir() / f"{parent}.txt"]


def test_override_validation_refuses_non_objects_and_bad_values():
    with pytest.raises(OverridesRejected):
        validate_run_config_overrides(["GLINER_THRESHOLD"])
    with pytest.raises(OverridesRejected) as caught:
        validate_run_config_overrides({"GLINER_THRESHOLD": float("nan")})
    assert caught.value.rejected == ["GLINER_THRESHOLD"]
    with pytest.raises(OverridesRejected):
        validate_run_config_overrides({"CTIPARSOR_OUTPUT_DIR": "/x"})   # a path: not in the allow-list
    assert validate_run_config_overrides({"TTP_MODE": "verify"}) == {"TTP_MODE": "verify"}
    # A stored value written by something else is refused again by the worker's read.
    with pytest.raises(OverridesRejected):
        parse_stored_overrides(json.dumps({"LLM_PROVIDER": "evil"}))


def test_rerun_of_an_active_job_is_409(db, temp_db_client):
    for status in ("uploaded", "queued", "processing"):
        job = _add_job(db, status=status)
        resp = temp_db_client.post(f"/api/jobs/{job}/rerun", json={})
        assert resp.status_code == 409, (status, resp.text)
        assert "active" in resp.json()["detail"]
        assert _job_row(db, job)["status"] == status          # untouched
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 3   # no child created


def test_rerun_of_a_missing_or_sourceless_job_is_404(db, temp_db_client):
    assert temp_db_client.post(f"/api/jobs/{uuid4()}/rerun", json={}).status_code == 404
    assert temp_db_client.post("/api/jobs/not-a-uuid/rerun", json={}).status_code == 404
    assert temp_db_client.post("/api/jobs/x%00/rerun", json={}).status_code == 404
    sourceless = _add_job(db, with_source=False)               # the row exists, the file is gone
    resp = temp_db_client.post(f"/api/jobs/{sourceless}/rerun", json={})
    assert resp.status_code == 404 and "source" in resp.json()["detail"]


def test_rerun_failure_leaves_the_child_failed_and_the_parent_intact(db, temp_db_client, monkeypatch):
    parent = _add_job(db, bundle_json=_bundle([_obj("identity", name="ACME")]))
    child = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={}).json()["job_id"]

    def boom(*args, **kwargs):
        raise RuntimeError("stage 3 exploded")

    monkeypatch.setattr(worker, "run_document", boom)
    worker._run_pipeline(child, str(uploads_dir() / f"{child}.txt"), "apt-report.txt")

    assert _job_row(db, child)["status"] == "failed"
    parent_row = _job_row(db, parent)
    assert parent_row["status"] == "completed" and parent_row["bundle_json"] is not None
    with db.get_conn() as conn:                                 # the failure is journaled on the child
        events = conn.execute("SELECT event_type, data FROM progress_events WHERE job_id=? ORDER BY id",
                              (child,)).fetchall()
    assert any(e["event_type"] == "done" and json.loads(e["data"])["status"] == "failed" for e in events)


# ── rerun: inherit_decisions ─────────────────────────────────────────────────

def _parent_with_decisions(db) -> str:
    parent = _add_job(db)
    _entity(db, parent, "SUNBURST", "malware", accepted=1, origin="human")
    _entity(db, parent, "203.0.113.77", "ipv4", accepted=0, origin="human_bulk")
    _entity(db, parent, "Rclone", "tool", accepted=None, origin=None)      # undecided: not inherited
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, accepted, "
            "decision_origin) VALUES (?,?,?,?,?,?,?)",
            (f"{parent}-rel", parent, "SUNBURST", "communicates-with", "203.0.113.77", 0, "human"))
        conn.commit()
    return parent


def test_inherited_decisions_are_applied_only_when_asked(db, temp_db_client):
    parent = _parent_with_decisions(db)

    plain = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={}).json()["job_id"]
    with db.get_conn() as conn:                                 # one active rerun at a time (#690)
        conn.execute("UPDATE jobs SET status='for_review' WHERE id=?", (plain,))
        conn.commit()
    asked = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={"inherit_decisions": True}).json()["job_id"]
    assert _job_row(db, plain)["inherit_decisions"] == 0
    assert _job_row(db, asked)["inherit_decisions"] == 1

    # The rerun re-extracted the same rows, undecided: the worker applies the
    # parent's decisions by semantic identity when — and only when — asked.
    for child in (plain, asked):
        _entity(db, child, "SUNBURST", "malware", accepted=None, origin=None)
        _entity(db, child, "203.0.113.77", "ipv4", accepted=None, origin=None)
        _entity(db, child, "Rclone", "tool", accepted=None, origin=None)
        with db.get_conn() as conn:
            conn.execute(
                "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
                "accepted, decision_origin) VALUES (?,?,?,?,?,?,?)",
                (f"{child}-rel", child, "SUNBURST", "communicates-with", "203.0.113.77", 1, "default"))
            conn.commit()
    worker._apply_inherited_decisions(plain)
    worker._apply_inherited_decisions(asked)

    def rows(job_id):
        with db.get_conn() as conn:
            ents = {r["value"]: (r["accepted"], r["decision_origin"]) for r in conn.execute(
                "SELECT value, accepted, decision_origin FROM entities WHERE job_id=?", (job_id,)).fetchall()}
            rels = [(r["accepted"], r["decision_origin"]) for r in conn.execute(
                "SELECT accepted, decision_origin FROM relationships WHERE job_id=?", (job_id,)).fetchall()]
            journal = conn.execute(
                "SELECT target_kind, accepted, origin FROM review_decisions WHERE job_id=?",
                (job_id,)).fetchall()
        return ents, rels, journal

    ents_plain, rels_plain, journal_plain = rows(plain)
    assert ents_plain == {"SUNBURST": (None, None), "203.0.113.77": (None, None), "Rclone": (None, None)}
    assert rels_plain == [(1, "default")] and journal_plain == []
    ents_asked, rels_asked, journal_asked = rows(asked)
    assert ents_asked["SUNBURST"] == (1, "inherited") and ents_asked["203.0.113.77"] == (0, "inherited")
    assert ents_asked["Rclone"] == (None, None)                       # undecided rows are not inherited
    assert rels_asked == [(0, "inherited")]
    assert {(j["target_kind"], j["accepted"], j["origin"]) for j in journal_asked} == {
        ("entity", 1, "inherited"), ("entity", 0, "inherited"), ("relationship", 0, "inherited")}


# ── compare ──────────────────────────────────────────────────────────────────

def _two_jobs_with_bundles(db, bundle_a: str, bundle_b: str, **kw) -> tuple[str, str]:
    a = _add_job(db, bundle_json=bundle_a, **kw)
    b = _add_job(db, bundle_json=bundle_b, **kw)
    return a, b


def test_compare_same_content_with_different_ids_is_an_empty_diff(db, temp_db_client):
    def objects(prefix_created: str) -> list[dict]:
        ip = _obj("ipv4-addr", value="185.220.101.45", created=prefix_created)
        malware = _obj("malware", name="SUNBURST", confidence=0.9,
                       object_marking_refs=[f"marking-definition--{uuid4()}"])
        marking = {"type": "marking-definition", "spec_version": "2.1",
                   "id": malware["object_marking_refs"][0], "created": prefix_created,
                   "definition_type": "tlp", "definition": {"tlp": "amber"}}
        rel = _obj("relationship", relationship_type="communicates-with",
                   source_ref=ip["id"], target_ref=malware["id"], confidence=0.8)
        return [ip, malware, marking, rel]

    a, b = _two_jobs_with_bundles(db, _bundle(objects("2026-01-01T00:00:00.000Z")),
                                  _bundle(objects("2026-03-04T05:06:07.000Z")))
    resp = temp_db_client.get(f"/api/jobs/{a}/compare/{b}")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["direction"] == "a_to_b"
    assert body["job_a"]["id"] == a and body["job_b"]["id"] == b
    assert body["summary"] == {"objects_a": 4, "objects_b": 4, "matched": 4,
                               "added": 0, "removed": 0, "changed": 0}
    assert body["differences"] == []
    # The generation fields are ignored, and listed as such.
    assert "id" in body["ignored_fields"] and "created" in body["ignored_fields"]


def test_compare_shows_a_confidence_change_in_the_a_to_b_direction(db, temp_db_client):
    obj_a = [_obj("malware", name="SUNBURST", confidence=0.9)]
    obj_b = [_obj("malware", name="SUNBURST", confidence=0.5)]
    a, b = _two_jobs_with_bundles(db, _bundle(obj_a), _bundle(obj_b))
    body = temp_db_client.get(f"/api/jobs/{a}/compare/{b}").json()
    assert body["summary"]["changed"] == 1 and body["summary"]["matched"] == 1
    diff = body["differences"][0]
    assert diff["kind"] == "changed" and diff["stix_type"] == "malware" and diff["match"] == "SUNBURST"
    assert diff["fields"] == [{"field": "confidence", "a": 0.9, "b": 0.5}]
    assert diff["id_a"] == obj_a[0]["id"] and diff["id_b"] == obj_b[0]["id"]


def test_compare_pairs_aliases_and_reports_added_and_removed(db, temp_db_client):
    # A holds a duplicate (alias) of the same malware plus an extra IoC; B holds one copy.
    alias1 = _obj("malware", name="SUNBURST", confidence=0.9)
    alias2 = _obj("malware", name="SUNBURST", confidence=0.9)          # same semantic identity
    extra = _obj("ipv4-addr", value="203.0.113.77")
    one = _obj("malware", name="SUNBURST", confidence=0.9)
    a, b = _two_jobs_with_bundles(db, _bundle([alias1, alias2, extra]), _bundle([one]))
    body = temp_db_client.get(f"/api/jobs/{a}/compare/{b}").json()
    assert body["summary"]["matched"] == 1                            # the alias pair is matched
    assert body["summary"]["removed"] == 2 and body["summary"]["added"] == 0
    kinds = sorted(d["kind"] for d in body["differences"])
    assert kinds == ["removed", "removed"]
    # And the mirror direction names them added.
    mirror = temp_db_client.get(f"/api/jobs/{b}/compare/{a}").json()
    assert mirror["summary"]["added"] == 2 and mirror["summary"]["removed"] == 0
    assert sorted(d["kind"] for d in mirror["differences"]) == ["added", "added"]


def test_compare_resolves_relationship_refs_semantically(db, temp_db_client):
    # Same relationship, but the two runs gave the endpoints different ids:
    # the edge must still match, and a changed edge is reported on the edge.
    def pair(confidence: float) -> list[dict]:
        src = _obj("malware", name="SUNBURST")
        tgt = _obj("ipv4-addr", value="185.220.101.45")
        rel = _obj("relationship", relationship_type="communicates-with",
                   source_ref=src["id"], target_ref=tgt["id"], confidence=confidence)
        return [src, tgt, rel]

    a, b = _two_jobs_with_bundles(db, _bundle(pair(0.8)), _bundle(pair(0.4)))
    body = temp_db_client.get(f"/api/jobs/{a}/compare/{b}").json()
    assert body["summary"]["matched"] == 3 and body["summary"]["changed"] == 1
    diff = body["differences"][0]
    assert diff["stix_type"] == "relationship" and diff["kind"] == "changed"
    assert diff["fields"] == [{"field": "confidence", "a": 0.8, "b": 0.4}]


def test_compare_of_a_missing_or_invalid_bundle_is_409_with_the_reason(db, temp_db_client):
    no_bundle = _add_job(db, bundle_json=None, bundle_validation=None)
    invalid = _add_job(db, bundle_json=_bundle([_obj("identity", name="ACME")]), bundle_validation="invalid")
    with db.get_conn() as conn:                                       # the stored refusal
        conn.execute("UPDATE jobs SET bundle_validation_errors=? WHERE id=?",
                     (json.dumps(["indicator--x: 'valid_from' is a required property"]), invalid))
        conn.commit()
    corrupt = _add_job(db, bundle_json="{not json", bundle_validation="validated")
    ok = _add_job(db, bundle_json=_bundle([_obj("identity", name="ACME")]))

    resp = temp_db_client.get(f"/api/jobs/{no_bundle}/compare/{ok}")
    assert resp.status_code == 409 and "no bundle" in resp.json()["detail"]["reason"]
    resp = temp_db_client.get(f"/api/jobs/{ok}/compare/{invalid}")
    assert resp.status_code == 409
    detail = resp.json()["detail"]
    assert "refused" in detail["reason"] and detail["errors"] == ["indicator--x: 'valid_from' is a required property"]
    resp = temp_db_client.get(f"/api/jobs/{corrupt}/compare/{ok}")
    assert resp.status_code == 409 and "corrupted" in resp.json()["detail"]["reason"]


def test_compare_of_unknown_or_malformed_ids_is_404(db, temp_db_client):
    ok = _add_job(db, bundle_json=_bundle([_obj("identity", name="ACME")]))
    assert temp_db_client.get(f"/api/jobs/{uuid4()}/compare/{ok}").status_code == 404
    assert temp_db_client.get(f"/api/jobs/{ok}/compare/{uuid4()}").status_code == 404
    assert temp_db_client.get(f"/api/jobs/{ok}/compare/not-a-uuid").status_code == 404
    assert temp_db_client.get(f"/api/jobs/not-a-uuid/compare/{ok}").status_code == 404


# ── permissions and audit ────────────────────────────────────────────────────

def test_the_new_routes_are_registered_with_their_roles():
    assert required_role("POST", "/api/jobs/{job_id}/rerun") == "analyst"
    assert required_role("GET", "/api/jobs/{job_id}/compare/{other_job_id}") == "reader"


def test_a_reader_cannot_rerun_and_the_post_is_audited(auth_client, make_user, sign_in, db):
    reader = make_user("reader")
    analyst = make_user("analyst")
    job = _add_job(db, bundle_json=_bundle([_obj("identity", name="ACME")]))
    reader_headers = sign_in(reader)
    analyst_headers = sign_in(analyst)

    resp = auth_client.post(f"/api/jobs/{job}/rerun", json={}, headers=reader_headers)
    assert resp.status_code == 403                                   # below analyst
    resp = auth_client.post(f"/api/jobs/{job}/rerun", json={}, headers=analyst_headers)
    assert resp.status_code == 202, resp.text                        # an analyst may rerun
    child = resp.json()["job_id"]
    # A reader may read the comparison (404 here only because the child has no bundle yet).
    resp = auth_client.get(f"/api/jobs/{job}/compare/{child}", headers=reader_headers)
    assert resp.status_code == 409 and "no bundle" in resp.json()["detail"]["reason"]
    auth_client.cookies.clear()
    resp = auth_client.get(f"/api/jobs/{job}/compare/{child}")
    assert resp.status_code == 401                                   # no credentials at all

    # The POST was journaled (ADR-0097 item 17): one audit row for the rerun.
    with db.get_conn() as conn:
        rows = conn.execute(
            "SELECT method, route, status, outcome FROM audit_events WHERE route=?",
            ("/api/jobs/{job_id}/rerun",)).fetchall()
    assert len(rows) == 2 and all(r["method"] == "POST" for r in rows)
    assert {r["status"] for r in rows} == {403, 202}
