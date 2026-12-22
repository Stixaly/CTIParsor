"""The reviewed-only export and the verdict in the bundle (ADR-0111, #929/#930).

Against an isolated PostgreSQL schema (`temp_db`):

- for each review state (accepted, rejected, pending, held) what each of the two
  exports contains;
- a `reviewed_only` bundle has no dangling reference, says its export mode, and
  the rows it left out are in the ledger with their reason;
- every object built from a review row carries `x_ctiparsor_review_status`, the
  Report carries the per-state summary;
- the four verdicts (validated / unverified / unknown / invalid) end up in the
  served file (`x_ctiparsor_validation` + the X-Bundle-Validation header), and
  /metrics counts bundles per verdict.
"""
from __future__ import annotations

import json

import pytest

import api.worker as worker
from api.paths import output_dir, uploads_dir
from api.routes import metrics
from pipeline import decisions
from pipeline.stage5_validation import (
    INVALID,
    UNVERIFIED,
    VALIDATED,
    ValidationResult,
    validate_bundle,
)


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True)
    output_dir().mkdir(parents=True)
    return temp_db


def _job(db, job_id: str = "j929", *, status: str = "reviewing") -> str:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "APT report.txt", status, "APT29 used SUNBURST and WellMess.", ts, ts),
        )
        conn.commit()
    return job_id


def _entity(db, job_id, value, etype, *, accepted, origin=None, held_reason=None, source="llm"):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, accepted, decision_origin, "
            "held_reason, source, confidence) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"{job_id}-{etype}-{value}", job_id, value, etype, accepted, origin, held_reason,
             source, 0.95),
        )
        conn.commit()


def _rel(db, job_id, src, verb, tgt, *, accepted, origin=None, held_reason=None):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
            "accepted, decision_origin, held_reason) VALUES (?,?,?,?,?,?,?,?)",
            (f"{job_id}-{src}-{verb}-{tgt}", job_id, src, verb, tgt, accepted, origin, held_reason),
        )
        conn.commit()


def _fixture_rows(db, job_id):
    """One row per review state: accepted by a human, accepted automatically,
    pending, held, rejected — as entities and as relationships."""
    _entity(db, job_id, "APT29", "threat_actor", accepted=1, origin="human")
    _entity(db, job_id, "SUNBURST", "malware", accepted=1, origin="auto_policy")
    _entity(db, job_id, "WellMess", "malware", accepted=None)
    _entity(db, job_id, "185.220.101.45", "ipv4", accepted=None, held_reason="verification call failed")
    _entity(db, job_id, "Mimikatz", "tool", accepted=0, origin="human")
    _rel(db, job_id, "APT29", "uses", "SUNBURST", accepted=1, origin="default")
    _rel(db, job_id, "APT29", "uses", "WellMess", accepted=None)
    _rel(db, job_id, "APT29", "uses", "Mimikatz", accepted=0, origin="human")
    _rel(db, job_id, "APT29", "communicates-with", "185.220.101.45", accepted=None,
         held_reason="quote not found verbatim")


def _stage5_validated(monkeypatch):
    monkeypatch.setattr(
        "pipeline.stage5_validation.validate_bundle",
        lambda text, **kw: ValidationResult(VALIDATED),
    )


def _objects(bundle_json: str) -> list[dict]:
    return json.loads(bundle_json)["objects"]


def _names(bundle_json: str, stix_type: str) -> list[str]:
    return sorted(o.get("name") or o.get("value") or "" for o in _objects(bundle_json)
                  if o["type"] == stix_type)


def _triples(bundle_json: str) -> set[tuple[str, str, str]]:
    names = {o["id"]: o.get("name") or o.get("value") or "" for o in _objects(bundle_json)}
    return {(str(names.get(o["source_ref"])), o["relationship_type"], str(names.get(o["target_ref"])))
            for o in _objects(bundle_json) if o["type"] == "relationship"}


def _report(bundle_json: str) -> dict:
    return next(o for o in _objects(bundle_json) if o["type"] == "report")


def _row(db, job_id: str = "j929") -> dict:
    with db.get_conn() as conn:
        return dict(conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone())


def _assert_no_dangling(bundle_json: str) -> None:
    objects = _objects(bundle_json)
    ids = {o["id"] for o in objects}
    for o in objects:
        if o["type"] == "relationship":
            assert o["source_ref"] in ids and o["target_ref"] in ids, o["id"]
        for ref in o.get("object_refs") or []:
            assert ref in ids, (o["id"], ref)


# ── #929: each state, in each of the two exports ─────────────────────────────

def test_each_review_state_in_each_of_the_two_exports(db, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db)
    _fixture_rows(db, job)

    all_json = worker.re_run_final_stages(job, quick=True, mode="all")
    assert all_json is not None
    reviewed = worker.build_export_bundle(job, "reviewed_only")
    assert reviewed is not None
    reviewed_json: str = reviewed["bundle_json"]

    # Entities: accepted (human or automatic) ship in both; pending ships only in
    # `all`; held and rejected ship in neither.
    # ADR-0142: APT29 is a gazetteer group (G0016), so it ships as an intrusion-set.
    assert _names(all_json, "intrusion-set") == ["APT29"]
    assert _names(reviewed_json, "intrusion-set") == ["APT29"]
    assert _names(all_json, "malware") == ["SUNBURST", "WellMess"]
    assert _names(reviewed_json, "malware") == ["SUNBURST"]
    assert _names(all_json, "ipv4-addr") == []            # held: in neither
    assert _names(reviewed_json, "ipv4-addr") == []
    assert _names(all_json, "tool") == []                 # rejected: in neither
    assert _names(reviewed_json, "tool") == []

    # Relationships: the accepted one in both, the pending one only in `all`,
    # the rejected and held ones in neither.
    assert ("APT29", "uses", "SUNBURST") in _triples(all_json)
    assert ("APT29", "uses", "SUNBURST") in _triples(reviewed_json)
    assert ("APT29", "uses", "WellMess") in _triples(all_json)
    assert ("APT29", "uses", "WellMess") not in _triples(reviewed_json)
    assert ("APT29", "uses", "Mimikatz") not in _triples(all_json)
    assert ("APT29", "communicates-with", "185.220.101.45") not in _triples(all_json)

    # No dangling reference in the reviewed-only bundle.
    _assert_no_dangling(reviewed_json)
    _assert_no_dangling(all_json)

    # The bundle says which mode it was exported in.
    assert _report(all_json)["x_ctiparsor_export_mode"] == "all"
    assert _report(reviewed_json)["x_ctiparsor_export_mode"] == "reviewed_only"

    # The per-object review status: human / automatic / unreviewed.
    by_name = {o.get("name") or o.get("value"): o for o in _objects(all_json)}
    assert by_name["APT29"]["x_ctiparsor_review_status"] == "human"
    assert by_name["SUNBURST"]["x_ctiparsor_review_status"] == "automatic"
    assert by_name["WellMess"]["x_ctiparsor_review_status"] == "unreviewed"
    reviewed_by_name = {o.get("name") or o.get("value"): o for o in _objects(reviewed_json)}
    assert reviewed_by_name["APT29"]["x_ctiparsor_review_status"] == "human"
    assert reviewed_by_name["SUNBURST"]["x_ctiparsor_review_status"] == "automatic"

    # The Report's summary: the job's rows per state, at build time.
    summary = _report(reviewed_json)["x_ctiparsor_review_summary"]
    assert summary["entities"] == {"accepted": 2, "rejected": 1, "pending": 1, "held": 1}
    assert summary["relationships"] == {"accepted": 1, "rejected": 1, "pending": 1, "held": 1}

    # Every row the mode left out is in the ledger, with its reason.
    ledger = json.loads(reviewed["ledger_json"])
    dropped_entities = {(e["value"], e["reason"]) for e in ledger["entities"] if e["outcome"] == "dropped"}
    assert ("WellMess", "not_reviewed") in dropped_entities
    assert ("Mimikatz", "rejected_by_analyst") in dropped_entities
    assert ("185.220.101.45", "held_for_review") in dropped_entities
    dropped_rels = {(r["target_value"], r["reason"]) for r in ledger["relationships"]
                    if r["outcome"] == "dropped"}
    assert ("WellMess", "not_reviewed") in dropped_rels
    assert ("Mimikatz", "rejected_by_analyst") in dropped_rels


def test_the_stored_bundle_is_the_mode_of_record_and_keeps_its_mode(db, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db)
    _fixture_rows(db, job)

    worker.re_run_final_stages(job, quick=True, mode="reviewed_only")
    row = _row(db)
    assert json.loads(row["bundle_build_json"])["export_mode"] == "reviewed_only"
    assert _names(row["bundle_json"], "malware") == ["SUNBURST"]
    assert _report(row["bundle_json"])["x_ctiparsor_export_mode"] == "reviewed_only"

    # A later finalize without `mode` keeps the per-report mode of record.
    worker.re_run_final_stages(job, quick=True)
    row = _row(db)
    assert json.loads(row["bundle_build_json"])["export_mode"] == "reviewed_only"
    assert _names(row["bundle_json"], "malware") == ["SUNBURST"]


def test_ship_predicate_modes_are_the_single_source(db):
    assert decisions.ship_predicate("all") == decisions.SHIPS
    assert decisions.ship_predicate("reviewed_only") == decisions.REVIEWED_ONLY == "accepted = 1"
    assert decisions.withheld_predicate("all") == decisions.WITHHELD
    with pytest.raises(ValueError):
        decisions.ship_predicate("bogus")


def test_export_mode_from_env_parsing(monkeypatch, caplog):
    """EXPORT_MODE parses case-insensitively, ignores surrounding spaces, and an
    unrecognised value falls back to the default with a warning (as env_int)."""
    monkeypatch.delenv("EXPORT_MODE", raising=False)
    assert decisions.export_mode_from_env() == "all"
    monkeypatch.setenv("EXPORT_MODE", "  Reviewed_Only\t")
    assert decisions.export_mode_from_env() == "reviewed_only"
    monkeypatch.setenv("EXPORT_MODE", "bogus")
    with caplog.at_level("WARNING", logger="pipeline.decisions"):
        assert decisions.export_mode_from_env() == "all"
    assert "EXPORT_MODE" in caplog.text and "bogus" in caplog.text


def test_drop_dangling_refs_cuts_author_marking_and_granular_refs():
    """The sweep covers every reference field, not only SRO ends and object_refs."""
    from pipeline import bundle_export
    doc: dict = {"objects": [
        {"id": "marking-definition--keep", "type": "marking-definition",
         "definition_type": "tlp", "definition": {"tlp": "amber"}},
        {"id": "malware--m", "type": "malware", "name": "M", "spec_version": "2.1",
         "created_by_ref": "identity--gone",
         "object_marking_refs": ["marking-definition--keep", "marking-definition--gone"],
         "granular_markings": [{"marking_ref": "marking-definition--gone"}, {"lang": "en"}]},
        {"id": "relationship--x", "type": "relationship", "relationship_type": "uses",
         "source_ref": "malware--m", "target_ref": "tool--gone"},
        {"id": "report--r", "type": "report", "name": "r", "published": "2026-01-01T00:00:00Z",
         "object_refs": ["malware--m", "identity--gone"]},
    ]}
    ledger: dict = {}
    bundle_export.drop_dangling_refs(doc, ledger)

    ids = {o["id"] for o in doc["objects"]}
    assert "relationship--x" not in ids                       # missing end: dropped whole
    malware = next(o for o in doc["objects"] if o["id"] == "malware--m")
    assert "created_by_ref" not in malware
    assert malware["object_marking_refs"] == ["marking-definition--keep"]
    assert malware["granular_markings"] == [{"lang": "en"}]
    report = next(o for o in doc["objects"] if o["id"] == "report--r")
    assert report["object_refs"] == ["malware--m"]
    removed = ledger["removed"]
    assert all(e["reason"] == "dangling_ref" for e in removed)
    fields = {frozenset(e["fields"]) for e in removed}
    assert frozenset({"created_by_ref", "object_marking_refs", "granular_markings[0].marking_ref"}) in fields
    assert frozenset({"target_ref"}) in fields
    assert frozenset({"object_refs"}) in fields


def test_stamp_skips_a_report_kept_from_a_baseline():
    """A baseline-kept Report ships as received (ADR-0090 I2): no ADR-0111
    property on it; the CTIParsor Report and row objects are stamped."""
    from pipeline import bundle_export
    doc: dict = {"objects": [
        {"id": "report--base", "type": "report", "name": "base"},
        {"id": "report--own", "type": "report", "name": "own"},
        {"id": "malware--m", "type": "malware", "name": "M"},
    ]}
    ledger: dict = {"objects": {"report--base": {"origin": "baseline"}, "malware--m": {"origin": "entity"}}}
    bundle_export.stamp_export_props(doc, mode="reviewed_only", verdict="validated",
                                     summary={"entities": {"accepted": 1}},
                                     status_map={"malware--m": "human"}, ledger=ledger)
    base = next(o for o in doc["objects"] if o["id"] == "report--base")
    own = next(o for o in doc["objects"] if o["id"] == "report--own")
    malware = next(o for o in doc["objects"] if o["id"] == "malware--m")
    assert not any(k.startswith("x_ctiparsor_") for k in base)
    assert own["x_ctiparsor_export_mode"] == "reviewed_only"
    assert own["x_ctiparsor_validation"] == "validated"
    assert own["x_ctiparsor_review_summary"] == {"entities": {"accepted": 1}}
    assert malware["x_ctiparsor_review_status"] == "human"


def test_mode_fallback_is_the_same_in_meta_and_the_download(db, temp_db_client, monkeypatch):
    """One fallback everywhere (ADR-0111): the stored build's mode, else
    EXPORT_MODE — and /bundle/meta, the X-Export-Mode header and an explicit
    ?mode= agree."""
    from pipeline import bundle_export
    _stage5_validated(monkeypatch)
    job = _job(db, status="completed")
    _entity(db, job, "APT29", "threat_actor", accepted=1, origin="human")
    worker.re_run_final_stages(job, quick=True)          # stores export_mode="all"
    meta = temp_db_client.get(f"/api/jobs/{job}/bundle/meta").json()
    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert meta["export_mode"] == res.headers["X-Export-Mode"] == "all"

    # A pre-ADR build record (no export_mode): both routes fall back to EXPORT_MODE.
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_build_json=? WHERE id=?", ('{"kind": "run"}', job))
        conn.commit()
    monkeypatch.setenv("EXPORT_MODE", "reviewed_only")
    assert bundle_export.resolve_export_mode(None, None) == "reviewed_only"
    assert bundle_export.resolve_export_mode("all", '{"export_mode": "reviewed_only"}') == "all"
    meta = temp_db_client.get(f"/api/jobs/{job}/bundle/meta").json()
    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert meta["export_mode"] == res.headers["X-Export-Mode"] == "reviewed_only"
    # An explicit ?mode= wins over both.
    res = temp_db_client.get(f"/api/jobs/{job}/bundle", params={"mode": "all"})
    assert res.headers["X-Export-Mode"] == "all"


# ── #930: the verdict travels with the bundle ────────────────────────────────

@pytest.mark.parametrize("verdict", [VALIDATED, UNVERIFIED, INVALID])
def test_each_build_verdict_is_stamped_in_the_bundle(db, monkeypatch, verdict):
    def fake(text, **kw):
        return ValidationResult(verdict, ["boom"] if verdict == INVALID else [])
    monkeypatch.setattr("pipeline.stage5_validation.validate_bundle", fake)
    job = _job(db)
    _entity(db, job, "APT29", "threat_actor", accepted=1, origin="human")

    outcome = None
    try:
        worker.re_run_final_stages(job, quick=True)
    except worker.BundleInvalidError as exc:
        outcome = exc
    row = _row(db)
    # The stored bundle carries the verdict on its Report, and the column agrees.
    assert _report(row["bundle_json"])["x_ctiparsor_validation"] == verdict
    assert row["bundle_validation"] == verdict
    if verdict == INVALID:
        assert outcome is not None and outcome.errors == ["boom"]
    else:
        assert outcome is None


def test_unknown_verdict_is_stamped_on_a_pre_adr_bundle_at_serve_time(db, temp_db_client):
    """A stored bundle built before ADR-0111 (no verdict, no properties) is served
    with `unknown` in the header and `x_ctiparsor_validation: "unknown"` in the file."""
    job = _job(db, status="completed")
    bundle = {"type": "bundle", "id": "bundle--x", "objects": [
        {"type": "report", "id": "report--x", "name": "r", "published": "2026-01-01T00:00:00Z",
         "object_refs": ["identity--x"]},
        {"type": "identity", "id": "identity--x", "name": "CTIParsor", "identity_class": "system",
         "spec_version": "2.1", "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z"},
    ]}
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_json=?, bundle_validation=NULL WHERE id=?",
                     (json.dumps(bundle), job))
        conn.commit()

    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert res.status_code == 200
    assert res.headers["X-Bundle-Validation"] == "unknown"
    assert res.headers["X-Export-Mode"] == "all"
    report = next(o for o in res.json()["objects"] if o["type"] == "report")
    assert report["x_ctiparsor_validation"] == "unknown"
    assert report["x_ctiparsor_export_mode"] == "all"


def test_a_stamped_bundle_validates_to_the_same_verdict():
    """Adding the x_ properties cannot change a schema verdict (ADR-0111 §6):
    the stamped and the unstamped text get the same one from Stage 5."""
    import stix2
    bundle = stix2.Bundle(stix2.Identity(name="CTIParsor", identity_class="system"), allow_custom=True)
    text = bundle.serialize()
    doc = json.loads(text)
    for obj in doc["objects"]:
        obj["x_ctiparsor_review_status"] = "human"
    doc["objects"][0]["x_ctiparsor_validation"] = "validated"
    assert validate_bundle(json.dumps(doc)).status == validate_bundle(text).status


# ── The routes: mode on the download, the meta endpoint, /metrics ────────────

def test_bundle_route_serves_both_exports_and_meta_counts(db, temp_db_client, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db, status="completed")
    _fixture_rows(db, job)
    worker.re_run_final_stages(job, quick=True, mode="all")

    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert res.status_code == 200
    assert res.headers["X-Bundle-Validation"] == "validated"
    assert res.headers["X-Export-Mode"] == "all"
    assert _names(json.dumps(res.json()), "malware") == ["SUNBURST", "WellMess"]

    # The other export, built on demand: pending rows are out, no dangling ref,
    # the mode and the verdict are in the file and the headers.
    res = temp_db_client.get(f"/api/jobs/{job}/bundle", params={"mode": "reviewed_only"})
    assert res.status_code == 200
    assert res.headers["X-Export-Mode"] == "reviewed_only"
    assert res.headers["X-Bundle-Validation"] == "validated"
    body = json.dumps(res.json())
    assert _names(body, "malware") == ["SUNBURST"]
    _assert_no_dangling(body)
    assert _report(body)["x_ctiparsor_export_mode"] == "reviewed_only"
    assert _report(body)["x_ctiparsor_validation"] == "validated"

    # The on-demand build did not overwrite the stored bundle.
    assert _names(_row(db)["bundle_json"], "malware") == ["SUNBURST", "WellMess"]

    # A bogus mode is a 400, on both routes.
    assert temp_db_client.get(f"/api/jobs/{job}/bundle", params={"mode": "bogus"}).status_code == 400
    assert temp_db_client.get(f"/api/jobs/{job}/bundle/ledger", params={"mode": "bogus"}).status_code == 400

    # The ledger of the on-demand export carries the not_reviewed drops.
    res = temp_db_client.get(f"/api/jobs/{job}/bundle/ledger", params={"mode": "reviewed_only"})
    assert res.status_code == 200
    dropped = {(e["value"], e["reason"]) for e in res.json()["entities"] if e["outcome"] == "dropped"}
    assert ("WellMess", "not_reviewed") in dropped

    # Before choosing an export, the meta endpoint counts what leaves unreviewed.
    res = temp_db_client.get(f"/api/jobs/{job}/bundle/meta")
    assert res.status_code == 200
    meta = res.json()
    assert meta["validation"] == "validated"
    assert meta["export_mode"] == "all"
    assert meta["counts"]["entities"] == {"accepted": 2, "rejected": 1, "pending": 1, "held": 1}
    assert meta["unreviewed"] == {"entities": 1, "relationships": 1}


def test_finalize_route_accepts_a_mode(db, temp_db_client, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db)
    _fixture_rows(db, job)

    res = temp_db_client.post(f"/api/jobs/{job}/finalize", params={"mode": "reviewed_only", "sync": "true"})
    assert res.status_code == 200
    assert res.json()["export_mode"] == "reviewed_only"
    assert res.json()["validation"] == "validated"
    assert _names(_row(db)["bundle_json"], "malware") == ["SUNBURST"]

    res = temp_db_client.post(f"/api/jobs/{job}/finalize", params={"mode": "bogus"})
    assert res.status_code == 400


def test_metrics_count_bundles_per_verdict(db):
    job = _job(db, status="completed")
    with db.get_conn() as conn:
        for i, verdict in enumerate(("validated", "unverified", None, "invalid")):
            conn.execute(
                "INSERT INTO jobs (id, original_filename, status, bundle_json, bundle_validation, "
                "created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                (f"jb{i}", f"r{i}.txt", "completed", '{"type":"bundle","objects":[]}',
                 verdict, db.now_iso(), db.now_iso()),
            )
        conn.commit()
        families = metrics._job_families(conn)
    text = metrics.render(families)
    assert 'ctiparsor_bundles{validation="validated"} 1' in text
    assert 'ctiparsor_bundles{validation="unverified"} 1' in text
    assert 'ctiparsor_bundles{validation="unknown"} 1' in text      # NULL verdict
    assert 'ctiparsor_bundles{validation="invalid"} 1' in text
    assert job  # the fixture ran; the four series are all present even at 0 otherwise
