"""Edge cases of the reviewed-only export and the in-bundle verdict (ADR-0111, #929/#930).

Regression net for the corner cases of the review list, against an isolated
PostgreSQL schema (`temp_db`) and the FastAPI TestClient (`temp_db_client`):

1.  a `reviewed_only` export of a job enriched from a baseline (ADR-0090): the
    baseline's objects ship verbatim and unstamped, their refs survive the
    sweep, the pending rows land in the ledger as `not_reviewed`;
2.  re-finalizing with an explicit other mode, all -> reviewed_only -> all,
    and a finalize without `mode` keeping the per-report mode of record;
3.  two concurrent `GET /bundle?mode=…` on the same job: both answer 200 with
    the requested mode, the stored bundle is not overwritten;
4.  `reviewed_only` on a job with no decision at all (every row pending): a
    quasi-empty bundle, no dangling reference, no crash;
5.  a pre-ADR stored bundle with a NULL verdict served as `unknown`, then
    revalidated end to end by a quick finalize from the API;
6.  `EXPORT_MODE`: a bogus value warns and falls back to the default, case and
    surrounding spaces are ignored, and an installation default of
    `reviewed_only` sticks on a finalize that names no mode;
7.  a pre-ADR stored bundle that already carries `validated`: served with the
    verdict in the header and re-stamped into the file on the fly, the stored
    text untouched;
8.  the dangling-ref sweep really dropping a whole object, with a
    `dangling_ref` ledger entry;
9.  an Indicator whose observable row is not reviewed is never built in
    `reviewed_only` (the row is not read), while mode `all` builds it;
10. `mode=` invalid is a 400 on all three routes, and `X-Export-Mode` agrees
    with `?mode=`, the file's `x_ctiparsor_export_mode` and the stored build.

The tests encode the behaviour ADR-0111 expects, not necessarily the current
one: a failure caused by an open bug is marked xfail with its reason.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

import api.worker as worker
from api.baseline_store import intake_json
from api.paths import output_dir, uploads_dir
from pipeline import baseline_stix, bundle_export, decisions


@pytest.fixture(autouse=True)
def _reset_limiter():
    # The bundle/ledger routes are rate-limited (the on-demand export is a full
    # Stage 4+5 rebuild): start every test with an empty bucket.
    import api.main
    api.main.limiter.reset()
    yield
from pipeline.stage5_validation import VALIDATED, ValidationResult
from tests.test_stage4_reference import _stage4_defaults

BASELINES = Path(__file__).parent / "fixtures" / "baselines"
RAW = (BASELINES / "opencti_report.json").read_bytes()
OPENCTI_TEXT = (BASELINES / "opencti_report.txt").read_text(encoding="utf-8")

# Objects of the OpenCTI baseline fixture, by id (as in tests/test_baseline_e2e.py).
REPORT = "report--8bfd99f1-1304-415f-9ea8-597445d831da"
INTRUSION_SET = "intrusion-set--4f4f0eaf-960c-43f3-9319-4fb9a8d3ae7c"
WELLMESS = "malware--ce12e6b1-5ad7-4fc6-a2ed-2a3ca268a445"
REL_USES_WELLMESS = "relationship--fd3e7a73-f3b2-485d-a28b-111fadd6bea1"


@pytest.fixture(scope="module", autouse=True)
def _stage4_pinned():
    """Stage 4's environment pinned, as in tests/test_baseline_e2e.py, so the
    developer's shell or .env does not change a result (EXPORT_MODE is not in
    the pinned keys, the env tests below set it themselves)."""
    with _stage4_defaults():
        yield


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True)
    output_dir().mkdir(parents=True)
    return temp_db


# ── Helpers (same shape as tests/test_reviewed_export_929_930.py) ────────────


def _job(db, job_id: str = "jedge", *, status: str = "reviewing",
         pipeline_mode: str = "full", report_text: str = "APT29 used SUNBURST and WellMess.") -> str:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, pipeline_mode, report_text, created_at, "
            "updated_at) VALUES (?,?,?,?,?,?,?)",
            (job_id, "APT report.txt", status, pipeline_mode, report_text, ts, ts),
        )
        conn.commit()
    return job_id


def _entity(db, job_id, value, etype, *, accepted, origin=None, held_reason=None, source="llm",
            status=None, bid=None):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, accepted, decision_origin, held_reason, "
            "source, confidence, enrichment_status, baseline_stix_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"{job_id}-{etype}-{value}", job_id, value, etype, accepted, origin, held_reason,
             source, 0.95, status, bid),
        )
        conn.commit()


def _rel(db, job_id, src, verb, tgt, *, accepted, origin=None, held_reason=None, rid=None,
         status=None, bid=None):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
            "accepted, decision_origin, held_reason, enrichment_status, baseline_stix_id) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (rid or f"{job_id}-{src}-{verb}-{tgt}", job_id, src, verb, tgt, accepted, origin, held_reason,
             status, bid),
        )
        conn.commit()


def _fixture_rows(db, job_id):
    """One row per review state, as entities and as relationships."""
    _entity(db, job_id, "APT29", "threat_actor", accepted=1, origin="human")
    _entity(db, job_id, "SUNBURST", "malware", accepted=1, origin="auto_policy")
    _entity(db, job_id, "WellMess", "malware", accepted=None)
    _entity(db, job_id, "185.220.101.45", "ipv4", accepted=None, held_reason="verification call failed")
    _entity(db, job_id, "Mimikatz", "tool", accepted=0, origin="human")
    _rel(db, job_id, "APT29", "uses", "SUNBURST", accepted=1, origin="default")
    _rel(db, job_id, "APT29", "uses", "WellMess", accepted=None)
    _rel(db, job_id, "APT29", "uses", "Mimikatz", accepted=0, origin="human")


def _store_baseline(db, job_id: str):
    """A job_baselines row from the OpenCTI fixture, written as the HTTP request writes it."""
    index, intake, _ = baseline_stix.intake(RAW, validate=False)
    assert index is not None
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO job_baselines (job_id, sha256, size_bytes, report_id, bundle_json, index_json, "
            "intake_json, validated, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (job_id, intake.sha256, len(RAW), intake.scope_report_id, RAW.decode("utf-8"), index.to_json(),
             intake_json(intake), 1, ts, ts),
        )
        conn.commit()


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


def _report(bundle_json: str) -> dict:
    return next(o for o in _objects(bundle_json) if o["type"] == "report")


def _row(db, job_id: str = "jedge") -> dict:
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


def _simple_bundle() -> dict:
    """A minimal pre-ADR bundle: a Report and an Identity, no x_ property."""
    return {"type": "bundle", "id": "bundle--x", "objects": [
        {"type": "report", "id": "report--x", "name": "r", "published": "2026-01-01T00:00:00Z",
         "object_refs": ["identity--x"]},
        {"type": "identity", "id": "identity--x", "name": "CTIParsor", "identity_class": "system",
         "spec_version": "2.1", "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z"},
    ]}


# ── 1. reviewed_only export of a baseline-enriched bundle (ADR-0090) ─────────

def test_edge_1_reviewed_only_export_of_an_enriched_baseline(db, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db, "jbase", pipeline_mode="enrich", report_text=OPENCTI_TEXT)
    _store_baseline(db, job)
    _entity(db, job, "APT29", "threat_actor", accepted=1, origin="human",
            status="matched", bid=INTRUSION_SET)
    _entity(db, job, "WellMess", "malware", accepted=None,           # pending: not reviewed
            status="baseline_in_text", bid=WELLMESS)
    _entity(db, job, "SUNBURST", "malware", accepted=1, origin="auto_policy")   # new, reviewed
    _rel(db, job, "APT29", "uses", "WellMess", accepted=1, origin="human",
         rid="jbase-r1", status="matched", bid=REL_USES_WELLMESS)

    worker.re_run_final_stages(job, quick=True, mode="reviewed_only")

    row = _row(db, job)
    doc = json.loads(row["bundle_json"])
    by_id = {o["id"]: o for o in doc["objects"]}
    received = {o["id"]: o for o in json.loads(RAW)["objects"]}

    # ADR-0090 invariant I2: kept baseline objects ship exactly as received,
    # and the export does not stamp them (ADR-0111 §3).
    for bid in (INTRUSION_SET, WELLMESS):
        assert bid in by_id, bid
        assert by_id[bid] == received[bid]
        assert not [k for k in by_id[bid] if k.startswith("x_ctiparsor_")]

    # The sweep leaves the baseline references intact: no dangling ref anywhere.
    ids = set(by_id)
    for o in doc["objects"]:
        if o["type"] == "relationship":
            assert o["source_ref"] in ids and o["target_ref"] in ids, o["id"]
        for ref in o.get("object_refs") or []:
            assert ref in ids, (o["id"], ref)

    # The re-issued Report carries the ADR-0111 properties.
    reports = [o for o in doc["objects"] if o["type"] == "report"]
    assert len(reports) == 1
    assert reports[0]["x_ctiparsor_export_mode"] == "reviewed_only"
    assert reports[0]["x_ctiparsor_validation"] == "validated"
    assert reports[0]["x_ctiparsor_review_summary"]["entities"]["pending"] == 1

    # The new reviewed row's object is stamped; the pending row is in the ledger.
    sunburst = next(o for o in doc["objects"] if o["type"] == "malware" and o.get("name") == "SUNBURST")
    assert sunburst["x_ctiparsor_review_status"] == "automatic"
    ledger = json.loads(row["bundle_ledger_json"])
    dropped = {(e["value"], e["reason"]) for e in ledger["entities"] if e["outcome"] == "dropped"}
    assert ("WellMess", "not_reviewed") in dropped
    assert not [e for e in ledger.get("removed", []) if e["reason"] == "dangling_ref"]


# ── 2. Re-finalize with an explicit other mode: all -> reviewed_only -> all ───

def test_edge_2_refinalize_mode_round_trip_via_the_api(db, temp_db_client, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db)
    _fixture_rows(db, job)

    res = temp_db_client.post(f"/api/jobs/{job}/finalize", params={"mode": "all", "sync": "true"})
    assert res.status_code == 200 and res.json()["export_mode"] == "all"
    row = _row(db)
    assert json.loads(row["bundle_build_json"])["export_mode"] == "all"
    assert _names(row["bundle_json"], "malware") == ["SUNBURST", "WellMess"]

    res = temp_db_client.post(f"/api/jobs/{job}/finalize", params={"mode": "reviewed_only", "sync": "true"})
    assert res.status_code == 200 and res.json()["export_mode"] == "reviewed_only"
    row = _row(db)
    assert json.loads(row["bundle_build_json"])["export_mode"] == "reviewed_only"
    assert _names(row["bundle_json"], "malware") == ["SUNBURST"]
    assert _report(row["bundle_json"])["x_ctiparsor_export_mode"] == "reviewed_only"

    # A finalize without `mode` keeps the per-report mode of record.
    res = temp_db_client.post(f"/api/jobs/{job}/finalize", params={"quick": "true", "sync": "true"})
    assert res.status_code == 200 and res.json()["export_mode"] == "reviewed_only"
    assert _names(_row(db)["bundle_json"], "malware") == ["SUNBURST"]

    # And back to all, explicitly.
    res = temp_db_client.post(f"/api/jobs/{job}/finalize", params={"mode": "all", "sync": "true"})
    assert res.status_code == 200 and res.json()["export_mode"] == "all"
    row = _row(db)
    assert json.loads(row["bundle_build_json"])["export_mode"] == "all"
    assert _names(row["bundle_json"], "malware") == ["SUNBURST", "WellMess"]
    assert _report(row["bundle_json"])["x_ctiparsor_export_mode"] == "all"


# ── 3. Two concurrent on-demand downloads of the same job ────────────────────

def test_edge_3_concurrent_bundle_downloads_same_mode(db, temp_db_client, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db, status="completed")
    _fixture_rows(db, job)
    worker.re_run_final_stages(job, quick=True, mode="all")
    stored_before = _row(db)["bundle_json"]
    stored_build_before = _row(db)["bundle_build_json"]

    barrier = threading.Barrier(2)
    results: dict[int, Any] = {}
    errors: dict[int, BaseException] = {}

    def hit(i: int) -> None:
        try:
            barrier.wait(timeout=30)
            results[i] = temp_db_client.get(f"/api/jobs/{job}/bundle", params={"mode": "reviewed_only"})
        except BaseException as exc:      # noqa: BLE001 - re-raised in the main thread
            errors[i] = exc

    threads = [threading.Thread(target=hit, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=300)
    assert not any(t.is_alive() for t in threads), "a download thread did not finish"
    assert not errors, f"a concurrent download raised: {errors!r}"

    for i in (0, 1):
        res = results[i]
        assert res.status_code == 200
        assert res.headers["X-Export-Mode"] == "reviewed_only"
        assert res.headers["X-Bundle-Validation"] == "validated"
        body = json.dumps(res.json())
        assert _names(body, "malware") == ["SUNBURST"]
        assert _report(body)["x_ctiparsor_export_mode"] == "reviewed_only"
        _assert_no_dangling(body)

    # The on-demand builds never touched the stored bundle.
    assert _row(db)["bundle_json"] == stored_before
    assert _row(db)["bundle_build_json"] == stored_build_before


# ── 4. reviewed_only on a job with no decision at all (everything pending) ────

def test_edge_4_reviewed_only_with_no_decision_at_all(db, temp_db_client, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db)
    _entity(db, job, "WellMess", "malware", accepted=None)
    _entity(db, job, "185.220.101.45", "ipv4", accepted=None)
    _rel(db, job, "WellMess", "communicates-with", "185.220.101.45", accepted=None)

    worker.re_run_final_stages(job, quick=True, mode="reviewed_only")   # must not crash

    row = _row(db)
    doc = json.loads(row["bundle_json"])
    # Quasi-empty: no row-built object ships; only the bundle-level provenance
    # (author Identity, markings) remains.  Stage 4 emits no Report when nothing
    # ships: the vendored OASIS schema requires a non-empty object_refs on a
    # Report, and bundle-level provenance stays out of object_refs (audit B
    # 8.4.2), so there is nothing valid to reference — see ADR-0111 consequences.
    assert not {o["type"] for o in doc["objects"]} & {"malware", "ipv4-addr", "indicator", "relationship"}
    assert not [o for o in doc["objects"] if o["type"] == "report"]
    _assert_no_dangling(row["bundle_json"])

    # Every pending row is in the ledger as not_reviewed; the sweep had nothing to drop.
    ledger = json.loads(row["bundle_ledger_json"])
    dropped = {(e["value"], e["reason"]) for e in ledger["entities"] if e["outcome"] == "dropped"}
    assert dropped == {("WellMess", "not_reviewed"), ("185.220.101.45", "not_reviewed")}
    dropped_rels = {(r["target_value"], r["reason"]) for r in ledger["relationships"]
                    if r["outcome"] == "dropped"}
    assert ("185.220.101.45", "not_reviewed") in dropped_rels
    assert not [e for e in ledger.get("removed", []) if e["reason"] == "dangling_ref"]

    # Served the same way; the other export is still available on demand, and
    # there the Report exists and carries the ADR-0111 properties.
    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert res.status_code == 200 and res.headers["X-Export-Mode"] == "reviewed_only"
    assert res.headers["X-Bundle-Validation"] == "validated"
    res = temp_db_client.get(f"/api/jobs/{job}/bundle", params={"mode": "all"})
    assert res.status_code == 200 and res.headers["X-Export-Mode"] == "all"
    body = json.dumps(res.json())
    assert _names(body, "malware") == ["WellMess"]
    report = _report(body)
    assert report["x_ctiparsor_export_mode"] == "all"
    assert report["x_ctiparsor_validation"] == "validated"
    assert report["x_ctiparsor_review_summary"]["entities"]["pending"] == 2


@pytest.mark.xfail(strict=False, reason="#930 known limit, confirmed against the vendored OASIS "
                                       "STIX 2.1 schemas: a Report requires a non-empty object_refs "
                                       "(required property, minItems 1 — a Report with the key absent "
                                       "or empty is invalid), and Stage 4 keeps bundle-level provenance "
                                       "out of object_refs, so with zero reviewed objects no Report can "
                                       "be emitted. The downloaded file then carries no x_ctiparsor_* "
                                       "property; only the X-Export-Mode / X-Bundle-Validation headers "
                                       "do. Documented in ADR-0111 (consequences) and docs/stix-output.md.")
def test_edge_4b_all_pending_reviewed_only_file_is_self_describing(db, temp_db_client, monkeypatch):
    """#930 expects every downloaded file to say its mode and verdict on its own.
    In the all-pending reviewed_only edge the bundle has no Report (the schema
    forbids one without object_refs), so nothing in the file carries them."""
    _stage5_validated(monkeypatch)
    job = _job(db)
    _entity(db, job, "WellMess", "malware", accepted=None)
    worker.re_run_final_stages(job, quick=True, mode="reviewed_only")
    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert res.status_code == 200
    stamped = [o for o in res.json()["objects"] if any(k.startswith("x_ctiparsor_") for k in o)]
    assert stamped, "no object in the file carries an x_ctiparsor_* property"


# ── 5. Verdict unknown, revalidated end to end by a quick finalize ───────────

def test_edge_5_unknown_verdict_then_revalidate_via_api(db, temp_db_client, monkeypatch):
    job = _job(db, status="completed")
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_json=?, bundle_validation=NULL, bundle_build_json=? WHERE id=?",
                     (json.dumps(_simple_bundle()), '{"kind": "run"}', job))
        conn.commit()

    # Served as unknown, in the header and stamped into the file.
    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert res.status_code == 200
    assert res.headers["X-Bundle-Validation"] == "unknown"
    report = _report(json.dumps(res.json()))
    assert report["x_ctiparsor_validation"] == "unknown"
    assert report["x_ctiparsor_export_mode"] == "all"

    # Revalidate: a quick finalize from the API rebuilds and re-judges the bundle.
    _stage5_validated(monkeypatch)
    _entity(db, job, "APT29", "threat_actor", accepted=1, origin="human")
    res = temp_db_client.post(f"/api/jobs/{job}/finalize", params={"quick": "true", "sync": "true"})
    assert res.status_code == 200
    assert res.json()["validation"] == "validated"
    assert res.json()["export_mode"] == "all"

    row = _row(db)
    assert row["bundle_validation"] == "validated"
    assert _report(row["bundle_json"])["x_ctiparsor_validation"] == "validated"
    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert res.headers["X-Bundle-Validation"] == "validated"
    assert _report(json.dumps(res.json()))["x_ctiparsor_validation"] == "validated"


# ── 6. EXPORT_MODE: bogus value, case/spaces, installation default ───────────

def test_edge_6a_export_mode_env_parsing(monkeypatch, caplog):
    monkeypatch.delenv("EXPORT_MODE", raising=False)
    assert decisions.export_mode_from_env() == "all"                      # installation default
    assert bundle_export.resolve_export_mode(None, None) == "all"

    monkeypatch.setenv("EXPORT_MODE", "  REVIEWED_ONLY \t")               # case + spaces ignored
    assert decisions.export_mode_from_env() == "reviewed_only"
    assert bundle_export.resolve_export_mode(None, '{"kind": "run"}') == "reviewed_only"

    monkeypatch.setenv("EXPORT_MODE", "bogus")                            # warning + default
    with caplog.at_level("WARNING", logger="pipeline.decisions"):
        assert decisions.export_mode_from_env() == "all"
    assert "EXPORT_MODE" in caplog.text and "bogus" in caplog.text
    assert bundle_export.resolve_export_mode(None, '{"kind": "run"}') == "all"

    # An explicit mode still wins over the env.
    assert bundle_export.resolve_export_mode("all", None) == "all"
    with pytest.raises(ValueError):
        bundle_export.resolve_export_mode("bogus", None)


def test_edge_6b_installation_default_reviewed_only_sticks(db, temp_db_client, monkeypatch):
    _stage5_validated(monkeypatch)
    monkeypatch.setenv("EXPORT_MODE", "reviewed_only")
    job = _job(db)
    _fixture_rows(db, job)

    res = temp_db_client.post(f"/api/jobs/{job}/finalize", params={"quick": "true", "sync": "true"})
    assert res.status_code == 200
    assert res.json()["export_mode"] == "reviewed_only"
    row = _row(db)
    assert json.loads(row["bundle_build_json"])["export_mode"] == "reviewed_only"
    assert _names(row["bundle_json"], "malware") == ["SUNBURST"]          # pending WellMess is out
    assert _report(row["bundle_json"])["x_ctiparsor_export_mode"] == "reviewed_only"

    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert res.headers["X-Export-Mode"] == "reviewed_only"
    assert temp_db_client.get(f"/api/jobs/{job}/bundle/meta").json()["export_mode"] == "reviewed_only"


# ── 7. Pre-ADR stored bundle that already has a verdict: re-stamped at serve ─

def test_edge_7_pre_adr_stored_validated_bundle_is_restamped(db, temp_db_client):
    job = _job(db, status="completed")
    stored_text = json.dumps(_simple_bundle())
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_json=?, bundle_validation='validated', bundle_build_json=? "
                     "WHERE id=?", (stored_text, '{"kind": "run"}', job))
        conn.commit()

    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert res.status_code == 200
    assert res.headers["X-Bundle-Validation"] == "validated"
    assert res.headers["X-Export-Mode"] == "all"
    report = _report(json.dumps(res.json()))
    assert report["x_ctiparsor_validation"] == "validated"
    assert report["x_ctiparsor_export_mode"] == "all"

    # The stamping is on the fly: the stored text is untouched.
    assert _row(db)["bundle_json"] == stored_text

    meta = temp_db_client.get(f"/api/jobs/{job}/bundle/meta").json()
    assert meta["validation"] == "validated"
    assert meta["export_mode"] == "all"


# ── 8. The sweep really drops an object, and ledgers it as dangling_ref ───────

def test_edge_8_sweep_drops_a_whole_object_and_ledgers_dangling_ref():
    doc: dict = {"objects": [
        {"id": "malware--m", "type": "malware", "name": "M", "spec_version": "2.1"},
        # A non-report object whose only reference dangles: it goes whole.
        {"id": "note--n", "type": "note", "content": "x", "object_refs": ["malware--gone"]},
        # The Report keeps its remaining refs; the note's disappearance cascades in pass 2.
        {"id": "report--r", "type": "report", "name": "r", "published": "2026-01-01T00:00:00Z",
         "object_refs": ["malware--m", "note--n", "gone--g"]},
    ]}
    ledger: dict = {}
    bundle_export.drop_dangling_refs(doc, ledger)

    ids = {o["id"] for o in doc["objects"]}
    assert ids == {"malware--m", "report--r"}
    report = next(o for o in doc["objects"] if o["id"] == "report--r")
    assert report["object_refs"] == ["malware--m"]

    removed = ledger["removed"]
    assert all(e["reason"] == "dangling_ref" for e in removed)
    assert {"stix_id": "note--n", "kind": "note", "reason": "dangling_ref",
            "missing_refs": ["malware--gone"], "fields": ["object_refs"]} in removed
    assert any(e["stix_id"] == "report--r" and "gone--g" in e["missing_refs"] for e in removed)


# ── 9. An Indicator whose observable is not reviewed is never built ──────────

def test_edge_9_indicator_of_an_unreviewed_observable(db, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db)
    _entity(db, job, "SUNBURST", "malware", accepted=1, origin="auto_policy")
    _entity(db, job, "185.220.101.45", "ipv4", accepted=None)              # not reviewed
    _rel(db, job, "SUNBURST", "communicates-with", "185.220.101.45", accepted=1, origin="human")

    all_json = worker.re_run_final_stages(job, quick=True, mode="all")
    assert all_json is not None
    reviewed = worker.build_export_bundle(job, "reviewed_only")
    assert reviewed is not None
    reviewed_json: str = reviewed["bundle_json"]

    # Mode all: the observable ships and its Indicator is built from it.
    assert any(o["type"] == "ipv4-addr" and o.get("value") == "185.220.101.45"
               for o in _objects(all_json))
    assert any(o["type"] == "indicator" and "185.220.101.45" in o.get("pattern", "")
               for o in _objects(all_json))

    # Mode reviewed_only: the observable row is not read, so no SCO, no
    # Indicator, and no edge left pointing at it — and nothing dangles.
    assert not any(o["type"] == "ipv4-addr" and o.get("value") == "185.220.101.45"
                   for o in _objects(reviewed_json))
    assert not any(o["type"] == "indicator" and "185.220.101.45" in o.get("pattern", "")
                   for o in _objects(reviewed_json))
    assert not any(o["type"] == "relationship" and "185.220.101.45" in json.dumps(o)
                   for o in _objects(reviewed_json))
    _assert_no_dangling(reviewed_json)
    assert _names(reviewed_json, "malware") == ["SUNBURST"]                # the reviewed row ships


# ── 10. Invalid mode on the three routes; X-Export-Mode coherence ────────────

def test_edge_10a_invalid_mode_is_a_400_on_all_three_routes(db, temp_db_client, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db, status="completed")
    _entity(db, job, "APT29", "threat_actor", accepted=1, origin="human")
    worker.re_run_final_stages(job, quick=True, mode="all")

    assert temp_db_client.get(f"/api/jobs/{job}/bundle", params={"mode": "bogus"}).status_code == 400
    assert temp_db_client.get(f"/api/jobs/{job}/bundle/ledger", params={"mode": "bogus"}).status_code == 400
    assert temp_db_client.post(f"/api/jobs/{job}/finalize", params={"mode": "bogus"}).status_code == 400
    assert temp_db_client.post(f"/api/jobs/{job}/finalize", params={"mode": ""}).status_code == 400

    # The refused calls changed nothing.
    row = _row(db)
    assert json.loads(row["bundle_build_json"])["export_mode"] == "all"
    assert row["bundle_validation"] == "validated"


def test_edge_10b_x_export_mode_agrees_with_mode_param_and_stored_build(db, temp_db_client, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db, status="completed")
    _fixture_rows(db, job)
    res = temp_db_client.post(f"/api/jobs/{job}/finalize", params={"mode": "reviewed_only", "sync": "true"})
    assert res.status_code == 200
    stored = _row(db)["bundle_json"]

    # No param: the stored build's mode, in the header, the file and the meta.
    res = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert res.status_code == 200
    assert res.headers["X-Export-Mode"] == "reviewed_only"
    assert _report(json.dumps(res.json()))["x_ctiparsor_export_mode"] == "reviewed_only"
    meta = temp_db_client.get(f"/api/jobs/{job}/bundle/meta").json()
    assert meta["export_mode"] == "reviewed_only"

    # The same mode explicitly: served from the store, byte-identical.
    res = temp_db_client.get(f"/api/jobs/{job}/bundle", params={"mode": "reviewed_only"})
    assert res.headers["X-Export-Mode"] == "reviewed_only"
    assert res.json() == json.loads(stored)

    # The other mode: built on demand, header and file say so, the store is unchanged.
    res = temp_db_client.get(f"/api/jobs/{job}/bundle", params={"mode": "all"})
    assert res.status_code == 200
    assert res.headers["X-Export-Mode"] == "all"
    body = json.dumps(res.json())
    assert _report(body)["x_ctiparsor_export_mode"] == "all"
    assert _names(body, "malware") == ["SUNBURST", "WellMess"]
    assert _row(db)["bundle_json"] == stored


# ── Sweep: every *_ref/_refs at any depth is cut; baseline ships as received ──

def test_edge_8b_sweep_cuts_refs_at_any_depth():
    doc: dict = {"objects": [
        {"id": "network-traffic--nt", "type": "network-traffic", "protocols": ["tcp"],
         "dst_ref": "ipv4-addr--gone", "src_ref": "ipv4-addr--ok",
         "extensions": {"x-foo": {"some_ref": "missing--y"}}},
        {"id": "indicator--i", "type": "indicator", "pattern": "[ipv4-addr:value = '1.2.3.4']",
         "resolves_to_refs": ["ipv4-addr--gone2", "ipv4-addr--ok"]},
        {"id": "ipv4-addr--ok", "type": "ipv4-addr", "value": "1.2.3.4"},
        {"id": "report--r", "type": "report", "name": "r", "published": "2026-01-01T00:00:00Z",
         "object_refs": ["network-traffic--nt", "indicator--i", "ipv4-addr--ok"]},
    ]}
    ledger: dict = {}
    bundle_export.drop_dangling_refs(doc, ledger)

    nt = next(o for o in doc["objects"] if o["id"] == "network-traffic--nt")
    assert "dst_ref" not in nt and nt["src_ref"] == "ipv4-addr--ok"
    assert nt["extensions"]["x-foo"] == {}
    ind = next(o for o in doc["objects"] if o["id"] == "indicator--i")
    assert ind["resolves_to_refs"] == ["ipv4-addr--ok"]
    fields = {f for e in ledger["removed"] for f in e["fields"]}
    assert "dst_ref" in fields
    assert "extensions.x-foo.some_ref" in fields
    assert "resolves_to_refs" in fields


def test_edge_8c_sweep_leaves_baseline_objects_as_received():
    doc: dict = {"objects": [
        {"id": "identity--base", "type": "identity", "name": "b",
         "created_by_ref": "missing--x", "object_marking_refs": ["marking--gone"]},
        {"id": "report--r", "type": "report", "name": "r", "published": "2026-01-01T00:00:00Z",
         "object_refs": ["identity--base"]},
    ]}
    ledger: dict = {"objects": {"identity--base": {"origin": "baseline"}}}
    bundle_export.drop_dangling_refs(doc, ledger)

    base = doc["objects"][0]
    assert base["created_by_ref"] == "missing--x"          # untouched (ADR-0090 I2)
    assert base["object_marking_refs"] == ["marking--gone"]
    assert not ledger.get("removed")
