"""#1098, points 1 and 4 (backend side — the frontend points 2 and 3 belong to
another feature).

1. `GET /api/attack/index` sent the release label of the default manifest in
   `X-Attack-Release` without checking it is a numeric ATT&CK release (the rule
   of #703: validate, warn otherwise).  A non-numeric label must not go into the
   header; a warning is logged instead.

4. Hypothesis: `pipeline/bundle_export.py` (`oid not in baseline_ids`) raises
   `TypeError` for an object whose `id` is a list/dict, so `GET /bundle` would
   answer a generic 500 instead of serving the stored bundle.  Reproduced
   here, then closed: a malformed id is never hashable-checked, the object is
   simply not stampable (as GET /navigator already ignores malformed report
   ids).
"""
from __future__ import annotations

import json
import logging
from contextlib import contextmanager
from unittest.mock import patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import api.main
from pipeline import attack_data, bundle_export

_DEFAULT_FILE = attack_data.DATA_DIR / "mitre_index.json"


@pytest.fixture(autouse=True)
def _reset_limiter():
    api.main.limiter.reset()
    yield


@contextmanager
def _client(monkeypatch, release: str | None = None):
    """A client of the API with the database, the orphan requeue and the queue
    loop left out (as tests/test_attack_api.py)."""
    if release is not None:
        monkeypatch.setenv("ATTACK_RELEASE", release)
    with patch("api.main.init_db"), patch("api.queue_loop.requeue_orphans"), \
            patch("api.queue_loop.start_embedded"):
        with TestClient(api.main.app, raise_server_exceptions=True) as client:
            yield client


# ── #1098 point 1: X-Attack-Release carries only a numeric release ─────────

def test_x_attack_release_carries_the_numeric_release(monkeypatch):
    if not _DEFAULT_FILE.is_file():
        pytest.skip("pipeline/data/mitre_index.json not built")
    with _client(monkeypatch) as client:
        resp = client.get("/api/attack/index")
    assert resp.status_code == 200
    assert resp.headers["x-attack-release"] == "19.2"


def test_a_non_numeric_release_label_is_not_sent_and_is_warned(monkeypatch, caplog):
    if not _DEFAULT_FILE.is_file():
        pytest.skip("pipeline/data/mitre_index.json not built")
    real_read_manifest = attack_data._read_manifest

    def fake_read_manifest(directory):
        data = real_read_manifest(directory)
        if directory == attack_data.DATA_DIR:
            return {**data, "release": "v19.2-beta"}
        return data

    monkeypatch.setattr(attack_data, "_read_manifest", fake_read_manifest)
    attack_data.reset()
    with caplog.at_level(logging.WARNING):
        with _client(monkeypatch) as client:
            resp = client.get("/api/attack/index")
    assert resp.status_code == 200
    assert resp.content == _DEFAULT_FILE.read_bytes()
    assert "x-attack-release" not in resp.headers
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING and "X-Attack-Release" in r.getMessage()]
    assert warnings, f"no warning logged; got: {[r.getMessage() for r in caplog.records]}"


# ── #1098 point 4: an unhashable object id must not crash the export ─────────

_REPORT_ID = "report--11111111-1111-4111-8111-111111111111"
_BAD_ID = ["not", "hashable"]


def _malformed_bundle() -> dict:
    # The unhashable id sits on the Report: that is the object whose
    # `oid not in baseline_ids` runs in stamp_export_props (the other objects
    # short-circuit on their type first).
    return {"type": "bundle", "id": _sid("bundle"), "objects": [
        {"type": "report", "id": _BAD_ID, "name": "r", "published": "2026-01-01T00:00:00.000Z"},
        {"type": "identity", "id": _sid("identity"), "name": "weird"},
    ]}


def _sid(kind: str) -> str:
    return f"{kind}--{uuid4()}"


def test_stamp_export_props_survives_an_unhashable_object_id():
    doc = _malformed_bundle()
    ledger = {"objects": {_REPORT_ID: {"origin": "built"}}}

    out = bundle_export.stamp_export_props(doc, mode="all", verdict="validated", ledger=ledger)

    # The malformed-id Report is served as stored (not stampable), the rest of
    # the bundle is untouched — and nothing raised.
    assert "x_ctiparsor_export_mode" not in out["objects"][0]
    assert out["objects"][1]["name"] == "weird"


def test_stamp_export_props_still_stamps_a_well_formed_report_next_to_a_malformed_id():
    doc = {"type": "bundle", "id": _sid("bundle"), "objects": [
        {"type": "report", "id": _REPORT_ID, "name": "r", "published": "2026-01-01T00:00:00.000Z"},
        {"type": "report", "id": _BAD_ID, "name": "bad", "published": "2026-01-01T00:00:00.000Z"},
    ]}
    ledger = {"objects": {}}

    out = bundle_export.stamp_export_props(doc, mode="all", verdict="validated", ledger=ledger)

    assert out["objects"][0]["x_ctiparsor_export_mode"] == "all"
    assert "x_ctiparsor_export_mode" not in out["objects"][1]


def test_drop_dangling_refs_survives_an_unhashable_object_id():
    doc = _malformed_bundle()
    ledger: dict = {}

    out = bundle_export.drop_dangling_refs(doc, ledger)

    assert len(out["objects"]) == 2          # nothing dropped, nothing raised


def test_get_bundle_serves_a_bundle_with_a_malformed_id_instead_of_a_500(temp_db, temp_db_client):
    job_id = str(uuid4())
    ts = temp_db.now_iso()
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, bundle_json, bundle_validation, tlp_level, pap_level, "
            "pipeline_mode, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (job_id, "report.txt", "completed", json.dumps(_malformed_bundle()), "validated",
             "AMBER", "GREEN", "full", ts, ts),
        )
        conn.commit()

    resp = temp_db_client.get(f"/api/jobs/{job_id}/bundle")

    assert resp.status_code == 200, resp.text
    body = resp.json()
    # The bundle is served as stored: the malformed-id report is not stampable,
    # the identity is there untouched.
    report = next(o for o in body["objects"] if o["type"] == "report")
    assert report["id"] == _BAD_ID
    assert "x_ctiparsor_export_mode" not in report
    assert any(o.get("type") == "identity" for o in body["objects"])
