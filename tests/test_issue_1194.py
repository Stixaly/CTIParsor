"""Issue #1194 — assertion_json lost on the worker path (P1).

`api/worker.py`'s relationships INSERT did not list `assertion_json` and the
finalize re-read (`re_run_final_stages`) ignored the column, so a relation
marked denied/hypothetical/past/named_third_party by Stage 3/3d (ADR-0119,
migration v0028) was stored NULL, re-read as the explicit default
affirmed/certain/current/report, and shipped in the rebuilt bundle with
`x_assertion_polarity=affirmed` — contrary to #954. An analyst PATCH of the
assertion (api/routes/relationships.py) was lost the same way at finalize.

The tests run the real worker store path — `_save_entities`, exactly what
`_WorkerHooks` calls after a Stage 3/3d run — and the real `re_run_final_stages`
on the job store (`temp_db`). Stage 3d's verifier is stubbed for the denied
case, as in tests/test_assertion_status.py.
"""
from __future__ import annotations

import json

import pytest

import api.worker as worker
import pipeline.stage3d_verify as v
from api.paths import output_dir, uploads_dir
from models.schemas import AssertionPolarity, AssertionStatus, assertion_from_json
from pipeline.baseline_stix import MATCHED, Reconciliation
from pipeline.decisions import BASELINE_STIX
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted

REPORT = "We found no evidence that APT29 used Nightbell."


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True)        # under tmp_path (conftest)
    output_dir().mkdir(parents=True)
    return temp_db


@pytest.fixture(autouse=True)
def _verify_batching(monkeypatch):
    # Stage 3d's batching knobs, pinned as in tests/test_assertion_status.py.
    monkeypatch.setattr(v, "_VERIFY_MIN_RELS", 1)
    monkeypatch.setattr(v, "_VERIFY_BATCH", 40)


def _job(db, job_id: str = "j1") -> str:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "APT report.txt", "for_review", REPORT, ts, ts),
        )
        conn.commit()
    return job_id


def _rel_rows(db, job_id: str = "j1") -> list[dict]:
    with db.get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM relationships WHERE job_id=?", (job_id,)).fetchall()]


def _sros(bundle_json: str) -> list[dict]:
    return [o for o in json.loads(bundle_json)["objects"] if o.get("type") == "relationship"]


def _llm_result() -> LLMEnrichmentResult:
    return LLMEnrichmentResult(
        threat_actors=["APT29"],
        malware_families=["Nightbell"],
        relationships=[RelationshipExtracted(
            source_value="APT29", relationship_type="uses", target_value="Nightbell",
            confidence=0.95, evidence_text=REPORT)],
    )


def _denied_by_stage_3d() -> LLMEnrichmentResult:
    """The run's Stage 3 result with Stage 3d's verifier stubbed to deny the claim."""
    answer = json.dumps([{
        "n": 1, "verified": True, "quote": REPORT,
        "assertion": {"polarity": "denied", "modality": "certain",
                      "epoch": "current", "source": "report"},
    }])
    out = v.verify_relationships(REPORT, _llm_result(), lambda s, u: answer, enabled=True)
    assert len(out.relationships) == 1
    assert out.relationships[0].assertion.polarity == AssertionPolarity.DENIED
    return out


# ── job → relation denied by 3d → finalize → bundle with polarity denied ────

def test_a_denied_relation_from_3d_is_stored_and_ships_denied_in_the_rebuilt_bundle(db):
    _job(db)
    llm = _denied_by_stage_3d()
    # Exactly what _WorkerHooks calls after a run.
    worker._save_entities("j1", [], llm, report_text=REPORT)

    # The worker's INSERT carries assertion_json (NULL on BASE).
    (row,) = _rel_rows(db)
    assert row["assertion_json"] is not None
    assert assertion_from_json(row["assertion_json"]).polarity == AssertionPolarity.DENIED

    # The finalize re-reads it: the rebuilt bundle keeps the denied polarity (#954).
    bundle = worker.re_run_final_stages("j1", quick=True, publish=False)
    (sro,) = _sros(bundle)
    assert sro["relationship_type"] == "uses"
    assert sro["x_assertion_polarity"] == "denied"
    assert sro["x_assertion_modality"] == "certain"
    assert sro["x_assertion_epoch"] == "current"
    assert sro["x_assertion_source"] == "report"


# ── an analyst PATCH of the assertion survives the finalize ───────────────────

def test_an_analyst_patch_of_the_assertion_survives_the_finalize(db, temp_db_client):
    _job(db)
    worker._save_entities("j1", [], _llm_result(), report_text=REPORT)
    (row,) = _rel_rows(db)
    rid = row["id"]

    # The analyst edits the assertion on the relation's card (the PATCH route).
    resp = temp_db_client.patch(
        f"/api/jobs/j1/relationships/{rid}",
        json={"assertion": {"polarity": "denied", "modality": "hypothetical",
                            "modality_word": "may", "epoch": "past",
                            "source": "named_third_party", "source_name": "Vendor Z"}},
    )
    assert resp.status_code == 200, resp.text
    (row,) = _rel_rows(db)
    # The PATCH stored it (the route already wrote assertion_json on BASE)…
    assert assertion_from_json(row["assertion_json"]).polarity == AssertionPolarity.DENIED

    # …and the finalize must not lose it: the rebuilt bundle ships the patched status.
    bundle = worker.re_run_final_stages("j1", quick=True, publish=False)
    (sro,) = _sros(bundle)
    assert sro["x_assertion_polarity"] == "denied"
    assert sro["x_assertion_modality"] == "hypothetical"
    assert sro["x_assertion_epoch"] == "past"
    assert sro["x_assertion_source"] == "named_third_party"


# ── the baseline path (ADR-0090) keeps the stored status too ─────────────────

def test_stage3r_keeps_assertion_json_on_a_matched_relation(db):
    _job(db)
    llm = _llm_result()
    llm.relationships[0].assertion = AssertionStatus(polarity=AssertionPolarity.DENIED)
    rec = Reconciliation(relation_status={("apt29", "uses", "nightbell"): (MATCHED, "relationship--base")})
    worker._save_entities("j1", [], llm, report_text=REPORT, reconciliation=rec)

    (row,) = _rel_rows(db)
    assert row["enrichment_status"] == MATCHED
    assert row["decision_origin"] == BASELINE_STIX
    # #1194: the MATCHED rewrite must not drop the stored status.
    assert assertion_from_json(row["assertion_json"]).polarity == AssertionPolarity.DENIED
