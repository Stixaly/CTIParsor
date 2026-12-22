"""Wiring of the object aliases into the two production paths (#975, lot 1).

A pipeline run and the finalize that follows pass `withheld_entity_names` to Stage 4: a name the
report writes keeps no alias when an analyst or a rule kept it out. The tests run the real
`run_document` (offline stages, the LLM answer mocked) and the real `re_run_final_stages` on the
job store (`temp_db`), so the rows are the ones a run stores and an analyst then decides on.
"""
from __future__ import annotations

import json
import time

import pytest

from api import worker
from pipeline import overrides
from pipeline.object_aliases import DENIED, withheld_mapping
from pipeline.orchestrator import Document, RunOptions, run_document

REPORT = "Cozy Bear used SUNBURST against government targets."
# The LLM names the group APT29; the report writes its ATT&CK spelling "Cozy Bear".
LLM_ANSWER = {
    "threat_actors": ["APT29"], "malware_families": ["SUNBURST"], "tools": [],
    "ttps": [], "relationships": [], "ioc_associations": [], "targeted_sectors": [],
    "targeted_countries": [], "campaign_name": None, "course_of_action": [],
}
HELD = "no type established for this name"


@pytest.fixture(autouse=True)
def _offline(monkeypatch, mock_llm):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)
    mock_llm.return_value = json.dumps(LLM_ANSWER)
    overrides.reload()
    yield
    overrides.reload()


def _opts() -> RunOptions:
    return RunOptions(consensus=False, document_relations=False, llm_parallelism=1,
                      disabled=frozenset({"2f"}), verify_relationships=False, verify_ttps=False)


def _job(db, job_id: str = "j975", *, pipeline_mode: str = "full") -> str:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, pipeline_mode, report_text, created_at, "
                     "updated_at) VALUES (?,?,?,?,?,?,?)",
                     (job_id, "r.txt", "reviewing", pipeline_mode, REPORT, ts, ts))
        conn.commit()
    return job_id


def _run(job_id: str):
    """The pipeline run, storing its rows as a worker job does."""
    return run_document(Document(text=REPORT, original_filename="r.txt"), _opts(),
                        hooks=worker._WorkerHooks(job_id, None, time.monotonic()))


def _run_objects(result) -> list[dict]:
    return json.loads(result.bundle.serialize())["objects"]


def _final(job_id: str, mode: str | None = None) -> list[dict]:
    return json.loads(worker.re_run_final_stages(job_id, quick=True, mode=mode))["objects"]


def _aliases(objects: list[dict], name: str = "APT29") -> list[str] | None:
    # ADR-0142: APT29 (G0016) ships as an intrusion-set, not a threat-actor.
    actor = next((o for o in objects if o.get("type") in ("threat-actor", "intrusion-set")
                  and o.get("name") == name), None)
    return None if actor is None else actor.get("aliases")


def _set(db, job_id: str, value: str, **fields) -> None:
    sets = ", ".join(f"{k}=?" for k in fields)
    with db.get_conn() as conn:
        conn.execute(f"UPDATE entities SET {sets} WHERE job_id=? AND value=?", (*fields.values(), job_id, value))
        conn.commit()


def _add(db, job_id: str, value: str, *, accepted=None, held_reason=None) -> None:
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, held_reason, source) "
                     "VALUES (?,?,?,?,?,?,?)", (f"{job_id}-{value!r}-{accepted}-{held_reason}", job_id, value,
                                               "threat_actor", accepted, held_reason, "manual"))
        conn.commit()


def _deny(db, term: str, entity_type: str = "threat_actor") -> None:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entity_overrides (id, term, entity_type, action, status, created_at, updated_at) "
                     "VALUES (?,?,?,?,?,?,?)", (f"deny-{term}", term, entity_type, "deny", "active", ts, ts))
        conn.commit()
    overrides.reload()


def _ledger(db, job_id: str) -> list[dict]:
    with db.get_conn() as conn:
        row = conn.execute("SELECT bundle_ledger_json FROM jobs WHERE id=?", (job_id,)).fetchone()
    return json.loads(row["bundle_ledger_json"]).get("object_aliases", [])


def _reason(db, job_id: str, value: str = "Cozy Bear") -> list[str]:
    return [e.get("reason") for e in _ledger(db, job_id) if e["value"] == value]


# ── The run and the finalize agree, and what an analyst decides ─────────────────────────────

def _alias_map(objects: list[dict]) -> list[tuple]:
    return sorted((o["type"], o.get("name"), tuple(o["aliases"])) for o in objects if o.get("aliases"))


def test_the_text_spelling_ships_in_the_run_and_in_both_finalize_builds(temp_db):
    job = _job(temp_db)
    run = _run_objects(_run(job))
    assert _aliases(run) == ["Cozy Bear"]
    first, second = _final(job), _final(job)
    assert _alias_map(run) == _alias_map(first) == _alias_map(second)
    assert _alias_map(run) == [("intrusion-set", "APT29", ("Cozy Bear",))]   # ADR-0142


def test_rejecting_the_apt29_row_leaves_no_object_and_no_alias(temp_db):
    job = _job(temp_db)
    _run(job)
    _set(temp_db, job, "APT29", accepted=0)
    objects = _final(job)
    assert _aliases(objects) is None
    assert not any("Cozy Bear" in (o.get("aliases") or []) for o in objects)


def test_a_separate_rejected_cozy_bear_row_keeps_the_alias_out(temp_db):
    job = _job(temp_db)
    _run(job)
    _add(temp_db, job, "Cozy Bear", accepted=0)
    assert _aliases(_final(job)) is None
    assert _reason(temp_db, job) == ["rejected_by_analyst"]


def test_a_held_cozy_bear_row_keeps_the_alias_out(temp_db):
    job = _job(temp_db)
    _run(job)
    _add(temp_db, job, "Cozy Bear", held_reason=HELD)
    assert _aliases(_final(job)) is None
    assert _reason(temp_db, job) == ["held_for_review"]


def test_a_pending_cozy_bear_row_is_not_reviewed_in_reviewed_only_and_ships_in_all(temp_db):
    job = _job(temp_db)
    _run(job)
    _set(temp_db, job, "APT29", accepted=1)          # the actor is reviewed; the spelling is not
    _add(temp_db, job, "Cozy Bear")                  # pending: ships in `all`, not in `reviewed_only`
    assert _aliases(_final(job, mode="reviewed_only")) is None
    assert _reason(temp_db, job) == ["not_reviewed"]
    assert _aliases(_final(job, mode="all")) == ["Cozy Bear"]


def test_the_second_export_of_a_mode_names_the_same_withheld_rows(temp_db):
    job = _job(temp_db)
    _run(job)
    _set(temp_db, job, "APT29", accepted=1)
    _add(temp_db, job, "Cozy Bear")                  # pending: withheld in `reviewed_only` only
    exported = json.loads(worker.re_run_final_stages(job, quick=True, mode="reviewed_only", publish=False))
    assert _aliases(exported["objects"]) is None
    exported_all = json.loads(worker.re_run_final_stages(job, quick=True, mode="all", publish=False))
    assert _aliases(exported_all["objects"]) == ["Cozy Bear"]


def test_un_rejecting_brings_the_alias_back(temp_db):
    job = _job(temp_db)
    _run(job)
    _add(temp_db, job, "Cozy Bear", accepted=0)
    assert _aliases(_final(job)) is None
    assert _reason(temp_db, job) == ["rejected_by_analyst"]
    _set(temp_db, job, "Cozy Bear", accepted=1)
    assert _aliases(_final(job)) == ["Cozy Bear"]
    assert [e["outcome"] for e in _ledger(temp_db, job) if e["value"] == "Cozy Bear"] == ["emitted"]


def test_a_name_that_ships_in_one_row_and_is_rejected_in_another_is_refused(temp_db):
    job = _job(temp_db)
    _run(job)
    _add(temp_db, job, "Cozy Bear", accepted=1)      # ships: APT29 keeps its row
    _add(temp_db, job, "cozy bear", accepted=0)      # rejected: the same name, another spelling
    objects = _final(job)
    assert _aliases(objects) is None
    assert _actor(objects) is not None and _set_row_kept(temp_db, job, "Cozy Bear")
    assert _reason(temp_db, job) == ["rejected_by_analyst"]


def _actor(objects):
    return next((o for o in objects if o.get("type") in ("threat-actor", "intrusion-set")
                 and o.get("name") == "APT29"), None)   # ADR-0142


def _set_row_kept(db, job, value) -> bool:
    with db.get_conn() as conn:
        row = conn.execute("SELECT accepted FROM entities WHERE job_id=? AND value=? AND accepted=1",
                           (job, value)).fetchone()
    return row is not None


def test_a_name_stage_3t_held_keeps_its_alias_out_of_the_run_and_of_the_finalize(temp_db, monkeypatch):
    from pipeline import stage3_llm, stage3b_validate
    from pipeline.stage3_llm import EntityTypeReview
    # Stage 3t holds "Cozy Bear" (no citation types it): the verifier is wrapped to add that held
    # candidate to what the real pass decided, the rest of the pass runs as it does.
    monkeypatch.setattr(stage3_llm, "_TYPE_VERIFY_ENABLED", True)
    real_verify = stage3b_validate.verify_entity_types

    def holding(*args, **kwargs):
        ver = real_verify(*args, **kwargs)
        ver.held.append(EntityTypeReview(name="Cozy Bear", entity_type="threat_actor", reason=HELD))
        return ver

    monkeypatch.setattr(stage3b_validate, "verify_entity_types", holding)
    job = _job(temp_db)
    result = _run(job)
    assert _aliases(_run_objects(result)) is None
    assert [e.get("reason") for e in result.ledger["object_aliases"] if e["value"] == "Cozy Bear"] == [
        "held_for_review"]
    assert _aliases(_final(job)) is None
    assert _reason(temp_db, job) == ["held_for_review"]


def test_an_enrichment_job_refuses_a_name_the_analyst_rejected_on_a_baseline_row(temp_db):
    from pipeline import baseline_stix
    job = _job(temp_db, pipeline_mode="enrich")
    _run(job)
    _add(temp_db, job, "Cozy Bear", accepted=0)
    _set(temp_db, job, "Cozy Bear", enrichment_status=baseline_stix.BASELINE_ONLY,
         baseline_stix_id="malware--7a1e0c3d-0000-4000-8000-000000000002")
    assert _aliases(_final(job)) is None
    assert _reason(temp_db, job) == ["rejected_by_analyst"]


def test_a_name_rejected_and_held_keeps_the_first_reason_in_order(temp_db):
    job = _job(temp_db)
    _run(job)
    _add(temp_db, job, "Cozy Bear", held_reason=HELD)
    _add(temp_db, job, "Cozy Bear", accepted=0)
    _final(job)
    assert _reason(temp_db, job) == ["rejected_by_analyst"]


def test_blank_and_null_rows_name_nothing_and_do_not_refuse_anything(temp_db):
    job = _job(temp_db)
    _run(job)
    _add(temp_db, job, "", accepted=0)
    _add(temp_db, job, "   ", held_reason=HELD)
    assert _aliases(_final(job)) == ["Cozy Bear"]


# ── The deny list (ADR-0052): read whole, types included in the rows, not in the alias ──────

def test_a_denied_name_keeps_its_alias_out_even_when_only_the_text_holds_it(temp_db):
    job = _job(temp_db)
    _deny(temp_db, "Cozy Bear")                      # the LLM did not return it: the text holds it
    result = _run(job)
    assert _aliases(_run_objects(result)) is None
    assert [e.get("reason") for e in result.ledger["object_aliases"] if e["value"] == "Cozy Bear"] == ["denied"]
    assert _aliases(_final(job)) is None
    assert _reason(temp_db, job) == ["denied"]


def test_an_unreadable_deny_list_behaves_as_it_does_today(temp_db, monkeypatch):
    job = _job(temp_db)
    _deny(temp_db, "Cozy Bear")
    monkeypatch.setenv("ENTITY_OVERRIDES_ENABLED", "false")   # the list reads as empty, as on a failure
    overrides.reload()
    _run(job)
    assert _aliases(_final(job)) == ["Cozy Bear"]


def test_withheld_mapping_keeps_the_first_reason_whatever_the_order_and_skips_blank_names():
    pairs = [("Cozy Bear", "held_for_review"), ("Cozy Bear", "denied"), ("Cozy Bear", "not_reviewed"),
             ("", "rejected_by_analyst"), (None, "denied"), ("   ", "denied"), ("Other", DENIED)]
    assert withheld_mapping(pairs) == {"Cozy Bear": "denied", "Other": "denied"}
    assert withheld_mapping(reversed(pairs)) == withheld_mapping(pairs)
