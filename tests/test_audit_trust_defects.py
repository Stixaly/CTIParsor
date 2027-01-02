"""Defects B1, B4 and B5 of the 2026-12-21 comparative audit, against an isolated schema.

B1 (#1360): no route hands out a bundle older than the review without saying so.
B4: a name the report only denies is held, not accepted automatically.
B5: a row the analyst corrected is the analyst's.
"""
from __future__ import annotations

import json
import time
from uuid import uuid4

import pytest

from api import worker
from models.schemas import (
    AssertionPolarity,
    AssertionStatus,
    EntityType,
    RawEntity,
)
from pipeline import decisions
from pipeline.entity_negation import denied_presence, hold_denied_names
from pipeline.object_mentions import entity_mentions
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
from tests.test_opencti_export import (  # noqa: F401 - pytest fixtures, used as arguments below
    BUNDLE_JSON,
    _add_destination,
    _add_job,
    dev_allowlist,
    token_file,
)

DENIED = "We did not observe Mimikatz on any host, and we found no evidence that Emotet was deployed."


# ── B4: reading the denial ───────────────────────────────────────────────────

@pytest.mark.parametrize(("name", "text"), [
    ("Mimikatz", DENIED),
    ("Emotet", DENIED),
    ("Emotet", "We did not observe Mimikatz, Cobalt Strike or Emotet."),
    ("Emotet", "Emotet was not observed in this intrusion."),
    ("Mimikatz", "The attackers did not use Mimikatz."),
    ("Emotet", "There was no evidence of Emotet on the host."),
])
def test_a_denied_name_is_read_as_denied(name, text):
    mention = denied_presence(name, entity_mentions(text, name))
    assert mention is not None and name in mention.sentence


@pytest.mark.parametrize(("name", "text"), [
    ("Emotet", "We did not observe Mimikatz, but Emotet was deployed."),
    ("Emotet", "We did not observe lateral movement in the Emotet intrusion."),
    ("Emotet", "The antivirus did not detect Emotet."),
    ("Emotet", "Emotet was not observed since 2021."),
    ("Emotet", "Emotet had not been seen before this campaign."),
    ("Emotet", "We found no evidence that Emotet is linked to TrickBot."),
    ("APT29", "We found no evidence linking Emotet to APT29."),
    ("Emotet", "We did not see Emotet drop TrickBot."),
    ("Mimikatz", "The actor used not only Mimikatz."),
    ("Mimikatz", "We did not observe Mimikatz at first. Later, Mimikatz dumped credentials."),
    ("Mimikatz", "APT29 used it."),
    ("TrickBot", "We found no evidence of Emotet, and TrickBot activity continued for weeks."),
    ("TrickBot", "We found no evidence of Emotet and TrickBot activity continued for weeks."),
    ("Mimikatz", "We did not detect Mimikatz being run from disk."),
    ("Emotet", "We did not observe Emotet during the first stage."),
    ("Mimikatz", "Mimikatz was not used to dump LSASS; ProcDump was."),
    ("Mimikatz", "Mimikatz was not detected by the antivirus."),
    ("Mimikatz", "Mimikatz was not found by the scanner."),
    ("Mimikatz", "Because of logging gaps we could not observe Mimikatz."),
])
def test_a_name_the_report_does_talk_about_is_not_denied(name, text):
    assert denied_presence(name, entity_mentions(text, name)) is None


def _run_job(db, job="j1"):
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
                     (job, "r.txt", "for_review", db.now_iso(), db.now_iso()))
        conn.commit()
    return job


def _rows(db, table="entities"):
    return db.get_conn().execute(f"SELECT * FROM {table} ORDER BY id").fetchall()


def _raw(name, text):
    return RawEntity(value=name, entity_type=EntityType.MALWARE, confidence=0.95, source="gazetteer",
                     mentions=entity_mentions(text, name))


def _extracted(db, monkeypatch, text, entities, llm):
    """The worker's own hook, between Stage 3 and Stage 4."""
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "0")
    job = _run_job(db)
    worker._WorkerHooks(job, None, time.monotonic()).extraction_ready(entities, llm, text)
    return {r["value"]: r for r in _rows(db)}


def test_a_denied_name_is_held_with_its_sentence_and_not_accepted(temp_db, monkeypatch):
    text = DENIED + " WellMess was deployed."
    llm = LLMEnrichmentResult(tools=["Mimikatz"], malware_families=["Emotet", "WellMess"], campaign_name="Emotet")
    entities = [_raw("Emotet", text), _raw("WellMess", text)]
    rows = _extracted(temp_db, monkeypatch, text, entities, llm)
    for name in ("Mimikatz", "Emotet"):
        assert rows[name]["accepted"] is None
        assert rows[name]["held_reason"] == decisions.DENIED_PRESENCE_REASON
        assert rows[name]["evidence_text"] == DENIED
        assert text[rows[name]["evidence_start"]:rows[name]["evidence_end"]] == DENIED
    # One row per source: the detector's, above the auto-accept level, and the LLM's, below it.
    wellmess = {r["source"]: (r["accepted"], r["held_reason"]) for r in _rows(temp_db) if r["value"] == "WellMess"}
    assert wellmess == {"gazetteer": (1, None), "llm": (None, None)}
    # What Stage 4 is given afterwards: the same objects, without the held names.
    assert [e.value for e in entities] == ["WellMess"]
    assert (llm.tools, llm.malware_families, llm.campaign_name) == ([], ["WellMess"], None)


def test_the_bundle_of_the_run_leaves_the_denied_name_out(temp_db, monkeypatch, tmp_path, mock_llm):
    """The bundle a run stores is stamped current, so it must agree with the held row."""
    from pipeline import orchestrator
    text = DENIED + " APT29 deployed WellMess."
    path = tmp_path / "r.txt"
    path.write_text(text, encoding="utf-8")
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "0")
    mock_llm.return_value = json.dumps({
        "tools": ["Mimikatz"], "malware_families": ["Emotet", "WellMess"], "threat_actors": ["APT29"]})
    job = _run_job(temp_db)
    result = orchestrator.run_document(
        orchestrator.Document(file_path=str(path), original_filename="r.txt"),
        orchestrator.RunOptions.from_env(), worker._WorkerHooks(job, None, time.monotonic()))
    names = {o.get("name") for o in json.loads(result.bundle.serialize())["objects"]}
    assert "WellMess" in names and not {"Mimikatz", "Emotet"} & names
    held = {e["value"] for e in result.ledger["entities"] if e["outcome"] == "held"}
    assert {"Mimikatz", "Emotet"} <= held


def test_the_end_of_a_denied_relationship_still_ships_but_waits_for_the_analyst(temp_db, monkeypatch):
    """ADR-0119 ships "APT29 did not use Mimikatz" as a denied edge: holding its end would drop it."""
    text = "The attackers did not use Mimikatz."
    rel = RelationshipExtracted(source_value="APT29", relationship_type="uses", target_value="Mimikatz",
                                confidence=0.9, evidence_text=text,
                                assertion=AssertionStatus(polarity=AssertionPolarity.DENIED))
    row = _extracted(temp_db, monkeypatch, text, [_raw("Mimikatz", text)],
                     LLMEnrichmentResult(relationships=[rel]))["Mimikatz"]
    assert (row["accepted"], row["held_reason"], row["confidence"]) == (None, None, worker.LLM_NAME_CONFIDENCE)


def test_a_name_of_the_analysts_own_bundle_is_not_held():
    llm = LLMEnrichmentResult(malware_families=["Emotet"])
    hold_denied_names([], llm, DENIED, "why", keep=lambda name, etype: (name, etype) == ("Emotet", "malware"))
    assert llm.malware_families == ["Emotet"] and llm.entity_review == []


def test_a_name_split_by_a_line_break_still_counts_as_a_mention():
    llm = LLMEnrichmentResult(tools=["Cobalt Strike"])
    hold_denied_names([], llm, "We did not observe Cobalt Strike. Later the actor deployed Cobalt\nStrike.", "why")
    assert llm.tools == ["Cobalt Strike"] and llm.entity_review == []


def test_a_name_accepted_on_the_parent_job_is_not_held_again(temp_db, monkeypatch):
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "0")
    parent, job = _run_job(temp_db, "p1"), _run_job(temp_db, "j2")
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, decision_origin) "
                     "VALUES ('e1',?,'Emotet','malware',1,'human')", (parent,))
        conn.execute("UPDATE jobs SET parent_job_id=?, inherit_decisions=1 WHERE id=?", (parent, job))
        conn.commit()
    llm = LLMEnrichmentResult(malware_families=["Emotet"], tools=["Mimikatz"])
    worker._WorkerHooks(job, None, time.monotonic()).extraction_ready([], llm, DENIED)
    assert (llm.malware_families, llm.tools) == (["Emotet"], [])
    rows = {r["value"]: r for r in _rows(temp_db) if r["job_id"] == job}
    assert (rows["Emotet"]["accepted"], rows["Emotet"]["decision_origin"]) == (1, "inherited")


def test_a_name_on_the_deny_list_is_left_to_the_deny_list(temp_db, monkeypatch):
    monkeypatch.setattr("pipeline.overrides.is_denied", lambda name, etype: name == "Emotet")
    llm = LLMEnrichmentResult(malware_families=["Emotet"])
    worker._WorkerHooks(_run_job(temp_db), None, time.monotonic()).extraction_ready([], llm, DENIED)
    assert llm.entity_review == []


# ── B5: a correction is a reading ────────────────────────────────────────────

def _entity(db, job, *, accepted=1, origin="auto_policy", held=None):
    eid = str(uuid4())
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, confidence, accepted, source, "
                     "decision_origin, held_reason) VALUES (?,?,?,?,?,?,?,?,?)",
                     (eid, job, "WellMess", "malware", 0.95, accepted, "llm", origin, held))
        conn.commit()
    return eid


@pytest.mark.parametrize("patch", [{"entity_type": "tool"}, {"value": "WellMail"}, {"mitre_id": "S0514"}])
def test_correcting_an_entity_makes_it_the_analysts(temp_db, temp_db_client, patch):
    job = _run_job(temp_db)
    eid = _entity(temp_db, job)
    body = temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json=patch).json()
    assert body["accepted"] is True and body["decision_origin"] in decisions.HUMAN_ORIGINS
    (row,) = _rows(temp_db)
    assert decisions.review_class(row) == decisions.REVIEW_HUMAN
    journal = temp_db.get_conn().execute("SELECT * FROM review_decisions WHERE target_id=?", (eid,)).fetchall()
    assert [j["origin"] for j in journal] == [decisions.HUMAN_BULK]


@pytest.mark.parametrize(("state", "patch"), [
    ({"accepted": 1}, {"entity_type": "malware"}),                                         # changes nothing
    ({"accepted": 1, "origin": "human"}, {"entity_type": "tool"}),                         # already theirs
    ({"accepted": None, "origin": None}, {"entity_type": "tool"}),                         # still to decide
    ({"accepted": 0, "origin": "human"}, {"entity_type": "tool"}),                         # stays rejected
    ({"accepted": None, "origin": None, "held": "no type established for this name"}, {"entity_type": "tool"}),
])
def test_an_edit_that_is_no_acceptance_leaves_the_decision(temp_db, temp_db_client, state, patch):
    job = _run_job(temp_db)
    eid = _entity(temp_db, job, **state)
    before = _rows(temp_db)[0]
    assert temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json=patch).status_code == 200
    after = _rows(temp_db)[0]
    assert (after["accepted"], after["decision_origin"]) == (before["accepted"], before["decision_origin"])


@pytest.mark.parametrize(("accepted", "patch", "expected"), [
    (1, {"relationship_type": "targets"}, (1, decisions.HUMAN_BULK)),
    (1, {"start_time": "2026-03-01T00:00:00Z"}, (1, decisions.HUMAN_BULK)),
    (1, {"relationship_type": "uses"}, (1, "default")),
    (0, {"relationship_type": "targets"}, (0, "default")),
])
def test_correcting_a_relationship(temp_db, temp_db_client, accepted, patch, expected):
    job = _run_job(temp_db)
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, accepted, "
                     "decision_origin) VALUES (?,?,?,?,?,?,?)", ("r1", job, "A", "uses", "B", accepted, "default"))
        conn.commit()
    resp = temp_db_client.patch(f"/api/jobs/{job}/relationships/r1", json=patch)
    assert resp.status_code == 200, resp.text
    (row,) = _rows(temp_db, "relationships")
    assert (row["accepted"], row["decision_origin"]) == expected


def test_a_rejection_landing_during_a_correction_is_kept(temp_db, temp_db_client, monkeypatch):
    job = _run_job(temp_db)
    eid = _entity(temp_db, job)
    real = decisions.edit_confirms

    def rejected_meanwhile(row):
        with temp_db.get_conn() as conn:
            decisions.record(conn, "entity", "id=?", (eid,), accepted=False, origin="human", decided_at="2026-01-01")
            conn.commit()
        return real(row)

    monkeypatch.setattr(decisions, "edit_confirms", rejected_meanwhile)
    assert temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"value": "WellMail"}).status_code == 200
    (row,) = _rows(temp_db)
    assert (row["value"], row["accepted"], row["decision_origin"]) == ("WellMail", 0, "human")


# ── B1: a stale bundle does not leave ────────────────────────────────────────

@pytest.mark.parametrize("path", ["export/opencti", "export/opencti/preview", "push/taxii"])
def test_a_push_refuses_a_bundle_older_than_the_review(temp_db, temp_db_client, dev_allowlist, token_file, path):  # noqa: F811
    _add_destination(temp_db, "opencti", "http://127.0.0.1:9")
    _add_job(temp_db, "j1", bundle_json=BUNDLE_JSON, bundle_validation="validated", tlp_level="GREEN")
    _entity(temp_db, "j1")                                    # moves review_revision past the bundle's
    assert temp_db_client.get("/api/jobs/j1/bundle/status").json()["bundle_stale"] is True
    resp = temp_db_client.post(f"/api/jobs/j1/{path}", json={"destination": "opencti"})
    assert resp.status_code == 409, resp.text
    assert "older than the review" in json.dumps(resp.json())
    assert temp_db.get_conn().execute("SELECT COUNT(*) FROM export_jobs").fetchone()[0] == 0


def test_an_export_named_by_its_mode_is_built_from_the_current_rows(temp_db, temp_db_client):
    job = _run_job(temp_db)
    eid = _entity(temp_db, job)
    worker.re_run_final_stages(job, quick=True, mode="all")
    names = lambda r: [o["name"] for o in r.json()["objects"] if o["type"] == "malware"]  # noqa: E731
    assert names(temp_db_client.get(f"/api/jobs/{job}/bundle?mode=all")) == ["WellMess"]
    temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": False})
    assert names(temp_db_client.get(f"/api/jobs/{job}/bundle?mode=all")) == []


def test_a_finalize_that_succeeds_clears_an_earlier_failed_rebuild(temp_db, temp_db_client):
    job = _run_job(temp_db)
    _entity(temp_db, job)
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO rebuild_jobs (job_id, requested_revision, status, attempts, quick, created_at) "
                     "VALUES (?,0,'failed',3,1,?)", (job, temp_db.now_iso()))
        conn.commit()
    assert temp_db_client.post(f"/api/jobs/{job}/finalize?sync=1").status_code == 200
    assert temp_db_client.get(f"/api/jobs/{job}/bundle/status").json()["bundle_stale"] is False


# ── #1874: the stored bundle says when it is older than the review ───────────

def test_the_stored_bundle_says_when_it_is_older_than_the_review(temp_db, temp_db_client):
    job = _run_job(temp_db)
    eid = _entity(temp_db, job)
    worker.re_run_final_stages(job, quick=True, mode="all")
    assert temp_db_client.get(f"/api/jobs/{job}/bundle").headers["X-Bundle-Stale"] == "false"
    temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": False})
    resp = temp_db_client.get(f"/api/jobs/{job}/bundle")
    assert resp.status_code == 200 and resp.headers["X-Bundle-Stale"] == "true"


def test_a_matching_etag_does_not_hide_that_the_stored_bundle_is_stale(temp_db, temp_db_client):
    job = _run_job(temp_db)
    eid = _entity(temp_db, job)
    worker.re_run_final_stages(job, quick=True, mode="all")
    etag = temp_db_client.get(f"/api/jobs/{job}/bundle").headers["ETag"]
    fresh = temp_db_client.get(f"/api/jobs/{job}/bundle", headers={"If-None-Match": etag})
    assert fresh.status_code == 304 and fresh.headers["X-Bundle-Stale"] == "false"
    temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": False})
    stale = temp_db_client.get(f"/api/jobs/{job}/bundle", headers={"If-None-Match": etag})
    assert stale.status_code == 304 and stale.headers["X-Bundle-Stale"] == "true"


def test_an_export_built_for_a_mode_is_never_stale(temp_db, temp_db_client):
    job = _run_job(temp_db)
    eid = _entity(temp_db, job)
    worker.re_run_final_stages(job, quick=True, mode="all")
    temp_db_client.patch(f"/api/jobs/{job}/entities/{eid}", json={"accepted": False})
    resp = temp_db_client.get(f"/api/jobs/{job}/bundle?mode=all")
    assert resp.status_code == 200 and resp.headers["X-Bundle-Stale"] == "false"
