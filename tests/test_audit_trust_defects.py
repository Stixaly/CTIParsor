"""Defects B1, B4 and B5 of the 2026-12-21 comparative audit, against an isolated schema.

B1 (#1360): no route hands out a bundle older than the review without saying so.
B4: a name the report only denies is held, not accepted automatically.
B5: a row the analyst corrected is the analyst's.
"""
from __future__ import annotations

import json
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
from pipeline.entity_negation import denied_presence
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


def test_a_denied_name_is_held_with_its_sentence_and_not_accepted(temp_db, monkeypatch):
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "0")
    job, text = _run_job(temp_db), DENIED + " WellMess was deployed."
    worker._save_entities(job, [_raw(n, text) for n in ("Mimikatz", "Emotet", "WellMess")],
                          LLMEnrichmentResult(), report_text=text)
    worker._apply_auto_accept(job)
    rows = {r["value"]: r for r in _rows(temp_db)}
    for name in ("Mimikatz", "Emotet"):
        assert rows[name]["accepted"] is None
        assert rows[name]["held_reason"] == decisions.DENIED_PRESENCE_REASON
        assert rows[name]["evidence_text"] == DENIED
        assert text[rows[name]["evidence_start"]:rows[name]["evidence_end"]] == name
    assert rows["WellMess"]["accepted"] == 1 and rows["WellMess"]["held_reason"] is None


def test_the_end_of_a_denied_relationship_still_ships_but_waits_for_the_analyst(temp_db, monkeypatch):
    """ADR-0119 ships "APT29 did not use Mimikatz" as a denied edge: holding its end would drop it."""
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "0")
    job, text = _run_job(temp_db), "The attackers did not use Mimikatz."
    rel = RelationshipExtracted(source_value="APT29", relationship_type="uses", target_value="Mimikatz",
                                confidence=0.9, evidence_text=text,
                                assertion=AssertionStatus(polarity=AssertionPolarity.DENIED))
    worker._save_entities(job, [_raw("Mimikatz", text)], LLMEnrichmentResult(relationships=[rel]), report_text=text)
    worker._apply_auto_accept(job)
    (row,) = _rows(temp_db)
    assert (row["accepted"], row["held_reason"], row["confidence"]) == (None, None, worker.LLM_NAME_CONFIDENCE)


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
