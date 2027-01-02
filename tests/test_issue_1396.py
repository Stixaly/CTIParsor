"""#1396 — an entity created from a selection keeps the passage the analyst read."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

import api.db as db
from pipeline.object_mentions import MENTION_CAP

# The recipe shared with #1411 and #1412: a name in several paragraphs, its second
# occurrence after an astral character and a defanged value.
REPORT = (
    "Orion was seen in May.\n\n"
    "Été 𝒜𝒜 — the loader calls evil[.]example.com. Then Orion came back in June.\n\n"
    "It dropped a file\nnamed\nstage two. ORION left in July."
)


@pytest.fixture()
def client(temp_db):
    from api.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture()
def job(temp_db) -> str:
    return _job(REPORT)


def _job(text: str | None) -> str:
    job_id = str(uuid4())
    now = datetime.now(timezone.utc).isoformat()
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
                     "VALUES (?, 'r.txt', 'for_review', ?, ?, ?)", (job_id, text, now, now))
        conn.commit()
    return job_id


def _selection(text: str, nth: int = 0, report: str = REPORT) -> dict:
    start = -1
    for _ in range(nth + 1):
        start = report.index(text, start + 1)
    return {"start": start, "end": start + len(text), "text": text}


def _create(client, job: str, value: str, etype: str = "malware", **extra):
    return client.post(f"/api/jobs/{job}/entities", json={"value": value, "entity_type": etype, **extra})


def _rows(client, job: str) -> list[dict]:
    return client.get(f"/api/jobs/{job}/entities").json()


def test_the_second_occurrence_is_the_first_mention(client, job):
    chosen = _selection("Orion", 1)
    created = _create(client, job, "Orion", selection=chosen)
    assert created.status_code == 200, created.text
    first, *others = created.json()["mentions"]
    assert (first["start"], first["end"]) == (chosen["start"], chosen["end"])
    assert first["sentence"] == "Then Orion came back in June."
    # The others stay known, so the reader still marks every occurrence.
    assert [REPORT[m["start"]:m["end"]] for m in others] == ["Orion", "ORION"]
    assert _rows(client, job)[0]["mentions"] == created.json()["mentions"]


def test_the_passage_stays_the_proof_of_a_normalised_name(client, job):
    chosen = _selection("evil[.]example.com")
    mentions = _create(client, job, "evil.example.com", "domain", selection=chosen).json()["mentions"]
    assert [(m["start"], m["end"]) for m in mentions] == [(chosen["start"], chosen["end"])]

    chosen = _selection("dropped a file")
    created = _create(client, job, "Ingress Tool Transfer", "ttp", mitre_id="T1105", selection=chosen).json()
    assert created["mitre_id"] == "T1105"
    assert [REPORT[m["start"]:m["end"]] for m in created["mentions"]] == ["dropped a file"]


def test_a_selection_over_several_lines_and_sentences(client, job):
    over_lines = _selection("a file\nnamed\nstage two")
    [mention] = _create(client, job, "stage two dropper", selection=over_lines).json()["mentions"]
    assert "a file named stage two" in mention["sentence"]
    over_sentences = _selection("evil[.]example.com. Then Orion")
    [mention] = _create(client, job, "a chain", selection=over_sentences).json()["mentions"]
    assert mention["sentence"] == "evil[.]example.com. Then Orion"


@pytest.mark.parametrize("shift", [-1, 1, 10_000])
def test_a_stale_selection_is_refused_and_nothing_is_written(client, job, shift):
    chosen = _selection("Orion", 1)
    stale = {**chosen, "start": chosen["start"] + shift, "end": chosen["end"] + shift}
    answer = _create(client, job, "Orion", selection=stale)
    assert answer.status_code == 409
    assert "select it again" in answer.json()["detail"]
    assert _rows(client, job) == []


def test_utf16_offsets_are_not_taken_for_characters(client, job):
    """What a browser counts: two units for each of the two astral characters."""
    chosen = _selection("Orion", 1)
    utf16 = len(REPORT[:chosen["start"]].encode("utf-16-le")) // 2
    assert utf16 == chosen["start"] + 2
    assert _create(client, job, "Orion", selection={
        "start": utf16, "end": utf16 + 5, "text": "Orion"}).status_code == 409


def test_a_report_without_text_and_an_unknown_job(client, temp_db):
    chosen = {"start": 0, "end": 5, "text": "Orion"}
    assert _create(client, _job(None), "Orion", selection=chosen).status_code == 409
    assert _create(client, str(uuid4()), "Orion", selection=chosen).status_code == 404


@pytest.mark.parametrize("selection", [
    {"start": 0, "end": 4, "text": "Orion"}, {"start": 5, "end": 0, "text": "Orion"},
    {"start": -1, "end": 4, "text": "Orion"}, {"start": 0, "end": 0, "text": ""},
    {"start": 22, "end": 24, "text": "\n\n"}, {"start": 0, "end": 5}, {"start": 0, "end": 1, "text": "\x00"},
])
def test_a_malformed_selection_is_a_422(client, job, selection):
    assert _create(client, job, "Orion", selection=selection).status_code == 422
    assert _rows(client, job) == []


def test_without_a_selection_nothing_changes(client, job):
    created = _create(client, job, "Orion")
    assert created.status_code == 200
    assert created.json()["mentions"] == []
    with db.get_conn() as conn:
        assert conn.execute("SELECT mentions_json FROM entities").fetchone()["mentions_json"] is None


def test_the_stored_sentence_stays_bounded(client, temp_db):
    text = "word " * 200 + "Orion " + "word " * 200 + "end. Another. End."
    job = _job(text)
    [mention] = _create(client, job, "Orion", selection=_selection("Orion", 0, text)).json()["mentions"]
    assert " Orion " in mention["sentence"] and len(mention["sentence"]) <= 402
    chosen = {"start": 0, "end": len(text), "text": text}
    [mention] = _create(client, job, "a report", selection=chosen).json()["mentions"]
    assert mention["sentence"].startswith("word word") and len(mention["sentence"]) <= 401


def test_the_number_of_mentions_stays_capped(client, temp_db):
    text = "Orion. " * (MENTION_CAP + 30)
    last = _selection("Orion", MENTION_CAP + 25, text)
    mentions = _create(client, _job(text), "Orion", selection=last).json()["mentions"]
    assert len(mentions) == MENTION_CAP
    assert mentions[0]["start"] == last["start"]


def test_the_proof_survives_a_decision_a_rename_and_a_rebuild(client, job):
    from api.worker import re_run_final_stages

    chosen = _selection("Orion", 1)
    created = _create(client, job, "Orion", selection=chosen).json()
    url = f"/api/jobs/{job}/entities/{created['id']}"
    assert client.patch(url, json={"accepted": True}).status_code == 200
    renamed = client.patch(url, json={"value": "Orion Loader"}).json()
    assert renamed["mentions"] == created["mentions"]

    re_run_final_stages(job, quick=True)
    [row] = _rows(client, job)
    assert row["mentions"] == created["mentions"]
    bundle = client.get(f"/api/jobs/{job}/bundle").json()
    [malware] = [o for o in bundle["objects"] if o["type"] == "malware"]
    assert malware["name"] == "Orion Loader"
    first = malware["x_ctiparsor_mentions"][0]
    assert (first["start"], first["end"]) == (chosen["start"], chosen["end"])
    assert json.dumps(bundle).count("Then Orion came back in June.") >= 1
