"""A finished job is not started again, a held link is not accepted by a group, prompts keep their question
(#1563, #1572, #1593, #1601)."""
import logging
from types import SimpleNamespace

import pytest

from api import worker
from pipeline import decisions, llm_stats
from pipeline import stage3_llm as s3


def _job(db, status, worker_id="w1", job_id="j1563"):
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, worker_id, report_text, created_at, updated_at) "
                     "VALUES (?,?,?,?,?,?,?)", (job_id, "r.txt", status, worker_id, "APT29 used X.",
                                               db.now_iso(), db.now_iso()))
        conn.commit()
    return job_id


@pytest.mark.parametrize("status", ["failed", "completed", "cancelled"])
def test_a_finished_job_is_never_stamped_back_to_processing(temp_db, monkeypatch, status):
    job = _job(temp_db, status)
    monkeypatch.setattr(worker, "run_document", lambda *a, **k: pytest.fail("the run started"))
    worker._run_pipeline(job, "missing.txt", "r.txt", "w1")
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT status FROM jobs WHERE id=?", (job,)).fetchone()["status"] == status


def _held_link(db, job, held):
    with db.get_conn() as conn:
        conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
                     "confidence, accepted, held_reason) VALUES (?,?,?,?,?,?,NULL,?)",
                     ("r1", job, "APT29", "uses", "X", 0.9, held))
        conn.commit()


def test_a_link_held_after_the_check_is_not_accepted_by_a_group(temp_db, temp_db_client, monkeypatch):
    job = _job(temp_db, "reviewing", None)
    _held_link(temp_db, job, "verification call failed")
    monkeypatch.setattr(decisions, "held_from_bulk_accept", lambda *a: False)   # the worker held it since that read
    url = f"/api/jobs/{job}/relationships/r1"
    answer = temp_db_client.patch(url, json={"accepted": True, "decision_origin": "human_bulk"})
    assert answer.status_code == 409 and "verification call failed" in answer.json()["detail"]
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT accepted FROM relationships WHERE id='r1'").fetchone()["accepted"] is None
    assert temp_db_client.patch(url, json={"accepted": True}).status_code == 200      # its own card
    assert temp_db_client.patch(url, json={"accepted": True, "decision_origin": "human_bulk"}).status_code == 200


def test_a_group_accept_takes_a_link_that_is_not_held_and_404s_on_an_unknown_one(temp_db, temp_db_client):
    job = _job(temp_db, "reviewing", None)
    _held_link(temp_db, job, None)
    body = {"accepted": True, "decision_origin": "human_bulk"}
    assert temp_db_client.patch(f"/api/jobs/{job}/relationships/r1", json=body).json()["accepted"] is True
    assert temp_db_client.patch(f"/api/jobs/{job}/relationships/none", json=body).status_code == 404


def test_an_answer_without_choices_is_a_failed_request():
    calls = []
    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(
        create=lambda **k: calls.append(k) or SimpleNamespace(choices=[], usage=None))))
    before = llm_stats.snapshot()
    assert s3._call_openai_compatible(client, "m", "s", "u", "Gemini") == ""
    assert llm_stats.delta(before, llm_stats.snapshot())["provider_failures"] == 1
    assert llm_stats.last_call_failed()
    assert len(calls) == 1                                                    # a refusal is not retried


_FIELDS = ("doc_context", "detected_ioc_entities", "detected_gazetteer_entities", "detected_semantic_ttps",
           "coref_notes")


def _fields(**long):
    return {**dict.fromkeys(_FIELDS, "None"), **long}


def test_lists_that_fill_the_prompt_leave_its_chunk_and_its_question(caplog):
    names = "\n".join(f"- [malware] Family{n:05d}" for n in range(3000))
    text = "APT29 used WellMess. " * 200
    with caplog.at_level(logging.WARNING):
        fields = s3._fit_prompt_lists(s3._USER_PROMPT_TEMPLATE, text, 32_000,
                                      _fields(detected_gazetteer_entities=names, doc_context="Actor: APT29"))
    prompt, _ = s3.fit_report(s3._USER_PROMPT_TEMPLATE, text, 32_000, **fields)
    assert len(prompt) <= 32_000 and text in prompt
    assert prompt.endswith(s3._USER_PROMPT_TEMPLATE.format(text="", **_fields())[-200:])
    assert fields["doc_context"] == "Actor: APT29"                            # a short section is kept whole
    kept = fields["detected_gazetteer_entities"].split("\n")
    assert kept[:-1] == names.split("\n")[:len(kept) - 1] and len(kept) > 100
    assert kept[-1] == f"  ... and {3000 - len(kept) + 1} more lines (omitted to keep prompt size manageable)"
    assert "detected_gazetteer_entities" in caplog.text


def test_one_line_longer_than_its_share_keeps_its_start():
    context = "Malware: " + ", ".join(f"Family{n:05d}" for n in range(5000))
    text = "APT29 used WellMess."
    fields = s3._fit_prompt_lists(s3._USER_PROMPT_TEMPLATE, text, 32_000, _fields(doc_context=context))
    first, note = fields["doc_context"].split("\n")
    assert context.startswith(first) and len(first) > 10_000 and note.startswith("  ... and 1 more")
    assert len(s3.fit_report(s3._USER_PROMPT_TEMPLATE, text, 32_000, **fields)[0]) <= 32_000


@pytest.mark.parametrize("limit", [3_000, 100])
def test_a_limit_below_the_template_still_answers(limit):
    fields = s3._fit_prompt_lists(s3._USER_PROMPT_TEMPLATE, "APT29 used WellMess.", limit,
                                  _fields(doc_context="x\n" * 500))
    assert len(fields["doc_context"]) < 100


def test_lists_that_fit_are_sent_as_they_are():
    fields = _fields(detected_gazetteer_entities="- [malware] WellMess")
    assert s3._fit_prompt_lists(s3._USER_PROMPT_TEMPLATE, "APT29 used WellMess.", 32_000, fields) == fields
