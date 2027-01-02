"""#1511: a report whose passages the model failed to read is re-run on those passages only (ADR-0160).

The parent keeps the answers it got in `<job>_stage3.answers.json`.  The child starts from a copy of them, marked
`only_missing`, and asks the model only for what the copy lacks.  The parent is never touched.
"""
from __future__ import annotations

import json
import logging
from uuid import uuid4

import pytest

from api import worker
from api.db import EVENT_DONE
from api.paths import output_dir, uploads_dir
from pipeline import stage3_llm
from pipeline.orchestrator import FileCheckpoint, PassagesChanged, RunOptions
from pipeline.stage3_llm import LLMEnrichmentResult


@pytest.fixture(autouse=True)
def _reset_limiter():
    import api.main
    api.main.limiter.reset()
    yield


@pytest.fixture(autouse=True)
def _egress_open():
    """Overrides the conftest fixture: the real rule on what a marked report may be sent to."""


def _answers_file(job_id: str):
    return FileCheckpoint(worker._checkpoint_path(job_id), job_id).answers_path


def _write_checkpoint(path, *, only_missing=True, **changes):
    data = {"job_id": "j", "fingerprint": "f", "total_chunks": 3, "saved_at": "",
            "chunks": {"1": LLMEnrichmentResult().model_dump_json()}, "tally": {}, **changes}
    if only_missing:
        data["only_missing"] = True
    path.write_text(json.dumps(data), encoding="utf-8")


# ── FileCheckpoint ───────────────────────────────────────────────────────────


def test_the_answers_sit_beside_the_checkpoint(tmp_path):
    assert FileCheckpoint(tmp_path / "j_stage3.ckpt.json", "j").answers_path == tmp_path / "j_stage3.answers.json"


def test_keep_answers_writes_the_passages_and_clear_leaves_them(tmp_path):
    checkpoint = FileCheckpoint(tmp_path / "j_stage3.ckpt.json", "j")
    checkpoint.keep_answers("f", 3, {1: LLMEnrichmentResult()}, {"counts": {"x": 1}})
    data = json.loads(checkpoint.answers_path.read_text(encoding="utf-8"))
    assert set(data["chunks"]) == {"1"} and data["tally"] == {"counts": {"x": 1}}
    assert "only_missing" not in data
    checkpoint.clear()
    assert checkpoint.answers_path.exists()


def test_keep_answers_is_removed_when_the_job_is_no_longer_owned(tmp_path):
    """A cancel that lands between the check and the write: the file goes, and nothing is raised."""
    checkpoint = FileCheckpoint(tmp_path / "j_stage3.ckpt.json", "j", may_write=lambda: False)
    checkpoint.keep_answers("f", 3, {1: LLMEnrichmentResult()}, {})
    assert not checkpoint.answers_path.exists()
    assert not checkpoint.answers_path.with_suffix(".tmp").exists()


def test_keep_answers_stays_while_the_job_is_owned(tmp_path):
    checkpoint = FileCheckpoint(tmp_path / "j_stage3.ckpt.json", "j", may_write=lambda: True)
    checkpoint.keep_answers("f", 3, {1: LLMEnrichmentResult()}, {})
    assert checkpoint.answers_path.exists()


def test_a_failed_answers_write_does_not_stop_the_stage(tmp_path, monkeypatch):
    def full_disk(self, target):
        raise OSError("disk full")

    monkeypatch.setattr(type(tmp_path), "replace", full_disk)
    FileCheckpoint(tmp_path / "j_stage3.ckpt.json", "j").keep_answers("f", 3, {1: LLMEnrichmentResult()}, {})
    assert list(tmp_path.iterdir()) == []


def test_a_damaged_partial_file_is_refused_not_a_whole_rerun(tmp_path):
    path = tmp_path / "j_stage3.ckpt.json"
    path.write_text('{"only_missing": true, "job_id": "j", "chu', encoding="utf-8")
    with pytest.raises(PassagesChanged):
        FileCheckpoint(path, "j").load("f", 3)


def test_a_resumed_file_is_read_when_it_is_the_same_run(tmp_path):
    path = tmp_path / "j_stage3.ckpt.json"
    _write_checkpoint(path)
    assert set(FileCheckpoint(path, "j").load("f", 3)[0]) == {1}


@pytest.mark.parametrize("changes", [
    {"fingerprint": "g"}, {"total_chunks": 4}, {"job_id": "k"}, {"chunks": {"1": "not json"}},
])
def test_a_resumed_file_of_another_run_is_refused_not_ignored(tmp_path, changes):
    path = tmp_path / "j_stage3.ckpt.json"
    _write_checkpoint(path, **changes)
    with pytest.raises(PassagesChanged, match="re-run the whole report"):
        FileCheckpoint(path, "j").load("f", 3)


def test_without_the_key_another_run_is_still_ignored(tmp_path):
    path = tmp_path / "j_stage3.ckpt.json"
    _write_checkpoint(path, only_missing=False, fingerprint="g")
    assert FileCheckpoint(path, "j").load("f", 3) == ({}, "")


def test_save_keeps_the_key_of_a_resumed_run(tmp_path):
    path = tmp_path / "j_stage3.ckpt.json"
    _write_checkpoint(path)
    checkpoint = FileCheckpoint(path, "j")
    checkpoint.load("f", 3)
    checkpoint.save("f", 3, {1: LLMEnrichmentResult()})
    assert json.loads(path.read_text(encoding="utf-8"))["only_missing"] is True


@pytest.mark.parametrize("only_missing", [False, True])
def test_an_answer_that_cannot_be_read_is_never_quoted_in_a_log(tmp_path, caplog, only_missing):
    """A pydantic error quotes the value it refuses: here a sentence of the report."""
    path = tmp_path / "j_stage3.ckpt.json"
    path.write_text(json.dumps({"job_id": "j", "fingerprint": "f", "total_chunks": 1, "only_missing": only_missing,
                                "chunks": {"0": json.dumps({"threat_actors": "Secret Victim Corp"})}}),
                    encoding="utf-8")
    try:
        assert FileCheckpoint(path, "j").load("f", 1) == ({}, "")
    except PassagesChanged:
        assert only_missing
        logging.getLogger("test").exception("the run failed")
    assert caplog.text
    assert "Secret Victim" not in caplog.text


def test_passages_changed_is_a_runtime_error():
    assert issubclass(PassagesChanged, RuntimeError)


# ── Stage 3: the child asks only for what is missing ─────────────────────────


@pytest.fixture()
def text(sample_cti_text) -> str:
    return "\n\n".join(f"Section {i}. " + (sample_cti_text + " ") * 8 for i in range(6))


@pytest.fixture()
def report(temp_db, monkeypatch):
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)
    options = RunOptions(consensus=False, document_relations=True, llm_parallelism=1, checkpoint_every=50,
                         verify_relationships=False, verify_ttps=False, disabled=frozenset({"2f"}))
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "0")
    monkeypatch.setattr(stage3_llm, "_PROVIDER", "anthropic")
    monkeypatch.setattr(RunOptions, "from_env", classmethod(lambda cls, **kw: options))
    return temp_db


def _queued(db, job_id: str, text: str, owner: str = "w1") -> None:
    uploads_dir().mkdir(parents=True, exist_ok=True)
    (uploads_dir() / f"{job_id}.txt").write_text(text, encoding="utf-8")
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, worker_id, tlp_level, created_at, updated_at) "
                     "VALUES (?,?,?,?,?,?,?)", (job_id, "r.txt", "queued", owner, "green", db.now_iso(), db.now_iso()))
        conn.commit()


def _run(job_id: str, owner: str = "w1") -> None:
    worker._run_pipeline(job_id, str(uploads_dir() / f"{job_id}.txt"), "r.txt", owner)


def _requeue(db, job_id: str, owner: str) -> None:
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET status='queued', worker_id=?, bundle_json=NULL WHERE id=?", (owner, job_id))
        conn.commit()


def _stage(db, job_id: str, stage: str) -> dict:
    with db.get_conn() as conn:
        config = json.loads(conn.execute("SELECT run_config_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0])
    return next(s for s in config["stage_report"] if s["stage"] == stage)


def _stored(db, job_id: str) -> tuple:
    with db.get_conn() as conn:
        entities = [tuple(r) for r in conn.execute(
            "SELECT entity_type, value, source, confidence, accepted FROM entities WHERE job_id=? "
            "ORDER BY 1, 2, 3", (job_id,))]
        links = [tuple(r) for r in conn.execute(
            "SELECT source_value, relationship_type, target_value, accepted FROM relationships WHERE job_id=? "
            "ORDER BY 1, 2, 3", (job_id,))]
        row = conn.execute("SELECT status, bundle_json FROM jobs WHERE id=?", (job_id,)).fetchone()
    objects = json.loads(row["bundle_json"])["objects"] if row["bundle_json"] else []
    types = sorted((o["type"], o.get("name") or o.get("value") or o.get("pattern") or "") for o in objects)
    return row["status"], entities, links, types


@pytest.fixture()
def asked(monkeypatch):
    """The passages sent to the model."""
    passages = []
    enrich = stage3_llm.enrich_chunk

    def counted(text, *args, **kwargs):
        passages.append(text)
        return enrich(text, *args, **kwargs)

    monkeypatch.setattr(stage3_llm, "enrich_chunk", counted)
    return passages


def _answer_from(mock_llm, mock_llm_response, *, fail_section_0: bool) -> None:
    """Section 0 gets an unreadable answer when `fail_section_0`; Section 5 gets an empty one."""
    answer = json.dumps(mock_llm_response)

    def respond(*args, **kwargs):
        text = str(args)
        if fail_section_0 and "Section 0" in text and "Section 5" not in text:
            return "garbage"
        if "Section 5" in text and "Section 0" not in text:
            return LLMEnrichmentResult().model_dump_json()
        return answer

    mock_llm.side_effect = respond


@pytest.fixture()
def failed_parent(report, text, mock_llm, mock_llm_response, asked):
    """A report whose first passage was never read, run by w1."""
    parent = str(uuid4())
    _queued(report, parent, text)
    _answer_from(mock_llm, mock_llm_response, fail_section_0=True)
    _run(parent)
    assert _stage(report, parent, "3")["counts"]["failed_chunks"] == 1
    asked.clear()
    return parent


def _child(client, parent: str, **body) -> str:
    resp = client.post(f"/api/jobs/{parent}/rerun", json={"only_failed_passages": True, **body})
    assert resp.status_code == 202, resp.text
    return resp.json()["job_id"]


@pytest.fixture()
def queue(monkeypatch):
    """The child is queued, not run: the test runs it."""
    from api.routes import rerun
    monkeypatch.setattr(rerun, "run_pipeline_async", lambda *args: "queued")


@pytest.fixture()
def client(temp_db_client, queue):
    return temp_db_client


def test_the_child_asks_the_model_only_for_the_passage_that_failed(
        report, client, failed_parent, mock_llm, mock_llm_response, asked):
    parent_before = _stored(report, failed_parent)
    child = _child(client, failed_parent)
    _requeue(report, child, "w2")
    _answer_from(mock_llm, mock_llm_response, fail_section_0=False)

    _run(child, "w2")

    assert len(asked) == 1 and "Section 0" in asked[0]
    assert _stored(report, child)[0] == "for_review"
    stage3 = _stage(report, child, "3")
    assert stage3["status"] == "ran" and stage3["counts"]["failed_chunks"] == 0
    assert "unusable" not in stage3["reason"]       # the parent's failed calls are not this run's
    assert stage3["counts"]["from_checkpoint"] > 0
    assert _stored(report, failed_parent) == parent_before
    assert not worker._checkpoint_path(child).exists()


def test_the_merged_report_is_the_one_of_a_run_without_failure(
        report, text, client, failed_parent, mock_llm, mock_llm_response, asked):
    child = _child(client, failed_parent)
    _requeue(report, child, "w2")
    _answer_from(mock_llm, mock_llm_response, fail_section_0=False)
    _run(child, "w2")

    reference = str(uuid4())
    _queued(report, reference, text)
    asked.clear()
    _run(reference)

    assert _stored(report, child)[1:] == _stored(report, reference)[1:]
    assert _stage(report, child, "3")["counts"]["extraction_ok"] == (
        _stage(report, reference, "3")["counts"]["extraction_ok"])


def test_a_child_whose_text_changed_fails_before_any_call(
        report, text, client, failed_parent, mock_llm, mock_llm_response, asked):
    child = _child(client, failed_parent)
    (uploads_dir() / f"{child}.txt").write_text(text.replace("Section 0", "Section 9"), encoding="utf-8")
    _requeue(report, child, "w2")

    _run(child, "w2")

    assert asked == []
    assert _stored(report, child)[0] == "failed"


def test_a_child_whose_settings_changed_fails_before_any_call(
        report, client, failed_parent, mock_llm, mock_llm_response, asked, monkeypatch):
    child = _child(client, failed_parent)
    _requeue(report, child, "w2")
    monkeypatch.setattr(stage3_llm, "stage3_settings", lambda **kw: {"model": "another"})

    _run(child, "w2")

    assert asked == []
    assert _stored(report, child)[0] == "failed"


def test_a_worker_that_restarts_the_child_still_asks_only_for_the_missing_passage(
        report, client, failed_parent, mock_llm, mock_llm_response, asked):
    """The first worker reads the passage, then dies before the result is stored."""
    child = _child(client, failed_parent)
    _requeue(report, child, "w2")
    _answer_from(mock_llm, mock_llm_response, fail_section_0=False)
    with pytest.MonkeyPatch.context() as dying:
        dying.setattr(worker, "_finalize_job", lambda *a, **k: False)
        _run(child, "w2")
    assert len(asked) == 1
    asked.clear()
    _requeue(report, child, "w3")

    _run(child, "w3")

    assert asked == []
    assert _stored(report, child)[0] == "for_review"


def test_the_child_of_a_child_asks_only_for_what_is_still_missing(
        report, client, failed_parent, mock_llm, mock_llm_response, asked):
    first = _child(client, failed_parent)
    _requeue(report, first, "w2")
    _run(first, "w2")                               # the same passage fails again
    asked.clear()
    second = _child(client, first)
    _requeue(report, second, "w3")
    _answer_from(mock_llm, mock_llm_response, fail_section_0=False)

    _run(second, "w3")

    assert len(asked) == 1 and "Section 0" in asked[0]
    assert _stored(report, second)[0] == "for_review"
    assert not _answers_file(second).exists()


def test_a_child_that_fails_again_keeps_its_own_answers(
        report, client, failed_parent, mock_llm, mock_llm_response, asked):
    child = _child(client, failed_parent)
    _requeue(report, child, "w2")
    _answer_from(mock_llm, mock_llm_response, fail_section_0=True)

    _run(child, "w2")

    assert _stage(report, child, "3")["counts"]["failed_chunks"] == 1
    kept = json.loads(_answers_file(child).read_text(encoding="utf-8"))
    assert kept["only_missing"] is True and kept["job_id"] == child


# ── Route ────────────────────────────────────────────────────────────────────


def _parent_row(db, *, overrides: str | None = None) -> str:
    job_id = str(uuid4())
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, pipeline_mode, "
                     "run_config_overrides_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                     (job_id, "apt-report.txt", "for_review", "APT29 used SUNBURST.", "full", overrides, ts, ts))
        conn.commit()
    uploads_dir().mkdir(parents=True, exist_ok=True)
    (uploads_dir() / f"{job_id}.txt").write_text("APT29 used SUNBURST.", encoding="utf-8")
    return job_id


def _with_answers(job_id: str) -> bytes:
    path = _answers_file(job_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"job_id": job_id, "fingerprint": "f", "total_chunks": 1, "saved_at": "",
                                "chunks": {}, "tally": {}}), encoding="utf-8")
    return path.read_bytes()


def _child_row(db, child: str) -> dict:
    with db.get_conn() as conn:
        return dict(conn.execute("SELECT * FROM jobs WHERE id=?", (child,)).fetchone())


def test_a_report_without_answers_is_409_and_nothing_is_written(temp_db, client):
    parent = _parent_row(temp_db)
    before = {p.name for p in uploads_dir().rglob("*")}

    resp = client.post(f"/api/jobs/{parent}/rerun", json={"only_failed_passages": True})

    assert resp.status_code == 409, resp.text
    assert "re-run the whole report" in resp.text
    assert {p.name for p in uploads_dir().rglob("*")} == before


def test_only_failed_passages_with_overrides_is_400(temp_db, client):
    parent = _parent_row(temp_db)
    _with_answers(parent)

    resp = client.post(f"/api/jobs/{parent}/rerun",
                       json={"only_failed_passages": True, "run_config_overrides": {"GLINER_THRESHOLD": 0.5}})

    assert resp.status_code == 400, resp.text


def test_the_child_inherits_the_parent_overrides_and_decisions(temp_db, client):
    parent = _parent_row(temp_db, overrides=json.dumps({"GLINER_THRESHOLD": "0.5"}))
    _with_answers(parent)

    child = _child(client, parent)

    row = _child_row(temp_db, child)
    assert json.loads(row["run_config_overrides_json"]) == {"GLINER_THRESHOLD": "0.5"}
    assert row["inherit_decisions"] == 1 and row["parent_job_id"] == parent


def test_the_parent_overrides_refused_today_are_409(temp_db, client):
    parent = _parent_row(temp_db, overrides=json.dumps({"NOT_A_KNOB": "1"}))
    _with_answers(parent)

    resp = client.post(f"/api/jobs/{parent}/rerun", json={"only_failed_passages": True})

    assert resp.status_code == 409, resp.text


def test_the_child_checkpoint_is_the_parent_answers_under_the_child_id(temp_db, client):
    parent = _parent_row(temp_db)
    answers = _with_answers(parent)

    child = _child(client, parent)

    copy = json.loads(worker._checkpoint_path(child).read_text(encoding="utf-8"))
    assert copy["job_id"] == child and copy["only_missing"] is True and copy["fingerprint"] == "f"
    assert _answers_file(parent).read_bytes() == answers
    assert not worker._checkpoint_path(child).with_suffix(".tmp").exists()


def test_without_the_flag_the_child_gets_no_checkpoint(temp_db, client):
    parent = _parent_row(temp_db)
    _with_answers(parent)

    resp = client.post(f"/api/jobs/{parent}/rerun", json={})

    child = resp.json()["job_id"]
    assert resp.status_code == 202 and not worker._checkpoint_path(child).exists()
    assert _child_row(temp_db, child)["inherit_decisions"] == 0


def test_a_child_that_cannot_be_queued_leaves_no_file(temp_db, client, monkeypatch):
    from api.routes import rerun
    monkeypatch.setattr(rerun, "run_pipeline_async", lambda *args: "rejected")
    parent = _parent_row(temp_db)
    _with_answers(parent)
    before = {p.name for p in output_dir().iterdir()}

    resp = client.post(f"/api/jobs/{parent}/rerun", json={"only_failed_passages": True})

    assert resp.status_code == 503, resp.text
    assert {p.name for p in output_dir().iterdir()} == before


# ── Removal: a deleted or cancelled report takes its answers with it (ADR-0160) ──────────────


def _tmp_of(path):
    return path.with_suffix(".tmp")


def _done(db, job_id: str) -> list[dict]:
    with db.get_conn() as conn:
        rows = conn.execute("SELECT event_type, data FROM progress_events WHERE job_id=? ORDER BY id",
                            (job_id,)).fetchall()
    return [json.loads(r["data"]) for r in rows if r["event_type"] == EVENT_DONE]


def test_deleting_a_report_removes_its_answers_and_not_another_reports(temp_db, temp_db_client):
    parent, other = _parent_row(temp_db), _parent_row(temp_db)
    _with_answers(parent)
    _with_answers(other)
    _tmp_of(_answers_file(parent)).write_text("{", encoding="utf-8")

    resp = temp_db_client.delete(f"/api/jobs/{parent}")

    assert resp.status_code == 200, resp.text
    assert not _answers_file(parent).exists() and not _tmp_of(_answers_file(parent)).exists()
    assert _answers_file(other).exists()


def test_cancelling_a_report_removes_its_answers_and_keeps_its_source(temp_db, temp_db_client):
    job, other = str(uuid4()), _parent_row(temp_db)
    _queued(temp_db, job, "APT29 used SUNBURST.")
    _with_answers(job)
    _tmp_of(_answers_file(job)).write_text("{", encoding="utf-8")
    _with_answers(other)

    resp = temp_db_client.post(f"/api/jobs/{job}/cancel")

    assert resp.status_code == 200, resp.text
    assert not _answers_file(job).exists() and not _tmp_of(_answers_file(job)).exists()
    assert (uploads_dir() / f"{job}.txt").exists()
    assert _answers_file(other).exists()


def test_a_run_cancelled_while_it_wrote_leaves_no_answers(temp_db):
    cancelled, finished = _parent_row(temp_db), _parent_row(temp_db)
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET status='cancelled' WHERE id=?", (cancelled,))
        conn.commit()
    # The write that landed after the cancel, then the worker's own cleanup of its dead run.
    for job in (cancelled, finished):
        FileCheckpoint(worker._checkpoint_path(job), job).keep_answers("f", 1, {}, {})
    worker._drop_dead_checkpoint(cancelled)
    worker._drop_dead_checkpoint(finished)

    assert not _answers_file(cancelled).exists()
    assert _answers_file(finished).exists()     # a finished report keeps the answers its rerun needs


def test_the_refusal_of_a_changed_text_reaches_the_done_event_in_its_own_words(
        report, text, client, failed_parent, mock_llm, mock_llm_response, asked):
    child = _child(client, failed_parent)
    (uploads_dir() / f"{child}.txt").write_text(text.replace("Section 0", "Section 9"), encoding="utf-8")
    _requeue(report, child, "w2")

    _run(child, "w2")

    assert _done(report, child) == [{"status": "failed", "error": str(PassagesChanged())}]


def test_the_done_event_says_the_refusal_and_masks_any_other_error():
    assert worker._done_error(PassagesChanged()) == str(PassagesChanged())
    masked = worker._done_error(RuntimeError("APT29 used SUNBURST."))
    assert "SUNBURST" not in masked and masked.startswith("RuntimeError")
