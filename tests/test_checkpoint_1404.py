"""#1404: what the LLM answered is kept until the result of the report is stored, and only by the run that owns it.

`Killed` stands for a process that dies: nothing in `_run_pipeline` catches it, so no status is written.
"""
import json
import time

import pytest

from api import worker
from api.paths import uploads_dir
from pipeline import stage3_llm
from pipeline.orchestrator import FileCheckpoint, RunOptions
from pipeline.stage3_llm import LLMEnrichmentResult

JOB = "j1404"


class Killed(BaseException):
    pass


@pytest.fixture(autouse=True)
def _egress_open():
    """Overrides the conftest fixture: the real rule on what a marked report may be sent to."""


@pytest.fixture()
def job(temp_db, monkeypatch, tmp_path, sample_cti_text):
    """A queued report of several passages, held by the worker w1."""
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)
    options = RunOptions(consensus=False, document_relations=True, llm_parallelism=1, checkpoint_every=50,
                         verify_relationships=False, verify_ttps=False, disabled=frozenset({"2f"}))
    monkeypatch.setenv("REVIEW_CONTROL_SAMPLE_RATE", "0")      # drawn from random row ids
    monkeypatch.setattr(stage3_llm, "_PROVIDER", "anthropic")  # hosted: a TLP:RED report may not go there
    monkeypatch.setattr(RunOptions, "from_env", classmethod(lambda cls, **kw: options))
    source = uploads_dir() / f"{JOB}.txt"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text("\n\n".join(f"Section {i}. " + (sample_cti_text + " ") * 8 for i in range(6)), encoding="utf-8")
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, worker_id, tlp_level, created_at, updated_at) "
                     "VALUES (?,?,?,?,?,?,?)",
                     (JOB, "r.txt", "queued", "w1", "green", temp_db.now_iso(), temp_db.now_iso()))
        conn.commit()
    yield temp_db
    for path in (source, _checkpoint(), _checkpoint().with_suffix(".tmp")):
        path.unlink(missing_ok=True)


def _checkpoint():
    return worker._checkpoint_path(JOB)


def _run(owner="w1"):
    worker._run_pipeline(JOB, str(uploads_dir() / f"{JOB}.txt"), "r.txt", owner)


def _set(db, **columns):
    with db.get_conn() as conn:
        conn.execute(f"UPDATE jobs SET {', '.join(f'{c}=?' for c in columns)} WHERE id=?", (*columns.values(), JOB))
        conn.commit()


def _stored(db):
    with db.get_conn() as conn:
        entities = [tuple(r) for r in conn.execute(
            "SELECT entity_type, value, source, confidence, accepted FROM entities WHERE job_id=? "
            "ORDER BY 1, 2, 3", (JOB,))]
        links = [tuple(r) for r in conn.execute(
            "SELECT source_value, relationship_type, target_value, accepted FROM relationships WHERE job_id=? "
            "ORDER BY 1, 2, 3", (JOB,))]
        row = conn.execute("SELECT status, bundle_json FROM jobs WHERE id=?", (JOB,)).fetchone()
    objects = json.loads(row["bundle_json"])["objects"] if row["bundle_json"] else []
    types = sorted((o["type"], o.get("name") or o.get("value") or o.get("pattern") or "") for o in objects)
    return row["status"], entities, links, types


def _kill_in(monkeypatch, where):
    """Make the process die at one point; returns what undoes it."""
    patch = pytest.MonkeyPatch()

    def die(*args, **kwargs):
        raise Killed

    if where == "after the last passage":
        save = FileCheckpoint.save
        patch.setattr(FileCheckpoint, "save", lambda self, *a: (save(self, *a), die()))
    elif where == "during 3doc":
        patch.setattr(stage3_llm, "enrich_document_relations", die)
    else:
        patch.setattr(worker, "_finalize_job", die)
    return patch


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


@pytest.mark.parametrize("where", ["after the last passage", "during 3doc", "before the result is stored"])
def test_a_run_that_dies_pays_for_no_passage_twice(job, monkeypatch, mock_llm, asked, where):
    _run()
    witness, passages = _stored(job), len(asked)
    assert witness[0] == "for_review" and passages > 2 and not _checkpoint().exists()

    with job.get_conn() as conn:
        for table in ("entities", "relationships"):
            conn.execute(f"DELETE FROM {table} WHERE job_id=?", (JOB,))
        conn.commit()
    _set(job, status="queued", worker_id="w1", bundle_json=None)
    asked.clear()
    killed = _kill_in(monkeypatch, where)
    with pytest.raises(Killed):
        _run()
    killed.undo()
    assert len(asked) == passages and _checkpoint().exists()

    _set(job, status="queued", worker_id="w2")          # the lease expired, another worker takes the report
    asked.clear()
    _run("w2")
    assert asked == []
    for got, expected in zip(_stored(job), witness, strict=True):
        assert got == expected
    assert not _checkpoint().exists()


@pytest.mark.parametrize("change", ["nothing", "model", "prompt", "text", "answer limit", "tlp"])
def test_a_checkpoint_resumes_only_the_same_question(job, monkeypatch, mock_llm, asked, change):
    killed = _kill_in(monkeypatch, "before the result is stored")
    with pytest.raises(Killed):
        _run()
    killed.undo()
    assert _checkpoint().exists()
    passages = len(asked)
    asked.clear()
    if change == "model":
        monkeypatch.setattr(stage3_llm, "provider_label", lambda *a: "another model")
    elif change == "prompt":
        monkeypatch.setattr(stage3_llm, "all_prompts_fingerprint", lambda: "another prompt")
    elif change == "text":
        source = uploads_dir() / f"{JOB}.txt"
        source.write_text(source.read_text(encoding="utf-8").replace("Section 0", "Section 9"), encoding="utf-8")
    elif change == "answer limit":
        monkeypatch.setattr(stage3_llm, "_MAX_OUTPUT_TOKENS", 77)
    elif change == "tlp":
        _set(job, tlp_level="red")                     # the text may no longer leave for this provider
    _set(job, status="queued", worker_id="w1")
    _run()
    assert len(asked) == (0 if change in ("nothing", "tlp") else passages)
    status, entities, _, _ = _stored(job)
    assert status == "for_review" and not _checkpoint().exists()
    assert any(row[2] == "llm" for row in entities) == (change != "tlp")


def _stage(db, stage):
    with db.get_conn() as conn:
        config = json.loads(conn.execute("SELECT run_config_json FROM jobs WHERE id=?", (JOB,)).fetchone()[0])
    return next(s for s in config["stage_report"] if s["stage"] == stage)


def test_a_resumed_report_tells_the_whole_story(job, monkeypatch, mock_llm, mock_llm_response, asked):
    """One passage never answers, and one invented name is dropped: a run that resumes says the same as one that did
    not stop, and it does not call Stage 3 a failure for the only passage it had left."""
    answer = json.dumps({**mock_llm_response, "malware_families": ["SUNBURST", "Inventedware"]})
    mock_llm.side_effect = lambda *a, **k: (
        "garbage" if "Section 0" in str(a) and "Section 5" not in str(a) else answer)
    _run()
    stage3, doc = _stage(job, "3"), _stage(job, "3doc")
    assert stage3["status"] == "ran" and stage3["counts"]["failed_chunks"] == 1
    assert "Inventedware" in str(stage3["dropped_by_3b"])

    _set(job, status="queued", worker_id="w1", bundle_json=None)
    killed = _kill_in(monkeypatch, "during 3doc")
    with pytest.raises(Killed):
        _run()
    killed.undo()
    _set(job, status="queued", worker_id="w2")
    asked.clear()
    _run("w2")
    again = _stage(job, "3")
    assert asked and all("Section 0" in text for text in asked)
    assert (again["status"], _stage(job, "3doc")["status"]) == (stage3["status"], doc["status"])
    assert again["dropped_by_3b"][:len(stage3["dropped_by_3b"])] == (
        stage3["dropped_by_3b"])
    assert again["counts"]["extraction_ok"] == stage3["counts"]["extraction_ok"]


def test_the_checkpoint_of_another_job_is_not_read(tmp_path):
    FileCheckpoint(tmp_path / "c.json", "one").save("f", 1, {1: LLMEnrichmentResult()})
    assert FileCheckpoint(tmp_path / "c.json", "one").load("f", 1)[0]
    assert FileCheckpoint(tmp_path / "c.json", "two").load("f", 1) == ({}, "")


def test_a_run_that_fails_leaves_no_checkpoint(job, monkeypatch, mock_llm):
    def fail(*args, **kwargs):
        raise RuntimeError("Stage 4 broke")

    monkeypatch.setattr("pipeline.orchestrator.build_bundle", fail)
    _run()
    assert _stored(job)[0] == "failed" and not _checkpoint().exists()


def _hooks(owner="w1"):
    return worker._WorkerHooks(JOB, owner, time.monotonic())


def test_a_worker_that_lost_its_job_neither_writes_nor_deletes_the_checkpoint(job):
    stale = _hooks("w1")
    _set(job, status="processing", worker_id="w2")
    _hooks("w2").checkpoint.save("f", 3, {1: LLMEnrichmentResult(tools=["PsExec"]), 2: LLMEnrichmentResult()})
    before = _checkpoint().read_bytes()

    stale.checkpoint.save("f", 3, {1: LLMEnrichmentResult()})
    assert worker._finalize_job(JOB, "failed", "w1") is False
    worker._drop_dead_checkpoint(JOB)
    assert _checkpoint().read_bytes() == before

    assert worker._finalize_job(JOB, "for_review", "w2") is True
    assert not _checkpoint().exists()


@pytest.mark.parametrize("gone", ["cancelled", "deleted"])
def test_a_cancelled_or_deleted_report_gets_no_checkpoint_back(job, monkeypatch, gone):
    _set(job, status="processing")
    hooks = _hooks()

    def run_document(document, options, _):
        hooks.checkpoint.save("f", 1, {1: LLMEnrichmentResult()})      # just before the cancel
        if gone == "cancelled":
            _set(job, status="cancelled", worker_id=None)
        else:
            with job.get_conn() as conn:
                conn.execute("DELETE FROM jobs WHERE id=?", (JOB,))
                conn.commit()
        saved = _checkpoint().read_bytes()
        hooks.checkpoint.save("f", 1, {})
        assert _checkpoint().read_bytes() == saved
        hooks.check_timeout()

    monkeypatch.setattr(worker, "run_document", run_document)
    _run()
    assert not _checkpoint().exists()


def test_a_full_disk_leaves_the_last_good_checkpoint(tmp_path, monkeypatch):
    checkpoint = FileCheckpoint(tmp_path / "c.json", "j")
    checkpoint.save("f", 2, {1: LLMEnrichmentResult(tools=["PsExec"])})
    write = type(tmp_path).write_text

    def full(self, data, **kw):
        write(self, data[:10], **kw)
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(type(tmp_path), "write_text", full)
    checkpoint.save("f", 2, {1: LLMEnrichmentResult(), 2: LLMEnrichmentResult()})
    monkeypatch.undo()
    assert [p.name for p in tmp_path.iterdir()] == ["c.json"]
    assert checkpoint.load("f", 2)[0][1].tools == ["PsExec"]


def test_a_store_that_does_not_answer_does_not_stop_the_save(job, monkeypatch):
    hooks = _hooks()

    def down():
        raise OSError("no connection")

    monkeypatch.setattr(worker, "get_conn", down)
    assert hooks._owns_job() is True
    worker._drop_dead_checkpoint(JOB)          # logs, does not raise


@pytest.mark.parametrize("content", ["", '{"job_id": "j", "fingerprint": "f", "total_ch', '{"job_id": "j"}', "[]"])
def test_an_incomplete_file_is_read_as_no_checkpoint(tmp_path, content):
    path = tmp_path / "c.json"
    path.write_text(content, encoding="utf-8")
    assert FileCheckpoint(path, "j").load("f", 1) == ({}, "")
