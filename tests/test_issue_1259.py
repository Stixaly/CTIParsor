"""Issue #1259 — guards `status='processing'` / `worker_id` dans api/worker.py.

Un crash de teardown (`_watch` -> `_finalize_job(jid, 'failed', ...)`) ou un hook
stale (`text_ready`, `extraction_ready`) ne doit jamais écraser `for_review`,
`completed` ou `cancelled` :

- les UPDATE owner-check de `_finalize_job` exigent que la ligne soit encore
  `processing` et encore au `worker_id` appelant, et le lease
  (`worker_id` / `heartbeat_at`) est vidé à la sortie de `processing` ;
- chaque écrit intermédiaire (`text_ready`, `extraction_ready`/`_save_entities`,
  `policy_used`, `_record_stage_report`, le stamp `processing` de `_run_pipeline`)
  est gardé dans sa propre transaction par
  `WHERE id=? AND worker_id=? AND status='processing'` (owner connu) —
- un finalize refusé n'insère pas de second event `done`.

Style test_worker.py, base de test dédiée `ctiparsor_f1259`.
"""
from __future__ import annotations

import json

import pytest

import api.worker as worker
from api.paths import uploads_dir
from pipeline.orchestrator import RunAborted
from pipeline.stage3_llm import LLMEnrichmentResult


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True)        # under tmp_path (conftest)
    return temp_db


def _job(db, job_id: str = "j1", *, worker_id: str | None = None, status: str = "processing", **cols) -> str:
    ts = db.now_iso()
    fields = {"id": job_id, "original_filename": "APT report.txt", "status": status,
              "created_at": ts, "updated_at": ts, "worker_id": worker_id, **cols}
    with db.get_conn() as conn:
        conn.execute(f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
                     tuple(fields.values()))
        conn.commit()
    return job_id


def _row(db, job_id: str = "j1") -> dict:
    with db.get_conn() as conn:
        return dict(conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone())


def _set_status(db, status: str, job_id: str = "j1") -> None:
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET status=?, updated_at=? WHERE id=?", (status, db.now_iso(), job_id))
        conn.commit()


def _done_events(db, job_id: str = "j1") -> list[dict]:
    with db.get_conn() as conn:
        rows = conn.execute("SELECT data FROM progress_events WHERE job_id=? AND event_type='done' ORDER BY id",
                            (job_id,)).fetchall()
    return [json.loads(r["data"]) for r in rows]


def _entities(db, job_id: str = "j1") -> list:
    with db.get_conn() as conn:
        return conn.execute("SELECT * FROM entities WHERE job_id=?", (job_id,)).fetchall()


# ── _finalize_job : un crash de teardown ne repasse pas for_review/completed en failed ──

def test_a_teardown_crash_after_for_review_is_discarded(db):
    _job(db, worker_id="w1")
    assert worker._finalize_job("j1", "for_review", "w1", bundle_json="{}",
                                done={"status": "for_review"}) is True
    # Ce que _watch exécute quand le sous-processus crashe APRÈS le for_review :
    assert worker._finalize_job("j1", "failed", "w1",
                                done={"status": "failed", "error": "SIGSEGV teardown"}) is False
    row = _row(db)
    assert row["status"] == "for_review" and row["bundle_json"] == "{}"
    assert _done_events(db) == [{"status": "for_review"}]          # pas de 2e event done


def test_a_teardown_crash_after_completed_is_discarded(db):
    _job(db, worker_id="w1")
    assert worker._finalize_job("j1", "for_review", "w1", bundle_json="{}",
                                done={"status": "for_review"}) is True
    _set_status(db, "completed")                    # l'analyste a validé entre-temps
    assert worker._finalize_job("j1", "failed", "w1",
                                done={"status": "failed", "error": "SIGSEGV teardown"}) is False
    assert _row(db)["status"] == "completed"
    assert _done_events(db) == [{"status": "for_review"}]


def test_a_teardown_crash_after_cancel_is_discarded(db):
    _job(db, status="cancelled", worker_id="w1")    # la ligne garde worker_id à dessein
    assert worker._finalize_job("j1", "failed", "w1",
                                done={"status": "failed", "error": "SIGSEGV teardown"}) is False
    assert _row(db)["status"] == "cancelled"
    assert _done_events(db) == []


def test_finalize_releases_the_lease_when_leaving_processing(db):
    _job(db, worker_id="w1", heartbeat_at=db.now_iso())
    assert worker._finalize_job("j1", "for_review", "w1", bundle_json="{}",
                                done={"status": "for_review"}) is True
    row = _row(db)
    assert row["worker_id"] is None and row["heartbeat_at"] is None


def test_an_unowned_finalize_still_applies_and_releases_the_lease(db):
    _job(db, worker_id="w1", heartbeat_at=db.now_iso())
    assert worker._finalize_job("j1", "failed", None, done={"status": "failed"}) is True
    row = _row(db)
    assert row["status"] == "failed" and row["worker_id"] is None and row["heartbeat_at"] is None
    assert _done_events(db) == [{"status": "failed"}]


def test_a_finalize_from_processing_with_its_owner_still_applies(db):
    _job(db, worker_id="w1")
    assert worker._finalize_job("j1", "failed", "w1", done={"status": "failed"}) is True
    assert _row(db)["status"] == "failed"
    assert _done_events(db) == [{"status": "failed"}]


# ── text_ready : aucun write sur un job cancelled ou repris ─────────────────

def test_text_ready_on_a_cancelled_job_writes_nothing(db):
    _job(db, status="cancelled", worker_id=None)     # la route cancel vide worker_id
    hooks = worker._WorkerHooks("j1", "w1", 0.0)
    with pytest.raises(worker.JobCancelled):
        hooks.text_ready("texte synthétique périmé", [], "none")
    assert _row(db)["report_text"] is None


def test_text_ready_without_an_owner_still_refuses_a_cancelled_job(db):
    _job(db, status="cancelled")
    with pytest.raises(worker.JobCancelled):
        worker._WorkerHooks("j1", None, 0.0).text_ready("texte synthétique périmé", [], "none")
    assert _row(db)["report_text"] is None


def test_text_ready_on_a_reclaimed_job_writes_nothing(db):
    _job(db, worker_id="w2")                          # le lease a été repris par w2
    hooks = worker._WorkerHooks("j1", "w1", 0.0)
    with pytest.raises(RunAborted):
        hooks.text_ready("texte synthétique périmé", [], "none")
    assert _row(db)["report_text"] is None and _row(db)["worker_id"] == "w2"


def test_text_ready_on_a_processing_job_still_writes(db):
    _job(db, worker_id="w1")
    worker._WorkerHooks("j1", "w1", 0.0).text_ready("le texte", [], "none")
    assert _row(db)["report_text"] == "le texte"


# ── extraction_ready : le garde est DANS la transaction du DELETE/INSERT ──

def test_extraction_ready_on_a_cancelled_job_saves_nothing(db):
    # worker_id='w1' à dessein : le pre-check seul laisse passer, la fenêtre de
    # course entre le check et le _save_entities écrivait malgré le cancel (#1259).
    _job(db, status="cancelled", worker_id="w1")
    hooks = worker._WorkerHooks("j1", "w1", 0.0)
    with pytest.raises((RunAborted, worker.JobCancelled)):
        hooks.extraction_ready([], LLMEnrichmentResult(tools=["X"]), "le texte")
    assert _entities(db) == []
    assert _row(db)["llm_result_json"] is None


def test_extraction_ready_on_a_reclaimed_job_saves_nothing(db):
    _job(db, worker_id="w2")
    hooks = worker._WorkerHooks("j1", "w1", 0.0)
    with pytest.raises(RunAborted):
        hooks.extraction_ready([], LLMEnrichmentResult(tools=["X"]), "le texte")
    assert _entities(db) == []
    assert _row(db)["llm_result_json"] is None


def test_extraction_ready_on_a_processing_job_still_saves(db):
    _job(db, worker_id="w1")
    worker._WorkerHooks("j1", "w1", 0.0).extraction_ready([], LLMEnrichmentResult(tools=["X"]), "le texte")
    assert [dict(r)["value"] for r in _entities(db)] == ["X"]
    assert _row(db)["llm_result_json"] is not None


# ── _run_pipeline : le stamp processing exige le lease ──────────────────────

def test_a_stale_subprocess_cannot_stamp_a_reclaimed_job_processing(db, monkeypatch):
    _job(db, status="queued", worker_id="w2")        # le lease a été repris par w2

    def never_reached(document, options, hooks):   # le run ne doit jamais démarrer
        raise RuntimeError("the stale subprocess ran anyway")

    monkeypatch.setattr(worker, "run_document", never_reached)
    worker._run_pipeline("j1", str(uploads_dir() / "j1.txt"), "APT report.txt", "w1")

    row = _row(db)
    assert row["status"] == "queued" and row["worker_id"] == "w2"   # le stamp n'a rien touché
    assert _done_events(db) == []


def test_a_subprocess_with_its_lease_still_stamps_processing(db, monkeypatch):
    _job(db, status="queued", worker_id="w1")

    def stop(document, options, hooks):
        raise RuntimeError("stop right after the stamp")

    monkeypatch.setattr(worker, "run_document", stop)
    worker._run_pipeline("j1", str(uploads_dir() / "j1.txt"), "APT report.txt", "w1")

    row = _row(db)
    assert row["status"] == "failed"                 # le run a démarré puis échoué
    assert _done_events(db)[-1]["status"] == "failed"
