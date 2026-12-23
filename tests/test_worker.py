"""api/worker.py — what the job store sees when a run fails, is reclaimed or
crashes, the hooks' guards, the subprocess watcher, and the finalize rebuild's
reading of the reviewer's decisions.  The pipeline itself is faked where the
test is about the worker, not about what a real run extracts."""
from __future__ import annotations

import json
import logging
import os
import threading
from types import SimpleNamespace

import pytest

import api.worker as worker
from api.job_process import run_job
from api.paths import output_dir, uploads_dir
from models.schemas import EntityType, RawEntity
from pipeline.orchestrator import RunAborted
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, TTPExtracted
from pipeline.stage5_validation import INVALID, UNVERIFIED, VALIDATED, ValidationResult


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


def _events(db, job_id: str = "j1") -> list[tuple[str, dict]]:
    with db.get_conn() as conn:
        rows = conn.execute("SELECT event_type, data FROM progress_events WHERE job_id=? ORDER BY id",
                            (job_id,)).fetchall()
    return [(r["event_type"], json.loads(r["data"])) for r in rows]


def _entities(db, job_id: str = "j1") -> list[dict]:
    with db.get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM entities WHERE job_id=? ORDER BY entity_type, value", (job_id,)).fetchall()]


# ── _finalize_job ────────────────────────────────────────────────────────────

def test_an_unowned_job_takes_its_status_without_a_bundle(db):
    _job(db)
    assert worker._finalize_job("j1", "failed", None) is True
    assert _row(db)["status"] == "failed" and _row(db)["bundle_json"] is None


# ── _save_entities ───────────────────────────────────────────────────────────

_REPORT = "APT29 used spearphishing links. The operators ran Mimikatz and PsExec."


def test_llm_names_tools_and_ttps_are_saved_with_their_evidence(db):
    _job(db)
    llm = LLMEnrichmentResult(
        tools=["Mimikatz", "PsExec"],
        campaign_name="Dark Halo",
        ttps=[
            TTPExtracted(technique_name="Phishing", mitre_id="T1566.002",
                         evidence_text="APT29 used spearphishing links.", evidence_label="observed"),
            TTPExtracted(technique_name="Credential Dumping", mitre_id="T1003",
                         evidence_text="They dumped LSASS memory.", evidence_label="observed"),
            TTPExtracted(technique_name="Lateral Movement", evidence_label="assessed",
                         evidence_text="nowhere in the report"),
        ],
    )
    raw = [
        RawEntity(value="Phishing", entity_type=EntityType.TTP, mitre_id="T1566", source="semantic"),  # parent
        RawEntity(value="Spearphishing Link", entity_type=EntityType.TTP, mitre_id="t1566.002"),       # same id
        RawEntity(value="Exploitation", entity_type=EntityType.TTP, mitre_id="T1203", source="semantic"),
        RawEntity(value="185.220.101.45", entity_type=EntityType.IPV4),
    ]

    worker._save_entities("j1", raw, llm, report_text=_REPORT)

    rows = {(r["value"], r["entity_type"]): r for r in _entities(db)}
    assert set(rows) == {
        ("Mimikatz", "tool"), ("PsExec", "tool"), ("Dark Halo", "campaign"), ("185.220.101.45", "ipv4"),
        ("Exploitation", "ttp"), ("Phishing", "ttp"), ("Credential Dumping", "ttp"), ("Lateral Movement", "ttp"),
    }
    phishing = rows[("Phishing", "ttp")]
    assert phishing["source"] == "llm" and phishing["evidence_label"] == "observed"
    assert _REPORT[phishing["evidence_start"]:phishing["evidence_end"]] == "APT29 used spearphishing links."
    dumping = rows[("Credential Dumping", "ttp")]
    assert dumping["evidence_label"] == "inferred" and dumping["evidence_start"] is None     # unlocatable: demoted
    assert rows[("Lateral Movement", "ttp")]["evidence_label"] == "assessed"                # not demoted further
    assert rows[("Exploitation", "ttp")]["source"] == "semantic"


def test_a_quote_that_cannot_be_located_never_fails_the_save(db, monkeypatch):
    _job(db)

    def broken(quote, text):
        raise ValueError("pathological input")

    monkeypatch.setattr("pipeline.evidence_span.locate", broken)
    llm = LLMEnrichmentResult(ttps=[TTPExtracted(technique_name="Phishing", evidence_text="x",
                                                 evidence_label="reported")])
    worker._save_entities("j1", [], llm, report_text=_REPORT)
    (row,) = _entities(db)
    assert row["evidence_label"] == "inferred" and row["evidence_start"] is None


def test_denied_llm_names_are_not_saved(db, monkeypatch):
    _job(db)
    # The deny row, as the store would hold it: without_denied() checks
    # denied_keys() first, then is_denied() per name (#382).
    monkeypatch.setattr("pipeline.overrides.denied_keys", lambda: frozenset({("cobalt strike", "tool")}))
    monkeypatch.setattr("pipeline.overrides.is_denied", lambda value, etype: value == "Cobalt Strike")
    worker._save_entities("j1", [], LLMEnrichmentResult(tools=["Cobalt Strike", "Rclone"]), report_text="")
    assert [r["value"] for r in _entities(db)] == ["Rclone"]


def test_a_job_run_again_rewrites_its_rows_instead_of_doubling_them(db):
    _job(db)
    llm = LLMEnrichmentResult(tools=["Mimikatz"], relationships=[RelationshipExtracted(
        source_value="APT29", relationship_type="uses", target_value="Mimikatz", evidence_text="APT29 ran Mimikatz.")])
    raw = [RawEntity(value="185.220.101.45", entity_type=EntityType.IPV4)]

    worker._save_entities("j1", raw, llm, report_text=_REPORT)
    worker._save_entities("j1", raw, llm, report_text=_REPORT)

    assert len(_entities(db)) == 2
    with db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) AS n FROM relationships WHERE job_id='j1'").fetchone()["n"] == 1


# ── Hooks ────────────────────────────────────────────────────────────────────

def test_the_timeout_hook_stops_a_run_past_the_limit(monkeypatch):
    monkeypatch.setattr(worker, "_MAX_JOB_TIMEOUT", 5)
    hooks = worker._WorkerHooks("j1", None, started=worker.time.monotonic() - 10)
    with pytest.raises(TimeoutError, match="Job timeout exceeded"):
        hooks.check_timeout()
    monkeypatch.setattr(worker, "_MAX_JOB_TIMEOUT", 0)                 # 0 = unlimited
    hooks.check_timeout()


def test_figure_spans_are_recorded_after_the_text(db, monkeypatch):
    _job(db)
    saved = []
    monkeypatch.setattr("pipeline.figure_store.save_spans",
                        lambda job_id, spans, provider: saved.append((job_id, spans, provider)) or len(spans))

    worker._WorkerHooks("j1", None, 0.0).text_ready("the text", [{"start": 0}], "anthropic")

    assert _row(db)["report_text"] == "the text"
    assert saved == [("j1", [{"start": 0}], "anthropic")]


def test_a_reclaimed_job_is_abandoned_before_its_entities_are_saved(db):
    _job(db, worker_id="w2")
    with pytest.raises(RunAborted):
        worker._WorkerHooks("j1", "w1", 0.0).extraction_ready([], LLMEnrichmentResult(tools=["X"]), "")
    assert _entities(db) == []


def test_run_config_and_stage_report_failures_never_fail_the_job(db, monkeypatch, caplog):
    _job(db)

    def boom(policy):
        raise RuntimeError("manifest unavailable")

    monkeypatch.setattr("api.run_config.build_run_config", boom)
    worker._WorkerHooks("j1", None, 0.0).policy_used({"rules": []})
    worker._record_stage_report("missing-job-is-fine", [{"stage": "1"}])     # nothing to update

    def down():
        raise ConnectionError("database is down")

    monkeypatch.setattr(worker, "get_conn", down)
    worker._record_stage_report("j1", [{"stage": "1"}])
    assert "run-config] not recorded" in caplog.text and "stage report not recorded" in caplog.text


def test_an_unreadable_policy_means_building_without_one(monkeypatch, caplog):
    def broken():
        raise RuntimeError("relationship_policy: permission denied")

    monkeypatch.setattr("api.db.load_relationship_policy", broken)
    assert worker._load_policy() is None
    assert "building without one" in caplog.text


# ── _run_pipeline's terminal states ─────────────────────────────────────────

class _Result:
    def __init__(self, bundle=None, ledger=None, validation=None, validation_errors=()):
        self.bundle, self.ledger = bundle, ledger
        self.validation, self.validation_errors = validation, list(validation_errors)
        self.generic_held: list = []        # nothing held as a generic link (RunResult)
        self.baseline_build = None          # a full run (RunResult.baseline_build, ADR-0090)

    def stage_report(self):
        return [{"stage": "1", "status": "ran"}]


class _Bundle:
    def serialize(self, pretty):
        return '{"type": "bundle"}'


def _run(monkeypatch, outcome, *, during=None):
    def run_document(document, options, hooks):
        if during:
            during()
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(worker, "run_document", run_document)
    worker._run_pipeline("j1", str(uploads_dir() / "j1.txt"), "APT report.txt")


def _reclaim(db, new_owner: str = "w2"):
    with db.get_conn() as conn:
        conn.execute("UPDATE jobs SET worker_id=? WHERE id='j1'", (new_owner,))
        conn.commit()


def test_a_run_without_a_bundle_is_failed(db, monkeypatch):
    _job(db)
    _run(monkeypatch, _Result(bundle=None))
    assert _row(db)["status"] == "failed"
    ((event, data),) = [e for e in _events(db) if e[0] == "done"]
    assert data["status"] == "failed" and "produced no bundle" in data["error"]
    assert json.loads(_row(db)["run_config_json"])["stage_report"] == [{"stage": "1", "status": "ran"}]


def test_a_run_past_its_timeout_is_failed(db, monkeypatch):
    _job(db)
    _run(monkeypatch, TimeoutError("Job timeout exceeded: 1900s > 1800s"))
    assert _row(db)["status"] == "failed"
    assert _events(db)[-1] == ("done", {"status": "failed", "error": "Job timeout exceeded: 1900s > 1800s"})


def test_an_aborted_run_writes_nothing(db, monkeypatch):
    _job(db, status="processing")
    _run(monkeypatch, RunAborted())
    assert _row(db)["status"] == "processing" and not [e for e in _events(db) if e[0] == "done"]


def test_a_run_whose_job_was_reclaimed_discards_its_bundle(db, monkeypatch):
    _job(db, worker_id="w1")
    _run(monkeypatch, _Result(bundle=_Bundle()), during=lambda: _reclaim(db))

    assert _row(db)["bundle_json"] is None and _row(db)["status"] == "processing"
    assert not [e for e in _events(db) if e[0] == "done"]


def test_a_run_keeps_the_owner_it_was_spawned_with(db, monkeypatch):
    _job(db, worker_id="w1")
    reads, seen = [], {}

    def run_document(document, options, hooks):
        seen["owner"] = hooks.owner
        return _Result(bundle=_Bundle())

    monkeypatch.setattr(worker, "run_document", run_document)
    monkeypatch.setattr(worker, "_current_owner", lambda job_id: reads.append(job_id) or "w2")
    worker._run_pipeline("j1", str(uploads_dir() / "j1.txt"), "APT report.txt", "w1")

    assert reads == [] and seen["owner"] == "w1"
    assert _row(db)["status"] == "for_review"


def test_a_finished_run_logs_no_backup(db, monkeypatch, caplog):
    """The worker takes no backup (ADR-0053: pg_dump is the operator's job, docs/docker.md).
    A finished report must not log a backup that never happened."""
    _job(db)
    with caplog.at_level("INFO"):
        _run(monkeypatch, _Result(bundle=_Bundle(), ledger={"entities": []}))

    assert _row(db)["status"] == "for_review"
    assert _events(db)[-1] == ("done", {"status": "for_review"})
    assert "backup completed" not in caplog.text
    assert "backup" not in caplog.text.lower()


# ── The subprocess ───────────────────────────────────────────────────────────

def test_the_subprocess_caps_native_threads_before_running(monkeypatch):
    for var in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "TOKENIZERS_PARALLELISM"):
        monkeypatch.setenv(var, "x")          # recorded, so teardown removes what setdefault adds
        monkeypatch.delenv(var)
    monkeypatch.setenv("OMP_NUM_THREADS", "8")                        # an operator's choice stays
    ran = []
    monkeypatch.setattr(worker, "_run_pipeline", lambda *args: ran.append(args))

    worker._subprocess_entry("j1", "/u/j1.pdf", "r.pdf")

    assert ran == [("j1", "/u/j1.pdf", "r.pdf", None)]
    assert (os.environ["OMP_NUM_THREADS"], os.environ["MKL_NUM_THREADS"],
            os.environ["TOKENIZERS_PARALLELISM"]) == ("8", "2", "false")


def test_the_upload_is_found_by_job_id(db):
    assert worker._upload_path_for("j1") is None
    (uploads_dir() / "j1.pdf").write_bytes(b"%PDF")
    assert worker._upload_path_for("j1").endswith("uploads/j1.pdf")


def test_an_unreadable_uploads_directory_is_no_upload(monkeypatch, caplog):
    def _broken():
        raise PermissionError("uploads: permission denied")

    monkeypatch.setattr(worker, "uploads_dir", _broken)
    assert worker._upload_path_for("j1") is None
    assert "Failed to resolve upload path" in caplog.text


class _FakeProcess:
    exit_code: int | None = 0
    on_join = None

    def __init__(self, target, args, daemon, name):
        self.target, self.args, self.name = target, args, name
        self.pid, self.exitcode = 4242, None

    def start(self):
        pass

    def join(self):
        if _FakeProcess.on_join:
            _FakeProcess.on_join()
        self.exitcode = _FakeProcess.exit_code


def _spawn(monkeypatch, exit_code, on_exit=None, on_join=None) -> threading.Event:
    _FakeProcess.exit_code = exit_code
    monkeypatch.setattr(_FakeProcess, "on_join", staticmethod(on_join) if on_join else None)
    done = threading.Event()
    monkeypatch.setattr(worker.mp, "get_context", lambda method: SimpleNamespace(Process=_FakeProcess))

    def exit_hook(job_id):
        done.set()
        if on_exit:
            on_exit(job_id)

    owner = worker._current_owner("j1")
    proc = worker._spawn_job("j1", "/u/j1.txt", "r.txt", exit_hook)
    assert (proc.target, proc.args, proc.name) == (run_job, ("j1", "/u/j1.txt", "r.txt", owner), "pipeline-j1")
    assert done.wait(5)
    return done


def test_a_clean_exit_only_frees_the_slot(db, monkeypatch):
    _job(db, worker_id="w1")
    _spawn(monkeypatch, 0)
    assert _row(db)["status"] == "processing" and _events(db) == []


@pytest.mark.parametrize("code,reason", [
    (-9, "SIGKILL (OS out-of-memory killer)"),
    (-11, "SIGSEGV"),
    (3, "exit code 3"),
    (None, "unknown (process has no exit code)"),
])
def test_a_crashed_subprocess_fails_its_job(db, monkeypatch, code, reason):
    _job(db, worker_id="w1")
    _spawn(monkeypatch, code)

    assert _row(db)["status"] == "failed"
    ((event, data),) = _events(db)
    assert event == "done" and reason in data["error"] and "SKIP_HEAVY_MODELS=1" in data["error"]
    assert "lower WORKER_MAX_CONCURRENT or raise the container's memory limit" in data["error"]


def test_a_crash_on_a_reclaimed_job_leaves_the_new_owner_alone(db, monkeypatch):
    """The lease expired while the starved subprocess was still alive, another
    worker took the job, then the OOM killer ended this one."""
    _job(db, worker_id="w1")
    _spawn(monkeypatch, -9, on_join=lambda: _reclaim(db))
    assert _row(db)["status"] == "processing" and _row(db)["worker_id"] == "w2"
    assert _events(db) == []


def test_the_watcher_survives_a_store_error_and_a_failing_exit_hook(db, monkeypatch, caplog):
    _job(db)

    def store_down(*a, **kw):
        raise ConnectionError("database is down")

    def exit_hook_fails(job_id):
        raise RuntimeError("slot accounting bug")

    monkeypatch.setattr(worker, "_finalize_job", store_down)
    _spawn(monkeypatch, -6, on_exit=exit_hook_fails)

    for _ in range(50):                                   # the hook raised after setting the event
        if "on_exit hook failed" in caplog.text:
            break
        threading.Event().wait(0.02)
    assert "Could not update job j1 status" in caplog.text
    assert "on_exit hook failed for job j1" in caplog.text


def test_a_loop_that_cannot_be_kicked_leaves_the_job_queued(db, monkeypatch, caplog):
    from api import queue_loop

    _job(db, status="uploaded")
    monkeypatch.setenv("CTIPARSOR_ROLE", "all")

    def cannot_start():
        raise RuntimeError("thread limit reached")

    monkeypatch.setattr(queue_loop, "start_embedded", cannot_start)
    assert worker.run_pipeline_async("j1", "/x", "r.txt") == "queued"
    assert "Could not kick the queue loop" in caplog.text


# ── Finalize: re_run_final_stages ────────────────────────────────────────────

def _entity(db, job_id, value, etype, *, accepted=1, mitre_id=None, source="llm"):
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, mitre_id, source) "
                     "VALUES (?,?,?,?,?,?,?)",
                     (f"{job_id}-{etype}-{value}", job_id, value, etype, accepted, mitre_id, source))
        conn.commit()


def _objects(bundle_json: str, stix_type: str) -> list[str]:
    return sorted(o.get("name", o.get("value", "")) for o in json.loads(bundle_json)["objects"]
                  if o["type"] == stix_type)


def test_finalize_of_an_unknown_job_is_none(db):
    assert worker.re_run_final_stages("nope") is None


def test_finalize_applies_every_reviewer_rejection_to_the_llm_blob(db):
    llm = LLMEnrichmentResult(
        ttps=[TTPExtracted(technique_name="Phishing", mitre_id="T1566"),
              TTPExtracted(technique_name="Obfuscation", mitre_id="T1027"),
              TTPExtracted(technique_name="Masquerading", mitre_id="T1036")],
        campaign_name="Dark Halo", targeted_countries=["France", "Germany"],
        targeted_sectors=["energy", "finance"],
    )
    _job(db, status="reviewing", report_text="APT29 used Mimikatz. Mimikatz again.",
         llm_result_json=llm.model_dump_json())
    _entity(db, "j1", "APT29", "threat_actor")
    _entity(db, "j1", "apt29", "threat_actor")                     # the same actor twice: one SDO
    _entity(db, "j1", "Mimikatz", "tool")
    _entity(db, "j1", "mimikatz", "tool")
    _entity(db, "j1", "SUNBURST", "malware")
    _entity(db, "j1", "Rclone", "tool", accepted=0)                # rejected
    _entity(db, "j1", "Phishing", "technique", accepted=0)                  # rejected by name
    _entity(db, "j1", "whatever", "ttp", accepted=0, mitre_id="T1027")      # rejected by id
    _entity(db, "j1", "Dark Halo", "campaign", accepted=0)
    _entity(db, "j1", "Germany", "location", accepted=0)
    _entity(db, "j1", "finance", "identity", accepted=0)
    _entity(db, "j1", "Some Group", "no-such-type")                # unknown type: skipped
    _entity(db, "j1", "185.220.101.45", "ipv4")
    _entity(db, "j1", "Masquerading", "ttp", mitre_id="T1036")     # the run's row of the kept technique
    with db.get_conn() as conn:                                     # a row pydantic refuses: skipped
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, confidence) "
                     "VALUES ('bad', 'j1', '10.0.0.1', 'ipv4', 1, NULL)")
        conn.commit()

    bundle = worker.re_run_final_stages("j1", quick=False)

    assert _objects(bundle, "intrusion-set") == ["APT29"]   # ADR-0142: APT29 is G0016
    assert _objects(bundle, "tool") == ["Mimikatz"]
    assert _objects(bundle, "attack-pattern") == ["Masquerading"]
    assert _objects(bundle, "campaign") == []
    assert "Germany" not in _objects(bundle, "location") and "France" in _objects(bundle, "location")
    assert _objects(bundle, "ipv4-addr") == ["185.220.101.45"]
    row = _row(db)
    assert row["status"] == "completed" and json.loads(row["bundle_ledger_json"])
    assert row["bundle_validation"] in ("validated", "unverified")      # the real Stage 5 ran
    assert (output_dir() / "APT_report_j1_bundle.json").exists()


def test_finalize_ships_an_infrastructure_named_like_a_malware_only_when_the_analyst_accepted_it(db):
    """#977, ADR-0092: GLiNER's infrastructure loses its name to the malware, unless its row was accepted on its own."""
    _job(db, status="reviewing", report_text="APT44 uses QUICKTOW.",
         llm_result_json=LLMEnrichmentResult().model_dump_json())
    _entity(db, "j1", "QUICKTOW", "malware", accepted=None, source="cyner")
    _entity(db, "j1", "QUICKTOW", "infrastructure", accepted=None, source="gliner")
    bundle = worker.re_run_final_stages("j1", quick=False)
    assert (_objects(bundle, "malware"), _objects(bundle, "infrastructure")) == (["QUICKTOW"], [])

    with db.get_conn() as conn:
        conn.execute("UPDATE entities SET accepted=1, decision_origin='human' "
                     "WHERE job_id='j1' AND entity_type='infrastructure'")
        conn.commit()
    bundle = worker.re_run_final_stages("j1", quick=False)
    assert (_objects(bundle, "malware"), _objects(bundle, "infrastructure")) == ([], ["QUICKTOW"])


def test_finalize_keeps_the_type_of_the_best_ranked_source_and_the_analysts_accept_counts(db):
    """ADR-0092: the gazetteer's malware outranks the LLM's campaign of the same
    name; only an accept the analyst made on its own gives the campaign the name."""
    llm = LLMEnrichmentResult(campaign_name="Industroyer2")
    _job(db, status="reviewing", report_text="Industroyer2 hit the grid.", llm_result_json=llm.model_dump_json())
    _entity(db, "j1", "Industroyer2", "malware", accepted=None, source="gazetteer")
    _entity(db, "j1", "Industroyer2", "campaign", accepted=None, source="llm")

    def finalize():
        bundle = worker.re_run_final_stages("j1", quick=False)
        ledger = [e for e in json.loads(_row(db)["bundle_ledger_json"])["entities"]
                  if e.get("reason") == "outranked_type"]
        return _objects(bundle, "malware"), _objects(bundle, "campaign"), ledger

    malware, campaign, ledger = finalize()                          # unreviewed: the campaign is outranked
    assert (malware, campaign) == (["Industroyer2"], [])
    assert [(e["entity_type"], e["outcome"], e["sources"], e["kept_types"], e["kept_sources"]) for e in ledger] == [
        ("campaign", "dropped", ["llm"], ["malware"], ["gazetteer"])]

    with db.get_conn() as conn:
        conn.execute("UPDATE entities SET accepted=1, decision_origin='human_bulk' "
                     "WHERE job_id='j1' AND entity_type='campaign'")
        conn.commit()
    malware, campaign, ledger = finalize()                          # a bulk accept is not the analyst's
    assert (malware, campaign) == (["Industroyer2"], []) and [e["entity_type"] for e in ledger] == ["campaign"]

    with db.get_conn() as conn:
        conn.execute("UPDATE entities SET decision_origin='human' WHERE job_id='j1' AND entity_type='campaign'")
        conn.commit()
    malware, campaign, ledger = finalize()                          # accepted by the analyst: it wins
    assert (malware, campaign) == ([], ["Industroyer2"])
    assert [(e["entity_type"], e["sources"], e["kept_types"], e["kept_sources"]) for e in ledger] == [
        ("malware", ["gazetteer"], ["campaign"], ["analyst", "llm"])]


def test_finalize_does_not_bring_back_a_deleted_or_renamed_llm_campaign(db):
    """#287: the LLM's campaign is stored as a row; deleting the row is the
    analyst's decision, and the blob must not put the name back."""
    llm = LLMEnrichmentResult(campaign_name="Dark Halo")
    _job(db, status="reviewing", report_text="APT29 ran Dark Halo.", llm_result_json=llm.model_dump_json())
    _entity(db, "j1", "APT29", "threat_actor")
    assert _objects(worker.re_run_final_stages("j1", quick=False), "campaign") == []      # no row: gone

    _entity(db, "j1", "SolarWinds Compromise", "campaign")                               # renamed
    assert _objects(worker.re_run_final_stages("j1", quick=False), "campaign") == ["SolarWinds Compromise"]

    _entity(db, "j1", "Dark Halo", "campaign")                                           # kept as is
    assert "Dark Halo" in _objects(worker.re_run_final_stages("j1", quick=False), "campaign")


def test_finalize_does_not_bring_back_a_deleted_llm_technique(db):
    """#287: an LLM technique is stored as a row; once the row is deleted the
    blob must not put the technique back."""
    llm = LLMEnrichmentResult(ttps=[TTPExtracted(technique_name="Phishing", mitre_id="T1566"),
                                    TTPExtracted(technique_name="Masquerading", mitre_id="T1036")])
    _job(db, status="reviewing", report_text="APT29 phished and masqueraded.", llm_result_json=llm.model_dump_json())
    _entity(db, "j1", "Masquerading", "ttp", mitre_id="T1036")
    assert _objects(worker.re_run_final_stages("j1", quick=False), "attack-pattern") == ["Masquerading"]


def test_finalize_survives_a_corrupt_llm_blob_and_an_unreadable_anchor(db, monkeypatch, caplog):
    _job(db, status="reviewing", llm_result_json="{not json", report_text="APT29 used SUNBURST.")
    _entity(db, "j1", "APT29", "threat_actor")

    def anchor_fails(path, text):
        raise ValueError("bad sidecar")

    monkeypatch.setattr("pipeline.stage1_ingestion.extract_anchor", anchor_fails)
    with caplog.at_level(logging.ERROR, logger="api.worker"):
        bundle = worker.re_run_final_stages("j1", quick=True)

    assert _objects(bundle, "intrusion-set") == ["APT29"]   # ADR-0142: APT29 is G0016
    assert _row(db)["status"] == "reviewing"                      # the quick rebuild leaves it alone
    # The techniques and targets of that blob are gone from the bundle: said, not silent.
    assert any("j1" in r.getMessage() and "stored LLM result cannot be read" in r.getMessage()
               for r in caplog.records)


def test_finalize_reads_relationship_dates_old_and_new(db):
    """ADR-0063 rows carry `times_json`; a row written before it has only
    start_time: kept as a legacy date, never re-interpreted."""
    text = "APT29 used SUNBURST in 2020. APT29 targeted SolarWinds."
    _job(db, status="reviewing", report_text=text)
    dated = RelationshipExtracted(source_value="APT29", relationship_type="uses", target_value="SUNBURST",
                                  evidence_text="APT29 used SUNBURST in 2020.",
                                  times=[{"role": "within", "time_text": "in 2020", "value": "2020"}])
    dated = LLMEnrichmentResult(relationships=[dated])
    from pipeline.stage3_llm import check_relationship_times
    worker._save_entities("j1", [], check_relationship_times(dated, text, None))
    for value, etype in [("APT29", "threat_actor"), ("SUNBURST", "malware"), ("SolarWinds", "identity")]:
        _entity(db, "j1", value, etype)                 # after the save: it rewrites the job's rows
    with db.get_conn() as conn:
        conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, "
                     "evidence_text, start_time) VALUES ('legacy', 'j1', 'APT29', 'targets', 'SolarWinds', "
                     "'APT29 targeted SolarWinds.', '2021-01-01T00:00:00Z')")
        conn.commit()

    bundle = json.loads(worker.re_run_final_stages("j1", quick=True))

    rels = {o["relationship_type"]: o for o in bundle["objects"] if o["type"] == "relationship"}
    assert [a["time_text"] for a in rels["uses"]["x_temporal_assertions"]] == ["in 2020"]
    assert rels["targets"]["x_temporal_assertions"]              # the legacy date survives


# ── Stage 5's verdict decides what a rebuild may complete ────────────────────

def _stage5(monkeypatch, status, errors=()):
    """`validate_bundle` is imported inside re_run_final_stages: patch the
    module's attribute.  The fake writes no file; the export is the real one,
    under tmp_path (conftest)."""
    monkeypatch.setattr("pipeline.stage5_validation.validate_bundle",
                        lambda text: ValidationResult(status, list(errors)))


def _reviewed_job(db, status: str = "reviewing") -> None:
    _job(db, status=status, report_text="APT29 used SUNBURST.")
    _entity(db, "j1", "APT29", "threat_actor")


_LONG_ERRORS = [f"{i}: " + "x" * 600 for i in range(30)]


@pytest.mark.parametrize("quick", [True, False])
@pytest.mark.parametrize("status", ["reviewing", "for_review", "completed"])
def test_an_invalid_rebuild_is_stored_with_its_errors_and_never_completes(db, monkeypatch, caplog, quick, status):
    _reviewed_job(db, status)
    _stage5(monkeypatch, INVALID, _LONG_ERRORS)

    with caplog.at_level(logging.ERROR, logger="api.worker"):
        with pytest.raises(worker.BundleInvalidError) as raised:
            worker.re_run_final_stages("j1", quick=quick)

    row = _row(db)
    assert row["status"] == ("for_review" if status == "completed" else status)   # a completed job is retired
    assert row["bundle_validation"] == "invalid" and json.loads(row["bundle_json"])["objects"]
    stored = json.loads(row["bundle_validation_errors"])
    assert len(stored) == 20 and all(len(e) == 500 for e in stored) and stored[0] == _LONG_ERRORS[0][:500]
    assert raised.value.errors == stored                                # what the API returns is what is stored
    assert "failed STIX schema validation" in caplog.text


@pytest.mark.parametrize("verdict", [VALIDATED, UNVERIFIED])
def test_a_full_finalize_completes_the_job_and_stores_the_verdict(db, monkeypatch, verdict):
    _reviewed_job(db)
    _stage5(monkeypatch, verdict)

    assert worker.re_run_final_stages("j1", quick=True)
    row = _row(db)
    assert (row["status"], row["bundle_validation"], row["bundle_validation_errors"]) == (
        "reviewing", verdict, None)                                   # quick: verdict stored, status left

    assert worker.re_run_final_stages("j1", quick=False)
    row = _row(db)
    assert (row["status"], row["bundle_validation"], row["bundle_validation_errors"]) == (
        "completed", verdict, None)


def test_a_valid_rebuild_replaces_the_verdict_of_an_invalid_one(db, monkeypatch):
    _reviewed_job(db)
    _stage5(monkeypatch, INVALID, ["bad"])
    with pytest.raises(worker.BundleInvalidError):
        worker.re_run_final_stages("j1", quick=False)
    assert _row(db)["status"] == "reviewing"

    _stage5(monkeypatch, VALIDATED)
    assert worker.re_run_final_stages("j1", quick=False)
    row = _row(db)
    assert (row["status"], row["bundle_validation"], row["bundle_validation_errors"]) == (
        "completed", "validated", None)


# ── The verdict is written with the bundle ───────────────────────────────────

@pytest.mark.parametrize("owner", [None, "w1"])
def test_a_bundle_is_finalized_with_its_verdict(db, owner):
    _job(db, worker_id=owner)

    assert worker._finalize_job("j1", "for_review", owner, bundle_json="{}", ledger_json=None,
                                validation="invalid", validation_errors=_LONG_ERRORS)

    row = _row(db)
    assert (row["status"], row["bundle_json"], row["bundle_validation"]) == ("for_review", "{}", "invalid")
    assert len(json.loads(row["bundle_validation_errors"])) == 20
    if owner is not None:
        # #1259: leaving `processing` released the lease, so the row no longer
        # carries worker_id — a second owner-checked finalize (a teardown crash,
        # say) is discarded instead of overwriting the status just written.
        assert row["worker_id"] is None and row["heartbeat_at"] is None
        assert worker._finalize_job("j1", "for_review", owner, bundle_json="{}") is False
        assert _row(db)["bundle_validation"] == "invalid"

    # a later bundle, no verdict, written without a lease (the rebuild's path)
    assert worker._finalize_job("j1", "for_review", None, bundle_json="{}")
    row = _row(db)
    assert row["bundle_validation"] is None and row["bundle_validation_errors"] is None


def test_a_finalize_without_a_bundle_keeps_the_stored_verdict(db):
    _job(db, bundle_json="{}", bundle_validation="validated")
    assert worker._finalize_job("j1", "failed", None)
    assert _row(db)["bundle_validation"] == "validated"


def test_a_reclaimed_job_keeps_its_verdict(db):
    _job(db, worker_id="w2", bundle_json="{}", bundle_validation="validated")
    assert worker._finalize_job("j1", "for_review", "w1", bundle_json="{}", validation="invalid",
                                validation_errors=["bad"]) is False
    assert _row(db)["bundle_validation"] == "validated"


def test_a_run_stores_the_verdict_with_its_bundle_and_stays_in_review(db, monkeypatch, caplog):
    _job(db)
    with caplog.at_level(logging.WARNING, logger="api.worker"):
        _run(monkeypatch, _Result(bundle=_Bundle(), validation="invalid", validation_errors=["bad", "worse"]))

    row = _row(db)
    assert row["status"] == "for_review" and row["bundle_json"]            # nothing is published yet
    assert (row["bundle_validation"], json.loads(row["bundle_validation_errors"])) == (
        "invalid", ["bad", "worse"])
    assert _events(db)[-1] == ("done", {"status": "for_review"})
    assert "failed STIX schema validation" in caplog.text


def test_a_run_stores_the_build_that_made_its_bundle(db, monkeypatch):
    """Stage 4 ran in the run's subprocess, with what its run config captured."""
    _job(db)

    def run_document(document, options, hooks):
        hooks.policy_used({"rules": []})
        return _Result(bundle=_Bundle())

    monkeypatch.setattr(worker, "run_document", run_document)
    worker._run_pipeline("j1", str(uploads_dir() / "j1.txt"), "APT report.txt")

    row = _row(db)
    config, build = json.loads(row["run_config_json"]), json.loads(row["bundle_build_json"])
    assert build["kind"] == "run" and build["policy"] == {"rules": []}
    for key in ("git_rev", "env", "manifest"):
        assert build[key] == config[key]
    assert row["bundle_review_revision"] == row["review_revision"] == 0


def test_a_run_whose_config_was_not_built_stores_a_build_with_nothing_to_name(db, monkeypatch):
    _job(db)
    _run(monkeypatch, _Result(bundle=_Bundle()))                  # policy_used never ran

    build = json.loads(_row(db)["bundle_build_json"])
    assert build["kind"] == "run" and build["git_rev"] is None and build["manifest"] is None


def test_a_run_whose_stage_5_did_not_run_stores_no_verdict(db, monkeypatch):
    _job(db)
    _run(monkeypatch, _Result(bundle=_Bundle()))
    row = _row(db)
    assert row["status"] == "for_review" and row["bundle_validation"] is None
    assert row["bundle_validation_errors"] is None


def test_a_stage_that_stops_the_run_is_in_the_stage_report(db, monkeypatch):
    """An unreadable document fails Stage 1 and stops the run (#982): the job page
    reads why from the stage report, not only from the progress event."""
    import json

    from pipeline.orchestrator import FAILED, StageOutcome, StageRequired

    _job(db)
    _run(monkeypatch, StageRequired(StageOutcome("1", FAILED, "no readable text: OCR libraries not installed")))

    assert _row(db)["status"] == "failed"
    report = json.loads(_row(db)["run_config_json"])["stage_report"]
    assert [(s["stage"], s["status"], s["reason"]) for s in report] == [
        ("1", "failed", "no readable text: OCR libraries not installed")]
