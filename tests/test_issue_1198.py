"""Issue #1198 — a failed read of entity_overrides must refuse the bundle build
at finalisation, not fail soft into a bundle that can carry a denied name.

pipeline/overrides.py fails soft when the active rows cannot be read (no deny row
acts, a warning is logged) and only Stage 2b's report consulted read_failed()
(#1128).  The finalisation paths of api/worker.re_run_final_stages — the full
finalize, the queued rebuild and the on-demand export, which all funnel through
it — did not consult it either, so a bundle could be built, stored and exported
with a name the analyst explicitly denied.  Now a failed read raises
OverridesUnreadable before anything is built: no bundle_json is stored, no
export file is written, and the rebuild request settles in error, retryable
(the next read may succeed).  The failed reads are counted in this process and
exposed at GET /metrics as ctiparsor_overrides_read_failures_total.
"""
from __future__ import annotations

import json

import pytest

import api.queue_loop as queue_loop
import api.routes.metrics as metrics
import api.worker as worker
import pipeline.overrides as ov
from api.paths import output_dir, uploads_dir
from pipeline import promotion as pm
from pipeline.stage3_llm import LLMEnrichmentResult


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)     # under tmp_path (conftest)
    output_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _job(db, job_id: str = "j1", *, status: str = "for_review", **cols) -> str:
    ts = db.now_iso()
    fields = {"id": job_id, "original_filename": "APT report.txt", "status": status,
              "created_at": ts, "updated_at": ts, "report_text": "APT29 hit France and Germany.", **cols}
    with db.get_conn() as conn:
        conn.execute(f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
                     tuple(fields.values()))
        conn.commit()
    return job_id


def _row(db, job_id: str = "j1") -> dict:
    with db.get_conn() as conn:
        return dict(conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone())


def _entity(db, job_id, value, etype, *, accepted=1, source="llm") -> None:
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, source) "
                     "VALUES (?,?,?,?,?,?)",
                     (f"{job_id}-{etype}-{value}", job_id, value, etype, accepted, source))
        conn.commit()


def _objects(bundle_json: str, stix_type: str) -> list[str]:
    return sorted(o.get("name", o.get("value", "")) for o in json.loads(bundle_json)["objects"]
                  if o["type"] == stix_type)


def _llm() -> LLMEnrichmentResult:
    # "France" is denied below as a location: it reaches the bundle only through
    # the LLM blob (targeted_countries), the one path a finalize filters through
    # without_denied_listed — a stored row would ship anyway.
    return LLMEnrichmentResult(threat_actors=["APT29"], targeted_countries=["France", "Germany"])


def _deny_france(db) -> None:
    pm.add_manual(db.get_conn(), "France", "location", "deny", db.now_iso())


def _break_reads(monkeypatch, failures: int = 1) -> None:
    """Make the next *failures* reads of entity_overrides raise (store down); the
    reads after them go to the real store again."""
    real = ov._read_active
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] <= failures:
            raise RuntimeError("store down")
        return real()

    monkeypatch.setattr(ov, "_read_active", flaky)


def _seed_job(db) -> None:
    _deny_france(db)
    _job(db, llm_result_json=_llm().model_dump_json())
    _entity(db, "j1", "APT29", "threat_actor")


# ── Finalize: the read fails → no bundle at all, and the error says why ──────

def test_finalize_refuses_to_build_when_the_overrides_read_fails(db, monkeypatch):
    _seed_job(db)
    _break_reads(monkeypatch)
    ov.reload()                          # open a fresh bundle, so the finalize re-reads

    raised = None
    bundle = None
    try:
        bundle = worker.re_run_final_stages("j1", quick=False)
    except Exception as exc:
        raised = exc

    row = _row(db)
    if row["bundle_json"] is not None:
        # BASE behaviour: the build went ahead with the deny list unreadable.
        pytest.fail(f"a bundle was stored although entity_overrides was unreadable; "
                    f"locations in it: {_objects(row['bundle_json'], 'location')} "
                    f"(BASE ships the denied 'France'; after the fix no bundle is stored at all)")
    assert raised is not None, ("a failed read of entity_overrides must refuse the build, "
                                 "not fail soft into a bundle that can carry a denied name")
    assert "override" in str(raised).lower()
    assert bundle is None
    assert row["bundle_json"] is None, "no bundle may be stored while the deny list is unreadable"
    assert row["status"] == "for_review", "the job is not completed, nor failed: the error is retryable"
    assert not (output_dir() / "APT_report_j1_bundle.json").exists(), "no export file either"


def test_the_on_demand_export_refuses_too(db, monkeypatch):
    """GET /bundle?mode=… builds its other export through the same path."""
    _seed_job(db)
    _break_reads(monkeypatch)
    ov.reload()

    with pytest.raises(Exception, match="(?i)override"):
        worker.build_export_bundle("j1", "reviewed_only")
    assert _row(db)["bundle_json"] is None


# ── Control: with a working read, the deny row still applies ─────────────────

def test_finalize_with_a_working_read_still_drops_the_denied_name(db):
    _seed_job(db)
    ov.reload()

    bundle = worker.re_run_final_stages("j1", quick=False)

    # ADR-0141: APT29 is a gazetteer group (G0016), so the control ships as an intrusion-set.
    assert _objects(bundle, "intrusion-set") == ["APT29"]            # the control ships
    assert _objects(bundle, "threat-actor") == []
    assert "France" not in _objects(bundle, "location")                # the denied name is dropped
    assert "Germany" in _objects(bundle, "location")
    row = _row(db)
    assert row["status"] == "completed" and row["bundle_json"]
    assert (output_dir() / "APT_report_j1_bundle.json").exists()


# ── Rebuild: the request settles in error, and a retry publishes ────────────

def test_a_rebuild_settles_in_error_and_the_retry_publishes(db, monkeypatch):
    _seed_job(db)
    with db.get_conn() as conn:
        conn.execute("INSERT INTO rebuild_jobs (job_id, requested_revision, status, attempts, created_at, "
                     "quick, mode) VALUES ('j1', 1, 'pending', 0, ?, 1, NULL)", (db.now_iso(),))
        conn.commit()
    _break_reads(monkeypatch, failures=1)     # the first read fails, the next ones answer
    ov.reload()

    claimed = queue_loop.claim_next_rebuild("worker-test")
    assert claimed is not None and claimed[0] == "j1"
    result = queue_loop.run_rebuild(*claimed, worker_id="worker-test")

    assert result.startswith("error:") and "override" in result.lower(), \
        "the rebuild request must settle in error and say why"
    row = _row(db)
    assert row["bundle_json"] is None and row["status"] == "for_review"
    with db.get_conn() as conn:
        rrow = dict(conn.execute("SELECT * FROM rebuild_jobs WHERE job_id='j1'").fetchone())
    assert rrow["status"] == "failed" and "override" in (rrow["result"] or "").lower()

    # réessayable: the store answers again, the next rebuild publishes — without the denied name
    with db.get_conn() as conn:
        conn.execute("UPDATE rebuild_jobs SET status='pending', result=NULL, worker_id=NULL, "
                     "heartbeat_at=NULL, attempts=0 WHERE job_id='j1'")
        conn.commit()
    claimed = queue_loop.claim_next_rebuild("worker-test")
    assert claimed is not None
    assert queue_loop.run_rebuild(*claimed, worker_id="worker-test") == "published"
    row = _row(db)
    assert row["bundle_json"] and "France" not in _objects(row["bundle_json"], "location")


# ── Metrics: the failed reads are counted and exposed ─────────────────────────

def test_metrics_count_the_failed_overrides_reads(db, monkeypatch):
    before = ov.read_failure_count()
    _break_reads(monkeypatch, failures=100)      # every read from now on fails
    ov.reload()

    assert ov.denied_keys() == frozenset()       # fail-soft: nothing acts
    assert ov.read_failed() is True
    assert ov.read_failure_count() == before + 1

    text = metrics.render(metrics._collect())
    assert "# TYPE ctiparsor_overrides_read_failures_total counter" in text
    samples = [line for line in text.splitlines()
               if line.startswith("ctiparsor_overrides_read_failures_total ")]
    assert samples == [f"ctiparsor_overrides_read_failures_total {before + 1}"]


def test_a_read_failure_without_a_store_is_not_a_failure(monkeypatch):
    """A CLI without a store is the normal case, not a failure: not counted, read_failed() False."""
    import api.db as dbmod
    monkeypatch.setattr(dbmod, "DATABASE_URL", None)
    dbmod.reset_connections()
    before = ov.read_failure_count()
    _break_reads(monkeypatch, failures=100)
    ov.reload()

    assert ov.denied_keys() == frozenset()
    assert ov.read_failed() is False
    assert ov.read_failure_count() == before
