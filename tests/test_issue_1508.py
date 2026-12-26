"""A commit that fails after the export file was moved leaves no unpublished file (#1508).

The commit failures are PostgreSQL's own: a deferred constraint trigger that raises at
COMMIT, and a connection cut between the rename and the COMMIT.  The process killed at
the same point is a real SIGKILL.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
import pytest

import api.export_reconcile as reconcile
import api.main
from api import queue_loop, worker
from api.paths import output_dir
from api.rate_limit import limiter
from pipeline.stage5_validation import INVALID, VALIDATED, validate_bundle

JOB = "job-commit"
URL = f"/api/jobs/{JOB}"
FILE = f"report_{JOB}_bundle.json"
_ROOT = Path(__file__).resolve().parents[1]


def _row(db) -> dict:
    with db.get_conn() as conn:
        return dict(conn.execute("SELECT * FROM jobs WHERE id=?", (JOB,)).fetchone())


def _add(db, name: str) -> None:
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, source) "
                     "VALUES (?,?,?,'malware',1,'manual')", (f"e-{name}", JOB, name))


def _served(client) -> dict:
    limiter.reset()
    answer = client.get(f"{URL}/bundle")
    assert answer.status_code == 200
    assert validate_bundle(answer.text).status == VALIDATED
    return answer.json()


def _names(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir())


def _refuse_commit(db) -> None:
    """Every later write of a job row passes, and its COMMIT is refused by PostgreSQL."""
    with db.get_conn() as conn:
        conn.execute("CREATE FUNCTION refuse_commit() RETURNS trigger LANGUAGE plpgsql AS "
                     "$$ BEGIN RAISE EXCEPTION 'commit refused by the test'; END $$")
        conn.execute("CREATE CONSTRAINT TRIGGER refuse_commit AFTER UPDATE ON jobs "
                     "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_commit()")


def _allow_commit(db) -> None:
    with db.get_conn() as conn:
        conn.execute("DROP TRIGGER refuse_commit ON jobs")
        conn.execute("DROP FUNCTION refuse_commit()")


@pytest.fixture()
def job(temp_db, temp_db_client):
    now = temp_db.now_iso()
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at, report_text) "
                     "VALUES (?,'report.txt','for_review',?,?,'The report names SUNBURST.')", (JOB, now, now))
    _add(temp_db, "SUNBURST")
    output_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


@pytest.fixture()
def published(job):
    """The job with revision R published, and a decision that asks for R+1."""
    worker.re_run_final_stages(JOB)
    _add(job, "MoonDrop")
    return job


def test_a_refused_commit_puts_the_published_file_back(published, temp_db_client):
    before, final = _row(published), output_dir() / FILE
    served = _served(temp_db_client)
    assert final.read_text(encoding="utf-8") == before["bundle_json"]
    assert before["review_revision"] > before["bundle_review_revision"]

    _refuse_commit(published)
    with pytest.raises(psycopg.errors.RaiseException, match="commit refused"):
        worker.re_run_final_stages(JOB)

    assert _row(published) == before
    assert final.read_text(encoding="utf-8") == before["bundle_json"]
    assert _served(temp_db_client) == served
    assert _names(output_dir()) == [FILE]              # neither a mark nor a temp file

    _allow_commit(published)
    worker.re_run_final_stages(JOB)
    after = _row(published)
    assert after["bundle_review_revision"] == after["review_revision"] == before["review_revision"]
    assert final.read_text(encoding="utf-8") == after["bundle_json"]
    assert "MoonDrop" in final.read_text(encoding="utf-8") and "MoonDrop" not in before["bundle_json"]
    assert _names(output_dir()) == [FILE]


def test_the_first_publication_refused_leaves_no_file(job):
    _refuse_commit(job)
    with pytest.raises(psycopg.errors.RaiseException):
        worker.re_run_final_stages(JOB)
    assert _row(job)["bundle_json"] is None
    assert _names(output_dir()) == []


def _in_another_session(db, act):
    """Run `act` on another thread, which has a PostgreSQL connection of its own."""
    def run():
        try:
            return act()
        finally:
            db.reset_connections()
    with ThreadPoolExecutor(1) as pool:
        return pool.submit(run).result(timeout=60)


def test_a_connection_cut_before_the_commit(published, monkeypatch):
    before, replace = _row(published), os.replace

    def replace_then_cut(tmp, final):
        replace(tmp, final)
        with published.get_conn() as conn:
            pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]

        def cut():
            with published.get_conn() as conn:
                return conn.execute("SELECT pg_terminate_backend(?)", (pid,)).fetchone()[0]
        assert _in_another_session(published, cut)

    with monkeypatch.context() as patch:
        patch.setattr(worker, "settle_now", lambda mark: None)
        patch.setattr(worker.os, "replace", replace_then_cut)
        with pytest.raises(psycopg.OperationalError):
            worker.re_run_final_stages(JOB)

    assert (output_dir() / FILE).read_text(encoding="utf-8") != before["bundle_json"]
    assert reconcile.settle_marked_exports() == (1, 0)
    assert (output_dir() / FILE).read_text(encoding="utf-8") == before["bundle_json"]
    assert _row(published) == before


def test_a_commit_that_passed_but_whose_answer_was_lost_keeps_the_new_file(published, monkeypatch):
    commit, lost = published.PgConnection.commit, []

    def commit_then_lose(self):
        commit(self)
        # Only the publication leaves a mark, and only its answer is lost.
        if not lost and any(reconcile.MARK_RE.match(p.name) for p in output_dir().iterdir()):
            lost.append(True)
            raise psycopg.OperationalError("the connection is lost")

    monkeypatch.setattr(published.PgConnection, "commit", commit_then_lose)
    with pytest.raises(psycopg.OperationalError, match="is lost"):
        worker.re_run_final_stages(JOB)
    after = _row(published)
    assert after["bundle_review_revision"] == after["review_revision"]
    assert (output_dir() / FILE).read_text(encoding="utf-8") == after["bundle_json"]
    assert _names(output_dir()) == [FILE]


def test_the_store_unreachable_at_once_is_settled_by_the_next_start(published, monkeypatch, caplog):
    before = _row(published)
    _refuse_commit(published)

    def unreachable(mark):
        raise psycopg.OperationalError("no connection")

    with monkeypatch.context() as patch:
        patch.setattr(reconcile, "settle_export", unreachable)
        with pytest.raises(psycopg.errors.RaiseException):      # the first error, not the second
            worker.re_run_final_stages(JOB)
        assert reconcile.settle_marked_exports() == (0, 1)
    _allow_commit(published)
    mark, = (p for p in output_dir().iterdir() if p.name != FILE)
    assert reconcile.MARK_RE.match(mark.name) and mark.stat().st_mode & 0o777 == 0o600

    monkeypatch.setattr(queue_loop, "setup_logging", lambda: None)
    monkeypatch.setattr(queue_loop, "_default_spawn", lambda *a: None)
    monkeypatch.setattr(queue_loop.WorkerLoop, "run_once", lambda self: 0)
    assert queue_loop.main(["--once"]) == 0
    assert (output_dir() / FILE).read_text(encoding="utf-8") == before["bundle_json"]
    assert _names(output_dir()) == [FILE]
    assert reconcile.settle_marked_exports() == (0, 0)          # nothing left to do


def test_the_api_start_and_the_sweep_settle_too(published, temp_db_client, monkeypatch):
    from unittest.mock import patch

    from fastapi.testclient import TestClient
    before, final = _row(published), output_dir() / FILE

    def interrupted():
        reconcile.mark_publication(JOB, str(final))
        final.write_text("{}")

    interrupted()
    with patch("api.main.init_db"), patch("api.queue_loop.start_embedded"), TestClient(api.main.app):
        pass
    assert final.read_text(encoding="utf-8") == before["bundle_json"]

    interrupted()
    loop = queue_loop.WorkerLoop(max_concurrent=1, spawn=lambda *a: None)
    loop.sweep_if_due(queue_loop.time.monotonic() + queue_loop.RETENTION_SWEEP_S + 1)
    assert final.read_text(encoding="utf-8") == before["bundle_json"]
    assert _names(output_dir()) == [FILE]


def test_a_report_deleted_meanwhile_gets_no_file_back(published, temp_db_client):
    final = output_dir() / FILE
    mark = reconcile.mark_publication(JOB, str(final))
    assert temp_db_client.delete(URL).status_code in (200, 204)
    final.write_text("the file of a publication that was rolled back")
    assert reconcile.settle_export(mark) == "removed"
    assert _names(output_dir()) == []
    # Without a file either, nothing is created.
    assert reconcile.settle_export(reconcile.mark_publication(JOB, str(final))) == "unchanged"
    assert _names(output_dir()) == []


def test_another_verdict_has_another_file(published):
    # The store holds a refused bundle; the build that was rolled back was a valid one.
    with published.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_validation=? WHERE id=?", (INVALID, JOB))
    final = output_dir() / FILE
    assert reconcile.settle_export(reconcile.mark_publication(JOB, str(final))) == "restored"
    invalid = FILE.replace("_bundle.json", "_bundle_invalid.json")
    assert _names(output_dir()) == [invalid]
    assert (output_dir() / invalid).read_text(encoding="utf-8") == _row(published)["bundle_json"]


def test_a_job_a_run_holds_is_left_for_later(published):
    final = output_dir() / FILE
    mark = reconcile.mark_publication(JOB, str(final))
    final.write_text("the file of the run, whose bundle is not stored yet")
    with published.get_conn() as conn:
        conn.execute("UPDATE jobs SET status='processing' WHERE id=?", (JOB,))
    assert reconcile.settle_marked_exports() == (0, 1)
    assert mark.exists() and final.read_text().startswith("the file of the run")


def test_settling_waits_for_the_publication_that_holds_the_row(published, monkeypatch):
    """A sweep that meets the mark of a live publication does not undo its rename."""
    monkeypatch.setattr(reconcile, "_LOCK_TIMEOUT", "200ms")
    before, final = _row(published), output_dir() / FILE
    with published.get_conn() as other, published.transaction(other):
        other.execute("UPDATE jobs SET bundle_json='{\"new\": 1}' WHERE id=?", (JOB,))
        mark = reconcile.mark_publication(JOB, str(final))
        final.write_text('{"new": 1}')
        # The row is not free in time: the mark waits.
        assert _in_another_session(published, reconcile.settle_marked_exports) == (0, 1)
        assert final.read_text() == '{"new": 1}'
    assert reconcile.settle_export(mark) == "unchanged"
    assert _row(published)["bundle_json"] != before["bundle_json"]


def test_a_cut_connection_is_settled_at_once_on_a_new_one(published, monkeypatch, caplog):
    before, replace, cuts = _row(published), os.replace, []

    def replace_then_cut(tmp, final):
        replace(tmp, final)
        if not cuts:                       # the publication's rename, not the repair's
            cuts.append(True)
            with published.get_conn() as conn:
                pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]

            def cut():
                with published.get_conn() as conn:
                    return conn.execute("SELECT pg_terminate_backend(?)", (pid,)).fetchone()[0]
            assert _in_another_session(published, cut)

    monkeypatch.setattr(worker.os, "replace", replace_then_cut)
    with pytest.raises(psycopg.OperationalError):
        worker.re_run_final_stages(JOB)
    assert (output_dir() / FILE).read_text(encoding="utf-8") == before["bundle_json"]
    assert _names(output_dir()) == [FILE]


def test_a_rename_that_fails_keeps_the_published_file(published, monkeypatch):
    before, replace = _row(published), os.replace

    def refused(tmp, final):
        monkeypatch.setattr(worker.os, "replace", replace)
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(worker.os, "replace", refused)
    with pytest.raises(OSError, match="Input/output"):
        worker.re_run_final_stages(JOB)
    assert (output_dir() / FILE).read_text(encoding="utf-8") == before["bundle_json"]
    assert _row(published) == before and _names(output_dir()) == [FILE]


@pytest.mark.parametrize("ending", ["cancelled", "stored"])
@pytest.mark.parametrize("verdict", [VALIDATED, INVALID])
def test_a_run_whose_bundle_is_not_stored_leaves_the_published_file(published, monkeypatch, tmp_path, ending, verdict):
    """A run writes its file at Stage 5, before its bundle is stored, and a cancel refuses the bundle."""
    from types import SimpleNamespace

    import stix2

    before = _row(published)
    source = tmp_path / "report.txt"
    source.write_text("The report names SUNBURST.")
    bundle = stix2.Bundle(stix2.Malware(name="MoonDrop", is_family=True))

    def run(document, options, hooks):
        name = document.output_path if verdict == VALIDATED else document.output_path.replace(".json", "_invalid.json")
        Path(name).write_text(bundle.serialize())
        if ending == "cancelled":
            with published.get_conn() as conn:
                conn.execute("UPDATE jobs SET status='cancelled' WHERE id=?", (JOB,))
        return SimpleNamespace(bundle=bundle, baseline_build=None, ledger=None, validation=verdict,
                               validation_errors=[], generic_held=[], stage_report=lambda: [])

    monkeypatch.setattr(worker, "run_document", run)
    with published.get_conn() as conn:
        conn.execute("UPDATE jobs SET worker_id='w1', status='processing' WHERE id=?", (JOB,))   # as a claim does
    worker._run_pipeline(JOB, str(source), "report.txt", "w1")
    after = _row(published)
    if ending == "cancelled":
        assert after["status"] == "cancelled" and after["bundle_json"] == before["bundle_json"]
        assert _names(output_dir()) == [FILE]
    else:
        assert after["status"] == "for_review" and "MoonDrop" in after["bundle_json"]
        assert _names(output_dir()) == [FILE if verdict == VALIDATED else FILE.replace(".json", "_invalid.json")]
    kept, = output_dir().iterdir()
    assert kept.read_text(encoding="utf-8") == after["bundle_json"]


@pytest.mark.parametrize("content", [
    "", "{", "[]", '{"job_id": 1, "file": "x"}', '{"job_id": "job-commit", "file": "../secret_job-commit_bundle.json"}',
    '{"job_id": "job-commit", "file": "report_other-job_bundle.json"}', '{"job_id": "", "file": "a__bundle.json"}'])
def test_a_mark_that_names_no_export_of_its_job_touches_nothing(published, content):
    mark = output_dir() / ".ctiparsor-publish-0123456789abcdef.mark"
    mark.write_text(content)
    kept = (output_dir() / FILE).read_bytes()
    assert reconcile.settle_export(mark) == "dropped"
    assert _names(output_dir()) == [FILE] and (output_dir() / FILE).read_bytes() == kept


def test_a_mark_that_cannot_be_written_publishes_nothing(published, monkeypatch):
    before = _row(published)

    def full(fd):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(reconcile.os, "fsync", full)
        with pytest.raises(OSError, match="No space left"):
            reconcile.mark_publication(JOB, str(output_dir() / FILE))
    monkeypatch.setattr(worker, "mark_publication", lambda *a: full(0))
    with pytest.raises(OSError, match="No space left"):
        worker.re_run_final_stages(JOB)
    assert _row(published) == before
    assert _names(output_dir()) == [FILE]
    assert (output_dir() / FILE).read_text(encoding="utf-8") == before["bundle_json"]


def test_a_process_killed_between_the_rename_and_the_commit(published, temp_db_client):
    before, final = _row(published), output_dir() / FILE
    child = subprocess.run([sys.executable, "-c", """
import os, signal, sys
from api import db
db.DATABASE_URL = os.environ["CTIPARSOR_TEST_DATABASE_URL"]
db._PG_SCHEMA = sys.argv[1]
from api import worker
replace = os.replace
def replace_then_die(tmp, final):
    replace(tmp, final)
    os.kill(os.getpid(), signal.SIGKILL)
worker.os.replace = replace_then_die
worker.re_run_final_stages(sys.argv[2])
""", published._PG_SCHEMA, JOB], cwd=_ROOT, capture_output=True, text=True, timeout=300)
    assert child.returncode == -signal.SIGKILL, child.stderr
    assert "MoonDrop" in final.read_text(encoding="utf-8")       # the file is ahead of the store
    assert "MoonDrop" not in json.dumps(_served(temp_db_client))
    assert reconcile.settle_marked_exports() == (1, 0)
    assert final.read_text(encoding="utf-8") == before["bundle_json"]
    assert _names(output_dir()) == [FILE]
    worker.re_run_final_stages(JOB)
    assert final.read_text(encoding="utf-8") == _row(published)["bundle_json"]
