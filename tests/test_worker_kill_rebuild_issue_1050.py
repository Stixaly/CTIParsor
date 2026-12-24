"""Real SIGKILL at export boundaries (#1050)."""
import json
import signal
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from api import queue_loop
from api.export_reconcile import settle_marked_exports
from api.paths import output_dir, uploads_dir
from api.rate_limit import limiter
from pipeline.stage5_validation import EXPORT_TMP_RE, VALIDATED, ValidationResult, export_bundle, validate_bundle

# A fresh process spends 48 to 52 s importing api.worker on the test machine (measured twice on
# 2026-12-18, WSL, /mnt/c): the limit leaves room for the claim, the rebuild and the kill.
CHILD_TIMEOUT_S = 300


def _killed(code, *args):
    try:
        child = subprocess.run(
            [sys.executable, "-c", code, *args], cwd=Path(__file__).resolve().parents[1],
            capture_output=True, text=True, timeout=CHILD_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"Child did not reach the export SIGKILL point within {CHILD_TIMEOUT_S} seconds")
    assert child.returncode == -signal.SIGKILL, child.stderr


def test_ingestion_export_permissions(tmp_path):
    # A new export is owner-only whatever the umask; a replaced one keeps the mode
    # its operator gave it.
    final = tmp_path / "report.json"
    result = ValidationResult(VALIDATED)
    export_bundle("first", str(final), result)
    assert stat.S_IMODE(final.stat().st_mode) == 0o600
    final.chmod(0o640)
    export_bundle("second", str(final), result)
    assert final.read_text() == "second"
    assert stat.S_IMODE(final.stat().st_mode) == 0o640


def _no_export_temp(folder):
    return [p.name for p in folder.glob(".ctiparsor-export-*.tmp")]


def test_an_interrupt_during_the_export_write_leaves_no_temp_file(tmp_path, monkeypatch):
    # #1050 D2: KeyboardInterrupt is not an Exception; the staged temp file must still go.
    final = tmp_path / "report.json"
    final.write_bytes(b'{"old":true}')

    def interrupted(content, path):
        Path(path).write_text(content[:4])
        raise KeyboardInterrupt

    monkeypatch.setattr("pipeline.stage5_validation._write_file", interrupted)
    with pytest.raises(KeyboardInterrupt):
        export_bundle('{"new":true}', str(final), ValidationResult(VALIDATED))
    assert _no_export_temp(tmp_path) == []
    assert final.read_bytes() == b'{"old":true}'


def test_an_interrupt_at_publication_leaves_no_temp_file(tmp_path, monkeypatch):
    # #1050 D2: the same cleanup around os.replace in export_bundle.
    final = tmp_path / "report.json"
    final.write_bytes(b'{"old":true}')

    def interrupted(src, dst):
        raise KeyboardInterrupt

    monkeypatch.setattr("pipeline.stage5_validation.os.replace", interrupted)
    with pytest.raises(KeyboardInterrupt):
        export_bundle('{"new":true}', str(final), ValidationResult(VALIDATED))
    assert _no_export_temp(tmp_path) == []
    assert final.read_bytes() == b'{"old":true}'


def test_ingestion_killed_mid_write(tmp_path):
    final = tmp_path / "report.json"
    final.write_bytes(b'{"old":true}')
    _killed("""
import os, signal, sys
from pipeline import stage5_validation as stage

write = stage._write_file
def interrupted(content, path):
    write(content[:4], path)
    os.kill(os.getpid(), signal.SIGKILL)

stage._write_file = interrupted
stage.export_bundle('{"new":true}', sys.argv[1], stage.ValidationResult(stage.VALIDATED))
""", final)
    assert final.read_bytes() == b'{"old":true}'
    orphan, = tmp_path.glob("*.tmp")
    assert EXPORT_TMP_RE.fullmatch(orphan.name)
    assert orphan.read_bytes() == b'{"ne'


JOB = "/api/jobs/kill-test"


def _served(client):
    response = client.get(f"{JOB}/bundle")
    assert response.status_code == 200
    assert validate_bundle(response.text).status == VALIDATED
    return response.json()


def _row(db):
    with db.get_conn() as conn:
        row, = conn.execute("SELECT * FROM rebuild_jobs WHERE job_id='kill-test'").fetchall()
    return dict(row)


def _expire(db):
    with db.get_conn() as conn:
        assert conn.execute(
            "UPDATE rebuild_jobs SET heartbeat_at='2000-01-01T00:00:00+00:00' "
            "WHERE job_id='kill-test' AND status='running'"
        ).rowcount == 1
        conn.commit()
    queue_loop.requeue_orphan_rebuilds()


@pytest.fixture()
def pending(temp_db, temp_db_client):
    limiter.reset()  # The bundle download quota survives TestClient and schema changes.
    client = temp_db_client
    uploads_dir().mkdir(parents=True, exist_ok=True)
    now = temp_db.now_iso()
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at, report_text) "
                     "VALUES ('kill-test','report.txt','for_review',?,?,'SUNBURST and MoonDrop')", (now, now))
        conn.execute("INSERT INTO entities (id,job_id,value,entity_type,accepted,source) "
                     "VALUES ('initial','kill-test','SUNBURST','malware',1,'llm')")
        conn.commit()
    # Publish R without consuming an async claim: attempts belong to the
    # rebuild_jobs row and survive a done -> pending upsert.
    assert client.post(f"{JOB}/finalize?sync=1").status_code == 200
    old = _served(client)
    assert any(o.get("name") == "SUNBURST" for o in old["objects"])
    assert not any(o.get("name") == "MoonDrop" for o in old["objects"])
    entity = client.post(f"{JOB}/entities", json={"value": "MoonDrop", "entity_type": "malware"})
    assert entity.status_code == 200
    eid = entity.json()["id"]
    assert client.patch(f"{JOB}/entities/{eid}", json={"accepted": True}).status_code == 200
    response = client.post(f"{JOB}/finalize")
    assert response.status_code == 202
    state = response.json()
    assert state["bundle_stale"] and state["review_revision"] > state["bundle_review_revision"]
    return old, state, eid


def test_killed_before_replace_then_reclaimed(temp_db, temp_db_client, pending):
    old, stale, eid = pending
    client = temp_db_client
    final, = output_dir().glob("*.json")
    assert json.loads(final.read_bytes()) == old
    _killed("""
import os, signal, sys
from pathlib import Path
from api import db
db.DATABASE_URL = os.environ["CTIPARSOR_TEST_DATABASE_URL"]
db._PG_SCHEMA = sys.argv[1]
from api import queue_loop, worker

claim = queue_loop.claim_next_rebuild("victim")
assert claim and claim[0] == "kill-test"
replace = os.replace
def interrupt(tmp, final, *args, **kwargs):
    if str(final) == sys.argv[2]:
        assert Path(tmp).stat().st_size
        os.kill(os.getpid(), signal.SIGKILL)
    return replace(tmp, final, *args, **kwargs)

worker.os.replace = interrupt
raise SystemExit(queue_loop.run_rebuild(*claim, worker_id="victim"))
""", temp_db._PG_SCHEMA, final)
    row = _row(temp_db)
    assert (row["status"], row["worker_id"], row["attempts"]) == ("running", "victim", 1)
    assert _served(client) == json.loads(final.read_bytes()) == old
    assert client.get(f"{JOB}/bundle/status").json()["bundle_review_revision"] == stale["bundle_review_revision"]
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT accepted FROM entities WHERE id=?", (eid,)).fetchone()[0] == 1
    orphan, = output_dir().glob("*.tmp")
    assert EXPORT_TMP_RE.fullmatch(orphan.name)
    staged = orphan.read_bytes()
    assert any(o.get("name") == "MoonDrop" for o in json.loads(staged)["objects"])
    _expire(temp_db)
    assert _row(temp_db)["status"] == "pending"
    claim = queue_loop.claim_next_rebuild("replacement")
    assert claim and queue_loop.run_rebuild(*claim, worker_id="replacement") == "published"
    row = _row(temp_db)
    assert (row["status"], row["attempts"]) == ("done", 2)
    state = client.get(f"{JOB}/bundle/status").json()
    assert state["bundle_stale"] is False
    assert state["review_revision"] == state["bundle_review_revision"] == stale["review_revision"]
    current = _served(client)
    assert any(o.get("name") == "MoonDrop" for o in current["objects"])
    assert json.loads(final.read_bytes()) == current
    # The victim's mark (#1508) is settled by the next sweep, which has nothing to repair.
    published = final.read_bytes()
    assert settle_marked_exports() == (1, 0)
    assert final.read_bytes() == published
    assert set(output_dir().iterdir()) == {final, orphan}
    assert orphan.read_bytes() == staged


def test_three_expirations_quarantine(temp_db, temp_db_client, pending):
    old, stale, _ = pending
    for attempt in range(1, 4):
        assert queue_loop.claim_next_rebuild(f"lost-{attempt}")
        _expire(temp_db)
        row = _row(temp_db)
        assert row["attempts"] == attempt
        assert row["status"] == ("pending" if attempt < 3 else "failed")
    assert "quarantined" in row["result"]
    assert queue_loop.claim_next_rebuild("late") is None
    assert _served(temp_db_client) == old
    assert temp_db_client.get(f"{JOB}/bundle/status").json()["review_revision"] == stale["review_revision"]
