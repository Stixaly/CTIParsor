"""Exact imports through the HTTP routes and a real PostgreSQL job store."""
from __future__ import annotations

import errno
import json
import logging
import multiprocessing
import os
import socket
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from threading import Barrier
from urllib.parse import urlsplit

import psycopg
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from api.db_backend import PgConnection
from api.paths import uploads_dir

TEXT = "This is a threat report with a line break.\nHere is the second line."
TEXT_BYTES = TEXT.encode()
BASELINE = Path(__file__).parent / "fixtures" / "baselines" / "opencti_report.json"
# Literal public address lets URL validation run without a DNS lookup.
CAPTURE_URL = "https://93.184.216.34/report"


@pytest.fixture()
def client(temp_db, monkeypatch):
    from api.main import app, limiter

    limiter.reset()
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    return TestClient(app)


def _upload(client, raw=TEXT_BYTES, name="report.txt", policy="ask", **fields):
    files = {"file": (name, raw, "text/plain")}
    if policy is not None:
        fields["on_duplicate"] = policy
    return client.post("/api/upload", data=fields, files=files)


def _files():
    return {path for path in uploads_dir().rglob("*") if path.is_file()}


def _rows(db, sql="SELECT * FROM jobs"):
    return db.get_conn().execute(sql).fetchall()


@pytest.fixture()
def capture(monkeypatch):
    """Return fixed DOM text and a different PDF on each capture without network access."""
    from pipeline import web_capture

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setenv("CTIPARSOR_CAPTURE_PROXY", "http://127.0.0.1:3128")
    archives = []

    def render(url, path, *, enable_js, timeout_ms):
        raw = f"%PDF-1.4 archive {len(archives)}".encode()
        archives.append(raw)
        path.write_bytes(raw)
        return web_capture.CaptureResult(
            pdf_path=path, final_url=url, title="Example", bytes_written=len(raw), js_enabled=enable_js,
            blocked_requests=0, rendered_chars=len(TEXT), dom_text=TEXT, publication=[{"value": "2026-01-01"}],
        )

    monkeypatch.setattr(web_capture, "capture_url_to_pdf", render)
    return archives


def test_streamed_upload_matches_a_different_name_but_not_a_changed_last_byte(client, temp_db):
    raw = b"ASCII text in the report.\n" * 50_000
    first = _upload(client, raw, name="first.txt", source_sha256="0" * 64)
    assert first.status_code == 200, first.text
    duplicate = _upload(client, raw, name="other.txt")
    assert duplicate.status_code == 409, duplicate.text
    assert duplicate.json()["detail"]["reports"][0]["id"] == first.json()["job_id"]
    changed = raw[:-1] + b"!"
    assert _upload(client, changed).status_code == 200
    assert {row["source_sha256"] for row in _rows(temp_db)} == {sha256(raw).hexdigest(), sha256(changed).hexdigest()}
    assert len(_files()) == 2


def test_url_hashes_rendered_text_and_matches_normalized_paste(client, temp_db, capture):
    body = {"url": CAPTURE_URL, "on_duplicate": "ask"}
    first = client.post("/api/ingest/url", json=body)
    assert first.status_code == 200, first.text
    files = _files()
    assert {path.suffix for path in files} == {".txt", ".pdf", ".json"}
    assert _rows(temp_db)[0]["source_sha256"] == sha256(TEXT.encode()).hexdigest()
    duplicate = client.post("/api/ingest/url", json=body)
    assert duplicate.status_code == 409, duplicate.text
    assert len(capture) == 2 and capture[0] != capture[1]
    pasted = client.post("/api/ingest/text", json={
        "text": TEXT.replace("\n", "\r\n"), "on_duplicate": "ask", "source_sha256": "0" * 64,
    })
    assert pasted.status_code == 409, pasted.text
    assert pasted.json()["detail"] == duplicate.json()["detail"]
    assert _files() == files and len(_rows(temp_db)) == 1


def test_duplicate_reports_requested_and_existing_settings_without_reuse(client, temp_db):
    first = client.post("/api/ingest/text", json={
        "text": TEXT, "on_duplicate": "ask", "baseline_bundle": BASELINE.read_text(encoding="utf-8"),
        "tlp_level": "RED", "pap_level": "RED", "extraction_preset": "iocs",
    })
    assert first.status_code == 200, first.text
    body = {"text": TEXT, "on_duplicate": "ask", "tlp_level": "CLEAR",
            "pap_level": "WHITE", "extraction_preset": "technical"}
    conflict = client.post("/api/ingest/text", json=body)
    assert conflict.status_code == 409, conflict.text
    detail = conflict.json()["detail"]
    assert detail["reason"] == "duplicate" and detail["total"] == 1
    existing, requested = detail["reports"][0], detail["requested"]
    assert (existing["tlp_level"], existing["pap_level"], existing["extraction_scope"]["preset"],
            existing["pipeline_mode"]) == ("RED", "RED", "iocs", "enrich")
    assert (requested["tlp_level"], requested["pap_level"], requested["extraction_scope"]["preset"],
            requested["pipeline_mode"]) == ("CLEAR", "WHITE", "technical", "full")
    assert len(_rows(temp_db)) == 1
    forced = client.post("/api/ingest/text", json={**body, "on_duplicate": "create"})
    assert forced.status_code == 200 and forced.json()["job_id"] != first.json()["job_id"]
    assert len(_rows(temp_db, "SELECT * FROM job_baselines")) == 1


@pytest.mark.parametrize("endpoint", ["upload", "text", "url"])
def test_default_and_create_keep_success_shape_and_create_two_jobs(endpoint, client, temp_db, capture):
    def send(policy):
        if endpoint == "upload":
            return _upload(client, policy=policy.get("on_duplicate"))
        options = {"text": TEXT} if endpoint == "text" else {"url": CAPTURE_URL}
        return client.post(f"/api/ingest/{endpoint}", json={**options, **policy})

    first, second = send({}), send({"on_duplicate": "create"})
    for response in (first, second):
        assert response.status_code == 200, response.text
        expected = {"job_id", "filename", "status"}
        if endpoint == "url":
            expected |= {"source_url", "blocked_requests", "rendered_chars"}
        assert set(response.json()) == expected and response.json()["status"] == "queued"
    assert first.json()["job_id"] != second.json()["job_id"]
    conflict = send({"on_duplicate": "ask"})
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["detail"]["total"] == 2
    assert {row["source_sha256"] for row in _rows(temp_db)} == {sha256(TEXT.encode()).hexdigest()}


def _process_request(url, schema, text, ready, go, results):
    from api import db

    db.DATABASE_URL, db._PG_SCHEMA = url, schema
    os.environ["DATABASE_URL"] = url
    from api.main import app

    client = TestClient(app)
    ready.put(os.getpid())
    if go.wait(30):
        result = _upload(client, text)
        results.put((result.status_code, result.text))


@pytest.mark.parametrize("separate_processes", [False, True], ids=["threads", "processes"])
def test_concurrent_imports_have_one_job_one_refusal_one_file(client, temp_db, separate_processes):
    # Hold the first INSERT at a test latch. Assert both requests are waiting in
    # PostgreSQL before releasing it: this also catches an absent source lock.
    raw = f"{TEXT}\n{temp_db._PG_SCHEMA}".encode()
    digest_key = int(sha256(raw).hexdigest()[:16], 16)
    conn = temp_db.get_conn()
    conn.execute(
        "CREATE FUNCTION hold_import() RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN PERFORM pg_advisory_xact_lock(682, 2); RETURN NEW; END $$"
    )
    conn.execute("CREATE TRIGGER hold_import BEFORE INSERT ON jobs FOR EACH ROW EXECUTE FUNCTION hold_import()")

    def wait_for_both():
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            waiting = conn.execute(
                "SELECT count(DISTINCT pid) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND "
                "((classid=682 AND objid=2 AND objsubid=2) OR (classid=? AND objid=? AND objsubid=1))",
                (digest_key >> 32, digest_key & 0xFFFFFFFF),
            ).fetchone()[0]
            if waiting == 2:
                return
            time.sleep(0.01)
        pytest.fail("The two requests did not overlap at the PostgreSQL locks")

    latch = PgConnection(temp_db.DATABASE_URL, schema=temp_db._PG_SCHEMA)
    latch.execute("SELECT pg_advisory_lock(682, 2)")
    try:
        if separate_processes:
            ctx = multiprocessing.get_context("spawn")
            ready, go, results = ctx.Queue(), ctx.Event(), ctx.Queue()
            workers = [
                ctx.Process(target=_process_request, args=(temp_db.DATABASE_URL, temp_db._PG_SCHEMA,
                                                           raw, ready, go, results))
                for _ in range(2)
            ]
            for worker in workers:
                worker.start()
            try:
                assert ready.get(timeout=60) != ready.get(timeout=60)
                go.set()
                wait_for_both()
                latch.close()
                answers = [results.get(timeout=30) for _ in workers]
            finally:
                latch.close()
                for worker in workers:
                    worker.join(timeout=3)
                    if worker.is_alive():
                        worker.terminate()
                        worker.join()
        else:
            start = Barrier(3)

            def submit():
                start.wait(timeout=10)
                response = _upload(client, raw)
                return response.status_code, response.text

            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(submit) for _ in range(2)]
                try:
                    start.wait(timeout=10)
                    wait_for_both()
                finally:
                    latch.close()
                answers = [future.result(timeout=15) for future in futures]
    finally:
        latch.close()
    assert sorted(status for status, _ in answers) == [200, 409], answers
    assert len(_rows(temp_db)) == 1 and len(_files()) == 1


def test_duplicate_list_is_capped_newest_first_and_includes_failed_not_deleted(client, temp_db):
    ids = [_upload(client, name=f"report-{i}.txt", policy="create").json()["job_id"] for i in range(7)]
    conn = temp_db.get_conn()
    conn.execute("UPDATE jobs SET status='failed' WHERE id IN (?,?)", (ids[-1], ids[-2]))
    assert client.delete(f"/api/jobs/{ids[-1]}").status_code == 200
    response = _upload(client)
    assert response.status_code == 409, response.text
    detail = response.json()["detail"]
    assert detail["total"] == 6 and len(detail["reports"]) == 5
    assert [row["id"] for row in detail["reports"]] == ids[:-1][::-1][:5]
    assert detail["reports"][0]["status"] == "failed"


def test_full_queue_refuses_ask_without_job_baseline_or_capture_files(client, temp_db, capture, monkeypatch):
    monkeypatch.setattr("api.worker._QUEUE_MAX_DEPTH", 1)
    already_queued = _upload(client, b"Another source is occupying the queue.")
    assert already_queued.status_code == 200, already_queued.text
    response = client.post("/api/ingest/url", json={
        "url": CAPTURE_URL, "on_duplicate": "ask", "tlp_level": "RED", "pap_level": "RED",
        "baseline_bundle": BASELINE.read_text(encoding="utf-8"),
    })
    assert response.status_code == 503 and "queue is full" in response.json()["detail"]
    assert [row["id"] for row in _rows(temp_db)] == [already_queued.json()["job_id"]]
    assert not _rows(temp_db, "SELECT * FROM job_baselines")
    assert len(_files()) == 1


def test_lookup_failure_is_503_and_discards_all_capture_files(client, temp_db, capture):
    conn = temp_db.get_conn()
    if conn.execute(
        "SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() "
        "AND table_name='jobs' AND column_name='source_sha256'"
    ).fetchone():
        conn.execute("ALTER TABLE jobs RENAME COLUMN source_sha256 TO unavailable")
    response = client.post("/api/ingest/url", json={"url": CAPTURE_URL, "on_duplicate": "ask"})
    assert response.status_code == 503, response.text
    assert not _rows(temp_db) and not _files()


def test_busy_fingerprint_lock_is_a_bounded_503_without_artifacts(client, temp_db):
    key = int.from_bytes(sha256(TEXT_BYTES).digest()[:8], signed=True)
    latch = PgConnection(temp_db.DATABASE_URL, schema=temp_db._PG_SCHEMA)
    try:
        latch.execute("SELECT pg_advisory_lock(?::bigint)", (key,))
        with ThreadPoolExecutor(max_workers=1) as pool:
            response = pool.submit(_upload, client)
            try:
                refused = response.result(timeout=8)
            finally:
                latch.close()
    finally:
        latch.close()
    assert refused.status_code == 503, refused.text
    assert not _rows(temp_db) and not _files()


def test_unreachable_postgres_refuses_import_and_removes_source(client, temp_db, monkeypatch):
    # Reserve an unused port without listening. The driver's connect fails
    # immediately without stopping the shared PostgreSQL test service.
    with socket.socket() as endpoint, monkeypatch.context() as config:
        endpoint.bind(("127.0.0.1", 0))
        url = urlsplit(temp_db.DATABASE_URL)
        refused_url = url._replace(netloc=f"{url.netloc.rsplit(':', 1)[0]}:{endpoint.getsockname()[1]}").geturl()
        config.setattr(temp_db, "DATABASE_URL", refused_url)
        failing_client = TestClient(client.app, raise_server_exceptions=False)
        response = failing_client.post("/api/ingest/text", json={"text": TEXT, "on_duplicate": "ask"})
    assert response.status_code == 503, response.text
    assert not _rows(temp_db) and not _files()


def test_postgres_insert_failure_rolls_back_job_and_baseline(client, temp_db):
    temp_db.get_conn().execute("ALTER TABLE progress_events ADD CHECK (event_type <> 'queued')")
    response = client.post("/api/ingest/text", json={
        "text": TEXT, "on_duplicate": "ask", "baseline_bundle": BASELINE.read_text(encoding="utf-8"),
    })
    assert response.status_code == 503, response.text
    assert not _rows(temp_db) and not _rows(temp_db, "SELECT * FROM job_baselines") and not _files()


def test_disk_full_during_paste_removes_partial_source(client, temp_db, monkeypatch):
    write_bytes = Path.write_bytes
    write_text = Path.write_text

    def fail_bytes(path, data):
        write_bytes(path, data[:5])
        raise OSError(errno.ENOSPC, "disk full")

    def fail_text(path, data, **kwargs):
        write_text(path, data[:5], **kwargs)
        raise OSError(errno.ENOSPC, "disk full")

    monkeypatch.setattr(Path, "write_bytes", fail_bytes)
    monkeypatch.setattr(Path, "write_text", fail_text)
    response = client.post("/api/ingest/text", json={"text": TEXT, "on_duplicate": "ask"})
    assert response.status_code == 500, response.text
    assert not _rows(temp_db) and not _files()


def test_rerun_copies_the_fingerprint_and_remains_detectable_after_parent_deletion(client, temp_db):
    created = _upload(client)
    assert created.status_code == 200, created.text
    parent = created.json()["job_id"]
    temp_db.get_conn().execute("UPDATE jobs SET status='failed' WHERE id=?", (parent,))
    rerun = client.post(f"/api/jobs/{parent}/rerun", json={})
    assert rerun.status_code == 202, rerun.text
    assert client.delete(f"/api/jobs/{parent}").status_code == 200
    duplicate = _upload(client)
    assert duplicate.status_code == 409, duplicate.text
    assert duplicate.json()["detail"]["reports"][0]["id"] == rerun.json()["job_id"]


def test_failed_create_that_cannot_be_marked_leaves_no_matchable_fingerprint(client, temp_db, monkeypatch):
    # A `create` import whose queue call raises, and whose failure cannot be recorded, stays "uploaded": no worker
    # takes that status, so it never runs. An `ask` for the same text must not be refused for it.
    from api import worker
    from api.routes import _common

    def boom(job_id, file_path, original_filename):
        raise RuntimeError("queue store unavailable")

    with monkeypatch.context() as broken:
        broken.setattr(worker, "run_pipeline_async", boom)
        broken.setattr(_common, "_fail_unqueued_job", lambda job_id: None)
        first = client.post("/api/ingest/text", json={"text": TEXT})
    assert first.status_code == 503, first.text
    assert [row["status"] for row in _rows(temp_db)] == ["uploaded"]
    second = client.post("/api/ingest/text", json={"text": TEXT, "on_duplicate": "ask"})
    assert second.status_code == 200, second.text
    assert sorted(row["status"] for row in _rows(temp_db)) == ["queued", "uploaded"]


def test_rerun_child_whose_start_fails_is_not_a_matchable_duplicate(client, temp_db, monkeypatch):
    # A rerun writes its child "uploaded", with the copied fingerprint, before starting it. When the start raises,
    # the child is discarded with its files and the route answers 503 (#1115): no orphan row, no orphan file, the
    # parent stays. The discarded child never runs, so an `ask` import of the same source must not be refused for it.
    from api.routes import rerun

    created = _upload(client, policy="create")
    assert created.status_code == 200, created.text
    parent = created.json()["job_id"]
    temp_db.get_conn().execute("UPDATE jobs SET status='failed' WHERE id=?", (parent,))

    def boom(job_id, file_path, original_filename):
        raise RuntimeError("queue store unavailable")

    with monkeypatch.context() as broken:
        broken.setattr(rerun, "run_pipeline_async", boom)
        response = client.post(f"/api/jobs/{parent}/rerun", json={})
    assert response.status_code == 503, response.text
    assert [row["status"] for row in _rows(temp_db)] == ["failed"]
    assert len(_files()) == 1
    assert client.delete(f"/api/jobs/{parent}").status_code == 200
    second = _upload(client, policy="ask")
    assert second.status_code == 200, second.text
    assert [row["status"] for row in _rows(temp_db)] == ["queued"]


def test_slow_job_insert_is_not_cut_by_the_lookup_timeout(client, temp_db):
    # The lookup sets a 5 s statement_timeout; the INSERT of the job that follows it in the same transaction must
    # keep the session's own limit. A trigger makes that INSERT take 6 s.
    conn = temp_db.get_conn()
    conn.execute(
        "CREATE FUNCTION slow_job_insert() RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN PERFORM pg_sleep(6); RETURN NEW; END $$"
    )
    conn.execute("CREATE TRIGGER slow_job_insert BEFORE INSERT ON jobs FOR EACH ROW EXECUTE FUNCTION slow_job_insert()")
    response = _upload(client, policy="ask")
    assert response.status_code == 200, response.text
    assert [row["status"] for row in _rows(temp_db)] == ["queued"]


def test_reader_cannot_see_duplicate_details_on_any_import_route(client, temp_db, monkeypatch):
    from api.auth import store

    created = _upload(client)
    assert created.status_code == 200, created.text
    assert _upload(client).status_code == 409
    reader = store.create_user("test-reader", "reader", auth_source="oidc", oidc_subject="test-subject")
    store.mark_login(reader.id)          # the token of an OIDC account needs a recent sign-in
    token, _ = store.create_token(reader.id, "test token")
    monkeypatch.setenv("AUTH_MODE", "local")
    headers = {"Authorization": f"Bearer {token}"}
    for response in (
        client.post("/api/upload", files={"file": ("r.txt", TEXT.encode())},
                    data={"on_duplicate": "ask"}, headers=headers),
        client.post("/api/ingest/text", json={"text": TEXT, "on_duplicate": "ask"}, headers=headers),
        client.post("/api/ingest/url", json={"url": CAPTURE_URL, "on_duplicate": "ask"},
                    headers=headers),
    ):
        assert response.status_code == 403 and response.json()["detail"] != {"reason": "duplicate"}
    assert len(_rows(temp_db)) == len(_files()) == 1


def test_slow_checked_import_does_not_refuse_an_unrelated_one(client, temp_db):
    conn = temp_db.get_conn()
    conn.execute(
        "CREATE FUNCTION slow_named_import() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
        "IF NEW.original_filename = 'slow.txt' THEN PERFORM pg_sleep(4); END IF; RETURN NEW; END $$"
    )
    conn.execute("CREATE TRIGGER slow_named_import BEFORE INSERT ON jobs "
                 "FOR EACH ROW EXECUTE FUNCTION slow_named_import()")
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(_upload, client, TEXT_BYTES, "slow.txt")
        deadline = time.monotonic() + 15
        while not conn.execute("SELECT count(*) FROM pg_stat_activity WHERE state='active' "
                               "AND query LIKE 'INSERT INTO jobs%'").fetchone()[0]:
            assert time.monotonic() < deadline, "the slow import never reached its INSERT"
            time.sleep(0.02)
        unrelated = _upload(client, TEXT_BYTES + b"another report", "other.txt")
        assert first.result(timeout=60).status_code == 200
    assert unrelated.status_code == 200, unrelated.text


def test_refused_baseline_insert_logs_no_report_content(client, temp_db, caplog):
    raw = (Path(__file__).parent / "fixtures" / "baselines" / "opencti_report.json").read_text(encoding="utf-8")
    temp_db.get_conn().execute("ALTER TABLE job_baselines ADD CONSTRAINT refuse_all CHECK (size_bytes < 0)")
    with caplog.at_level(logging.DEBUG):
        response = client.post("/api/ingest/text", json={
            "text": TEXT_BYTES.decode(), "on_duplicate": "ask", "baseline_bundle": raw,
        })
    assert response.status_code == 503, response.text
    assert "SQLSTATE 23514" in caplog.text
    assert "bundle--" not in caplog.text
    assert _rows(temp_db) == [] and _files() == set()


def test_a_failed_store_does_not_chain_the_refused_row(temp_db, tmp_path):
    # PostgreSQL's error quotes the row it refused, report content included. The 503 must not carry that error: no
    # __cause__, and no chained context in the formatted traceback (`from None`).
    from api.routes import _common

    temp_db.get_conn().execute("ALTER TABLE job_baselines ADD CONSTRAINT refuse_all CHECK (size_bytes < 0)")
    raw = BASELINE.read_bytes()
    marker = next(obj["id"] for obj in json.loads(raw)["objects"] if obj.get("type") == "report")
    dest = tmp_path / "report.txt"
    dest.write_bytes(TEXT_BYTES)
    with pytest.raises(HTTPException) as info:
        _common.start_job("chained-job", dest, "report.txt", None, None, baseline=_common.read_baseline(raw, None),
                          source_sha256="a" * 64, check_duplicate=True)
    assert info.value.status_code == 503
    assert info.value.__cause__ is None and info.value.__suppress_context__
    assert marker not in str(info.value.detail)
    assert marker not in "".join(traceback.format_exception(info.value))


def _lose_the_commit_answer(monkeypatch, db, outcome):
    """Lose the answer to the next COMMIT, and nothing else. "stored": the commit is applied, then the connection dies
    with the answer. "absent": the connection dies before COMMIT is sent. "unknown": the commit is applied, the
    connection dies, and the database cannot be reached for the lookup that follows."""
    real_commit = PgConnection.commit
    armed = [True]

    def commit(self):
        if not armed[0]:
            return real_commit(self)
        armed[0] = False
        if outcome == "absent":
            self._conn.close()
        else:
            real_commit(self)
            with psycopg.connect(db.DATABASE_URL, autocommit=True) as killer:
                killer.execute("SELECT pg_terminate_backend(%s)", (self._conn.info.backend_pid,))
        if outcome == "unknown":
            with socket.socket() as endpoint:
                endpoint.bind(("127.0.0.1", 0))
                url = urlsplit(db.DATABASE_URL)
                refused = url._replace(netloc=f"{url.netloc.rsplit(':', 1)[0]}:{endpoint.getsockname()[1]}")
                monkeypatch.setattr(db, "DATABASE_URL", refused.geturl())
        raise psycopg.OperationalError(f"connection lost at COMMIT ({outcome})")

    monkeypatch.setattr(PgConnection, "commit", commit)


@pytest.mark.parametrize("outcome", ["stored", "absent", "unknown"])
@pytest.mark.parametrize("policy", ["ask", "create"])
@pytest.mark.parametrize("route", ["upload", "text", "url"])
def test_a_lost_commit_answer_is_settled_by_the_stored_row(route, policy, outcome, client, temp_db, capture,
                                                           monkeypatch):
    # The job's row decides. Stored: the import goes on as after a normal commit. Absent: 503 and no file. Unreadable:
    # 503 and the files stay, since the job may exist. A capture keeps its PDF, its text and its metadata.
    files_per_job = 3 if route == "url" else 1
    with monkeypatch.context() as patched:
        _lose_the_commit_answer(patched, temp_db, outcome)
        if route == "upload":
            response = _upload(client, policy=policy)
        elif route == "text":
            response = client.post("/api/ingest/text", json={"text": TEXT, "on_duplicate": policy})
        else:
            response = client.post("/api/ingest/url", json={"url": CAPTURE_URL, "on_duplicate": policy})
    if outcome == "stored":
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "queued"
        assert len(_rows(temp_db)) == 1 and len(_files()) == files_per_job
    elif outcome == "absent":
        assert response.status_code == 503, response.text
        assert not _rows(temp_db) and not _files()
    else:
        assert response.status_code == 503, response.text
        assert len(_rows(temp_db)) == 1 and len(_files()) == files_per_job
