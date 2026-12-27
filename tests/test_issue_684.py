"""The webhooks (#684, ADR-0157): the event of a status change, its delivery, its signature, its administration."""
from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import get_args

import psycopg
import pytest

from api import webhooks
from api.db import now_iso, transaction
from api.opencti_client import DestinationError
from api.response_models.jobs import JobStatus
from pipeline.webhook_signature import sign_webhook_payload, verify_webhook_signature

_KEYS = {"first": "k" * 32, "second": "s" * 40, "short": "x"}


class _Receiver:
    """A local receiver: records each request and answers the next status of `answers` (204 after them)."""

    def __init__(self) -> None:
        self.hits: list[tuple[str, dict, bytes]] = []
        self.answers: list[tuple[int, dict[str, str]]] = []
        self.delay = 0.0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.hits.append((self.path, dict(self.headers), body))
                time.sleep(outer.delay)
                status, headers = outer.answers.pop(0) if outer.answers else (204, {})
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()

            def log_message(self, *_: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/hook?team=cti"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def receiver(monkeypatch, tmp_path):
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(_KEYS), encoding="utf-8")
    keys.chmod(0o600)
    monkeypatch.setenv("WEBHOOK_KEYS_FILE", str(keys))
    monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "127.0.0.1")
    r = _Receiver()
    yield r
    r.server.shutdown()
    r.server.server_close()


@pytest.fixture
def db(temp_db):
    return temp_db.get_conn()


_ALL = ",".join(webhooks.EVENTS)


def _hook(db, url, name="hook", events=_ALL, key="first"):
    db.execute("INSERT INTO webhook_destinations (name, url, key_id, events, created_at, updated_at) "
               "VALUES (?,?,?,?,?,?)", (name, url, key, events, now_iso(), now_iso()))


def _job(db, status="queued", title="A title that must not leave"):
    job = uuid.uuid4().hex
    db.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
               (job, title, status, now_iso(), now_iso()))
    return job


def _rows(db):
    return [dict(r) for r in db.execute("SELECT * FROM webhook_deliveries ORDER BY id").fetchall()]


def _due_now(db):
    db.execute("UPDATE webhook_deliveries SET next_attempt_at = now() WHERE state='pending'")


# ── The event is written with the status ─────────────────────────────────────

def test_nothing_is_queued_without_a_destination(db):
    db.execute("UPDATE jobs SET status='completed' WHERE id=?", (_job(db),))
    assert _rows(db) == [] and webhooks.deliver_due() == 0


def test_each_change_of_status_queues_one_event_and_nothing_else_does(db, receiver):
    _hook(db, receiver.url)
    job = _job(db)
    for status in ("processing", "processing", "for_review", "completed", "failed", "cancelled"):
        db.execute("UPDATE jobs SET status=? WHERE id=?", (status, job))
    db.execute("UPDATE jobs SET original_filename='other' WHERE id=?", (job,))
    assert [r["event_type"] for r in _rows(db)] == list(webhooks.EVENTS)
    assert len({r["event_id"] for r in _rows(db)}) == 6


def test_an_event_goes_only_to_the_destinations_that_want_it_under_one_id(db, receiver):
    _hook(db, receiver.url, "all")
    _hook(db, receiver.url, "end", events="job.completed")
    db.execute("UPDATE jobs SET status='completed' WHERE id=?", (_job(db),))
    done = [r for r in _rows(db) if r["event_type"] == "job.completed"]
    assert len(_rows(db)) == 3 and len(done) == 2 and len({r["event_id"] for r in done}) == 1


def test_a_change_rolled_back_leaves_no_event(db, receiver):
    _hook(db, receiver.url)
    job = _job(db)
    with pytest.raises(RuntimeError), transaction(db):
        db.execute("UPDATE jobs SET status='completed' WHERE id=?", (job,))
        raise RuntimeError
    assert [r["event_type"] for r in _rows(db)] == ["job.queued"]


def test_the_event_of_a_deleted_report_is_still_told(db, receiver):
    _hook(db, receiver.url)
    db.execute("DELETE FROM jobs WHERE id=?", (_job(db),))
    assert webhooks.deliver_due() == 1 and len(receiver.hits) == 1


def test_every_status_of_a_job_has_its_event_or_is_known_to_have_none(db, receiver):
    """A status added to `jobs` needs its line in the trigger, or here."""
    _hook(db, receiver.url)
    job, silent = _job(db, "uploaded"), set()
    for status in get_args(JobStatus):
        db.execute("DELETE FROM webhook_deliveries")
        db.execute("UPDATE jobs SET status=? WHERE id=?", (status, job))
        if not _rows(db):
            silent.add(status)
    assert silent == {"uploaded", "reviewing"}


# ── The delivery ─────────────────────────────────────────────────────────────

def test_a_delivery_is_signed_and_says_nothing_of_the_report(db, receiver):
    _hook(db, receiver.url)
    job = _job(db)
    assert webhooks.deliver_due() == 1
    path, headers, body = receiver.hits[0]
    assert path == "/hook?team=cti"
    row = _rows(db)[0]
    assert row["state"] == "delivered" and row["http_status"] == 204 and row["error"] is None
    sent = json.loads(body)
    assert sent.pop("occurred_at").endswith("+00:00")
    assert sent == {"schema_version": "ctiparsor-webhook-event/1", "event_id": row["event_id"],
                    "event_type": "job.queued", "job_id": job, "status": "queued"}
    given = {"signature": headers["X-CTIParsor-Signature"], "timestamp": int(headers["X-CTIParsor-Timestamp"]),
             "event_id": headers["X-CTIParsor-Event-Id"], "key_id": headers["X-CTIParsor-Key-Id"]}
    ring = {"first": _KEYS["first"].encode()}
    now = int(time.time())
    assert verify_webhook_signature(body, **given, keyring=ring, now_epoch=now) == (True, "valid")
    assert verify_webhook_signature(body + b" ", **given, keyring=ring, now_epoch=now)[1] == "signature_mismatch"
    assert verify_webhook_signature(body, **given, keyring=ring, now_epoch=now + 301)[1] == "replay_window_exceeded"


@pytest.mark.parametrize("status", [429, 500, 503, 408])
def test_a_receiver_in_trouble_is_asked_again_with_the_same_event(db, receiver, status):
    _hook(db, receiver.url)
    _job(db)
    receiver.answers = [(status, {})]
    assert webhooks.deliver_due() == 1 and webhooks.deliver_due() == 0       # not before its time
    row = _rows(db)[0]
    assert (row["state"], row["http_status"], row["attempts"]) == ("pending", status, 1)
    _due_now(db)
    assert webhooks.deliver_due() == 1 and _rows(db)[0]["state"] == "delivered"
    first, second = receiver.hits
    assert first[2] == second[2] and first[1]["X-CTIParsor-Event-Id"] == second[1]["X-CTIParsor-Event-Id"]


def test_retry_after_is_followed_within_the_longest_wait(db, receiver):
    _hook(db, receiver.url)
    _job(db)
    receiver.answers = [(429, {"Retry-After": "900"})]
    webhooks.deliver_due()
    wait = db.execute("SELECT EXTRACT(EPOCH FROM next_attempt_at - now()) AS s FROM webhook_deliveries").fetchone()["s"]
    assert 880 < wait <= 900
    assert webhooks._retry_after("99999999") == webhooks.BACKOFF_S[-1]
    assert [webhooks._retry_after(v) for v in (None, "", "soon", "-5", "Wed, 21 Oct 2015 07:28:00 GMT")] == [0.0] * 5


@pytest.mark.parametrize("status", [302, 307, 400, 404, 410])
def test_a_refusal_or_a_redirect_is_final_and_is_not_followed(db, receiver, status):
    _hook(db, receiver.url)
    _job(db)
    receiver.answers = [(status, {"Location": receiver.url})]
    webhooks.deliver_due()
    row = _rows(db)[0]
    assert (row["state"], row["http_status"]) == ("dead", status) and len(receiver.hits) == 1


def test_a_receiver_that_does_not_answer_is_given_up_after_the_last_attempt(db, receiver, monkeypatch):
    monkeypatch.setattr(webhooks, "TIMEOUT_S", 0.1)
    receiver.delay = 0.5
    _hook(db, receiver.url)
    _job(db)
    for n in range(1, len(webhooks.BACKOFF_S) + 2):
        _due_now(db)
        assert webhooks.deliver_due() == 1
        assert _rows(db)[0]["attempts"] == n
        assert _rows(db)[0]["state"] == ("dead" if n > len(webhooks.BACKOFF_S) else "pending")
    assert "no answer" in _rows(db)[0]["error"]


def test_a_worker_that_dies_while_it_sends_leaves_the_delivery_to_be_sent_again(db, receiver):
    _hook(db, receiver.url)
    _job(db)
    taken = webhooks._take()                                    # then nothing: the process died
    assert taken["attempts"] == 1 and webhooks._take() is None  # nobody else's, for LEASE_S
    _due_now(db)
    assert webhooks.deliver_due() == 1
    row = _rows(db)[0]
    assert row["state"] == "delivered" and row["attempts"] == 2 and row["event_id"] == taken["event_id"]


def test_an_attempt_that_outlived_its_lease_does_not_write_over_the_next(db, receiver, monkeypatch):
    _hook(db, receiver.url)
    _job(db)

    def slow(_row):
        db.execute("UPDATE webhook_deliveries SET attempts = attempts + 1")      # another worker took it
        return 500, "the receiver answered 500", 0.0, True

    monkeypatch.setattr(webhooks, "_attempt", slow)
    assert webhooks.deliver_one() and _rows(db)[0]["http_status"] is None


def test_a_loop_that_stops_sends_nothing_more(db, receiver):
    _hook(db, receiver.url)
    _job(db)
    stop = threading.Event()
    stop.set()
    assert webhooks.deliver_due(stop) == 0 and not receiver.hits and _rows(db)[0]["attempts"] == 0


def test_two_workers_never_send_the_same_row(db, receiver):
    _hook(db, receiver.url)
    for _ in range(12):
        _job(db)
    threads = [threading.Thread(target=webhooks.deliver_due) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ids = [h[1]["X-CTIParsor-Event-Id"] for h in receiver.hits]
    assert len(ids) == len(set(ids)) == 12


def test_the_key_is_rotated_without_a_restart_and_a_missing_one_is_waited_for(db, receiver, monkeypatch, tmp_path):
    _hook(db, receiver.url, key="new")
    _job(db)
    webhooks.deliver_due()
    row = _rows(db)[0]
    assert row["state"] == "pending" and "'new'" in row["error"] and not receiver.hits
    Path(os.environ["WEBHOOK_KEYS_FILE"]).write_text(json.dumps({"new": "n" * 32}), encoding="utf-8")
    _due_now(db)
    webhooks.deliver_due()
    _, headers, body = receiver.hits[0]
    assert headers["X-CTIParsor-Signature"] == sign_webhook_payload(
        body, timestamp=int(headers["X-CTIParsor-Timestamp"]), event_id=row["event_id"], signing_bytes=b"n" * 32)


@pytest.mark.parametrize("content, mode, said", [
    ("[]", 0o600, "JSON object"), ("{", 0o600, "JSON object"), ('{"first": 3}', 0o600, "no key"),
    (json.dumps(_KEYS), 0o644, "chmod 600")])
def test_a_key_file_that_cannot_be_used_is_named_without_its_content(receiver, content, mode, said):
    path = Path(os.environ["WEBHOOK_KEYS_FILE"])
    path.write_text(content, encoding="utf-8")
    path.chmod(mode)
    with pytest.raises(webhooks.KeyUnavailable, match=said) as caught:
        webhooks.signing_key("first")
    assert _KEYS["first"] not in str(caught.value)


def test_the_answers_of_the_past_are_dropped_after_a_month(db, receiver):
    _hook(db, receiver.url)
    _job(db)
    webhooks.deliver_due()
    db.execute("UPDATE webhook_deliveries SET updated_at = now() - interval '29 days'")
    webhooks.deliver_due()
    assert len(_rows(db)) == 1
    db.execute("UPDATE webhook_deliveries SET updated_at = now() - interval '31 days'")
    webhooks.deliver_due()
    assert _rows(db) == []


# ── The address ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("url, named, allowed", [
    ("https://93.184.216.34/x", "", True),
    ("http://93.184.216.34/x", "", False),
    ("https://10.0.0.5/x", "", False),
    ("https://10.0.0.5/x", "10.0.0.5", True),
    ("http://10.0.0.5/x", "10.0.0.5", False),
    ("https://[fd12::1]/x", "fd12::1", True),
    ("https://127.0.0.1/x", "127.0.0.1", False),
    ("https://169.254.169.254/latest", "169.254.169.254", False),
    ("https://[fd00:ec2::254]/x", "fd00:ec2::254", False),
    ("https://[::ffff:127.0.0.1]/x", "::ffff:127.0.0.1", False),
    ("https://user:pw@93.184.216.34/x", "", False),
    ("https://93.184.216.34/a b", "", False),
    ("https://93.184.216.34/\r\nX: 1", "", False),
    ("file:///etc/passwd", "", False),
    ("https://[x/", "", False),
])
def test_which_addresses_are_allowed(monkeypatch, url, named, allowed):
    monkeypatch.delenv("OPENCTI_DEV_ALLOWLIST", raising=False)
    monkeypatch.setenv("WEBHOOK_PRIVATE_HOSTS", named)
    if allowed:
        assert webhooks.check_destination(url).ips
    else:
        with pytest.raises(DestinationError):
            webhooks.check_destination(url)


def test_an_address_that_became_private_is_not_called(db, receiver, monkeypatch):
    _hook(db, receiver.url)
    _job(db)
    monkeypatch.delenv("OPENCTI_DEV_ALLOWLIST")
    webhooks.deliver_due()
    assert not receiver.hits and _rows(db)[0]["state"] == "pending"


# ── The administration ───────────────────────────────────────────────────────

def test_the_routes(db, temp_db_client, receiver):
    api, body = temp_db_client, {"name": "soar", "url": receiver.url, "key_id": "first"}
    made = api.post("/api/webhooks", json=body)
    assert made.status_code == 200, made.text
    assert made.json()["events"] == ["job.for_review", "job.completed", "job.failed"]
    assert api.post("/api/webhooks", json=body).status_code == 409
    for change, code in (({"url": "http://10.0.0.1/"}, 400), ({"key_id": "absent"}, 400), ({"key_id": "short"}, 400),
                         ({"events": []}, 422), ({"events": ["job.other"]}, 422), ({"name": "a/b"}, 422)):
        assert api.post("/api/webhooks", json={**body, "name": "other", **change}).status_code == code, change
    assert _KEYS["first"] not in api.get("/api/webhooks").text and len(api.get("/api/webhooks").json()) == 1

    receiver.answers = [(404, {})]
    db.execute("UPDATE jobs SET status='completed' WHERE id=?", (_job(db),))
    webhooks.deliver_due()
    dead = api.get("/api/webhooks/soar/deliveries?state=dead").json()
    assert len(dead) == 1 and dead[0]["http_status"] == 404 and dead[0]["next_attempt_at"] is None
    assert api.get("/api/webhooks/soar/deliveries?state=delivered").json() == []

    assert api.put("/api/webhooks/soar/key", json={"key_id": "absent"}).status_code == 400
    assert api.put("/api/webhooks/soar/key", json={"key_id": "second"}).json()["key_id"] == "second"
    assert api.post("/api/webhooks/soar/replay").json() == {"queued": 1}
    webhooks.deliver_due()
    again = api.get("/api/webhooks/soar/deliveries").json()[0]
    assert (again["state"], again["attempts"], again["event_id"]) == ("delivered", 1, dead[0]["event_id"])
    assert receiver.hits[-1][1]["X-CTIParsor-Key-Id"] == "second"

    assert api.delete("/api/webhooks/soar").json() == {"deleted": "soar"} and _rows(db) == []
    for call in (api.delete("/api/webhooks/soar"), api.get("/api/webhooks/soar/deliveries"),
                 api.post("/api/webhooks/soar/replay"), api.put("/api/webhooks/soar/key", json={"key_id": "first"})):
        assert call.status_code == 404


def test_the_loop_sends_on_a_thread_of_its_own_and_survives_a_database_error(monkeypatch):
    from api.queue_loop import WEBHOOK_CHECK_S, WorkerLoop
    started, free = threading.Event(), threading.Event()

    def held(stop):
        started.set()
        free.wait(5)
        raise psycopg.OperationalError("down")

    monkeypatch.setattr(webhooks, "deliver_due", held)
    monkeypatch.setattr(webhooks, "work_due", lambda: True)
    loop = WorkerLoop(max_concurrent=1)
    assert loop.webhooks_if_due(now=100.0) and started.wait(5)
    assert not loop.webhooks_if_due(now=200.0)                  # the first one still runs
    free.set()
    loop._webhook_thread.join(5)
    assert not loop.webhooks_if_due(now=100.0 + WEBHOOK_CHECK_S / 2)
    assert loop.webhooks_if_due(now=300.0)
    loop._webhook_thread.join(5)
    loop.stop()
    assert not loop.webhooks_if_due(now=400.0)


def test_the_loop_starts_no_thread_when_nothing_is_due(db, receiver):
    from api.queue_loop import WorkerLoop

    def starts():
        loop = WorkerLoop(max_concurrent=1)
        started = loop.webhooks_if_due(now=100.0)
        if started:
            loop._webhook_thread.join(10)
        return started

    assert not starts()                                         # no webhook at all
    _hook(db, receiver.url)
    _job(db)
    _due_now(db)
    assert starts() and _rows(db)[0]["state"] == "delivered"
    assert not starts()
    db.execute("UPDATE webhook_deliveries SET updated_at = now() - make_interval(days => ?)",
               (webhooks.HISTORY_DAYS + 1,))
    assert starts() and _rows(db) == []                         # an old delivery is still dropped


def test_the_command_line_check(tmp_path):
    body = tmp_path / "body.json"
    body.write_bytes(b'{"a":1}')
    good = sign_webhook_payload(b'{"a":1}', timestamp=1000, event_id="e", signing_bytes=b"k" * 32)

    def run(signature):
        return subprocess.run(
            [sys.executable, "scripts/verify_webhook_signature.py", "--payload", str(body), "--signature", signature,
             "--timestamp", "1000", "--event-id", "e", "--key-id", "k1", "--key-env", "HOOK_KEY", "--now", "1100"],
            cwd=Path(__file__).resolve().parent.parent, env={**os.environ, "HOOK_KEY": "k" * 32},
            capture_output=True, text=True, check=False)

    ok, bad = run(good), run("v1=" + "0" * 64)
    assert ok.returncode == 0 and "VALID" in ok.stdout and "k" * 32 not in ok.stdout + ok.stderr
    assert bad.returncode == 1 and "signature_mismatch" in bad.stdout


def test_the_outgoing_clients_refuse_a_tls_older_than_1_2(monkeypatch):
    import ssl

    from api import opencti_client, taxii_client, webhooks
    real = ssl.create_default_context

    def permissive(*args, **kwargs):            # a system policy that still allows the old versions
        context = real(*args, **kwargs)
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        return context

    monkeypatch.setattr(ssl, "create_default_context", permissive)
    context = opencti_client.tls_context()
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert webhooks.tls_context is taxii_client.tls_context is opencti_client.tls_context
