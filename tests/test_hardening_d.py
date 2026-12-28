"""Accounts, rebuild cap, outgoing connections, redaction and local-host egress."""
from __future__ import annotations

import logging
import socket
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

import api.queue_loop as queue_loop
from api.auth import config as auth_config
from api.auth import store
from api.db import get_conn, now_iso
from api.taxii_client import TaxiiConfig, TaxiiConfigError
from pipeline import egress, llm_stats
from pipeline.detection import sync as sync_mod
from pipeline.redact import describe_error, redact, safe_url
from pipeline.webhook_signature import sign_webhook_payload, verify_webhook_signature
from tests.test_worker import _events, _job, _run, db  # noqa: F401 - db is a fixture

PASSWORD = "correct horse battery staple"            # noqa: S105 - a test value
# Fake values only.
KEY = "sk-" + "Ab1Cd2Ef3" * 4
SECRET = "Zx9Qw8Er7Ty6Ui5"                           # noqa: S105


@pytest.fixture()
def _egress_open():
    """The real egress rule, not conftest's allow-all (same name: it overrides that fixture)."""


# ── Sessions and tokens ──────────────────────────────────────────────────────

def _credentials(user: store.User) -> tuple[str, str]:
    session_id, _ = store.create_session(user.id)
    token, _ = store.create_token(user.id, "ci")
    return session_id, token


def _alive(session_id: str, token: str) -> tuple[bool, bool]:
    return store.find_session(session_id) is not None, store.find_token_user(token) is not None


def test_a_new_password_revokes_the_api_tokens(temp_db):
    user = store.create_user("alice", "analyst", password=PASSWORD)
    session_id, token = _credentials(user)

    store.set_password("alice", PASSWORD + " again")

    assert _alive(session_id, token) == (False, False)


@pytest.mark.parametrize("change", [lambda uid: store.update_user(uid, role="reader"),
                                    lambda uid: store.set_role(uid, "reader")])
def test_a_change_of_role_ends_the_sessions_and_revokes_the_tokens(temp_db, change):
    user = store.create_user("alice", "analyst", password=PASSWORD)
    session_id, token = _credentials(user)

    change(user.id)

    assert _alive(session_id, token) == (False, False)


def test_a_change_that_keeps_the_role_keeps_the_sessions_and_tokens(temp_db):
    user = store.create_user("alice", "analyst", password=PASSWORD)
    session_id, token = _credentials(user)

    store.update_user(user.id, role="analyst", display_name="Alice")
    store.set_role(user.id, "analyst")

    assert _alive(session_id, token) == (True, True)


@pytest.mark.parametrize("age_hours, alive", [(1, True), (25, False), (None, False)])
def test_an_oidc_account_must_have_signed_in_recently(temp_db, age_hours, alive):
    user = store.create_user("sso", "analyst", auth_source="oidc", oidc_subject="s-1")
    session_id, token = _credentials(user)
    if age_hours is not None:
        seen = store._ts(datetime.now(timezone.utc) - timedelta(hours=age_hours))
        get_conn().execute("UPDATE users SET last_login_at=? WHERE id=?", (seen, user.id))

    assert _alive(session_id, token) == (alive, alive)


def test_the_oidc_age_is_a_setting_with_bounds(monkeypatch):
    assert auth_config.oidc_role_max_age_hours() == 24
    monkeypatch.setenv("OIDC_ROLE_MAX_AGE_HOURS", "2")
    assert auth_config.oidc_role_max_age_hours() == 2
    for wrong in ("0", "-1", "nan", "9000", "a day"):
        monkeypatch.setenv("OIDC_ROLE_MAX_AGE_HOURS", wrong)
        with pytest.raises(auth_config.AuthConfigError):
            auth_config.oidc_role_max_age_hours()


def test_an_oidc_sign_in_without_a_group_revokes_the_api_tokens(temp_db, monkeypatch):
    from api.auth import oidc

    user = store.create_user("sso", "analyst", auth_source="oidc", oidc_subject="https://idp|s-1")
    store.mark_login(user.id)
    session_id, token = _credentials(user)

    class Settings:
        issuer, groups_claim, role_map = "https://idp", "groups", {"cti": "analyst"}

    with pytest.raises(oidc.OidcError):
        oidc._account(Settings(), {"sub": "s-1", "groups": []})

    assert _alive(session_id, token) == (False, False)
    assert store.list_tokens("sso")[0]["revoked_at"] is not None


def test_a_password_changed_during_a_sign_in_opens_no_session(auth_client, monkeypatch):
    store.create_user("alice", "analyst", password=PASSWORD)
    check = store.check_credentials

    def check_then_change(username, password):
        user = check(username, password)
        store.set_password("alice", PASSWORD + " again")        # between the check and the session
        return user

    monkeypatch.setattr(store, "check_credentials", check_then_change)
    response = auth_client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD})

    assert response.status_code == 401
    assert get_conn().execute("SELECT COUNT(*) AS n FROM sessions").fetchone()["n"] == 0


def test_a_rehash_does_not_write_over_a_new_password(temp_db, monkeypatch):
    from api.auth import passwords

    store.create_user("alice", "analyst", password=PASSWORD)
    monkeypatch.setattr(passwords, "needs_rehash", lambda hashed: True)
    rehash = passwords.rehash

    def change_then_rehash(password):
        store.set_password("alice", PASSWORD + " again")
        return rehash(password)

    monkeypatch.setattr(passwords, "rehash", change_then_rehash)

    assert store.check_credentials("alice", PASSWORD) is None
    monkeypatch.setattr(passwords, "needs_rehash", lambda hashed: False)
    assert store.check_credentials("alice", PASSWORD + " again") is not None


def test_a_local_account_token_works_when_sign_in_is_oidc(auth_client, monkeypatch):
    user = store.create_user("script", "reader", password=PASSWORD)
    token, _ = store.create_token(user.id, "ci")
    monkeypatch.setenv("AUTH_MODE", "oidc")

    assert auth_client.get("/api/jobs", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert auth_client.post("/api/auth/login", json={"username": "script", "password": PASSWORD}).status_code == 403


# ── Rebuilds ─────────────────────────────────────────────────────────────────

def test_rebuilds_are_claimed_one_place_at_a_time(temp_db, monkeypatch):
    conn = get_conn()
    for job_id in ("j1", "j2", "j3"):
        ts = now_iso()
        conn.execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                     "VALUES (?,?,?,?,?)", (job_id, f"{job_id}.txt", "for_review", ts, ts))
        conn.execute("INSERT INTO rebuild_jobs (job_id, requested_revision, status, attempts, created_at, quick) "
                     "VALUES (?, 1, 'pending', 0, ?, 1)", (job_id, ts))
    monkeypatch.setattr(queue_loop, "REBUILD_MAX_CONCURRENT", 1)
    release, ran = threading.Event(), []

    def rebuild(job_id, revision, quick, mode, *, worker_id):
        release.wait(10)
        ran.append(job_id)
        return queue_loop.run_rebuild(job_id, revision, quick, mode, worker_id=worker_id,
                                      runner=lambda j, quick, mode: "published")

    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-cap", spawn=lambda *a: None)
    loop._rebuild_runner = rebuild

    def states():
        return sorted(r["status"] for r in get_conn().execute("SELECT status FROM rebuild_jobs").fetchall())

    assert loop.kick() == 1
    assert loop.kick() == 0
    assert states() == ["pending", "pending", "running"]

    release.set()
    deadline = time.monotonic() + 20
    while len(ran) < 3 or loop.running_rebuild_ids:
        assert time.monotonic() < deadline, (ran, states())
        time.sleep(0.05)
    assert sorted(ran) == ["j1", "j2", "j3"]


def test_synchronous_rebuilds_are_capped_and_give_their_place_back(temp_db_client, monkeypatch):
    from api.rate_limit import limiter
    from api.routes import jobs

    ts = now_iso()
    get_conn().execute("INSERT INTO jobs (id, original_filename, status, created_at, updated_at) "
                       "VALUES ('j1','j1.txt','for_review',?,?)", (ts, ts))
    limiter.reset()
    monkeypatch.setattr(queue_loop, "REBUILD_MAX_CONCURRENT", 1)
    inside: list[int] = []

    def rebuild(job_id, *, quick, mode):
        if not inside:                                  # a second request while this one runs
            inside.append(temp_db_client.post("/api/jobs/j1/finalize?sync=1").status_code)
        raise RuntimeError("the build failed")

    monkeypatch.setattr(jobs, "re_run_final_stages", rebuild)
    for _ in range(2):
        with pytest.raises(RuntimeError):
            temp_db_client.post("/api/jobs/j1/finalize?sync=1")

    assert inside == [429]
    with jobs._sync_rebuild_place():
        answer = temp_db_client.post("/api/jobs/j1/finalize?sync=1")
    assert answer.status_code == 429 and answer.headers["retry-after"] == "30"


# ── Webhook signature ────────────────────────────────────────────────────────

def test_an_event_id_with_a_dot_is_neither_signed_nor_accepted():
    key = b"k" * 32
    with pytest.raises(ValueError, match="event_id"):
        sign_webhook_payload(b"{}", timestamp=1000, event_id="a.b", signing_bytes=key)
    signed = sign_webhook_payload(b"b.{}", timestamp=1000, event_id="a", signing_bytes=key)
    assert verify_webhook_signature(b"{}", signature=signed, timestamp=1000, event_id="a.b", key_id="k",
                                    keyring={"k": key}, now_epoch=1000) == (False, "invalid_event_id")


# ── TAXII ────────────────────────────────────────────────────────────────────

def _taxii_env(monkeypatch, **extra: str) -> None:
    for name in ("TAXII_TLS_VERIFY", "TAXII_CERT_SHA256", "TAXII_ALLOW_INSECURE_TLS", "TAXII_AUTH_TYPE"):
        monkeypatch.delenv(name, raising=False)
    env = {"TAXII_SERVER_URL": "https://taxii.example.org/taxii2/",
           "TAXII_COLLECTION_ID": "91a7b528-80eb-42ed-a74d-c6fbd5a26116", **extra}
    for name, value in env.items():
        monkeypatch.setenv(name, value)


def test_tls_verification_is_not_turned_off_alone(monkeypatch):
    _taxii_env(monkeypatch, TAXII_TLS_VERIFY="false")
    with pytest.raises(TaxiiConfigError, match="TAXII_CERT_SHA256"):
        TaxiiConfig.from_env()


@pytest.mark.parametrize("extra", [{"TAXII_CERT_SHA256": "ab" * 32}, {"TAXII_ALLOW_INSECURE_TLS": "1"}])
def test_tls_verification_is_off_with_a_pin_or_an_explicit_opt_out(monkeypatch, extra):
    _taxii_env(monkeypatch, TAXII_TLS_VERIFY="false", **extra)
    assert TaxiiConfig.from_env().tls_verify is False


# ── Redaction ────────────────────────────────────────────────────────────────

class _Refused(RuntimeError):
    status_code = 401


@pytest.mark.parametrize("text, secret", [
    (f"Incorrect API key provided: {KEY}", KEY),
    (f'{{"authorization": "{SECRET}"}}', SECRET),
    (f"Authorization: Bearer {SECRET}", SECRET),
    (f"clone of ssh://git:{SECRET}@host/r.git failed", SECRET),
    (f"GET https://{SECRET}@host/x?sig={SECRET} failed", SECRET),
    (f"Authorization: Basic {SECRET}", SECRET),
    (f"Authorization: Bearer {SECRET[:5]}", SECRET[:5]),
    (f'{{"authorization": "token {SECRET}"}}', SECRET),
])
def test_a_secret_is_taken_out_of_a_message(text, secret):
    assert secret not in redact(text)


@pytest.mark.parametrize("text", ["disk-partition1 is full", "task-scheduler-01 stopped", "missing bearer token"])
def test_ordinary_text_is_left_as_it_is(text):
    assert redact(text) == text


def test_the_value_of_a_configured_key_is_taken_out_however_it_is_quoted(monkeypatch):
    monkeypatch.setenv("VLLM_API_KEY", SECRET)
    assert redact(f"the server said <{SECRET}>") == "the server said <<redacted>>"


def test_an_error_keeps_its_type_and_status():
    assert describe_error(_Refused(f"key {KEY} refused")) == "_Refused (HTTP 401): key <redacted> refused"
    assert safe_url(f"ssh://git:{SECRET}@host/r.git?token={SECRET}") == "ssh://host/r.git"


def test_a_failed_provider_call_logs_and_keeps_no_key(caplog):
    from pipeline import stage3_llm

    class Client:
        class chat:
            class completions:
                @staticmethod
                def create(**kwargs):
                    raise ValueError(f"Authorization: Bearer {SECRET}")

    with caplog.at_level(logging.ERROR, logger="pipeline.stage3_llm"):
        assert stage3_llm._call_openai_compatible(Client(), "m", "s", "u", "vLLM") == ""

    assert SECRET not in caplog.text and "ValueError" in caplog.text
    assert SECRET not in llm_stats.snapshot()["last_error"]


def test_an_answer_that_is_not_json_is_not_quoted_in_the_log(caplog):
    from pipeline import stage3_llm

    with caplog.at_level(logging.WARNING, logger="pipeline.stage3_llm"):
        assert stage3_llm._parse_llm_response("the victim was ACME Corp") is None

    assert "ACME" not in caplog.text and "24 characters, sha256 " in caplog.text


def test_the_done_event_of_a_failed_run_holds_no_key(db, monkeypatch):      # noqa: F811
    _job(db)
    _run(monkeypatch, _Refused(f"server said Authorization: Bearer {SECRET}"))

    ((_, data),) = [e for e in _events(db) if e[0] == "done"]
    assert data["error"] == "_Refused (HTTP 401): the run failed; the server log has the details"


def test_the_done_event_does_not_quote_the_report(db, monkeypatch, caplog):      # noqa: F811
    _job(db)
    with caplog.at_level(logging.ERROR, logger="api.worker"):
        _run(monkeypatch, ValueError("cannot read 'the victim was ACME Corp'"))

    ((_, data),) = [e for e in _events(db) if e[0] == "done"]
    assert "ACME" not in data["error"] and data["error"].startswith("ValueError: ")
    assert "ACME" in caplog.text                        # the detail stays in the log


def test_a_failed_git_fetch_answers_without_its_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(sync_mod, "git_remote_refusal", lambda remote: None)
    monkeypatch.setattr(sync_mod, "git_resolve_pin", lambda remote: None)

    class Failed:
        returncode, stdout = 128, ""
        stderr = f"fatal: unable to access 'ssh://git:{SECRET}@host/r.git'"

    monkeypatch.setattr(sync_mod.subprocess, "run", lambda *a, **k: Failed())
    ok, detail = sync_mod.sync_corpus({"name": "c", "path": str(tmp_path / "c"), "git": "https://host/r.git"})

    assert not ok and SECRET not in detail and "unable to access" in detail


@pytest.mark.parametrize("url", [
    f"ssh://git:{SECRET}@host/r.git",
    f"git+https://user:{SECRET}@host/r.git",
    f"https://host/r.git?apikey={SECRET}",
    f"https://user%3A{SECRET}@host/r.git",
])
def test_the_settings_mask_covers_every_scheme_parameter_and_encoded_userinfo(url):
    from api.routes.settings import _mask_text

    masked = _mask_text(f"fatal: {url} refused")
    assert SECRET not in masked and masked.endswith(" refused")


# ── A corpus tarball and its registry sha256 ─────────────────────────────────

def test_a_tarball_that_is_not_the_pinned_one_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(sync_mod, "validate_url", lambda url: url)
    monkeypatch.setattr(sync_mod, "_download", lambda url, dest, *, timeout: dest.write_bytes(b"x"))
    monkeypatch.setattr(sync_mod, "_fetch_text", lambda url, *, timeout: None)

    ok, detail = sync_mod.fetch_tarball({"name": "et", "path": str(tmp_path / "et"),
                                         "tarball": "https://x/e.tar.gz", "sha256": "0" * 64})

    assert not ok and "the registry has sha256" in detail
    assert not (tmp_path / "et").exists()


# ── Listed local hosts ───────────────────────────────────────────────────────

def _resolver(monkeypatch, *addresses: str) -> list[str]:
    asked: list[str] = []

    def getaddrinfo(host, port, *args, **kwargs):
        asked.append(host)
        if not addresses:
            raise socket.gaierror("unknown")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in addresses]

    monkeypatch.setattr(egress.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(egress, "_RESOLVED", {})
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://ollama:11434")
    for name in ("LLM_LOCAL_HOSTS", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy",
                 "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    return asked


@pytest.mark.parametrize("addresses, allowed", [
    (("100.101.102.103",), True),               # a VPN overlay (RFC 6598), for a listed name
    (("2606:4700::6810:84e5",), False),         # a global IPv6 address
    (("172.18.0.3",), True),                    # a container name
    (("127.0.0.1", "10.0.0.2"), True),
    (("93.184.216.34",), False),
    (("10.0.0.2", "93.184.216.34"), False),
    (("169.254.169.254",), False),
    ((), False),                                # does not resolve
])
def test_a_listed_name_is_local_only_when_it_resolves_to_private_addresses(monkeypatch, addresses, allowed):
    _resolver(monkeypatch, *addresses)
    assert egress.decide("AMBER", "ollama").allowed is allowed


def test_the_refusal_says_what_to_do(monkeypatch):
    _resolver(monkeypatch, "93.184.216.34")
    assert "private IP address in OLLAMA_BASE_URL" in egress.decide("AMBER", "ollama").reason
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://100.101.102.103:11434")        # listed names only
    assert not egress.decide("AMBER", "ollama").allowed


def test_the_answer_for_a_name_is_kept_for_a_short_time(monkeypatch):
    asked = _resolver(monkeypatch, "172.18.0.3")
    egress.decide("AMBER", "ollama")
    egress.decide("AMBER", "ollama")
    assert asked == ["ollama"]
    monkeypatch.setattr(egress, "_RESOLVE_TTL_S", 0.0)
    egress.decide("AMBER", "ollama")
    assert asked == ["ollama", "ollama"]


# ── Rate limits ──────────────────────────────────────────────────────────────

def test_the_stream_counter_is_written_off_the_event_loop(monkeypatch):
    import asyncio

    from starlette.requests import Request

    from api.routes import progress

    seen: list[int] = []
    def count(request, *args):
        seen.append(threading.get_ident())
        request.state.view_rate_limit = None            # slowapi reads it back

    monkeypatch.setattr(progress.limiter, "_check_request_limit", count)

    async def open_stream() -> int:
        await progress.progress_stream("j1", Request({"type": "http", "path": "/p", "headers": []}))
        return threading.get_ident()

    assert seen != [asyncio.run(open_stream())] and len(seen) == 1


@pytest.mark.parametrize("method, path, body, limit", [
    ("get", "/api/jobs/none/progress", None, 240),
    ("get", "/api/jobs/none/detections/export", None, 60),
    ("post", "/api/jobs/none/detections/export", {"rule_ids": ["r"]}, 60),
    ("post", "/api/rules/lookup", {"rule_ids": []}, 240),
])
def test_the_heavy_routes_are_rate_limited(temp_db_client, monkeypatch, method, path, body, limit):
    from api.rate_limit import limiter
    from api.routes import progress

    monkeypatch.setattr(progress, "_fetch_job_status", lambda job_id: "failed")
    monkeypatch.setattr(progress, "_DONE_GRACE_SECONDS", 0.0)
    limiter.reset()
    send = getattr(temp_db_client, method)
    codes = [send(path, **({"json": body} if body else {})).status_code for _ in range(limit + 1)]

    assert 429 not in codes[:limit] and codes[limit] == 429
