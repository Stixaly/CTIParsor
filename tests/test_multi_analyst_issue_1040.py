"""Qualification of the shared review service (ADR-0097, #1040)."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, field
from secrets import token_urlsafe
from threading import Barrier, Event
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from api import db, worker
from api.auth import store
from api.auth.deps import SESSION_COOKIE
from api.auth.permissions import OPEN, PERMISSIONS
from api.db_backend import PgConnection
from api.routes import settings
from pipeline import llm_diagnostic, stage3_llm

_WAIT = 60  # Deadlock watchdog only; test ordering is controlled by events and a barrier.
_TOKENS = "/api/auth/tokens"
_ME = "/api/auth/me"


@dataclass(frozen=True)
class Account:
    user: store.User
    client: TestClient = field(repr=False)
    csrf_token: str = field(repr=False)

    def request(self, method, path, *, status=200, **kwargs):
        response = self.client.request(
            method, path, headers={"X-CSRF-Token": self.csrf_token, "X-Request-ID": uuid4().hex}, **kwargs
        )
        assert response.status_code == status, (method, path, response.status_code)
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            audit = db.get_conn().execute(
                "SELECT user_id, username, role, auth, method, status FROM audit_events WHERE request_id=?",
                (response.request.headers["X-Request-ID"],),
            ).fetchall()
            assert [dict(row) for row in audit] == [{
                "user_id": self.user.id, "username": self.user.username, "role": self.user.role,
                "auth": "session", "method": method, "status": status,
            }]
        return response.json()


def _client_beside(client, **kwargs):
    """A client with its own cookies on the running app of `client`.  It shares the event
    loop: a client without one starts new threads for each request, and their PostgreSQL
    connections stay open until they are garbage collected.  Measured with the role gate
    run three times in one process: 97 connections at the peak, 8 with the shared loop."""
    other = TestClient(client.app, base_url=str(client.base_url), **kwargs)
    other.portal = client.portal
    return other


def _sign_in(client, user, password):
    response = client.post("/api/auth/login", json={"username": user.username, "password": password})
    assert response.status_code == 200
    assert response.json()["username"] == user.username
    return response.json()["csrf_token"]


@pytest.fixture()
def accounts(auth_client, monkeypatch):
    # The API records imports and queues jobs; the test fixture supplies review rows.
    # The separate browser journey exercises the real background worker.
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    with ExitStack() as stack:
        sessions = {}
        for name, role in (("a", "analyst"), ("b", "analyst"), ("reader", "reader"), ("admin", "admin")):
            password = token_urlsafe(24)
            user = store.create_user(f"test-{name}", role, password=password)
            client = _client_beside(auth_client, follow_redirects=False)
            stack.callback(client.close)
            sessions[name] = Account(user, client, _sign_in(client, user, password))
        distinct_cookies = len({account.client.cookies[SESSION_COOKIE] for account in sessions.values()})
        assert distinct_cookies == len(sessions)
        yield sessions


def _import(account):
    return account.request("POST", "/api/ingest/text", json={"text": "APT29 was reported to use SUNBURST."})["job_id"]


@pytest.fixture()
def review(accounts):
    job = _import(accounts["a"])
    db.get_conn().execute("UPDATE jobs SET status='for_review' WHERE id=?", (job,))
    rows = (("actor", "APT29", "threat_actor"), ("malware", "SUNBURST", "malware"))
    for row_id, value, category in rows:
        db.get_conn().execute(
            "INSERT INTO entities (id, job_id, value, entity_type, source) VALUES (?,?,?,?,'manual')",
            (row_id, job, value, category),
        )
    return f"/api/jobs/{job}"


def _decide(account, review, row, accepted):
    decision = account.request(
        "PATCH", f"{review}/entities/{row}", json={"accepted": accepted, "decision_origin": "human"},
    )
    assert decision["accepted"] is accepted
    assert decision["decision_origin"] == "human"


def _decisions(account, review):
    return {row["id"]: row["accepted"] for row in account.request("GET", f"{review}/entities")}


def test_decisions_are_visible_to_other_accounts(accounts, review):
    a, b, reader = (accounts[name] for name in ("a", "b", "reader"))
    _decide(a, review, "actor", True)
    for account in (b, reader):
        assert _decisions(account, review) == {"actor": True, "malware": None}
    _decide(b, review, "malware", False)
    for account in accounts.values():
        assert _decisions(account, review) == {"actor": True, "malware": False}


@pytest.mark.parametrize("second_row", ["malware", "actor"], ids=["different-rows", "same-row"])
def test_overlapping_decisions_are_committed(accounts, review, second_row, monkeypatch):
    barrier = Barrier(2, timeout=_WAIT)
    execute = PgConnection.execute
    backend_pids = []

    def read_before_either_write(conn, sql, params=None):
        result = execute(conn, sql, params)
        if sql == "SELECT * FROM entities WHERE id=? AND job_id=?" and len(backend_pids) < 2:
            backend_pids.append(execute(conn, "SELECT pg_backend_pid() AS pid").fetchone()["pid"])
            barrier.wait()
        return result

    # Synchronize the real pre-write reads inside both request handlers. A
    # barrier at the clients alone would not prove the DB work overlapped.
    monkeypatch.setattr(PgConnection, "execute", read_before_either_write)
    with ThreadPoolExecutor(max_workers=2) as threads:
        first = threads.submit(_decide, accounts["a"], review, "actor", True)
        second = threads.submit(_decide, accounts["b"], review, second_row, False)
        first.result(timeout=_WAIT)
        second.result(timeout=_WAIT)
    assert len(set(backend_pids)) == 2, "the two in-flight requests need separate PostgreSQL connections"

    decisions = _decisions(accounts["reader"], review)
    history = db.get_conn().execute(
        "SELECT target_id, previous, accepted FROM review_decisions WHERE job_id=? ORDER BY id",
        (review.rsplit("/", 1)[1],),
    ).fetchall()
    assert len(history) == 2
    if second_row == "actor":
        # Both PATCHes succeed. Which wins is deliberately unspecified; it is
        # the last journaled write, with the first one's decision as its previous value.
        first_write, last_write = history
        assert first_write["target_id"] == last_write["target_id"] == "actor"
        assert {first_write["accepted"], last_write["accepted"]} == {0, 1}
        assert first_write["previous"] is None
        assert last_write["previous"] == first_write["accepted"]
        assert decisions == {"actor": bool(last_write["accepted"]), "malware": None}
    else:
        assert decisions == {"actor": True, "malware": False}
        assert {(row["target_id"], row["previous"], row["accepted"]) for row in history} == {
            ("actor", None, 1), ("malware", None, 0),
        }


def test_finalize_cannot_mark_an_overtaken_bundle_current(accounts, review, monkeypatch):
    a, b, reader = (accounts[name] for name in ("a", "b", "reader"))
    _decide(a, review, "actor", True)
    finalize = f"{review}/finalize?sync=true&mode=reviewed_only"
    a.request("POST", f"{finalize}&quick=true")
    status_path = f"{review}/bundle/status"
    assert reader.request("GET", status_path)["bundle_stale"] is False
    assert not _released_malware(reader, review)

    snapshot_taken = Event()
    release_build = Event()
    build = worker.build_bundle

    def hold_first_build(*args, **kwargs):
        if not snapshot_taken.is_set():
            snapshot_taken.set()
            assert release_build.wait(_WAIT), "the test did not release the bundle build"
        return build(*args, **kwargs)

    # The first snapshot has already been read at this point. Only timing is
    # controlled: the real build, publication, revision guards and validation run.
    monkeypatch.setattr(worker, "build_bundle", hold_first_build)
    with ThreadPoolExecutor(max_workers=1) as threads:
        finished = threads.submit(a.request, "POST", finalize)
        try:
            assert snapshot_taken.wait(_WAIT), "finalize never reached the bundle build"
            _decide(b, review, "malware", True)
            assert not finished.done()
            assert reader.request("GET", status_path)["bundle_stale"] is True
        finally:
            release_build.set()
        assert finished.result(timeout=_WAIT)["status"] == "completed"

    status = reader.request("GET", status_path)
    assert status["bundle_stale"] is False
    assert status["review_revision"] == status["bundle_review_revision"]
    assert _released_malware(reader, review) == ["SUNBURST"]


def _released_malware(account, review):
    bundle = account.request("GET", f"{review}/bundle")
    return [obj["name"] for obj in bundle["objects"] if obj["type"] == "malware"]


def _token(account):
    return account.request("POST", _TOKENS, json={"name": "local test token", "days": 1}, status=201)


def test_tokens_are_private_and_revocation_does_not_affect_b(accounts):
    a, b = accounts["a"], accounts["b"]
    a_token, b_token = _token(a), _token(b)
    a_path = f"{_TOKENS}/{a_token['id']}"
    assert [row["id"] for row in a.request("GET", _TOKENS)] == [a_token["id"]]
    assert [row["id"] for row in b.request("GET", _TOKENS)] == [b_token["id"]]
    refused = b.request("DELETE", a_path, status=404)
    assert refused == b.request("DELETE", f"{_TOKENS}/{uuid4()}", status=404)

    with ExitStack() as stack:
        bearers = []
        for token in (a_token, b_token):
            client = _client_beside(a.client, headers={"Authorization": f"Bearer {token['token']}"})
            stack.callback(client.close)
            bearers.append(client)
        a_bearer, b_bearer = bearers
        assert a_bearer.get(_ME).json()["username"] == a.user.username
        assert b_bearer.get(_ME).json()["username"] == b.user.username
        a.request("DELETE", a_path)
        assert a_bearer.get(_ME).status_code == 401
        assert b_bearer.get(_ME).json()["username"] == b.user.username
        assert b.request("GET", _ME)["username"] == b.user.username


def test_logging_out_a_keeps_the_other_sessions(accounts):
    a = accounts["a"]
    ended_cookie = a.client.cookies[SESSION_COOKIE]
    a.request("POST", "/api/auth/logout")
    assert a.client.get(_ME).status_code == 401
    replay = a.client.get(_ME, headers={"Cookie": f"{SESSION_COOKIE}={ended_cookie}"})
    assert replay.status_code == 401, "the server must invalidate the old cookie too"
    for name in ("b", "reader", "admin"):
        account = accounts[name]
        assert account.request("GET", _ME)["username"] == account.user.username


def test_only_the_importing_analyst_or_an_admin_can_delete(accounts):
    a, b, admin = (accounts[name] for name in ("a", "b", "admin"))
    first = f"/api/jobs/{_import(a)}"
    second = f"/api/jobs/{_import(a)}"
    b.request("DELETE", first, status=403)
    assert b.request("GET", first)["id"] == first.rsplit("/", 1)[1]
    a.request("DELETE", first)
    b.request("GET", first, status=404)
    admin.request("DELETE", second)
    b.request("GET", second, status=404)


_LOCAL_MODE_ONLY = {
    ("GET", "/api/auth/oidc/login"),
    ("GET", "/api/auth/oidc/callback"),
}
_LOGOUT = ("POST", "/api/auth/logout")
_LOGIN = ("POST", "/api/auth/login")
_OPENCTI = ("POST", "/api/jobs/{job_id}/export/opencti")
_OFFLINE_ADMISSION = {
    ("POST", "/api/ingest/url"): 422,  # No URL body, so capture cannot start.
    ("POST", "/api/settings/corpora/{name}/sync"): 404,  # An absent corpus has no remote to fetch.
    _OPENCTI: 404,  # A valid destination name in the body, but the job does not exist.
}


def _no_model_probe(*_args):
    raise AssertionError("the role gate must not call a model server")


def test_minimum_role_passes_the_route_gate(accounts, auth_client, monkeypatch, tmp_path):
    """Actual routing and auth; inputs may be refused later by the handler.

    OIDC login and callback require an external identity provider to exercise
    their successful flow. In local mode both must reach the mode guard.
    Ingest URL without a body, a nonexistent corpus for sync and a missing
    job for OpenCTI exercise the route gates without network side effects.
    The corpus rebuild reads an empty registry, not this machine's corpora.
    The diagnostic uses a hosted provider and disabled vision: no model probe.
    """
    registry = tmp_path / "empty-registry" / "detection_corpora.yaml"  # alone: an overlay is read beside it
    registry.parent.mkdir()
    registry.write_text("corpora: []\n", encoding="utf-8")
    monkeypatch.setattr(settings, "_CONFIG", registry)
    # stage3_llm reads LLM_PROVIDER once, at import: the variable alone changes nothing here.
    monkeypatch.setattr(stage3_llm, "_PROVIDER", "anthropic")
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("VISION_PROVIDER", "none")
    monkeypatch.setattr(llm_diagnostic, "_CACHE", {})
    monkeypatch.setattr(llm_diagnostic, "_served_models", _no_model_probe)
    by_role = {"reader": accounts["reader"], "analyst": accounts["a"], "admin": accounts["admin"]}
    absent = str(uuid4())
    valid_token = _token(accounts["reader"])["id"]
    errors = {}
    # Keep the reader signed in until its other operations have been called.
    for (method, template), role in sorted(PERMISSIONS.items(), key=lambda op: op[0] == _LOGOUT):
        operation = method, template
        if operation == _LOGIN:
            password = token_urlsafe(24)
            user = store.create_user("test-open-login", "reader", password=password)
            _sign_in(auth_client, user, password)
            auth_client.cookies.clear()
            continue

        kwargs = {}
        if template == "/api/auth/tokens" and method == "POST":
            kwargs["json"] = {"name": "reader's token", "days": 1}
        if operation == _OPENCTI:
            kwargs["json"] = {"destination": "absent-test-destination"}
        path = re.sub(r"\{[^}]+\}", absent, template)
        if template == "/api/auth/tokens/{token_id}":
            path = f"{_TOKENS}/{valid_token}"

        if role == OPEN:
            response = auth_client.request(method, path, follow_redirects=False, **kwargs)
        else:
            session = by_role[role]
            response = session.client.request(method, path, headers={"X-CSRF-Token": session.csrf_token}, **kwargs)

        if operation in _LOCAL_MODE_ONLY:
            assert response.status_code == 403
            assert response.json() == {"detail": "OIDC sign-in is not enabled"}
        elif operation in _OFFLINE_ADMISSION:
            if response.status_code != _OFFLINE_ADMISSION[operation]:
                errors[operation] = (role, response.status_code)
        elif response.status_code not in {200, 201, 202, 204, 400, 404, 409, 422}:
            errors[operation] = (role, response.status_code)
    assert _LOCAL_MODE_ONLY | {_LOGIN, _LOGOUT} | _OFFLINE_ADMISSION.keys() <= PERMISSIONS.keys()
    assert errors == {}
    probe = llm_diagnostic.diagnostic()
    assert (probe["provider"], probe["model_probe"]["probed"], probe["vision"]["probed"]) == ("anthropic", False, False)
    rules = db.get_rule_conn().execute("SELECT COUNT(*) FROM detection_rules").fetchone()[0]
    assert rules == 0, "the role gate indexed detection rules from this machine"
