"""#1216 point 2 — the sign-in lockout counts per (username, client address), not per username.

api/auth/store.py counted the failures of a USERNAME before checking the password, so five
requests that knew an admin's name locked the account for every address (a DoS; the only unlock
was the CLI/admin set-password).  The lockout key is now the couple (username, address): a
burst from one address locks only that couple, and the account stays reachable from another
address.  A request that already holds a valid session of the account is not counted at all.
`locked_until(username)` without an address still answers for the username as a whole (any
address), and `clear_failures` (successful sign-in, set-password) forgets every address.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from api.auth import store

from .conftest import AUTH_TEST_PASSWORD

ATTACKER = ("198.51.100.7", 50000)      # documentation range, a stand-in for the attacker's address
ADMIN = ("203.0.113.50", 50000)         # ... and for the legitimate admin's
WRONG = "wrong password here"


def _at(minutes_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat(timespec="microseconds")


# ── store level ──────────────────────────────────────────────────────────────

def test_failures_are_counted_per_username_and_address(temp_db):
    for _ in range(store.LOCK_FAILURES):
        assert store.begin_attempt("alice", address="203.0.113.9") is None
    assert store.locked_until("alice", address="203.0.113.9") is not None
    assert store.locked_until("alice", address="198.51.100.7") is None     # another address is free
    assert store.locked_until("alice") is not None                          # the username as a whole is locked
    assert store.locked_until("bob", address="203.0.113.9") is None         # another username is free


def test_a_locked_couple_does_not_block_another_address(temp_db):
    for _ in range(store.LOCK_FAILURES):
        store.begin_attempt("alice", address="203.0.113.9")
    until = store.begin_attempt("alice", address="198.51.100.7")
    assert until is None                    # the other address is not locked: the attempt counts
    with temp_db.get_conn() as conn:
        keys = sorted(r["username"] for r in conn.execute("SELECT username FROM login_failures").fetchall())
    assert all("\x1f" in k for k in keys) and len(keys) == store.LOCK_FAILURES + 1


def test_rows_without_an_address_keep_the_whole_username_lock(temp_db):
    """Rows written with the username alone (older rows, direct store calls) still lock it."""
    with temp_db.get_conn() as conn:
        for m in (1, 1, 1, 1, 1):
            conn.execute("INSERT INTO login_failures (username, attempted_at) VALUES (?,?)", ("alice", _at(m)))
    assert store.locked_until("alice") is not None
    assert store.locked_until("alice", address="203.0.113.9") is None


def test_clear_failures_forgets_every_address_of_the_username(temp_db):
    for _ in range(store.LOCK_FAILURES):
        store.begin_attempt("alice", address="203.0.113.9")
        store.begin_attempt("alice", address="198.51.100.7")
    assert store.locked_until("alice") is not None
    store.clear_failures("alice")           # a successful sign-in, or set-password (admin unlock)
    assert store.locked_until("alice") is None
    assert store.locked_until("alice", address="203.0.113.9") is None
    assert store.locked_until("alice", address="198.51.100.7") is None
    with temp_db.get_conn() as conn:
        assert conn.execute("SELECT COUNT(*) AS n FROM login_failures").fetchone()["n"] == 0


def test_set_password_still_unlocks_every_address(temp_db):
    store.create_user("alice", "reader", password="correct horse battery staple")
    for _ in range(store.LOCK_FAILURES):
        store.begin_attempt("alice", address="203.0.113.9")
    assert store.locked_until("alice", address="203.0.113.9") is not None
    store.set_password("alice", "another long password")
    assert store.locked_until("alice", address="203.0.113.9") is None


# ── route level: the locked name does not block the legitimate admin ─────────

@pytest.fixture()
def two_addresses(temp_db, monkeypatch):
    """Two TestClients on the same app, from two different client addresses."""
    import api.main

    monkeypatch.setenv("AUTH_MODE", "local")
    monkeypatch.setenv("LOGIN_RATE_LIMIT", "1000/minute")
    api.main.limiter.reset()
    with patch("api.main.init_db"), patch("api.queue_loop.start_embedded"):
        with TestClient(api.main.app, base_url="https://testserver", client=ATTACKER) as attacker, \
                TestClient(api.main.app, base_url="https://testserver", client=ADMIN) as admin:
            yield attacker, admin


def _login(client, username: str, password: str = AUTH_TEST_PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def test_a_locked_username_can_still_sign_in_from_another_address(two_addresses, make_user):
    attacker, admin = two_addresses
    make_user("admin", "root")
    for _ in range(store.LOCK_FAILURES):
        assert _login(attacker, "root", WRONG).status_code == 401
    locked = _login(attacker, "root")                       # the couple (root, attacker) is locked...
    assert locked.status_code == 429 and "Retry-After" in locked.headers
    assert store.locked_until("root", address=ATTACKER[0]) is not None
    ok = _login(admin, "root")                               # ... but the admin's address is not
    assert ok.status_code == 200 and ok.json()["username"] == "root"
    assert store.locked_until("root", address=ADMIN[0]) is None


def test_an_address_with_a_valid_session_of_the_account_is_not_locked_out(auth_client, make_user):
    """A browser that already holds a valid session of the account keeps signing in, even when
    the couple (name, its address) was burned by failures (#1216)."""
    make_user("admin", "root")
    assert _login(auth_client, "root").status_code == 200          # sets the session cookie
    for _ in range(store.LOCK_FAILURES + 2):
        _login(auth_client, "root", WRONG)                            # failures from the same address
    again = _login(auth_client, "root")
    assert again.status_code == 200 and again.json()["username"] == "root"


def test_a_valid_session_of_another_account_does_not_bypass_the_lockout(auth_client, make_user):
    """The bypass is for the account the session belongs to, not for any session."""
    make_user("analyst", "mallory")
    _login(auth_client, "mallory")                                    # valid session, other account
    victim = make_user("admin", "root")
    for _ in range(store.LOCK_FAILURES):
        assert _login(auth_client, "root", WRONG).status_code == 401
    assert _login(auth_client, "root").status_code == 429            # still locked
    assert victim.username == "root"
