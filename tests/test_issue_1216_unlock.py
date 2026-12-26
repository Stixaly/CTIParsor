"""#1216 — an administrator lifts a user's sign-in lock without changing the password:
`POST /api/admin/users/{user_id}/unlock` (api/routes/admin.py).

The lock counts failures per (username, address) (test_issue_1216_lockout.py).  The unlock clears
the failures of the account from every address, and leaves the password, the sessions and the
tokens as they are.  It answers whether a lock was in force, so calling it twice is harmless.
"""
from __future__ import annotations

import json

from api.auth import store

from .conftest import AUTH_TEST_PASSWORD

WRONG = "wrong password here"
ATTACKER = "198.51.100.7"
OFFICE = "203.0.113.9"


def _admin(make_user, sign_in, name: str = "root"):
    user = make_user("admin", name)
    return user, sign_in(user)


def _lock(username: str, address: str | None = None) -> None:
    for _ in range(store.LOCK_FAILURES):
        store.begin_attempt(username, address=address)


def _login(client, username: str, password: str = AUTH_TEST_PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def _unlock(client, user_id: str, headers: dict[str, str]):
    return client.post(f"/api/admin/users/{user_id}/unlock", headers=headers)


# ── who may call it ─────────────────────────────────────────────────────────

def test_only_an_admin_may_unlock(auth_client, make_user, sign_in):
    target = make_user("reader", "pat")
    _lock("pat")
    reader = make_user("reader", "rita")
    assert _unlock(auth_client, target.id, sign_in(reader)).status_code == 403
    analyst = make_user("analyst", "ana")
    assert _unlock(auth_client, target.id, sign_in(analyst)).status_code == 403
    assert store.locked_until("pat") is not None           # refused: still locked
    _, headers = _admin(make_user, sign_in)
    assert _unlock(auth_client, target.id, headers).status_code == 200


def test_the_unlock_needs_the_csrf_token(auth_client, make_user, sign_in):
    target = make_user("reader", "pat")
    sign_in(make_user("admin", "root"))
    assert auth_client.post(f"/api/admin/users/{target.id}/unlock").status_code == 403


def test_with_authentication_off_the_unlock_is_404(temp_db_client):
    response = temp_db_client.post("/api/admin/users/x/unlock")
    assert response.status_code == 404
    assert response.json()["detail"] == "Authentication is off"


def test_an_unknown_user_is_404(auth_client, make_user, sign_in):
    _, headers = _admin(make_user, sign_in)
    assert _unlock(auth_client, "nobody", headers).status_code == 404


# ── what it does ────────────────────────────────────────────────────────────

def test_a_locked_account_signs_in_again_with_its_old_password(auth_client, make_user, sign_in):
    _, headers = _admin(make_user, sign_in)
    target = make_user("reader", "pat")
    for _ in range(store.LOCK_FAILURES):
        assert _login(auth_client, "pat", WRONG).status_code == 401
    assert _login(auth_client, "pat").status_code == 429

    response = _unlock(auth_client, target.id, headers)
    assert response.status_code == 200 and response.json() == {"unlocked": True}

    auth_client.cookies.clear()
    again = _login(auth_client, "pat")
    assert again.status_code == 200 and again.json()["username"] == "pat"


def test_every_address_is_unlocked_at_once(auth_client, make_user, sign_in):
    _, headers = _admin(make_user, sign_in)
    target = make_user("reader", "pat")
    _lock("pat", address=OFFICE)
    _lock("pat", address=ATTACKER)
    assert store.locked_until("pat") is not None
    assert _unlock(auth_client, target.id, headers).json() == {"unlocked": True}
    assert store.locked_until("pat") is None
    assert store.locked_until("pat", address=OFFICE) is None
    assert store.locked_until("pat", address=ATTACKER) is None


def test_a_neighbour_stays_locked(auth_client, make_user, sign_in):
    _, headers = _admin(make_user, sign_in)
    target = make_user("reader", "pat")
    make_user("reader", "quinn")
    _lock("pat")
    for _ in range(store.LOCK_FAILURES):                    # quinn locked by real failed sign-ins
        assert _login(auth_client, "quinn", WRONG).status_code == 401
    assert _unlock(auth_client, target.id, headers).status_code == 200
    assert store.locked_until("pat") is None
    assert store.locked_until("quinn") is not None
    auth_client.cookies.clear()
    assert _login(auth_client, "quinn").status_code == 429


def test_the_password_the_sessions_and_the_tokens_are_left_alone(auth_client, make_user, sign_in):
    _, headers = _admin(make_user, sign_in)
    target = make_user("reader", "pat")
    store.create_session(target.id)
    token, _ = store.create_token(target.id, "laptop")
    _lock("pat")
    with store.get_conn() as conn:
        before = conn.execute("SELECT password_hash, role FROM users WHERE id=?", (target.id,)).fetchone()
    assert _unlock(auth_client, target.id, headers).status_code == 200
    with store.get_conn() as conn:
        after = conn.execute("SELECT password_hash, role FROM users WHERE id=?", (target.id,)).fetchone()
        sessions = conn.execute("SELECT COUNT(*) AS n FROM sessions WHERE user_id=?", (target.id,)).fetchone()["n"]
    assert after["password_hash"] == before["password_hash"] and after["role"] == before["role"]
    assert sessions == 1
    assert store.find_token_user(token) is not None


def test_unlocking_an_account_that_is_not_locked_is_false_and_harmless(auth_client, make_user, sign_in):
    _, headers = _admin(make_user, sign_in)
    target = make_user("reader", "pat")
    first = _unlock(auth_client, target.id, headers)
    second = _unlock(auth_client, target.id, headers)
    assert first.status_code == 200 and first.json() == {"unlocked": False}
    assert second.status_code == 200 and second.json() == {"unlocked": False}


def test_a_second_unlock_of_a_lock_that_is_gone_says_false(auth_client, make_user, sign_in):
    _, headers = _admin(make_user, sign_in)
    target = make_user("reader", "pat")
    _lock("pat")
    assert _unlock(auth_client, target.id, headers).json() == {"unlocked": True}
    assert _unlock(auth_client, target.id, headers).json() == {"unlocked": False}


# ── the audit trail ─────────────────────────────────────────────────────────

def test_the_unlock_is_written_to_the_audit_trail_with_the_admin_the_target_and_the_result(
        auth_client, make_user, sign_in, temp_db):
    _, headers = _admin(make_user, sign_in, name="root")
    target = make_user("reader", "pat")
    _lock("pat")
    assert _unlock(auth_client, target.id, headers).status_code == 200
    with temp_db.get_conn() as conn:
        rows = conn.execute("SELECT username, role, method, route, target, outcome, status FROM audit_events "
                            "WHERE route=?", ("/api/admin/users/{user_id}/unlock",)).fetchall()
    assert len(rows) == 1
    row = rows[0]
    assert (row["username"], row["role"], row["method"], row["outcome"], row["status"]) == \
        ("root", "admin", "POST", "ok", 200)
    target_record = json.loads(row["target"])
    assert target_record == {"user_id": target.id, "username": "pat", "unlocked": True}
    assert AUTH_TEST_PASSWORD not in row["target"] and "password" not in row["target"]
