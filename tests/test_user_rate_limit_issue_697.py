"""Rate limits count per signed-in user, per address without one (issue #697).

Behind a proxy or a NAT every request arrives from one address: counting by address
alone makes the whole team share one quota.  The limiter keys a request by the user
`api/auth/deps.py` resolved (`user:<id>`), or by the address when there is no user.
Sign-in stays keyed by address whatever the request carries.

The route under test is `GET /api/jobs/<id>/navigator` (10/minute, reader role):
with an id that does not exist it answers 404 while the quota holds, then 429.
"""
from __future__ import annotations

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from api.auth import store
from api.auth.deps import current_user
from api.rate_limit import limiter

_NAV = "/api/jobs/no-such-job/navigator"
_PARAMS = {"domain": "enterprise-attack"}
_LIMIT = 10          # GET /api/jobs/{id}/navigator is limited to 10/minute (api/routes/jobs.py)


@pytest.fixture(autouse=True)
def reset_limiter():
    limiter.reset()
    yield
    limiter.reset()


def _token(auth_client, sign_in, user, name: str) -> str:
    """A bearer token of `user`, made through the route while signed in with a session."""
    headers = sign_in(user)
    created = auth_client.post("/api/auth/tokens", headers=headers, json={"name": name, "days": 1})
    assert created.status_code == 201, created.text
    return created.json()["token"]


def _get(client, headers=None):
    return client.get(_NAV, params=_PARAMS, headers=headers)


def test_two_users_on_one_address_keep_their_own_quota(auth_client, make_user, sign_in):
    alice, bob = make_user("reader", "alice"), make_user("reader", "bob")
    ha = {"Authorization": f"Bearer {_token(auth_client, sign_in, alice, 'a')}"}
    hb = {"Authorization": f"Bearer {_token(auth_client, sign_in, bob, 'b')}"}
    auth_client.cookies.clear()
    for _ in range(_LIMIT):
        assert _get(auth_client, ha).status_code == 404      # the job does not exist: 404, but counted
    assert _get(auth_client, ha).status_code == 429          # the first user's quota is spent
    assert _get(auth_client, hb).status_code == 404          # the second user's is not


def test_one_user_two_tokens_and_a_session_share_one_quota(auth_client, make_user, sign_in):
    alice = make_user("reader", "alice")
    t1 = _token(auth_client, sign_in, alice, "one")
    t2 = _token(auth_client, sign_in, alice, "two")
    auth_client.cookies.clear()
    for _ in range(_LIMIT // 2):
        assert _get(auth_client, {"Authorization": f"Bearer {t1}"}).status_code == 404
    for _ in range(_LIMIT // 2):
        assert _get(auth_client, {"Authorization": f"Bearer {t2}"}).status_code == 404
    sign_in(alice)                                           # the session of the same user
    assert _get(auth_client).status_code == 429              # one quota, spent by the two tokens


def test_x_forwarded_for_does_not_give_a_signed_in_user_a_new_quota(auth_client, make_user, sign_in):
    alice = make_user("reader", "alice")
    headers = {"Authorization": f"Bearer {_token(auth_client, sign_in, alice, 'a')}"}
    auth_client.cookies.clear()
    for i in range(_LIMIT):
        forged = {**headers, "X-Forwarded-For": f"203.0.113.{i + 1}"}
        assert _get(auth_client, forged).status_code == 404
    assert _get(auth_client, {**headers, "X-Forwarded-For": "198.51.100.7"}).status_code == 429


def test_with_auth_off_the_quota_stays_per_address(temp_db_client, temp_db):
    for _ in range(_LIMIT):
        assert _get(temp_db_client).status_code == 404
    assert _get(temp_db_client, {"X-Forwarded-For": "203.0.113.9"}).status_code == 429


def test_sign_in_stays_limited_per_address_with_a_session(auth_client, make_user, sign_in, monkeypatch):
    alice = make_user("reader", "alice")
    sign_in(alice)                                          # the client now carries alice's session
    monkeypatch.setenv("LOGIN_RATE_LIMIT", "3/minute")
    limiter.reset()
    codes = [auth_client.post("/api/auth/login", json={"username": f"ghost{i}", "password": "wrong"}).status_code
             for i in range(5)]
    assert codes == [401, 401, 401, 429, 429]               # different usernames: the account lock stays out


def test_sign_in_is_counted_by_address_even_if_a_user_were_resolved(auth_client, make_user, monkeypatch):
    """Today an open operation resolves no user.  If one ever did, changing account must not give a
    new set of password attempts."""
    users = [make_user("reader", f"user{i}") for i in range(5)]
    monkeypatch.setenv("LOGIN_RATE_LIMIT", "3/minute")
    limiter.reset()
    attempts = iter(users)

    def resolves_another_user_each_time(request: Request):
        request.state.user = next(attempts)
        return request.state.user

    monkeypatch.setitem(auth_client.app.dependency_overrides, current_user, resolves_another_user_each_time)
    codes = [auth_client.post("/api/auth/login", json={"username": f"ghost{i}", "password": "wrong"}).status_code
             for i in range(5)]
    assert codes == [401, 401, 401, 429, 429]


def test_one_user_on_two_addresses_has_one_quota(auth_client, make_user, sign_in):
    alice = make_user("reader", "alice")
    headers = {"Authorization": f"Bearer {_token(auth_client, sign_in, alice, 'a')}"}
    auth_client.cookies.clear()
    elsewhere = TestClient(auth_client.app, base_url="https://testserver", client=("198.51.100.20", 50000))
    elsewhere.portal = auth_client.portal                    # one event loop, so few database connections
    for _ in range(_LIMIT):
        assert _get(auth_client, headers).status_code == 404
    assert _get(elsewhere, headers).status_code == 429


def test_a_revoked_token_answers_401_without_spending_the_quota(auth_client, make_user, sign_in):
    alice = make_user("reader", "alice")
    dead, dead_id = store.create_token(alice.id, "dead")
    live = _token(auth_client, sign_in, alice, "live")
    auth_client.cookies.clear()
    dead_headers, live_headers = {"Authorization": f"Bearer {dead}"}, {"Authorization": f"Bearer {live}"}
    for _ in range(3):
        assert _get(auth_client, dead_headers).status_code == 404
    assert store.revoke_token(dead_id)
    for _ in range(5):
        assert _get(auth_client, dead_headers).status_code == 401   # refused before the limiter runs
    for _ in range(_LIMIT - 3):
        assert _get(auth_client, live_headers).status_code == 404
    assert _get(auth_client, live_headers).status_code == 429


def test_logout_then_sign_in_keeps_the_users_quota(auth_client, make_user, sign_in):
    alice = make_user("reader", "alice")
    headers = sign_in(alice)
    for _ in range(6):
        assert _get(auth_client).status_code == 404
    assert auth_client.post("/api/auth/logout", headers=headers).status_code == 200
    sign_in(alice)                                          # a new session, the same user
    for _ in range(_LIMIT - 6):
        assert _get(auth_client).status_code == 404
    assert _get(auth_client).status_code == 429


def test_the_429_carries_the_detail_and_a_positive_retry_after(auth_client, make_user, sign_in):
    alice = make_user("reader", "alice")
    headers = {"Authorization": f"Bearer {_token(auth_client, sign_in, alice, 'a')}"}
    auth_client.cookies.clear()
    for _ in range(_LIMIT):
        _get(auth_client, headers)
    answer = _get(auth_client, headers)
    assert answer.status_code == 429
    assert answer.json() == {"detail": "Too many requests. Please try again later."}
    retry_after = answer.headers["Retry-After"]
    assert retry_after.isdigit() and int(retry_after) > 0


def test_client_key_alone(monkeypatch):
    from types import SimpleNamespace

    from starlette.requests import Request

    import api.db as db
    from api.rate_limit import client_key

    def _request(user=None):
        scope = {"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b"",
                 "client": ("203.0.113.5", 54321), "scheme": "http", "root_path": "",
                 "server": ("testserver", 80)}
        request = Request(scope)
        if user is not None:
            request.state.user = user
        return request

    assert client_key(_request()) == "203.0.113.5"          # no user: the address
    key = client_key(_request(SimpleNamespace(id="u-42", username="alice", token="ctp_secret")))
    assert key == "user:u-42"
    assert "alice" not in key and "ctp_secret" not in key   # neither the username nor the token
    # A dedicated database namespace is part of the key (#1182): two installations
    # never share one bucket, and in production _PG_SCHEMA is None, so the key is the
    # plain user id or address.
    monkeypatch.setattr(db, "_PG_SCHEMA", "t_0123456789ab")
    assert client_key(_request()) == "203.0.113.5@t_0123456789ab"
    key = client_key(_request(SimpleNamespace(id="u-42", username="alice", token="ctp_secret")))
    assert key == "user:u-42@t_0123456789ab"
