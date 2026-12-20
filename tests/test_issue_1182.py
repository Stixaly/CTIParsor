"""POST /api/jobs/{job_id}/finalize is rate-limited like the other costly writes of
api/routes/jobs.py (issue #1182): 10 requests per minute, counted per signed-in user
through the key of issue #697 (`user:<id>`, the client address when there is no user).
The window is the one slowapi uses for every limited route here: one minute per key and
per request path, so the requests below all target the same job.

Each accepted finalize records a rebuild in `rebuild_jobs` and answers 202 (#1063); the
request that falls outside the window answers 429 and records nothing.
"""
from __future__ import annotations

import pytest

from api.rate_limit import limiter

_LIMIT = 10          # POST /api/jobs/{id}/finalize is limited to 10/minute (api/routes/jobs.py)
_FINALIZE = "/api/jobs/{job_id}/finalize"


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


def _add_job(temp_db, job_id: str, status: str = "for_review") -> None:
    ts = temp_db.now_iso()
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, created_at, updated_at) VALUES (?,?,?,?,?)",
            (job_id, f"{job_id}.txt", status, ts, ts),
        )
        conn.commit()


def _rebuild_row(temp_db, job_id: str) -> dict | None:
    with temp_db.get_conn() as conn:
        row = conn.execute("SELECT * FROM rebuild_jobs WHERE job_id=?", (job_id,)).fetchone()
    return dict(row) if row else None


def _clear_rebuilds(temp_db) -> None:
    """Empty `rebuild_jobs`, so a row written by a later request is visible as new."""
    with temp_db.get_conn() as conn:
        conn.execute("DELETE FROM rebuild_jobs")
        conn.commit()


def _post(client, job_id: str, headers=None):
    return client.post(_FINALIZE.format(job_id=job_id), headers=headers)


def test_the_eleventh_finalize_in_the_window_answers_429_and_queues_nothing(auth_client, make_user, sign_in, temp_db):
    alice = make_user("analyst", "alice")
    headers = sign_in(alice)                       # the session cookie plus the CSRF token of a POST
    _add_job(temp_db, "j1")
    for _ in range(_LIMIT):
        resp = _post(auth_client, "j1", headers)
        assert resp.status_code == 202, resp.text   # accepted: the rebuilds coalesce into one row
    assert _rebuild_row(temp_db, "j1") is not None
    _clear_rebuilds(temp_db)
    resp = _post(auth_client, "j1", headers)        # the N+1th request inside the window
    assert resp.status_code == 429, resp.text
    assert resp.json() == {"detail": "Too many requests. Please try again later."}
    retry_after = resp.headers["Retry-After"]
    assert retry_after.isdigit() and int(retry_after) > 0
    assert _rebuild_row(temp_db, "j1") is None      # the refused request queued no rebuild


def test_two_analysts_on_one_address_keep_their_own_quota(auth_client, make_user, sign_in, temp_db):
    alice, bob = make_user("analyst", "alice"), make_user("analyst", "bob")
    ha = {"Authorization": f"Bearer {_token(auth_client, sign_in, alice, 'a')}"}
    hb = {"Authorization": f"Bearer {_token(auth_client, sign_in, bob, 'b')}"}
    auth_client.cookies.clear()
    _add_job(temp_db, "j1")
    for _ in range(_LIMIT):
        assert _post(auth_client, "j1", ha).status_code == 202
    assert _post(auth_client, "j1", ha).status_code == 429          # alice's quota is spent
    assert _post(auth_client, "j1", hb).status_code == 202          # bob's is not: the key is the user


def test_with_auth_off_the_quota_stays_per_address(temp_db_client, temp_db):
    _add_job(temp_db, "j1")
    for _ in range(_LIMIT):
        assert _post(temp_db_client, "j1").status_code == 202
    _clear_rebuilds(temp_db)
    assert _post(temp_db_client, "j1").status_code == 429
    assert _rebuild_row(temp_db, "j1") is None
