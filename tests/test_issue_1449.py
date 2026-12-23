"""#1449 — the history of the administrable settings: the revisions, their comparison, a restore (ADR-0150).

What is pinned here:
- the list pages the revisions newest first across the gaps the numbering keeps, and names each author (null when
  unknown); a row whose values are not readable does not empty the page;
- the comparison goes both ways, with 0 (no revision), and answers 404 for a revision that does not exist; a name
  the registry no longer holds is compared as its stored text and is not administrable;
- a restore reads its values from the database and checks them against today's registry, bounds and combinations:
  each refused field is named, and the administrator sets it aside with `leave_out`; it appends one revision, or
  nothing for a set identical to the active one; a provider's failed probe never stops it;
- the audit trail records a settings write (PUT and restore) with its numbers, its reason and its changes, and
  nothing for a refusal or for a write that changed nothing;
- a reader, an analyst and an anonymous client are refused on the four routes, and a body of the wrong shape never
  answers what it held.
"""
from __future__ import annotations

import dataclasses
import json
import threading

import psycopg
import pytest

import api.admin_settings as admin
from api.admin_settings import (
    SettingsConflict,
    SettingsRejected,
    active_revision,
    list_revisions,
    restore,
    save,
)
from api.paths import uploads_dir
from api.routes._common import start_job
from pipeline.env_flags import ENV_NUMBER_BOUNDS

_ENV_VARS = (
    "LLM_PROVIDER", "WORKER_JOB_TIMEOUT", "CTIPARSOR_ROLE", "LLM_PROBE_TIMEOUT_S", "VISION_PROBE_TIMEOUT_S",
    "VISION_PROVIDER", "VISION_MODEL", "VISION_ASSUME_CAPABLE", "STIX_TLP", "PIPELINE_DISABLED_STAGES",
    "VLLM_MODEL", "VLLM_BASE_URL", "ANTHROPIC_API_KEY",
    *(spec.key for spec in admin.REGISTRY),
)
SECRET = "sk-SECRET-1449"


@pytest.fixture(autouse=True)
def _settings_at_the_deployment(monkeypatch):
    """Every administrable and combination variable unset, the provider Anthropic, no diagnostic cached."""
    for name in _ENV_VARS:
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(admin, "_APPLIED_REVISION", None)
    monkeypatch.setattr("pipeline.stage3_llm._PROVIDER", "anthropic")
    from pipeline import llm_diagnostic

    llm_diagnostic.reset_cache()


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


@pytest.fixture()
def fake_queue(monkeypatch):
    """The queue takes every job: nothing runs a pipeline subprocess in these tests."""
    monkeypatch.setattr("api.worker.run_pipeline_async", lambda *args, **kwargs: "queued")


def _retire_parallelism(monkeypatch) -> None:
    """The registry without LLM_PARALLELISM: a name a revision may still hold, which today's registry refuses."""
    kept = tuple(spec for spec in admin.REGISTRY if spec.key != "LLM_PARALLELISM")
    monkeypatch.setattr(admin, "REGISTRY", kept)
    monkeypatch.setattr(admin, "_BY_KEY", {spec.key: spec for spec in kept})


def _conn(db):
    return db.get_conn()


def _rows(db) -> list[tuple]:
    with _conn(db) as conn:
        return conn.execute("SELECT revision, values_json, author_id, reason, created_at "
                            "FROM admin_setting_revisions ORDER BY revision").fetchall()


def _revisions(db) -> int:
    return len(_rows(db))


def _store(db, values: dict, *, expected=None, author=None, reason: str = "test") -> int:
    return save(_conn(db), values, expected_revision=expected, author_id=author, reason=reason)


def _burn_a_number(db) -> None:
    """A failed insert takes a revision number that no row keeps: the history then has a gap, as after a rollback."""
    with pytest.raises(psycopg.Error):
        _conn(db).execute("INSERT INTO admin_setting_revisions (values_json, author_id, reason, created_at) "
                          "VALUES ('{}', NULL, '', NULL)")


def _job_settings(db, job_id: str) -> tuple:
    with _conn(db) as conn:
        row = conn.execute("SELECT settings_revision, settings_json FROM jobs WHERE id=?", (job_id,)).fetchone()
    return row[0], row[1]


def _heartbeat(db, worker_id: str) -> None:
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, heartbeat_at) "
            "VALUES (?,?,?,?,?,?)", (worker_id, "worker", 1, "0.2.0", db.now_iso(), db.now_iso()))


def _publish(db, worker_id: str, *, reachable: bool, status: str) -> None:
    """The worker `worker_id` publishes the diagnostic of this environment, its model probe set to `reachable`."""
    from api import queue_loop
    from pipeline import llm_diagnostic

    answer = llm_diagnostic.from_environment("test")
    probe = {**answer["model_probe"], "probed": True, "reachable": reachable, "status": status,
             "detail": "" if reachable else "the server does not list the model", "timeout_s": 3.0}
    _heartbeat(db, worker_id)
    assert queue_loop.publish_diagnostic(worker_id, llm_diagnostic.encode_published({**answer, "model_probe": probe}))


def _audit_targets(db, route: str) -> list[tuple[str, dict | None]]:
    with _conn(db) as conn:
        found = conn.execute("SELECT method, target FROM audit_events WHERE route = ? ORDER BY id",
                             (route,)).fetchall()
    return [(method, json.loads(target) if target is not None else None) for method, target in found]


def _set_timeout(db, value: int, *, expected) -> int:
    return _store(db, {"LLM_TIMEOUT": value}, expected=expected)


# ── The history: pages, authors, a row that cannot be read ─────────────────────

def test_the_history_pages_newest_first_across_the_gaps_in_the_numbering(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    _burn_a_number(db)
    _burn_a_number(db)
    _set_timeout(db, 300, expected=1)
    _set_timeout(db, 400, expected=_rows(db)[-1][0])
    numbers = [row[0] for row in _rows(db)]
    assert numbers[1] - numbers[0] > 1, numbers

    first = temp_db_client.get("/api/settings/llm/revisions", params={"limit": 2})
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["active"] == numbers[-1]
    assert [item["revision"] for item in body["revisions"]] == [numbers[2], numbers[1]]
    assert body["next_before"] == numbers[1]

    second = temp_db_client.get("/api/settings/llm/revisions", params={"limit": 2, "before": body["next_before"]})
    rest = second.json()
    assert [item["revision"] for item in rest["revisions"]] == [numbers[0]]
    assert rest["next_before"] is None


def test_the_page_size_is_between_1_and_100(temp_db_client):
    assert temp_db_client.get("/api/settings/llm/revisions", params={"limit": 0}).status_code == 422
    assert temp_db_client.get("/api/settings/llm/revisions", params={"limit": 101}).status_code == 422


def test_an_empty_history_has_no_active_revision_and_no_page(temp_db_client):
    body = temp_db_client.get("/api/settings/llm/revisions").json()
    assert body == {"active": None, "revisions": [], "next_before": None}


def test_the_author_is_the_username_or_none_when_unknown(db, auth_client, make_user):
    admin_user = make_user("admin")
    _store(db, {"LLM_TIMEOUT": 200}, author=admin_user.id)
    _store(db, {"LLM_TIMEOUT": 300}, expected=1, author="no-such-account")
    _store(db, {"LLM_TIMEOUT": 400}, expected=2, author=None)
    with _conn(db) as conn:
        page = list_revisions(conn, 10, None)
    assert [item["author"] for item in page["revisions"]] == [None, None, admin_user.username]


def test_a_row_whose_values_are_not_readable_is_listed_without_changes(db):
    _store(db, {"LLM_TIMEOUT": 200})
    with _conn(db) as conn:
        conn.execute("INSERT INTO admin_setting_revisions (values_json, author_id, reason, created_at) "
                     "VALUES ('not json', NULL, 'damaged', ?)", (db.now_iso(),))
    with _conn(db) as conn:
        page = list_revisions(conn, 10, None)
    newest, oldest = page["revisions"]
    assert newest["reason"] == "damaged" and newest["changes"] == []
    assert oldest["changes"][0]["key"] == "LLM_TIMEOUT" and oldest["changes"][0]["old_value"] is None


# ── The comparison ─────────────────────────────────────────────────────────────

def test_a_comparison_goes_both_ways_and_starts_from_nothing_at_zero(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 300, "LLM_TEMPERATURE": 0.4}, expected=1)

    from_zero = temp_db_client.get("/api/settings/llm/compare", params={"from": 0, "to": 1}).json()
    assert from_zero == {"from_revision": 0, "to_revision": 1, "changes": [
        {"key": "LLM_TIMEOUT", "old_value": None, "new_value": 200, "unit": "s", "administrable": True}]}

    forward = temp_db_client.get("/api/settings/llm/compare", params={"from": 1, "to": 2}).json()
    by_key = {item["key"]: item for item in forward["changes"]}
    assert by_key["LLM_TIMEOUT"]["old_value"] == 200 and by_key["LLM_TIMEOUT"]["new_value"] == 300
    assert by_key["LLM_TEMPERATURE"]["old_value"] is None and by_key["LLM_TEMPERATURE"]["new_value"] == 0.4

    backward = temp_db_client.get("/api/settings/llm/compare", params={"from": 2, "to": 1}).json()
    back = {item["key"]: item for item in backward["changes"]}
    assert back["LLM_TIMEOUT"]["old_value"] == 300 and back["LLM_TIMEOUT"]["new_value"] == 200
    assert back["LLM_TEMPERATURE"]["old_value"] == 0.4 and back["LLM_TEMPERATURE"]["new_value"] is None


def test_a_comparison_of_a_missing_revision_is_a_404(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    assert temp_db_client.get("/api/settings/llm/compare", params={"from": 1, "to": 9}).status_code == 404
    assert temp_db_client.get("/api/settings/llm/compare", params={"from": 9, "to": 1}).status_code == 404
    assert temp_db_client.get("/api/settings/llm/compare", params={"from": 0, "to": 0}).status_code == 404


def test_a_name_the_registry_no_longer_holds_is_compared_as_its_stored_text(db, temp_db_client, monkeypatch):
    _store(db, {"LLM_TIMEOUT": 200, "LLM_PARALLELISM": 5})
    _store(db, {"LLM_TIMEOUT": 250}, expected=1)
    _retire_parallelism(monkeypatch)
    body = temp_db_client.get("/api/settings/llm/compare", params={"from": 1, "to": 2}).json()
    retired = {item["key"]: item for item in body["changes"]}["LLM_PARALLELISM"]
    assert retired == {"key": "LLM_PARALLELISM", "old_value": "5", "new_value": None, "unit": "",
                       "administrable": False}


# ── Restore: the preview writes nothing ────────────────────────────────────────

def test_a_restore_preview_writes_nothing_and_says_what_would_change(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 300}, expected=1)
    before = _rows(db)
    response = temp_db_client.post("/api/settings/llm/revisions/1/restore/preview", json={})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["valid"] is True and body["revision"] == 2 and body["errors"] == {}
    assert [(c["key"], c["old_value"], c["new_value"]) for c in body["changes"]] == [
        ("LLM_TIMEOUT", 300, 200), ("LLM_RETRY_MAX_DELAY", 900, 600)]     # its default is 3 times the timeout
    assert body["provider"]["name"] == "anthropic"
    assert _rows(db) == before


def test_a_restore_preview_of_a_missing_revision_is_a_404(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    assert temp_db_client.post("/api/settings/llm/revisions/99/restore/preview", json={}).status_code == 404
    assert temp_db_client.post("/api/settings/llm/revisions/99/restore",
                               json={"expected_revision": 1}).status_code == 404


def test_a_name_left_out_that_the_revision_does_not_hold_is_a_422_on_that_name(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    answer = temp_db_client.post("/api/settings/llm/revisions/1/restore/preview",
                                 json={"leave_out": ["LLM_SEED"]}).json()
    assert answer["valid"] is False and set(answer["errors"]) == {"LLM_SEED"}
    response = temp_db_client.post("/api/settings/llm/revisions/1/restore",
                                   json={"expected_revision": 1, "leave_out": ["LLM_SEED"]})
    assert response.status_code == 422 and set(response.json()["errors"]) == {"LLM_SEED"}
    assert _revisions(db) == 1


# ── Restore: the values are checked again, per field ───────────────────────────

def test_a_name_the_registry_no_longer_holds_is_refused_until_it_is_left_out(db, temp_db_client, monkeypatch):
    _store(db, {"LLM_TIMEOUT": 200, "LLM_PARALLELISM": 5})
    _store(db, {"LLM_TIMEOUT": 250}, expected=1)
    _retire_parallelism(monkeypatch)
    preview = temp_db_client.post("/api/settings/llm/revisions/1/restore/preview", json={}).json()
    assert preview["valid"] is False
    assert preview["errors"] == {"LLM_PARALLELISM": "not an administrable setting"}

    refused = temp_db_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 2})
    assert refused.status_code == 422, refused.text
    assert set(refused.json()["errors"]) == {"LLM_PARALLELISM"}
    assert _revisions(db) == 2

    left_out = temp_db_client.post("/api/settings/llm/revisions/1/restore",
                                   json={"expected_revision": 2, "leave_out": ["LLM_PARALLELISM"]})
    assert left_out.status_code == 200, left_out.text
    assert left_out.json()["revision"] == 3
    assert active_revision(_conn(db)) == (3, {"LLM_TIMEOUT": "200"})


def test_a_value_out_of_today_bounds_is_refused_until_it_is_left_out(db, temp_db_client, monkeypatch):
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 100}, expected=1)
    monkeypatch.setitem(ENV_NUMBER_BOUNDS, "LLM_TIMEOUT",
                        dataclasses.replace(ENV_NUMBER_BOUNDS["LLM_TIMEOUT"], hi=150))

    refused = temp_db_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 2})
    assert refused.status_code == 422 and set(refused.json()["errors"]) == {"LLM_TIMEOUT"}
    assert _revisions(db) == 2

    left_out = temp_db_client.post("/api/settings/llm/revisions/1/restore",
                                   json={"expected_revision": 2, "leave_out": ["LLM_TIMEOUT"]})
    assert left_out.status_code == 200, left_out.text
    assert active_revision(_conn(db)) == (3, {})


def test_a_combination_the_job_timeout_now_breaks_is_refused_per_field(db, temp_db_client, monkeypatch):
    _store(db, {"LLM_TIMEOUT": 300})
    _store(db, {}, expected=1)
    monkeypatch.setenv("WORKER_JOB_TIMEOUT", "200")

    preview = temp_db_client.post("/api/settings/llm/revisions/1/restore/preview", json={}).json()
    assert preview["valid"] is False and set(preview["errors"]) == {"LLM_TIMEOUT"}
    refused = temp_db_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 2})
    assert refused.status_code == 422 and set(refused.json()["errors"]) == {"LLM_TIMEOUT"}
    assert _revisions(db) == 2


def test_a_restore_of_the_active_set_appends_no_row(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    preview = temp_db_client.post("/api/settings/llm/revisions/1/restore/preview", json={}).json()
    assert preview["valid"] is True and preview["changes"] == []
    response = temp_db_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 1})
    assert response.status_code == 200, response.text
    assert response.json()["revision"] == 1
    assert _revisions(db) == 1


def test_a_restore_stores_the_reason_after_its_prefix_and_the_limit_is_on_the_whole(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 300}, expected=1)
    response = temp_db_client.post("/api/settings/llm/revisions/1/restore",
                                   json={"expected_revision": 2, "reason": "slow model"})
    assert response.status_code == 200, response.text
    assert _rows(db)[-1][3] == "Restored from revision 1: slow model"

    _store(db, {"LLM_TIMEOUT": 300}, expected=3)
    response = temp_db_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 4})
    assert response.status_code == 200, response.text
    assert _rows(db)[-1][3] == "Restored from revision 1"

    _store(db, {"LLM_TIMEOUT": 300}, expected=5)
    prefix = len("Restored from revision 1: ")
    too_long = temp_db_client.post("/api/settings/llm/revisions/1/restore",
                                   json={"expected_revision": 6, "reason": "x" * (500 - prefix + 1)})
    assert too_long.status_code == 422 and set(too_long.json()["errors"]) == {"reason"}
    fits = temp_db_client.post("/api/settings/llm/revisions/1/restore",
                               json={"expected_revision": 6, "reason": "x" * (500 - prefix)})
    assert fits.status_code == 200, fits.text
    assert len(_rows(db)[-1][3]) == 500


# ── Restore: a provider's state, a stale revision, an analysis in progress ─────

def test_a_failed_provider_does_not_stop_the_restore(db, temp_db_client, monkeypatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 300}, expected=1)
    _publish(db, "w-failed", reachable=False, status="model_absent")
    preview = temp_db_client.post("/api/settings/llm/revisions/1/restore/preview", json={}).json()
    assert preview["valid"] is True and preview["provider"]["state"] == "failed"
    response = temp_db_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 2})
    assert response.status_code == 200, response.text
    assert response.json()["revision"] == 3


def test_two_restores_on_one_revision_only_one_succeeds(db):
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 300}, expected=1)
    barrier = threading.Barrier(2)
    outcomes: list = []

    def write(reason: str) -> None:
        conn = db.get_conn()
        barrier.wait(timeout=15)
        try:
            outcomes.append(restore(conn, 1, leave_out=[], expected_revision=2, author_id=None, reason=reason))
        except Exception as exc:                     # noqa: BLE001 — collected, asserted below
            outcomes.append(exc)

    threads = [threading.Thread(target=write, args=(reason,)) for reason in ("first", "second")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert sorted(type(o).__name__ for o in outcomes) == ["SettingsConflict", "Written"], outcomes
    assert _revisions(db) == 3


def test_a_stale_expected_revision_on_a_restore_is_a_409_with_the_active_one(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 300}, expected=1)
    response = temp_db_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 1})
    assert response.status_code == 409, response.text
    assert response.json()["active_revision"] == 2
    assert _revisions(db) == 2


def test_an_analysis_submitted_before_a_restore_keeps_its_revision(db, fake_queue):
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 300}, expected=1)
    dest = uploads_dir() / "job-1449.txt"
    dest.write_text("APT29 used SUNBURST against SolarWinds.", encoding="utf-8")
    start_job("job-1449", dest, "apt-report.txt", None, None)
    before = _job_settings(db, "job-1449")
    restore(_conn(db), 1, leave_out=[], expected_revision=2, author_id=None, reason="")
    assert _job_settings(db, "job-1449") == before == (2, json.dumps({"LLM_TIMEOUT": "300"}, sort_keys=True))


def test_the_history_is_intact_after_a_restore(db, temp_db_client):
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 300}, expected=1)
    before = _rows(db)
    response = temp_db_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 2})
    assert response.status_code == 200, response.text
    after = _rows(db)
    assert after[:len(before)] == before
    assert len(after) == len(before) + 1
    assert json.loads(after[-1][1]) == {"LLM_TIMEOUT": "200"}


# ── Authority and the shape of the body ────────────────────────────────────────

def _call(client, method: str, path: str, *, headers=None):
    """One of the four routes, with the body or query a refused request would carry."""
    if path.endswith("/compare"):
        return client.get(path, params={"from": 0, "to": 1}, headers=headers)
    if method == "get":
        return client.get(path, headers=headers)
    body = {"expected_revision": 1} if path.endswith("/restore") else {}
    return client.post(path, json=body, headers=headers)


_FOUR_ROUTES = (
    ("get", "/api/settings/llm/revisions"),
    ("get", "/api/settings/llm/compare"),
    ("post", "/api/settings/llm/revisions/1/restore/preview"),
    ("post", "/api/settings/llm/revisions/1/restore"),
)


@pytest.mark.parametrize("role", ["reader", "analyst"])
def test_a_reader_or_an_analyst_is_refused_on_the_four_routes(auth_client, make_user, sign_in, db, role):
    _store(db, {"LLM_TIMEOUT": 200})
    headers = sign_in(make_user(role))
    for method, path in _FOUR_ROUTES:
        response = _call(auth_client, method, path, headers=headers)
        assert response.status_code == 403, (role, path, response.text)
    assert _revisions(db) == 1


def test_an_anonymous_client_is_refused_on_the_four_routes(auth_client, make_user, db):
    _store(db, {"LLM_TIMEOUT": 200})
    make_user("admin")
    for method, path in _FOUR_ROUTES:
        response = _call(auth_client, method, path)
        assert response.status_code == 401, (path, response.text)
    assert _revisions(db) == 1


def test_a_body_of_the_wrong_shape_is_refused_without_what_it_held(temp_db_client, db):
    _store(db, {"LLM_TIMEOUT": 200})
    _store(db, {"LLM_TIMEOUT": 300}, expected=1)
    bodies = [
        {"expected_revision": 2, "ANTHROPIC_API_KEY": SECRET},
        {"expected_revision": 2, "leave_out": SECRET},
        {"expected_revision": 2, "leave_out": [SECRET] * 101},
        {"expected_revision": 2, "reason": [SECRET]},
    ]
    for body in bodies:
        response = temp_db_client.post("/api/settings/llm/revisions/1/restore", json=body)
        assert response.status_code == 422, response.text
        assert SECRET not in response.text and response.json()["detail"][0]["loc"]
    for body in bodies[:3]:
        response = temp_db_client.post("/api/settings/llm/revisions/1/restore/preview", json=body)
        assert response.status_code == 422, response.text
        assert SECRET not in response.text
    assert _revisions(db) == 2


def test_an_expected_revision_that_is_not_an_integer_is_refused_on_a_restore(temp_db_client, db):
    _store(db, {"LLM_TIMEOUT": 200})
    for expected in (True, "1", 1.0):
        response = temp_db_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": expected})
        assert response.status_code == 422, (expected, response.text)
        assert set(response.json()["errors"]) == {"expected_revision"}
    assert _revisions(db) == 1


# ── The audit trail ────────────────────────────────────────────────────────────

def test_a_put_and_a_restore_are_audited_with_author_reason_and_changes(auth_client, make_user, sign_in, db):
    headers = sign_in(make_user("admin"))
    put = auth_client.put("/api/settings/llm", json={"values": {"LLM_TEMPERATURE": 1.7777}, "expected_revision": None,
                                                     "reason": "slow model"}, headers=headers)
    assert put.status_code == 200, put.text
    put = auth_client.put("/api/settings/llm", json={"values": {"LLM_TIMEOUT": 300}, "expected_revision": 1},
                          headers=headers)
    assert put.status_code == 200, put.text
    restored = auth_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 2,
                                                                              "reason": "back"}, headers=headers)
    assert restored.status_code == 200, restored.text

    puts = _audit_targets(db, "/api/settings/llm")
    assert puts[0] == ("PUT", {"saved_revision": 1, "previous_revision": None, "reason": "slow model",
                               "changes": {"LLM_TEMPERATURE": [None, 1.7777]}})
    assert puts[1] == ("PUT", {"saved_revision": 2, "previous_revision": 1, "reason": "",
                               "changes": {"LLM_TEMPERATURE": [1.7777, None], "LLM_TIMEOUT": [None, 300]}})
    restores = _audit_targets(db, "/api/settings/llm/revisions/{revision}/restore")
    assert restores == [("POST", {"revision": "1", "saved_revision": 3, "previous_revision": 2,
                                  "reason": "Restored from revision 1: back",
                                  "changes": {"LLM_TEMPERATURE": [None, 1.7777], "LLM_TIMEOUT": [300, None]}})]


def test_a_refused_write_and_an_unchanged_one_record_no_change(auth_client, make_user, sign_in, db):
    headers = sign_in(make_user("admin"))
    refused = auth_client.put("/api/settings/llm", json={"values": {"LLM_JSON_SCHEMA": "yes"},
                                                         "expected_revision": None}, headers=headers)
    assert refused.status_code == 422, refused.text
    assert auth_client.put("/api/settings/llm", json={"values": {}, "expected_revision": None},
                           headers=headers).status_code == 200
    assert _revisions(db) == 0
    assert _audit_targets(db, "/api/settings/llm") == [("PUT", {}), ("PUT", {})]


def test_a_restore_that_appends_nothing_records_no_change(auth_client, make_user, sign_in, db):
    headers = sign_in(make_user("admin"))
    _store(db, {"LLM_TIMEOUT": 200})
    response = auth_client.post("/api/settings/llm/revisions/1/restore", json={"expected_revision": 1},
                                headers=headers)
    assert response.status_code == 200, response.text
    assert _audit_targets(db, "/api/settings/llm/revisions/{revision}/restore") == [("POST", {"revision": "1"})]


def test_a_preview_is_audited_as_a_post_without_its_values(auth_client, make_user, sign_in, db):
    headers = sign_in(make_user("admin"))
    _store(db, {"LLM_TIMEOUT": 200})
    response = auth_client.post("/api/settings/llm/revisions/1/restore/preview", json={}, headers=headers)
    assert response.status_code == 200, response.text
    assert _audit_targets(db, "/api/settings/llm/revisions/{revision}/restore/preview") == [("POST", {"revision": "1"})]
    assert "LLM_TIMEOUT" not in json.dumps(_audit_targets(db, "/api/settings/llm/revisions/{revision}/restore/preview"))


def test_a_read_writes_no_audit_record(temp_db_client, db):
    _store(db, {"LLM_TIMEOUT": 200})
    temp_db_client.get("/api/settings/llm")
    temp_db_client.get("/api/settings/llm/revisions")
    assert _audit_targets(db, "/api/settings/llm") == []
    assert _audit_targets(db, "/api/settings/llm/revisions") == []


def test_a_conflict_raises_before_any_history_is_written(db):
    _store(db, {"LLM_TIMEOUT": 200})
    with pytest.raises(SettingsConflict):
        restore(_conn(db), 1, leave_out=[], expected_revision=None, author_id=None, reason="")
    with pytest.raises(SettingsRejected):
        restore(_conn(db), 1, leave_out=["LLM_SEED"], expected_revision=1, author_id=None, reason="")
    assert _revisions(db) == 1


def test_a_revision_number_wider_than_the_column_is_a_404_not_a_server_error(db, temp_db_client):
    wide = 2**63
    base = f"/api/settings/llm/revisions/{wide}/restore"
    assert temp_db_client.get(f"/api/settings/llm/compare?from=0&to={wide}").status_code == 404
    assert temp_db_client.post(f"{base}/preview", json={}).status_code == 404
    assert temp_db_client.post(base, json={"expected_revision": None}).status_code == 404
    assert temp_db_client.post("/api/settings/llm/revisions/-1/restore/preview", json={}).status_code == 404
    assert temp_db_client.get(f"/api/settings/llm/revisions?before={wide}").status_code == 422


# ── A row no route can write ────────────────────────────────────────────────

@pytest.mark.parametrize("text", ["not json", "[]", "null", "3"])
def test_an_unreadable_revision_is_named_and_never_restored(db, temp_db_client, text):
    _store(db, {"LLM_TIMEOUT": 100})
    with _conn(db) as conn:
        bad = conn.execute("INSERT INTO admin_setting_revisions (values_json, author_id, reason, created_at) "
                           "VALUES (?, NULL, '', '2026-12-23T00:00:00+00:00') RETURNING revision",
                           (text,)).fetchone()[0]
        conn.execute("INSERT INTO admin_setting_revisions (values_json, author_id, reason, created_at) "
                     "VALUES ('{}', NULL, 'repair', '2026-12-23T00:00:01+00:00')")
        conn.commit()
    active = _rows(db)[-1][0]
    url = f"/api/settings/llm/revisions/{bad}/restore"
    answers = [temp_db_client.get(f"/api/settings/llm/compare?from={bad}&to={active}"),
               temp_db_client.get(f"/api/settings/llm/compare?from=0&to={bad}"),
               temp_db_client.post(url + "/preview", json={"leave_out": []}),
               temp_db_client.post(url, json={"expected_revision": active, "reason": "", "leave_out": []})]
    assert [a.status_code for a in answers] == [409] * 4
    assert {a.json()["detail"] for a in answers} == {f"the stored values of revision {bad} cannot be read"}
    assert _revisions(db) == 3
    assert temp_db_client.get("/api/settings/llm/revisions").status_code == 200


def test_an_unreadable_active_revision_stops_a_write_before_it(db):
    with _conn(db) as conn:
        conn.execute("INSERT INTO admin_setting_revisions (values_json, author_id, reason, created_at) "
                     "VALUES ('[]', NULL, '', '2026-12-23T00:00:00+00:00')")
        conn.commit()
    active = _rows(db)[-1][0]
    with pytest.raises(admin.RevisionUnreadable):
        _store(db, {"LLM_TIMEOUT": 100}, expected=active)
    assert _revisions(db) == 1


def test_the_length_of_a_restore_reason_counts_what_is_written_before_it(db, temp_db_client):
    first = _store(db, {"LLM_TIMEOUT": 100})
    active = _store(db, {"LLM_TIMEOUT": 200}, expected=first)
    room = 500 - len(f"Restored from revision {first}: ")
    url, body = f"/api/settings/llm/revisions/{first}/restore", {"expected_revision": active, "leave_out": []}
    refused = temp_db_client.post(url, json={**body, "reason": "x" * (room + 1)})
    assert refused.status_code == 422 and refused.json()["errors"] == {"reason": f"longer than {room} characters"}
    assert temp_db_client.post(url, json={**body, "reason": "x" * room}).status_code == 200
