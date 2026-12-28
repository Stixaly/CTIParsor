"""#1448 — validate and preview a configuration before it is activated; save it as a revision (ADR-0149).

What is pinned here:
- the preview (`plan`, POST /api/settings/llm/preview) writes nothing, and says per field what is refused;
  what changes (old and new value and source) for an addition, a change and a removal; a refused value is
  never answered or logged;
- the combination rules R1 and R2 apply on the effective values, only when one of their keys is in the set,
  each on both sides of its limit; the empty set always passes;
- the provider's state comes from the diagnostic a worker already published (or the local cache), never from
  a probe: a failed, absent or stale probe never makes a set invalid;
- the save (PUT /api/settings/llm) is one revision or nothing: a refused set writes no row, a stale
  `expected_revision` is a 409, two writers on one revision cannot both succeed, a set equal to the active one
  appends nothing, and the role is the permission table's (administrators only, a demoted one is refused).
"""
from __future__ import annotations

import json
import logging
import threading
import time

import pytest

import api.admin_settings as admin
from api.admin_settings import (
    SettingsRejected,
    active_revision,
    check_combination,
    effective_settings,
    plan,
    save,
    store_revision,
)
from api.auth import store
from api.paths import uploads_dir
from api.routes._common import start_job

_ENV_VARS = (
    "LLM_PROVIDER", "WORKER_JOB_TIMEOUT", "CTIPARSOR_ROLE", "LLM_PROBE_TIMEOUT_S", "VISION_PROBE_TIMEOUT_S",
    "VISION_PROVIDER", "VISION_MODEL", "VISION_ASSUME_CAPABLE", "STIX_TLP", "PIPELINE_DISABLED_STAGES",
    "VLLM_MODEL", "VLLM_BASE_URL", "ANTHROPIC_API_KEY",
    *(spec.key for spec in admin.REGISTRY),
)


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


def _conn(db):
    return db.get_conn()


def _snapshot(db) -> dict[str, str]:
    """Every table of the test schema, with its rows: a preview must leave all of them as they were."""
    with _conn(db) as conn:
        names = [row[0] for row in conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = ? AND table_type = 'BASE TABLE'",
            (db._PG_SCHEMA,)).fetchall()]
        return {name: str(conn.execute(f'SELECT * FROM "{name}"').fetchall()) for name in names}


def _revisions(db) -> int:
    with _conn(db) as conn:
        return conn.execute("SELECT count(*) FROM admin_setting_revisions").fetchone()[0]


def _store(db, values: dict, *, expected=None) -> int:
    return save(_conn(db), values, expected_revision=expected, author_id="a", reason="test")


def _by_key(answer: dict) -> dict:
    return {item["key"]: item for item in answer.get("settings", [])}


def _heartbeat(db, worker_id: str) -> None:
    """A queue loop that runs now: its worker_heartbeats row, on the database clock."""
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


def _age(db, worker_id: str, built_at: str) -> None:
    with db.get_conn() as conn:
        conn.execute("UPDATE worker_diagnostics SET built_at = ? WHERE worker_id = ?", (built_at, worker_id))


# ── The preview writes nothing ──────────────────────────────────────────────────

def test_a_preview_writes_nothing_in_any_table(db):
    _store(db, {"LLM_TIMEOUT": 200})
    before = _snapshot(db)
    plan(_conn(db), {"LLM_TIMEOUT": 300, "LLM_JSON_SCHEMA": "yes", "NOT_A_SETTING": 1})
    plan(_conn(db), {"LLM_TEMPERATURE": 0.4})
    assert _snapshot(db) == before


def test_a_preview_over_http_writes_no_revision(db, temp_db_client):
    before = _snapshot(db)
    response = temp_db_client.post("/api/settings/llm/preview", json={"values": {"LLM_TIMEOUT": 200}})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["valid"] is True and body["revision"] is None
    after = _snapshot(db)
    for table in ("audit_events", "rate_limits"):    # every POST is recorded and counted, the preview included
        after.pop(table, None)
        before.pop(table, None)
    assert after == before


# ── What changes: an addition, a change, a removal ──────────────────────────────

def test_an_addition_a_change_and_a_removal_show_the_old_and_the_new_value_and_source(db):
    _store(db, {"LLM_TIMEOUT": 200})
    environ = {"LLM_PARALLELISM": "5"}
    answer = plan(_conn(db), {"LLM_TIMEOUT": 300, "LLM_TEMPERATURE": 0.4}, environ=environ)
    changes = {c["key"]: c for c in answer["changes"]}
    assert answer["valid"] is True and answer["revision"] == 1
    assert changes["LLM_TIMEOUT"] == {
        "key": "LLM_TIMEOUT", "old_value": 200, "old_source": "revision", "new_value": 300,
        "new_source": "revision", "unit": "s", "applies": "next_analysis"}
    assert changes["LLM_TEMPERATURE"]["old_value"] is None and changes["LLM_TEMPERATURE"]["old_source"] == "default"
    assert changes["LLM_TEMPERATURE"]["new_value"] == 0.4 and changes["LLM_TEMPERATURE"]["new_source"] == "revision"

    removed = plan(_conn(db), {}, environ={"LLM_TIMEOUT": "240"})
    back = {c["key"]: c for c in removed["changes"]}
    assert (back["LLM_TIMEOUT"]["old_value"], back["LLM_TIMEOUT"]["old_source"]) == (200, "revision")
    assert (back["LLM_TIMEOUT"]["new_value"], back["LLM_TIMEOUT"]["new_source"]) == (240, "deployment")


def test_an_unchanged_setting_is_not_in_the_changes(db):
    _store(db, {"LLM_TIMEOUT": 200})
    answer = plan(_conn(db), {"LLM_TIMEOUT": 200})
    assert answer["changes"] == []


# ── Refusals: per field, all at once, never the value ───────────────────────────

def test_several_refused_fields_are_named_at_once_and_nothing_else_is_listed(db):
    answer = plan(_conn(db), {"LLM_TIMEOUT": 1, "LLM_JSON_SCHEMA": "yes", "NOT_A_SETTING": 2, "LLM_SEED": 7})
    assert answer["valid"] is False
    assert set(answer["errors"]) == {"LLM_TIMEOUT", "LLM_JSON_SCHEMA", "NOT_A_SETTING"}
    assert [c["key"] for c in answer["changes"]] == ["LLM_SEED"]


@pytest.mark.parametrize(("name", "secret"), [
    ("ANTHROPIC_API_KEY", "sk-secret-7731-value"),
    ("STIX_TLP", "tlp-secret-7731"),
    ("VLLM_BASE_URL", "http://10.9.8.7:8123/secret-7731"),
])
def test_a_secret_a_marking_or_an_address_is_refused_without_its_value(db, name, secret):
    answer = plan(_conn(db), {name: secret, "LLM_TIMEOUT": 200})
    assert answer["errors"] == {name: "not an administrable setting"}
    assert secret not in json.dumps(answer)


def test_a_refused_value_is_never_in_the_errors_or_the_changes(db):
    answer = plan(_conn(db), {"LLM_TIMEOUT": "9999-secret-7731", "LLM_PARALLELISM": 4})
    assert "LLM_TIMEOUT" in answer["errors"]
    assert "9999-secret-7731" not in json.dumps(answer)
    assert [c["key"] for c in answer["changes"]] == ["LLM_PARALLELISM"]


def test_an_unknown_name_is_cut_to_80_characters_and_at_most_50_errors_are_named(db):
    long_name = "X" * 200
    answer = plan(_conn(db), {long_name: 1, **{f"UNKNOWN_{i}": 1 for i in range(60)}})
    assert len(answer["errors"]) == 50
    assert all(len(name) <= 80 for name in answer["errors"])


@pytest.mark.parametrize("raw", [b'{"values": {"LLM_TIMEOUT": NaN}, "expected_revision": null}',
                                 b'{"values": {"LLM_TIMEOUT": Infinity}, "expected_revision": null}',
                                 b'{"values": {"LLM_TIMEOUT": 1e999}, "expected_revision": null}',
                                 b'{"values": {"LLM_TIMEOUT": true}, "expected_revision": null}',
                                 b'{"values": {"LLM_TIMEOUT": [200]}, "expected_revision": null}'])
def test_a_number_that_is_not_one_is_a_field_error_not_a_server_error(db, temp_db_client, raw):
    response = temp_db_client.put("/api/settings/llm", content=raw, headers={"content-type": "application/json"})
    assert response.status_code == 422, response.text
    assert set(response.json()["errors"]) == {"LLM_TIMEOUT"}
    assert _revisions(db) == 0


def test_a_preview_of_a_non_number_is_answered_not_crashed(temp_db_client):
    response = temp_db_client.post("/api/settings/llm/preview", content=b'{"values": {"LLM_TEMPERATURE": NaN}}',
                                   headers={"content-type": "application/json"})
    assert response.status_code == 200, response.text
    assert response.json()["valid"] is False


# ── Combination rules R1 and R2 ─────────────────────────────────────────────────

def test_r1_the_response_length_is_at_least_four_output_budgets_both_sides(db):
    broken = check_combination({"LLM_MAX_OUTPUT_TOKENS": "8192", "LLM_MAX_RESPONSE_LENGTH": "32767"})
    assert set(broken) == {"LLM_MAX_OUTPUT_TOKENS", "LLM_MAX_RESPONSE_LENGTH"}
    assert check_combination({"LLM_MAX_OUTPUT_TOKENS": "8192", "LLM_MAX_RESPONSE_LENGTH": "32768"}) == {}


def test_the_document_ceiling_may_be_lowered_alone_for_a_small_context():
    assert check_combination({"LLM_DOC_MAX_PROMPT_LENGTH": "20000"}, {}) == {}


def test_r2_the_llm_timeout_is_not_above_the_worker_job_timeout_both_sides(monkeypatch):
    monkeypatch.setenv("WORKER_JOB_TIMEOUT", "300")
    assert set(check_combination({"LLM_TIMEOUT": "301"})) == {"LLM_TIMEOUT"}
    assert check_combination({"LLM_TIMEOUT": "300"}) == {}


def test_a_rule_names_only_the_keys_of_the_set_and_applies_on_the_effective_values():
    # The deployment's response length (100) breaks R1 against the set's 8192 output budget: the set's key is named.
    broken = check_combination({"LLM_MAX_OUTPUT_TOKENS": "8192"}, environ={"LLM_MAX_RESPONSE_LENGTH": "100"})
    assert set(broken) == {"LLM_MAX_OUTPUT_TOKENS"}


def test_the_empty_set_passes_with_an_environment_that_breaks_every_rule(db):
    environ = {"LLM_MAX_RESPONSE_LENGTH": "100", "LLM_MAX_OUTPUT_TOKENS": "8192", "LLM_TIMEOUT": "300",
               "WORKER_JOB_TIMEOUT": "100"}
    assert check_combination({}, environ=environ) == {}
    assert plan(_conn(db), {}, environ=environ)["valid"] is True


def test_a_refused_combination_is_refused_by_save_and_writes_nothing(db):
    with pytest.raises(SettingsRejected) as caught:
        _store(db, {"LLM_MAX_OUTPUT_TOKENS": 8192, "LLM_MAX_RESPONSE_LENGTH": 100})
    assert set(caught.value.errors) == {"LLM_MAX_OUTPUT_TOKENS", "LLM_MAX_RESPONSE_LENGTH"}
    assert _revisions(db) == 0


def test_the_combination_errors_are_the_answer_when_the_fields_are_valid(db):
    answer = plan(_conn(db), {"LLM_TIMEOUT": 601}, environ={"WORKER_JOB_TIMEOUT": "300"})
    assert answer["valid"] is False and set(answer["errors"]) == {"LLM_TIMEOUT"}


# ── Warnings ───────────────────────────────────────────────────────────────────

def test_a_setting_the_active_provider_ignores_is_a_warning_not_an_error(db):
    answer = plan(_conn(db), {"LLM_SEED": 7}, environ={"LLM_PROVIDER": "anthropic"})
    assert answer["valid"] is True
    assert [w["key"] for w in answer["warnings"]] == ["LLM_SEED"]
    accepted = plan(_conn(db), {"LLM_SEED": 7}, environ={"LLM_PROVIDER": "vllm"})
    assert accepted["warnings"] == []


def test_thinking_with_a_small_output_budget_is_a_warning(db):
    small = plan(_conn(db), {"VLLM_ENABLE_THINKING": True, "LLM_MAX_OUTPUT_TOKENS": 4096},
                 environ={"LLM_PROVIDER": "vllm"})
    assert [w["key"] for w in small["warnings"]] == ["VLLM_ENABLE_THINKING"]
    roomy = plan(_conn(db), {"VLLM_ENABLE_THINKING": True}, environ={"LLM_PROVIDER": "vllm"})
    assert roomy["warnings"] == []


# ── The provider's state: from the published diagnostic, never a probe ──────────

def _preview(client, values: dict) -> dict:
    response = client.post("/api/settings/llm/preview", json={"values": values})
    assert response.status_code == 200, response.text
    return response.json()


def test_a_failed_probe_is_shown_and_the_set_stays_valid(temp_db_client, temp_db, monkeypatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    _publish(temp_db, "w-failed", reachable=False, status="model_absent")
    body = _preview(temp_db_client, {"LLM_TIMEOUT": 200})
    assert body["valid"] is True
    assert body["provider"]["state"] == "failed" and body["provider"]["name"] == "anthropic"


def test_a_published_success_is_ok(temp_db_client, temp_db, monkeypatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    _publish(temp_db, "w-ok", reachable=True, status="ok")
    assert _preview(temp_db_client, {"LLM_TIMEOUT": 200})["provider"]["state"] == "ok"


def test_an_absent_probe_is_unknown_and_the_set_stays_valid(temp_db_client, monkeypatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    body = _preview(temp_db_client, {"LLM_TIMEOUT": 200})
    assert body["valid"] is True and body["provider"]["state"] == "unknown"


def test_a_stale_probe_still_leaves_the_set_valid(temp_db_client, temp_db, monkeypatch):
    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    _publish(temp_db, "w-stale", reachable=False, status="timeout")
    _age(temp_db, "w-stale", "2000-01-01T00:00:00+00:00")
    body = _preview(temp_db_client, {"LLM_TIMEOUT": 200})
    assert body["valid"] is True and body["provider"]["state"] == "failed"
    assert "from an old diagnostic" in body["provider"]["detail"]


def test_role_all_reads_only_the_cache_and_probes_nothing(temp_db_client, monkeypatch):
    from pipeline import llm_diagnostic

    assert _preview(temp_db_client, {"LLM_TIMEOUT": 200})["provider"]["state"] == "unknown"
    answer = llm_diagnostic.from_environment("test")
    probe = {**answer["model_probe"], "probed": True, "reachable": False, "status": "unreachable", "detail": "x"}
    monkeypatch.setattr(llm_diagnostic, "_build", lambda *args, **kwargs: {**answer, "model_probe": probe})
    llm_diagnostic.diagnostic()
    assert _preview(temp_db_client, {"LLM_TIMEOUT": 200})["provider"]["state"] == "failed"
    stale = time.monotonic() - 3600
    llm_diagnostic._CACHE[llm_diagnostic._env_key()] = (stale, {**answer, "model_probe": probe})
    assert _preview(temp_db_client, {"LLM_TIMEOUT": 200})["provider"]["state"] == "unknown"


# ── Save: one revision or nothing ──────────────────────────────────────────────

def test_a_save_appends_one_revision_and_answers_the_settings(temp_db_client, db):
    response = temp_db_client.put("/api/settings/llm", json={"values": {"LLM_TIMEOUT": 200},
                                                            "expected_revision": None, "reason": "slow model"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["revision"] == 1
    assert (_by_key(body)["LLM_TIMEOUT"]["value"], _by_key(body)["LLM_TIMEOUT"]["source"]) == (200, "revision")
    assert _revisions(db) == 1


def test_a_refused_set_saves_nothing_not_even_its_valid_part(temp_db_client, db):
    response = temp_db_client.put("/api/settings/llm", json={
        "values": {"LLM_TIMEOUT": 200, "LLM_JSON_SCHEMA": "yes"}, "expected_revision": None})
    assert response.status_code == 422, response.text
    assert response.json()["detail"] and set(response.json()["errors"]) == {"LLM_JSON_SCHEMA"}
    assert _revisions(db) == 0


def test_a_stale_expected_revision_is_a_409_with_the_active_one(temp_db_client, db):
    _store(db, {"LLM_TIMEOUT": 200})
    response = temp_db_client.put("/api/settings/llm", json={"values": {"LLM_TIMEOUT": 300},
                                                            "expected_revision": None})
    assert response.status_code == 409, response.text
    assert response.json()["active_revision"] == 1 and response.json()["detail"]
    assert _revisions(db) == 1


def test_an_expected_revision_that_is_not_an_integer_is_refused(temp_db_client, db):
    for expected in (True, "1", 1.0):
        response = temp_db_client.put("/api/settings/llm", json={"values": {"LLM_TIMEOUT": 200},
                                                                "expected_revision": expected})
        assert response.status_code == 422, (expected, response.text)
        assert set(response.json()["errors"]) == {"expected_revision"}
    assert _revisions(db) == 0


def test_a_reason_too_long_is_a_422_on_the_reason(temp_db_client, db):
    response = temp_db_client.put("/api/settings/llm", json={"values": {"LLM_TIMEOUT": 200},
                                                            "expected_revision": None, "reason": "x" * 501})
    assert response.status_code == 422, response.text
    assert set(response.json()["errors"]) == {"reason"}
    assert _revisions(db) == 0


def test_two_concurrent_writers_on_one_revision_only_one_succeeds(db):
    barrier = threading.Barrier(2)
    outcomes: list = []

    def write(value: int) -> None:
        conn = db.get_conn()
        barrier.wait(timeout=15)
        try:
            outcomes.append(save(conn, {"LLM_TIMEOUT": value}, expected_revision=None, author_id=None, reason=""))
        except Exception as exc:                     # noqa: BLE001 — collected, asserted below
            outcomes.append(exc)

    threads = [threading.Thread(target=write, args=(value,)) for value in (200, 300)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert sorted(type(o).__name__ for o in outcomes) == ["SettingsConflict", "int"], outcomes
    assert _revisions(db) == 1


def test_a_reader_and_an_analyst_are_refused_the_preview_and_the_save(auth_client, make_user, sign_in):
    for role in ("reader", "analyst"):
        headers = sign_in(make_user(role))
        assert auth_client.post("/api/settings/llm/preview", json={"values": {}}, headers=headers).status_code == 403
        put = auth_client.put("/api/settings/llm", json={"values": {}, "expected_revision": None}, headers=headers)
        assert put.status_code == 403


def test_an_anonymous_request_is_refused(auth_client, make_user):
    auth_client.cookies.clear()
    assert auth_client.put("/api/settings/llm", json={"values": {}, "expected_revision": None}).status_code == 401


def test_a_role_removed_between_the_preview_and_the_save_is_refused(auth_client, make_user, sign_in, db):
    first = make_user("admin")
    make_user("admin")                               # a second administrator, so the first may be demoted
    headers = sign_in(first)
    assert auth_client.post("/api/settings/llm/preview", json={"values": {"LLM_TIMEOUT": 200}},
                            headers=headers).status_code == 200
    store.update_user(first.id, role="analyst")       # a change of role ends the sessions
    response = auth_client.put("/api/settings/llm", json={"values": {"LLM_TIMEOUT": 200}, "expected_revision": None},
                               headers=headers)
    assert response.status_code == 401, response.text
    assert _revisions(db) == 0


def test_going_back_to_the_empty_set_is_a_revision_that_means_the_deployment(temp_db_client, db):
    assert temp_db_client.put("/api/settings/llm", json={"values": {"LLM_TIMEOUT": 200},
                                                        "expected_revision": None}).status_code == 200
    response = temp_db_client.put("/api/settings/llm", json={"values": {}, "expected_revision": 1})
    assert response.status_code == 200, response.text
    assert response.json()["revision"] == 2
    assert active_revision(_conn(db)) == (2, {})


def test_a_set_equal_to_the_active_one_appends_no_row(temp_db_client, db):
    assert temp_db_client.put("/api/settings/llm", json={"values": {"LLM_TIMEOUT": 200},
                                                        "expected_revision": None}).status_code == 200
    response = temp_db_client.put("/api/settings/llm", json={"values": {"LLM_TIMEOUT": 200}, "expected_revision": 1})
    assert response.status_code == 200, response.text
    assert response.json()["revision"] == 1
    assert _revisions(db) == 1


def test_an_empty_set_without_a_revision_appends_no_row(temp_db_client, db):
    response = temp_db_client.put("/api/settings/llm", json={"values": {}, "expected_revision": None})
    assert response.status_code == 200, response.text
    assert response.json()["revision"] is None
    assert _revisions(db) == 0


def test_store_revision_without_the_flag_still_appends_an_identical_set(db):
    _store(db, {"LLM_TIMEOUT": 200})
    again = store_revision(_conn(db), {"LLM_TIMEOUT": 200}, expected_revision=1, author_id="a")
    assert again == 2
    assert _revisions(db) == 2


def test_an_analysis_submitted_before_a_save_keeps_its_revision(db, fake_queue):
    _store(db, {"LLM_TIMEOUT": 200})
    dest = uploads_dir() / "job-1448.txt"
    dest.write_text("APT29 used SUNBURST against SolarWinds.", encoding="utf-8")
    start_job("job-1448", dest, "apt-report.txt", None, None)
    before = _job_settings(db, "job-1448")
    _store(db, {"LLM_TIMEOUT": 300}, expected=1)
    assert _job_settings(db, "job-1448") == before == (1, json.dumps({"LLM_TIMEOUT": "200"}, sort_keys=True))


def _job_settings(db, job_id: str) -> tuple:
    with _conn(db) as conn:
        row = conn.execute("SELECT settings_revision, settings_json FROM jobs WHERE id=?", (job_id,)).fetchone()
    return row[0], row[1]


def test_the_save_is_logged_with_its_revision_and_the_key_names_only(db, caplog):
    caplog.set_level(logging.INFO, logger="api.admin_settings")
    _store(db, {"LLM_TIMEOUT": 277, "LLM_TEMPERATURE": 0.31})
    lines = [r.getMessage() for r in caplog.records if r.name == "api.admin_settings"]
    assert any(line.startswith("[settings] revision 1 saved:") for line in lines), lines
    assert all("277" not in line and "0.31" not in line for line in lines), lines


def test_a_refused_put_is_in_the_audit_trail_without_what_it_held(auth_client, make_user, sign_in, db):
    """What a saved set records is ADR-0150's (tests/test_issue_1449.py); a refused one records nothing it held."""
    headers = sign_in(make_user("admin"))
    values = {"LLM_TEMPERATURE": 1.7777, "ANTHROPIC_API_KEY": "sk-SECRET-1448"}
    response = auth_client.put("/api/settings/llm", json={"values": values, "expected_revision": None,
                                                          "reason": "a refused reason"}, headers=headers)
    assert response.status_code == 422, response.text
    with _conn(db) as conn:
        rows = [str(tuple(row)) for row in
                conn.execute("SELECT * FROM audit_events WHERE route = ?", ("/api/settings/llm",)).fetchall()]
    assert rows, "no audit row for the PUT"
    assert not any(text in row for row in rows for text in ("1.7777", "ANTHROPIC", "SECRET", "a refused reason"))


@pytest.mark.parametrize("route", ["preview", "save"])
def test_a_name_utf8_cannot_carry_is_answered_not_crashed(temp_db_client, route):
    raw = b'{"values": {"\\ud800X": 1}, "expected_revision": null}'
    if route == "preview":
        response = temp_db_client.post("/api/settings/llm/preview", content=b'{"values": {"\\ud800X": 1}}',
                                       headers={"Content-Type": "application/json"})
        assert response.status_code == 200 and response.json()["valid"] is False
    else:
        response = temp_db_client.put("/api/settings/llm", content=raw, headers={"Content-Type": "application/json"})
        assert response.status_code == 422
    assert response.json()["errors"] == {"\\ud800X": "not an administrable setting"}


def test_a_save_names_at_most_50_errors_cut_to_80_characters(temp_db_client):
    values = {f"K{i:02}{'x' * 200}": 1 for i in range(90)}
    body = {"values": values, "expected_revision": None}
    errors = temp_db_client.put("/api/settings/llm", json=body).json()["errors"]
    assert len(errors) == 50 and max(map(len, errors)) == 80


def test_a_combination_error_reads_right_on_either_field():
    why = check_combination({"LLM_MAX_RESPONSE_LENGTH": "1000", "LLM_MAX_OUTPUT_TOKENS": "8192"}, {})
    assert set(why) == {"LLM_MAX_RESPONSE_LENGTH", "LLM_MAX_OUTPUT_TOKENS"}
    assert all(text.startswith("LLM_MAX_RESPONSE_LENGTH must be at least 4 times") for text in why.values())


SECRET = "sk-SECRET-1448"


@pytest.mark.parametrize("body", [
    {"values": {}, "expected_revision": None, "ANTHROPIC_API_KEY": SECRET},
    {"values": SECRET, "expected_revision": None},
    {"values": {f"K{i}": SECRET for i in range(101)}, "expected_revision": None},
    {"values": {}, "expected_revision": None, "reason": [SECRET]},
], ids=["unknown field", "values not an object", "over 100 settings", "reason not a text"])
@pytest.mark.parametrize("route", ["preview", "save"])
def test_a_body_of_the_wrong_shape_is_refused_without_what_it_held(temp_db_client, db, route, body):
    if route == "preview":
        response = temp_db_client.post("/api/settings/llm/preview", json=body)
    else:
        response = temp_db_client.put("/api/settings/llm", json=body)
    assert response.status_code == 422
    assert SECRET not in response.text and response.json()["detail"][0]["loc"]
    assert _revisions(db) == 0


@pytest.mark.parametrize("reason", ["a\\u0000b", "a\\ud800b"], ids=["NUL", "surrogate"])
def test_a_reason_the_database_cannot_store_is_a_422_on_the_reason(temp_db_client, db, reason):
    raw = '{"values": {"LLM_TIMEOUT": 200}, "expected_revision": null, "reason": "' + reason + '"}'
    response = temp_db_client.put("/api/settings/llm", content=raw, headers={"Content-Type": "application/json"})
    assert response.status_code == 422 and set(response.json()["errors"]) == {"reason"}
    assert _revisions(db) == 0


def test_the_empty_set_is_saved_with_an_environment_that_breaks_every_rule(db, monkeypatch):
    _store(db, {"LLM_TIMEOUT": 200})
    for name, value in {"LLM_MAX_RESPONSE_LENGTH": "100", "LLM_TIMEOUT": "300", "WORKER_JOB_TIMEOUT": "100"}.items():
        monkeypatch.setenv(name, value)
    active, _ = active_revision(_conn(db))
    assert save(_conn(db), {}, expected_revision=active, author_id=None, reason="back") == active + 1


def test_a_preview_opens_no_connection_to_the_provider(temp_db_client, monkeypatch):
    import urllib.request

    monkeypatch.setenv("LLM_PROVIDER", "vllm")
    monkeypatch.setenv("VLLM_BASE_URL", "http://127.0.0.1:9")
    calls = []
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda *args, **kwargs: calls.append(args))
    for role_name in ("all", "api"):
        monkeypatch.setenv("CTIPARSOR_ROLE", role_name)
        assert _preview(temp_db_client, {"LLM_TIMEOUT": 200})["provider"]["state"] == "unknown"
    assert calls == []


@pytest.mark.parametrize(("name", "text", "value", "source"), [
    ("LLM_TIMEOUT", "5", 120, "default"), ("LLM_PARALLELISM", "abc", 3, "default"),
    ("LLM_JSON_SCHEMA", "maybe", True, "default"), ("LLM_TIMEOUT", "200", 200, "deployment"),
    ("LLM_TEMPERATURE", "9", 0.0, "deployment")])
def test_a_variable_the_code_refuses_is_not_shown_as_the_source(name, text, value, source):
    shown = {item["key"]: item for item in effective_settings({}, {name: text})}[name]
    assert (shown["value"], shown["source"]) == (value, source)


def test_the_two_routes_are_rate_limited():
    from api.rate_limit import limiter

    limits = {name.rsplit(".", 1)[-1]: str(found[0].limit) for name, found in limiter._route_limits.items()}
    assert limits["preview_llm_settings"] == "60 per 1 minute" and limits["put_llm_settings"] == "30 per 1 minute"
