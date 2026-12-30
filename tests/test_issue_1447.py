"""#1447 — the administrable LLM settings: a closed registry, versioned revisions, and a job frozen to its revision.

What is pinned here:
- the registry is the closed list of ADR-0148, each key in contract/config.json and outside the
  credential, address, path, authentication and ceiling names; each default is the one the code reads;
- a value is validated per field before anything is written (type, finite, range; a bool is no number);
- two writers that read the same revision cannot both succeed (SettingsConflict), in threads and in one table;
- a job takes the revision active at its submission (start_job, rerun) and keeps it after a later change;
- a worker subprocess (a real `spawn` process) applies its job's revision to its own environment only, and
  a resumed job reads the same values and the same Stage 3 fingerprint;
- a row written by anything else is refused before any variable is set;
- the revisions table is append-only.
"""
from __future__ import annotations

import ast
import json
import multiprocessing as mp
import os
import subprocess
import sys
import threading
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest

import api.admin_settings as admin
import api.worker as worker
from api.admin_settings import (
    REGISTRY,
    SettingsConflict,
    SettingSpec,
    SettingsRejected,
    active_revision,
    apply_job_settings,
    effective_settings,
    freeze_for_job,
    store_revision,
    validate_settings,
)
from api.auth import permissions
from api.paths import uploads_dir
from api.routes._common import start_job
from api.run_config import build_record, build_run_config
from api.run_config_overrides import contract_env_names
from pipeline.env_flags import ENV_NUMBER_BOUNDS

REPO = Path(__file__).resolve().parents[1]

#: The closed list of ADR-0148 with LLM_RETRY_MAX_DELAY, which #1451 added.
EXPECTED_KEYS = (
    "LLM_TEMPERATURE", "LLM_SEED", "VLLM_TOP_P", "VLLM_TOP_K",                          # the last two: #1436
    "LLM_TIMEOUT", "LLM_RETRY_MAX_DELAY", "LLM_PARALLELISM", "LLM_MAX_OUTPUT_TOKENS",
    "LLM_MAX_PROMPT_LENGTH", "LLM_DOC_MAX_PROMPT_LENGTH", "LLM_MAX_RESPONSE_LENGTH", "LLM_JSON_SCHEMA",
    "VLLM_ENABLE_THINKING", "VLLM_THINKING_BUDGET_TOKENS",                                # the last one: #1436
    "VISION_TIMEOUT_S", "VISION_CONCURRENCY", "FIGURES_MAX_READ", "OCR_MAX_PAGES",        # #1452
)


@pytest.fixture(autouse=True)
def _settings_at_the_deployment(monkeypatch):
    """Every administrable variable unset and no revision applied at the start of a test; monkeypatch
    restores the test process's environment and globals afterwards.  setenv first: delenv alone
    records nothing for a variable that is absent, and what a test applies would then stay."""
    for spec in REGISTRY:
        monkeypatch.setenv(spec.key, "")
        monkeypatch.delenv(spec.key, raising=False)
    monkeypatch.setattr(admin, "_APPLIED_REVISION", None)


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


def _conn(db):
    return db.get_conn()


def _start(db, job_id: str) -> None:
    """Submit a job through the real start_job; the worker is not started (the queue status is the fake's answer)."""
    dest = uploads_dir() / f"{job_id}.txt"
    dest.write_text("APT29 used SUNBURST against SolarWinds.", encoding="utf-8")
    start_job(job_id, dest, "apt-report.txt", None, None)


def _job_settings(db, job_id: str) -> tuple:
    with _conn(db) as conn:
        row = conn.execute("SELECT settings_revision, settings_json FROM jobs WHERE id=?", (job_id,)).fetchone()
    return row[0], row[1]


def _insert_job(db, job_id: str, *, settings_revision=None, settings_json=None, **cols) -> str:
    """A completed job row (for the rerun route and the worker), with its source file."""
    ts = db.now_iso()
    fields = {"id": job_id, "original_filename": "apt-report.txt", "status": "completed",
              "report_text": "APT29 used SUNBURST against SolarWinds.", "tlp_level": "AMBER", "pap_level": "GREEN",
              "pipeline_mode": "full", "settings_revision": settings_revision, "settings_json": settings_json,
              "created_at": ts, "updated_at": ts, **cols}
    with _conn(db) as conn:
        conn.execute(f"INSERT INTO jobs ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})",
                     tuple(fields.values()))
    (uploads_dir() / f"{job_id}.txt").write_text("APT29 used SUNBURST against SolarWinds.", encoding="utf-8")
    return job_id


@pytest.fixture()
def fake_queue(monkeypatch):
    """The queue takes every job: nothing runs a pipeline subprocess in these tests."""
    monkeypatch.setattr("api.worker.run_pipeline_async", lambda *args, **kwargs: "queued")
    monkeypatch.setattr("api.routes.rerun.run_pipeline_async", lambda *args, **kwargs: "queued")


# ── The registry ────────────────────────────────────────────────────────────────

def test_the_registry_is_the_closed_list_of_adr_0148():
    assert tuple(spec.key for spec in REGISTRY) == EXPECTED_KEYS


def test_every_key_is_an_env_entry_of_the_contract_and_has_no_forbidden_name():
    contract = contract_env_names()
    for spec in REGISTRY:
        assert spec.key in contract, spec.key
    admin._check_registry()        # the import check, run again on the real registry: it passes


@pytest.mark.parametrize("name", ["LMSTUDIO_BASE_URL", "LLM_LOCAL_HOSTS", "LLM_PROVIDER", "STIX_TLP",
                                  "LLM_AUTH_TOKEN", "LLM_EGRESS_CAP"])
def test_the_import_guard_refuses_a_name_that_looks_like_a_secret_an_address_or_a_ceiling(monkeypatch, name):
    spec = SettingSpec(name, "int", 1, "", "llm.limits", None, "x")
    monkeypatch.setattr(admin, "REGISTRY", (spec,))
    monkeypatch.setattr(admin, "_BY_KEY", {name: spec})
    with pytest.raises(RuntimeError, match="looks like"):
        admin._check_registry()


def test_a_key_outside_the_contract_is_refused(monkeypatch):
    spec = SettingSpec("LLM_NOT_IN_THE_CONTRACT", "int", 360, "s", "llm.limits", None, "x")
    monkeypatch.setattr(admin, "REGISTRY", (spec,))
    monkeypatch.setattr(admin, "_BY_KEY", {spec.key: spec})
    with pytest.raises(RuntimeError, match="contract/config.json"):
        admin._check_registry()


def test_the_kind_and_the_range_table_agree_for_every_key():
    for spec in REGISTRY:
        if spec.kind == "bool":
            assert spec.key not in ENV_NUMBER_BOUNDS
        else:
            assert spec.key in ENV_NUMBER_BOUNDS
            assert ENV_NUMBER_BOUNDS[spec.key].integer == (spec.kind == "int")


def test_the_bounds_shown_are_the_env_number_bounds_table_not_a_copy():
    for item in effective_settings({}, environ={}):
        bound = ENV_NUMBER_BOUNDS.get(item["key"])
        expected = None if bound is None else {"lo": bound.lo, "hi": bound.hi, "integer": bound.integer}
        assert item["bounds"] == expected, item["key"]


# ── The defaults are the ones the code reads ─────────────────────────────────────

_READERS = {"env_bounded_int", "env_bounded_float", "env_int", "env_float", "env_bool"}


def _code_defaults() -> dict[str, list]:
    """Every default the pipeline and the API give to an administrable key, read from the source:
    the keyword `default=` of the env readers, and the second argument of os.getenv."""
    found: dict[str, list] = {}
    for root in ("api", "pipeline", "models"):
        for path in (REPO / root).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                first = node.args[0]
                if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
                    continue
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
                if name in _READERS:
                    nodes = [kw.value for kw in node.keywords if kw.arg == "default"]
                elif name == "getenv" and len(node.args) == 2:
                    nodes = [node.args[1]]
                else:
                    continue
                for default in nodes:
                    try:
                        value = ast.literal_eval(default)
                    except ValueError:
                        continue
                    if value == "":                 # os.getenv(NAME, "") tests for a value: no default
                        continue
                    found.setdefault(first.value, []).append((str(path.relative_to(REPO)), value))
    return found


def _as_default(value, kind: str):
    """A default read from text (os.getenv's second argument) as the setting's type."""
    if isinstance(value, str):
        return int(value) if kind == "int" else float(value) if kind == "float" else value
    return value


def test_each_default_is_the_one_the_code_reads():
    found = _code_defaults()
    for spec in REGISTRY:
        if spec.scales_with is not None:            # computed from another setting: tests/test_issue_1451.py
            continue
        if spec.default is None:                    # unset means "not sent": checked by the sampling test below
            continue
        readings = found.get(spec.key, [])
        assert readings, f"{spec.key}: no env reader in api/, pipeline/ or models/"
        for where, value in readings:
            value = _as_default(value, spec.kind)
            assert value == spec.default and isinstance(value, bool) == isinstance(spec.default, bool), (
                f"{spec.key}: {where} reads {value!r}, the registry says {spec.default!r}")


def test_unset_temperature_and_seed_are_not_sent(monkeypatch):
    from pipeline.stage3_llm import sampling_options

    assert sampling_options() == {}
    monkeypatch.setenv("LLM_TEMPERATURE", "0.5")
    monkeypatch.setenv("LLM_SEED", "42")
    assert sampling_options() == {"temperature": 0.5, "seed": 42}


# ── Validation: per field, nothing partly accepted ───────────────────────────────

def test_valid_values_are_stored_in_their_canonical_text():
    clean = validate_settings({"LLM_TIMEOUT": 200, "LLM_TEMPERATURE": 0.3, "LLM_JSON_SCHEMA": False,
                               "LLM_SEED": "42"})
    assert clean == {"LLM_TIMEOUT": "200", "LLM_TEMPERATURE": "0.3", "LLM_JSON_SCHEMA": "false", "LLM_SEED": "42"}
    assert validate_settings({}) == {}


@pytest.mark.parametrize(("key", "value", "why"), [
    ("LLM_TIMEOUT", True, "must be a number, not a boolean"),
    ("LLM_TIMEOUT", float("nan"), "is not finite"),
    ("LLM_TEMPERATURE", float("inf"), "is not finite"),
    ("LLM_TEMPERATURE", "nan", "is not finite"),
    ("LLM_TEMPERATURE", "inf", "is not finite"),
    ("LLM_PARALLELISM", 1000, "outside the allowed range [1, 32]"),
    ("LLM_PARALLELISM", 0, "outside the allowed range [1, 32]"),
    ("LLM_TEMPERATURE", 2.5, "outside the allowed range [0, 2]"),
    ("LLM_TIMEOUT", 200.0, "is not an integer"),
    ("LLM_JSON_SCHEMA", 1, "must be true or false"),
    ("LLM_JSON_SCHEMA", "true", "must be true or false"),
    ("LLM_TIMEOUT", None, "must be a number, not NoneType"),
    ("LLM_TIMEOUT", [200], "must be a number, not list"),
    ("LLM_TIMEOUT", {"v": 200}, "must be a number, not dict"),
    ("NOT_A_SETTING", 1, "not an administrable setting"),
    ("ANTHROPIC_API_KEY", "x", "not an administrable setting"),
])
def test_a_refused_value_names_its_field_and_why(key, value, why):
    with pytest.raises(SettingsRejected) as caught:
        validate_settings({key: value})
    assert key in caught.value.errors
    assert why in caught.value.errors[key]


def test_every_refused_field_is_named_in_one_answer(db):
    with pytest.raises(SettingsRejected) as caught:
        store_revision(_conn(db), {"LLM_TIMEOUT": 1, "LLM_JSON_SCHEMA": "yes", "NOT_A_SETTING": 2},
                       expected_revision=None, author_id="admin")
    assert set(caught.value.errors) == {"LLM_TIMEOUT", "LLM_JSON_SCHEMA", "NOT_A_SETTING"}
    assert active_revision(_conn(db)) == (None, {})          # and nothing was written


def test_a_refused_reason_writes_nothing(db):
    for reason in ("bad\x00reason", "x" * 501):
        with pytest.raises(SettingsRejected) as caught:
            store_revision(_conn(db), {}, expected_revision=None, author_id=None, reason=reason)
        assert "reason" in caught.value.errors
    assert active_revision(_conn(db)) == (None, {})


# ── Revisions: conflicts, concurrency, append-only ───────────────────────────────

def test_the_first_revision_is_1_and_a_stale_writer_is_refused(db):
    first = store_revision(_conn(db), {"LLM_TIMEOUT": 200}, expected_revision=None, author_id="a", reason="test")
    assert first == 1
    with pytest.raises(SettingsConflict) as caught:
        store_revision(_conn(db), {"LLM_TIMEOUT": 300}, expected_revision=None, author_id="b")
    assert (caught.value.active, caught.value.expected) == (1, None)
    assert active_revision(_conn(db)) == (1, {"LLM_TIMEOUT": "200"})


def test_a_writer_on_the_active_revision_gets_the_next_one(db):
    store_revision(_conn(db), {"LLM_TIMEOUT": 200}, expected_revision=None, author_id="a")
    second = store_revision(_conn(db), {"LLM_TIMEOUT": 300}, expected_revision=1, author_id="a")
    assert second == 2
    assert active_revision(_conn(db)) == (2, {"LLM_TIMEOUT": "300"})


def test_two_concurrent_writers_on_the_same_revision_only_one_passes(db):
    barrier = threading.Barrier(2)
    outcomes: list = []

    def write(value: int) -> None:
        conn = db.get_conn()                       # one connection per thread
        barrier.wait(timeout=15)
        try:
            outcomes.append(store_revision(conn, {"LLM_TIMEOUT": value}, expected_revision=None, author_id=None))
        except Exception as exc:                   # noqa: BLE001 — collected, asserted below
            outcomes.append(exc)

    threads = [threading.Thread(target=write, args=(value,)) for value in (200, 300)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert sorted(type(o).__name__ for o in outcomes) == ["SettingsConflict", "int"], outcomes
    with _conn(db) as conn:
        assert conn.execute("SELECT count(*) FROM admin_setting_revisions").fetchone()[0] == 1


def test_the_revisions_table_is_append_only(db):
    revision = store_revision(_conn(db), {"LLM_TIMEOUT": 200}, expected_revision=None, author_id="a")
    with _conn(db) as conn:
        with pytest.raises(psycopg.Error):
            conn.execute("UPDATE admin_setting_revisions SET reason='changed'")
        with pytest.raises(psycopg.Error):
            conn.execute("DELETE FROM admin_setting_revisions")
    assert active_revision(_conn(db))[0] == revision


def test_the_empty_revision_is_a_revision_that_means_the_deployment(db):
    store_revision(_conn(db), {"LLM_TIMEOUT": 200}, expected_revision=None, author_id="a")
    back = store_revision(_conn(db), {}, expected_revision=1, author_id="a", reason="back to the deployment")
    assert back == 2
    assert active_revision(_conn(db)) == (2, {})
    assert freeze_for_job(_conn(db)) == (2, "{}")


# ── Effective values ─────────────────────────────────────────────────────────────

def test_effective_settings_says_where_each_value_comes_from():
    environ = {"LLM_TIMEOUT": "240", "LLM_JSON_SCHEMA": "maybe", "LLM_PARALLELISM": "1000"}
    items = {item["key"]: item for item in effective_settings({"LLM_TEMPERATURE": "0.4"}, environ=environ)}
    assert list(items) == list(EXPECTED_KEYS)

    temperature = items["LLM_TEMPERATURE"]
    assert (temperature["value"], temperature["source"], temperature["default"]) == (0.4, "revision", None)

    timeout = items["LLM_TIMEOUT"]
    assert (timeout["value"], timeout["source"], timeout["deployment_value"]) == (240, "deployment", 240)
    assert timeout["bounds"] == {"lo": 10, "hi": 600, "integer": True}
    assert timeout["unit"] == "s" and timeout["kind"] == "int" and timeout["group"] == "llm.limits"

    # A deployment value the code refuses is read as its default, and the item says so.
    assert (items["LLM_JSON_SCHEMA"]["value"], items["LLM_JSON_SCHEMA"]["deployment_value"]) == (True, True)
    assert (items["LLM_PARALLELISM"]["value"], items["LLM_PARALLELISM"]["deployment_value"]) == (3, 3)

    seed = items["LLM_SEED"]
    assert (seed["value"], seed["source"], seed["bounds"]["integer"]) == (None, "default", True)
    assert all(item["applies"] == "next_analysis" for item in items.values())


def test_a_revision_value_wins_over_the_deployment_value():
    items = {i["key"]: i for i in effective_settings({"LLM_TIMEOUT": "300"}, environ={"LLM_TIMEOUT": "240"})}
    assert (items["LLM_TIMEOUT"]["value"], items["LLM_TIMEOUT"]["source"]) == (300, "revision")
    assert items["LLM_TIMEOUT"]["deployment_value"] == 240


# ── Submission freezes the revision ─────────────────────────────────────────────

def test_without_a_revision_the_job_columns_stay_null_and_nothing_is_applied(db, fake_queue):
    _start(db, "job-no-revision")
    assert _job_settings(db, "job-no-revision") == (None, None)
    before = dict(os.environ)
    assert apply_job_settings("job-no-revision") == {}
    assert dict(os.environ) == before
    assert admin.applied_revision() is None


def test_a_job_keeps_the_revision_it_was_submitted_under(db, fake_queue):
    store_revision(_conn(db), {"LLM_TIMEOUT": 200}, expected_revision=None, author_id="a")
    _start(db, "job-a")
    store_revision(_conn(db), {"LLM_TIMEOUT": 300}, expected_revision=1, author_id="a")
    _start(db, "job-b")
    assert _job_settings(db, "job-a") == (1, json.dumps({"LLM_TIMEOUT": "200"}, sort_keys=True))
    assert _job_settings(db, "job-b") == (2, json.dumps({"LLM_TIMEOUT": "300"}, sort_keys=True))


# ── Applying a job's revision in this process ───────────────────────────────────

def test_apply_sets_the_revision_values_in_this_process_and_records_the_revision(db, fake_queue, monkeypatch):
    store_revision(_conn(db), {"LLM_TIMEOUT": 200, "LLM_TEMPERATURE": 0.3, "LLM_JSON_SCHEMA": False},
                   expected_revision=None, author_id="a")
    _start(db, "job-apply")
    applied = apply_job_settings("job-apply")
    assert applied == {"LLM_TIMEOUT": "200", "LLM_TEMPERATURE": "0.3", "LLM_JSON_SCHEMA": "false"}
    assert os.environ["LLM_TIMEOUT"] == "200" and os.environ["LLM_JSON_SCHEMA"] == "false"
    assert admin.applied_revision() == 1


def test_the_run_records_name_the_revision_only_when_one_was_applied(monkeypatch):
    assert "settings_revision" not in build_record(None, kind="run")
    monkeypatch.setattr(admin, "_APPLIED_REVISION", 4)
    assert build_record(None, kind="run")["settings_revision"] == 4
    assert build_run_config(None)["settings_revision"] == 4


@pytest.mark.parametrize(("revision", "raw", "why"), [
    (1, json.dumps({"LLM_TIMEOUT": "9999"}), "outside the allowed range"),
    (1, "not json", "is not valid JSON"),
    (1, json.dumps([1]), "is not a JSON object"),
    (1, json.dumps({"LLM_TIMEOUT": "200", "ANTHROPIC_API_KEY": "x"}), "not an administrable setting"),
    (None, json.dumps({}), "both set or both NULL"),
    (1, None, "both set or both NULL"),
])
def test_a_corrupt_row_is_refused_before_any_variable_is_set(db, fake_queue, revision, raw, why):
    _insert_job(db, "job-corrupt", settings_revision=revision, settings_json=raw)
    before = dict(os.environ)
    with pytest.raises(SettingsRejected, match=why):
        apply_job_settings("job-corrupt")
    assert dict(os.environ) == before
    assert admin.applied_revision() is None


def test_the_rerun_overrides_are_applied_after_the_revision_and_win(db, fake_queue):
    store_revision(_conn(db), {"LLM_TEMPERATURE": 0.3}, expected_revision=None, author_id="a")
    _start(db, "job-with-overrides")
    with _conn(db) as conn:
        conn.execute("UPDATE jobs SET run_config_overrides_json=? WHERE id=?",
                     (json.dumps({"LLM_TEMPERATURE": "0.9"}), "job-with-overrides"))
    apply_job_settings("job-with-overrides")
    worker._apply_run_overrides("job-with-overrides")
    assert os.environ["LLM_TEMPERATURE"] == "0.9"


def test_the_worker_applies_the_revision_before_the_rerun_overrides():
    """The one line of api/worker.py: the revision first, so the rerun's overrides win over it."""
    import inspect

    source = inspect.getsource(worker._run_pipeline)
    assert source.index("apply_job_settings(job_id)") < source.index("_apply_run_overrides(job_id)")


def test_a_settings_error_before_the_import_fails_the_job_even_if_a_second_try_would_pass(db, fake_queue, monkeypatch):
    """The pipeline's constants were frozen without the revision: the job must not run and record it."""
    from api import job_process

    store_revision(_conn(db), {"LLM_TIMEOUT": 200}, expected_revision=None, author_id="a")
    _start(db, "job-transient")
    entered = []
    monkeypatch.setattr(job_process, "settings_error", None)
    monkeypatch.setattr(job_process, "apply_job_settings", lambda job_id: (_ for _ in ()).throw(OSError("gone")))
    monkeypatch.setattr(worker, "_subprocess_entry", lambda *args: entered.append(args))
    job_process.run_job("job-transient", "/u/x.txt", "x.txt")
    assert entered == [("job-transient", "/u/x.txt", "x.txt", None)]

    monkeypatch.setattr(worker, "run_pipeline", lambda *a, **k: pytest.fail("the pipeline ran"), raising=False)
    worker._run_pipeline("job-transient", "/u/x.txt", "x.txt")
    with _conn(db) as conn:
        row = conn.execute("SELECT status FROM jobs WHERE id=?", ("job-transient",)).fetchone()
    assert row[0] == "failed"
    assert admin.applied_revision() is None and os.environ.get("LLM_TIMEOUT") is None


@pytest.mark.parametrize("key", ["LLM_TEMPERATURE", "LLM_SEED"])
def test_a_refused_deployment_value_is_shown_as_the_code_sends_it(monkeypatch, key):
    from pipeline.stage3_llm import sampling_options

    monkeypatch.setenv(key, "abc")
    shown = next(s for s in effective_settings({}) if s["key"] == key)
    assert shown["value"] == sampling_options()[key.removeprefix("LLM_").lower()] == 0
    assert (shown["source"], shown["default"]) == ("deployment", None)


@pytest.mark.parametrize("values", [None, [], "LLM_TIMEOUT", 3])
def test_a_settings_set_that_is_no_mapping_is_refused(values):
    with pytest.raises(SettingsRejected, match="not a set of settings"):
        validate_settings(values)


def test_a_reason_the_database_cannot_store_is_refused(db):
    with pytest.raises(SettingsRejected, match="surrogate"):
        store_revision(_conn(db), {}, expected_revision=None, author_id="a", reason="x\ud800")
    assert active_revision(_conn(db)) == (None, {})


# ── Real worker subprocesses ─────────────────────────────────────────────────────

def _worker_reads(url: str, schema: str, job_id: str, out) -> None:
    """A worker subprocess (spawn): apply the job's revision, then read what the pipeline reads at call time."""
    import api.db as db
    from pipeline.llm_parse import json_constraint_enabled
    from pipeline.stage3_llm import sampling_options, stage3_settings
    from pipeline.vllm_options import vllm_extra_body

    db.DATABASE_URL = url
    db._PG_SCHEMA = schema
    db.reset_connections()
    try:
        applied = admin.apply_job_settings(job_id)
        out.put({
            "applied": applied,
            "revision": admin.applied_revision(),
            "sampling": sampling_options(),
            "json_schema": json_constraint_enabled(),
            "thinking": vllm_extra_body()["chat_template_kwargs"]["enable_thinking"],
            "stage3": stage3_settings(consensus=False, verify_rels=False, verify_ttps=False),
            "env": {spec.key: os.environ.get(spec.key) for spec in REGISTRY},
        })
    except Exception as exc:                        # reported to the parent, which asserts on it
        out.put({"error": f"{type(exc).__name__}: {exc}"})


def _run_workers(db, job_ids: list[str]) -> list[dict]:
    ctx = mp.get_context("spawn")
    queues, procs = [], []
    for job_id in job_ids:
        out = ctx.Queue()
        proc = ctx.Process(target=_worker_reads, args=(db.DATABASE_URL, db._PG_SCHEMA, job_id, out), daemon=True)
        proc.start()
        queues.append(out)
        procs.append(proc)
    reports = [out.get(timeout=120) for out in queues]
    for proc in procs:
        proc.join(timeout=30)
    return reports


def test_two_real_workers_at_different_revisions_read_their_own_values(db, fake_queue):
    store_revision(_conn(db), {"LLM_TEMPERATURE": 0.7, "LLM_JSON_SCHEMA": False}, expected_revision=None, author_id="a")
    _start(db, "job-rev-1")
    store_revision(_conn(db), {"LLM_TEMPERATURE": 0.1, "VLLM_ENABLE_THINKING": True}, expected_revision=1,
                   author_id="a")
    _start(db, "job-rev-2")

    first, second = _run_workers(db, ["job-rev-1", "job-rev-2"])
    assert "error" not in first and "error" not in second, (first, second)
    assert (first["revision"], first["sampling"], first["json_schema"], first["thinking"]) == (
        1, {"temperature": 0.7}, False, False)
    assert (second["revision"], second["sampling"], second["json_schema"], second["thinking"]) == (
        2, {"temperature": 0.1}, True, True)
    assert first["env"]["LLM_TEMPERATURE"] == "0.7" and second["env"]["LLM_TEMPERATURE"] == "0.1"
    # The parent process is untouched by its children.
    assert all(os.environ.get(spec.key) is None for spec in REGISTRY)


def test_a_resumed_job_reads_the_same_values_and_the_same_stage3_settings(db, fake_queue):
    store_revision(_conn(db), {"LLM_TEMPERATURE": 0.7}, expected_revision=None, author_id="a")
    _start(db, "job-resumed")
    first, resumed = _run_workers(db, ["job-resumed", "job-resumed"])
    assert "error" not in first and "error" not in resumed, (first, resumed)
    assert resumed["revision"] == first["revision"] == 1
    assert resumed["env"] == first["env"]
    assert resumed["stage3"] == first["stage3"]
    assert resumed["stage3"]["sampling"] == {"temperature": 0.7}


# ── Rerun ────────────────────────────────────────────────────────────────────────

def test_a_rerun_takes_the_revision_active_at_its_creation(db, fake_queue, temp_db_client):
    store_revision(_conn(db), {"LLM_TIMEOUT": 200}, expected_revision=None, author_id="a")
    parent = _insert_job(db, str(uuid4()), settings_revision=1, settings_json=json.dumps({"LLM_TIMEOUT": "200"}))
    store_revision(_conn(db), {}, expected_revision=1, author_id="a")

    response = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})
    assert response.status_code == 202, response.text
    child = response.json()["job_id"]
    assert _job_settings(db, child) == (2, "{}")
    assert _job_settings(db, parent) == (1, json.dumps({"LLM_TIMEOUT": "200"}, sort_keys=True))


def test_a_rerun_of_a_job_without_a_revision_is_not_given_one_by_its_parent(db, fake_queue, temp_db_client):
    parent = _insert_job(db, str(uuid4()))
    response = temp_db_client.post(f"/api/jobs/{parent}/rerun", json={})
    assert response.status_code == 202, response.text
    assert _job_settings(db, response.json()["job_id"]) == (None, None)


# ── The read-only route ─────────────────────────────────────────────────────────

def test_the_settings_route_answers_the_revision_and_the_effective_values(db, temp_db_client):
    store_revision(_conn(db), {"LLM_TIMEOUT": 200}, expected_revision=None, author_id="a")
    body = temp_db_client.get("/api/settings/llm").json()
    assert body["revision"] == 1
    items = {item["key"]: item for item in body["settings"]}
    assert list(items) == list(EXPECTED_KEYS)
    assert (items["LLM_TIMEOUT"]["value"], items["LLM_TIMEOUT"]["source"]) == (200, "revision")


def test_the_settings_route_is_for_administrators_only(auth_client, make_user, sign_in, monkeypatch):
    """The role is the permission table's (api/auth/permissions.py); this test adds the line the table needs."""
    monkeypatch.setitem(permissions.PERMISSIONS, ("GET", "/api/settings/llm"), "admin")
    reader = sign_in(make_user("reader"))
    assert auth_client.get("/api/settings/llm", headers=reader).status_code == 403
    admin_headers = sign_in(make_user("admin"))
    response = auth_client.get("/api/settings/llm", headers=admin_headers)
    assert response.status_code == 200, response.text
    assert response.json()["revision"] is None


# ── The entry point of the subprocess reads the settings before the pipeline is imported ──────────

# A fresh interpreter: a fake api.worker whose _subprocess_entry reports the five constants as the real pipeline
# module reads them at its import.  argv: database URL, schema, job id.
_ENTRY_CHILD = r'''
import json, sys, types
import api.db as db
db.DATABASE_URL, db._PG_SCHEMA = sys.argv[1], sys.argv[2]
db.reset_connections()
import api.job_process as job_process

def _subprocess_entry(job_id, file_path, original_filename, owner_worker_id=None):
    import pipeline.stage3_llm as s
    print("CONSTANTS " + json.dumps({
        "LLM_TIMEOUT": s._LLM_TIMEOUT, "LLM_MAX_PROMPT_LENGTH": s._MAX_PROMPT_LENGTH,
        "LLM_DOC_MAX_PROMPT_LENGTH": s._DOC_MAX_PROMPT_LENGTH, "LLM_MAX_RESPONSE_LENGTH": s._MAX_RESPONSE_LENGTH,
        "LLM_MAX_OUTPUT_TOKENS": s._MAX_OUTPUT_TOKENS}), flush=True)

fake = types.ModuleType("api.worker")
fake._subprocess_entry = _subprocess_entry
sys.modules["api.worker"] = fake
job_process.run_job(sys.argv[3], "/u/x.txt", "x.txt")
'''


def _fresh(code: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", code, *args], cwd=REPO, capture_output=True, text=True,
                          timeout=180, env={**os.environ, "PYTHONPATH": str(REPO)})


def _constants(proc: subprocess.CompletedProcess) -> dict:
    lines = [line for line in proc.stdout.splitlines() if line.startswith("CONSTANTS ")]
    assert lines, (proc.stdout[-800:], proc.stderr[-1500:])
    return json.loads(lines[-1][len("CONSTANTS "):])


def test_importing_the_entry_point_loads_neither_the_worker_nor_the_pipeline_stages():
    proc = _fresh("import sys, api.job_process\n"
                  "print('LOADED', sorted(m for m in ('api.worker', 'pipeline.stage3_llm', 'pipeline.orchestrator') "
                  "if m in sys.modules))")
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "LOADED []" in proc.stdout, proc.stdout[-800:]


def test_a_fresh_worker_reads_the_revision_and_the_rerun_override_at_its_import(db, fake_queue):
    store_revision(_conn(db), {"LLM_TIMEOUT": 200, "LLM_MAX_PROMPT_LENGTH": 50000,
                               "LLM_DOC_MAX_PROMPT_LENGTH": 400000, "LLM_MAX_RESPONSE_LENGTH": 60000,
                               "LLM_MAX_OUTPUT_TOKENS": 4096}, expected_revision=None, author_id="a")
    _start(db, "job-five")
    with _conn(db) as conn:                                # a rerun's override on one of the five settings
        conn.execute("UPDATE jobs SET run_config_overrides_json=? WHERE id=?",
                     (json.dumps({"LLM_TIMEOUT": "300"}), "job-five"))
    proc = _fresh(_ENTRY_CHILD, db.DATABASE_URL, db._PG_SCHEMA, "job-five")
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert _constants(proc) == {"LLM_TIMEOUT": 300, "LLM_MAX_PROMPT_LENGTH": 50000,
                                "LLM_DOC_MAX_PROMPT_LENGTH": 400000, "LLM_MAX_RESPONSE_LENGTH": 60000,
                                "LLM_MAX_OUTPUT_TOKENS": 4096}


def test_a_corrupt_row_does_not_stop_the_entry_point_and_its_value_is_not_logged(db, fake_queue):
    _insert_job(db, "job-corrupt-entry", settings_revision=1, settings_json=json.dumps({"LLM_TIMEOUT": "9999"}))
    proc = _fresh(_ENTRY_CHILD, db.DATABASE_URL, db._PG_SCHEMA, "job-corrupt-entry")
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert _constants(proc) == {"LLM_TIMEOUT": 120, "LLM_MAX_PROMPT_LENGTH": 32000,
                                "LLM_DOC_MAX_PROMPT_LENGTH": 300000, "LLM_MAX_RESPONSE_LENGTH": 48000,
                                "LLM_MAX_OUTPUT_TOKENS": 8192}
    output = proc.stdout + proc.stderr
    assert "SettingsRejected" in output                    # the type is logged
    assert "9999" not in output                            # the value is not


def test_without_a_revision_or_an_override_the_constants_are_the_defaults(db, fake_queue):
    _start(db, "job-plain-entry")
    proc = _fresh(_ENTRY_CHILD, db.DATABASE_URL, db._PG_SCHEMA, "job-plain-entry")
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert _constants(proc)["LLM_TIMEOUT"] == 120 and _constants(proc)["LLM_MAX_OUTPUT_TOKENS"] == 8192
    assert _constants(proc) == {"LLM_TIMEOUT": 120, "LLM_MAX_PROMPT_LENGTH": 32000,
                                "LLM_DOC_MAX_PROMPT_LENGTH": 300000, "LLM_MAX_RESPONSE_LENGTH": 48000,
                                "LLM_MAX_OUTPUT_TOKENS": 8192}
