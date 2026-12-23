"""#1452 — the figure and OCR limits and the OCR language in Administration, lot A (ADR-0155): the numbers, the language
the pages are read in, and the OCR state a worker publishes.

What is pinned here:
- VISION_TIMEOUT_S, VISION_CONCURRENCY, FIGURES_MAX_READ and OCR_MAX_PAGES are one range table: the registry shows the
  value the code reads, an out-of-range value is the default in both, and OCR_MAX_PAGES=0 is no limit;
- a figure setting counts only where the vision provider reads it, and the whole budget of a worker's job is refused
  when the vision timeout is longer than WORKER_JOB_TIMEOUT;
- OCR_LANG is `auto` or Tesseract's language codes, checked for its format wherever a set is saved; the languages a
  worker's Tesseract has no data for are refused by the preview and the save only, never by a job;
- the OCR state a worker publishes is read like the diagnostic: no worker, an earlier worker, a missing engine and an
  unreadable language list say so, and never refuse a set; a listing that failed is not kept;
- a job keeps the limits and the language of its revision; a restore goes through the same checks as a save;
- only an administrator reads or changes these settings.

Lot B (ADR-0155): the figures' provider and model are a pair of their own, checked with the text's rules: `none`,
`auto` with or without a model, or a vision provider the deployment allows with its model.  A pair the deployment
does not already use needs a passed vision step of an inference test of that very pair (`ok`, under PROOF_S);
an analysis keeps the pair it was submitted with, and a provider withdrawn since fails it by name.
"""
from __future__ import annotations

import os

import pytest

import api.admin_settings as admin
import api.main  # noqa: F401 — the whole chain first, so the monkeypatched modules are the ones the app uses
import api.ocr_choice as ocr_choice
from api import inference_test as it
from api import llm_choice
from api.admin_settings import (
    SettingsRejected,
    effective_settings,
    plan,
    restore,
    save_checked,
    store_revision,
    validate_settings,
)
from api.paths import uploads_dir
from api.routes._common import start_job
from api.routes.llm import _published
from pipeline import llm_diagnostic, vlm
from pipeline import stage1_ingestion as ocr

_ENV_VARS = (
    "LLM_PROVIDER", "LLM_ADMIN_PROVIDERS", "VISION_PROVIDER", "VISION_MODEL", "VISION_ASSUME_CAPABLE", "VLLM_MODEL",
    "OLLAMA_MODEL", "OCR_LANG", "WORKER_JOB_TIMEOUT", "STIX_TLP", "PIPELINE_DISABLED_STAGES", "CTIPARSOR_ROLE",
    *(spec.key for spec in admin.REGISTRY),
)


@pytest.fixture(autouse=True)
def _deployment(monkeypatch):
    """The deployment's own values: nothing administrable set, no revision applied, no cached answer."""
    for name in _ENV_VARS:
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setattr(admin, "_APPLIED_REVISION", None)
    vlm.reset_backend_cache()
    llm_diagnostic.reset_cache()


@pytest.fixture(autouse=True)
def _egress_open():
    """The real rule, not conftest's allow-all (same name: it overrides that fixture)."""


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


@pytest.fixture()
def fake_queue(monkeypatch):
    monkeypatch.setattr("api.worker.run_pipeline_async", lambda *args, **kwargs: "queued")


@pytest.fixture()
def tesseract(monkeypatch):
    """A worker's Tesseract: the engine parts are found, and the languages it has data for are `state["installed"]`;
    `state["error"]` makes the listing fail.  Returns the state."""
    state: dict = {"installed": ["eng", "fra"], "error": None}

    class FakeTesseract:
        @staticmethod
        def get_languages(config=""):
            if state["error"]:
                raise RuntimeError(state["error"])
            return list(state["installed"])

    monkeypatch.setattr(ocr, "pytesseract", FakeTesseract, raising=False)
    monkeypatch.setattr(ocr, "_OCR_AVAILABLE", True)
    monkeypatch.setattr(ocr, "_installed_cache", {})
    monkeypatch.setattr(llm_diagnostic.shutil, "which", lambda name: f"/usr/bin/{name}")
    return state


def _conn(db):
    return db.get_conn()


def _ocr(status: str = "ok", installed=("eng", "fra"), **fields) -> dict:
    """An OCR state as a worker publishes it (pipeline.llm_diagnostic._ocr_state)."""
    return {"status": status, "missing": [], "language": "auto", "used": None, "missing_languages": [],
            "installed_languages": list(installed), "max_pages": 500, "reason": "", **fields}


def _answer(ocr_state: dict | None = None, state: str = "current") -> dict:
    """A diagnostic answer served with its state: a running worker's (`current`), or none."""
    answer: dict = {"evaluated_by": {"role": "api", "state": state}}
    if ocr_state is not None:
        answer["ocr"] = ocr_state
    return answer


def _serve(monkeypatch, answer: dict | None) -> None:
    """The diagnostic the preview and the save read its OCR state from."""
    monkeypatch.setattr(admin, "published_answer", lambda: answer)


def _revisions(db) -> int:
    return _conn(db).execute("SELECT count(*) FROM admin_setting_revisions").fetchone()[0]


# ── The numbers: one table, the registry and the code agree ───────────────────────

def test_the_registry_defaults_are_the_ones_the_code_reads(monkeypatch):
    items = {item["key"]: item for item in effective_settings({}, environ={"VISION_PROVIDER": "ollama"})}
    assert {key: items[key]["value"] for key in ("VISION_TIMEOUT_S", "VISION_CONCURRENCY", "FIGURES_MAX_READ",
                                                 "OCR_MAX_PAGES")} == {
        "VISION_TIMEOUT_S": 120, "VISION_CONCURRENCY": 1, "FIGURES_MAX_READ": 40, "OCR_MAX_PAGES": 500}
    assert ocr._ocr_max_pages() == items["OCR_MAX_PAGES"]["value"]
    assert vlm._ollama_concurrency() == items["VISION_CONCURRENCY"]["value"]


@pytest.mark.parametrize(("key", "raw", "shown"), [
    ("VISION_TIMEOUT_S", "0", 120), ("VISION_TIMEOUT_S", "3601", 120), ("VISION_TIMEOUT_S", "nan", 120),
    ("VISION_TIMEOUT_S", "90", 90),
    ("VISION_CONCURRENCY", "0", 1), ("VISION_CONCURRENCY", "33", 1), ("VISION_CONCURRENCY", "2.5", 1),
    ("VISION_CONCURRENCY", "4", 4),
    ("OCR_MAX_PAGES", "100001", 500), ("OCR_MAX_PAGES", "0", 0), ("OCR_MAX_PAGES", "12", 12),
    ("FIGURES_MAX_READ", "0", 0), ("FIGURES_MAX_READ", "-1", 0),
    ("FIGURES_MAX_READ", "100001", 40), ("FIGURES_MAX_READ", "7", 7),
])
def test_the_registry_shows_the_value_the_environment_gives_or_the_default(key, raw, shown):
    items = {item["key"]: item for item in effective_settings({}, environ={key: raw, "VISION_PROVIDER": "ollama"})}
    assert items[key]["value"] == shown
    assert items[key]["deployment_value"] == shown


@pytest.mark.parametrize(("raw", "shown"), [("0", 120.0), ("3601", 120.0), ("nan", 120.0), ("90", 90.0)])
def test_the_vision_timeout_the_code_reads_is_the_registry_value(monkeypatch, raw, shown):
    seen = []

    class Backend:
        def __init__(self, provider, base, model, **kwargs):
            seen.append(kwargs["timeout"])

        def available(self):
            return False

    monkeypatch.setattr(vlm, "OpenAICompatVisionBackend", Backend)
    monkeypatch.setenv("VISION_PROVIDER", "ollama")
    monkeypatch.setenv("VISION_MODEL", "model-1452")
    monkeypatch.setenv("VISION_TIMEOUT_S", raw)
    vlm._resolve_backend()
    assert seen == [shown]


@pytest.mark.parametrize(("raw", "shown"), [("0", 1), ("33", 1), ("2.5", 1), ("4", 4)])
def test_the_vision_concurrency_the_code_reads_is_the_registry_value(monkeypatch, raw, shown):
    monkeypatch.setenv("VISION_CONCURRENCY", raw)
    assert vlm._ollama_concurrency() == shown


@pytest.mark.parametrize(("raw", "shown"), [("100001", 500), ("0", 0), ("12", 12), ("-1", 0)])
def test_the_page_cap_the_code_reads_is_the_registry_value(monkeypatch, raw, shown):
    monkeypatch.setenv("OCR_MAX_PAGES", raw)
    assert ocr._ocr_max_pages() == shown


def test_the_vision_timeout_is_refused_above_the_worker_job_timeout():
    assert set(admin.check_combination({"VISION_TIMEOUT_S": "1000"}, {"WORKER_JOB_TIMEOUT": "900"})) == {
        "VISION_TIMEOUT_S"}
    assert admin.check_combination({"VISION_TIMEOUT_S": "900"}, {"WORKER_JOB_TIMEOUT": "900"}) == {}
    assert admin.check_combination({"VISION_TIMEOUT_S": "1000"}, {"WORKER_JOB_TIMEOUT": "0"}) == {}


def test_an_out_of_range_figure_or_page_setting_is_refused_per_field():
    with pytest.raises(SettingsRejected) as refused:
        validate_settings({"VISION_CONCURRENCY": 40, "OCR_MAX_PAGES": -1, "VISION_TIMEOUT_S": 5000})
    assert set(refused.value.errors) == {"VISION_CONCURRENCY", "OCR_MAX_PAGES", "VISION_TIMEOUT_S"}


# ── Figures count only where the vision provider reads them ───────────────────────

@pytest.mark.parametrize(("environ", "figures"), [
    ({"VISION_PROVIDER": "ollama"}, True),
    ({"VISION_PROVIDER": "vllm"}, True),
    ({"VISION_PROVIDER": "anthropic"}, False),
    ({"VISION_PROVIDER": "none"}, False),
    ({"VISION_PROVIDER": "auto", "LLM_PROVIDER": "vllm"}, True),
    ({"VISION_PROVIDER": "auto", "LLM_PROVIDER": "gemini"}, False),
])
def test_the_concurrency_has_an_effect_only_with_the_vision_provider_that_reads_it(environ, figures):
    items = {item["key"]: item for item in effective_settings({}, environ=environ)}
    assert items["VISION_CONCURRENCY"]["has_effect"] is figures


def test_an_installation_without_vision_has_no_figure_effect_and_no_error(db):
    with db.get_conn() as conn:
        answer = plan(conn, {"VISION_CONCURRENCY": 4, "VISION_TIMEOUT_S": 200}, environ={"VISION_PROVIDER": "none"})
    assert answer["valid"] is True
    assert {w["key"] for w in answer["warnings"]} == {"VISION_CONCURRENCY", "VISION_TIMEOUT_S"}


def test_the_warning_names_the_vision_provider_that_ignores_the_concurrency(db):
    with db.get_conn() as conn:
        answer = plan(conn, {"VISION_CONCURRENCY": 4}, environ={"VISION_PROVIDER": "anthropic"})
    assert answer["warnings"] == [{"key": "VISION_CONCURRENCY",
                                   "message": "has no effect with the anthropic vision provider"}]


# ── OCR_LANG: the format ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("value", [
    "auto", "eng", "eng+fra", "chi_sim+chi_tra", "eng+fra+deu+spa+por+ita+pol+tur+vie+ind",
])
def test_a_language_list_or_auto_is_accepted_as_written(value):
    assert ocr_choice.check({"OCR_LANG": value}) == ({"OCR_LANG": value}, {})


@pytest.mark.parametrize("value", [
    "", " ", "eng ", " eng", "en", "eng+", "+eng", "eng++fra", "eng+eng", "eng+auto", "auto+eng",
    "AUTO", "Auto", "eng+Auto", "e n g", "eng-fra",
    "eng;fra", "eng+fra+deu+spa+por+ita+pol+tur+vie+ind+rus", None, 3, ["eng"],
])
def test_anything_else_is_refused_by_the_format(value):
    clean, errors = ocr_choice.check({"OCR_LANG": value})
    assert clean == {} and set(errors) == {"OCR_LANG"}


def test_a_set_without_the_language_checks_nothing():
    assert ocr_choice.check({"LLM_TIMEOUT": 200}) == ({}, {})


def test_the_format_is_checked_where_a_set_is_validated_and_a_bad_one_writes_nothing(db):
    with pytest.raises(SettingsRejected) as refused:
        validate_settings({"OCR_LANG": "eng+eng"})
    assert set(refused.value.errors) == {"OCR_LANG"}
    with pytest.raises(SettingsRejected):
        store_revision(_conn(db), {"OCR_LANG": "en"}, expected_revision=None, author_id=None)
    assert _revisions(db) == 0


def test_the_language_is_stored_without_any_worker_check(db):
    """A revision is written whatever the workers' Tesseract holds: only the preview and the save check that."""
    assert store_revision(_conn(db), {"OCR_LANG": "deu"}, expected_revision=None, author_id=None) == 1


# ── OCR_LANG: what the workers' Tesseract has, at the preview and the save ────────

def test_a_language_a_worker_has_no_data_for_is_refused_by_the_preview_and_the_save_naming_it(db, monkeypatch):
    _serve(monkeypatch, _answer(_ocr(installed=["eng", "fra"])))
    with db.get_conn() as conn:
        answer = plan(conn, {"OCR_LANG": "eng+deu"})
        assert answer["valid"] is False and "deu" in answer["errors"]["OCR_LANG"]
        assert answer["ocr_lang_change"] == {"old": "auto", "new": "eng+deu"}     # shown, as choice_change is (#1450)
        with pytest.raises(SettingsRejected) as refused:
            save_checked(conn, {"OCR_LANG": "eng+deu"}, expected_revision=None, author_id=None, reason="")
    assert set(refused.value.errors) == {"OCR_LANG"} and "deu" in refused.value.errors["OCR_LANG"]
    assert _revisions(db) == 0


def test_languages_the_worker_has_are_accepted_by_the_preview_and_the_save(db, monkeypatch):
    _serve(monkeypatch, _answer(_ocr(installed=["eng", "fra"])))
    with db.get_conn() as conn:
        assert plan(conn, {"OCR_LANG": "eng+fra"})["valid"] is True
    assert save_checked(_conn(db), {"OCR_LANG": "eng+fra"}, expected_revision=None, author_id=None,
                        reason="").revision == 1


def test_a_language_one_worker_lacks_refuses_the_set_and_names_the_language():
    states = [_ocr(installed=["eng", "deu"]), _ocr(installed=["eng"])]
    errors, notes = ocr_choice.check_workers("eng+deu", states)
    assert set(errors) == {"OCR_LANG"} and "deu" in errors["OCR_LANG"] and notes == []


def test_auto_is_never_refused_whatever_the_workers_have(db, monkeypatch):
    _serve(monkeypatch, _answer(_ocr(installed=[])))
    with db.get_conn() as conn:
        answer = plan(conn, {"OCR_LANG": "auto"})
    assert answer["valid"] is True and not [w for w in answer["warnings"] if w["key"] == "OCR_LANG"]


def test_a_cut_list_of_languages_is_a_note_not_a_refusal():
    cut = _ocr(installed=[f"x{i:03d}" for i in range(200)])
    errors, notes = ocr_choice.check_workers("eng", [cut])
    assert errors == {} and len(notes) == 1 and "eng is not checked" in notes[0]


@pytest.mark.parametrize("published", [
    None,
    {"evaluated_by": {"role": "api", "state": "no_worker"}, "ocr": None},
    {"evaluated_by": {"role": "api", "state": "pending"}},
    _answer(None),                                                       # a worker of an earlier version
    _answer(_ocr(status="engine_missing", installed=[], missing=["tesseract"])),
    _answer(_ocr(status="languages_unknown", installed=[])),
    _answer(_ocr(status="not_probed", installed=[])),
])
def test_no_worker_or_a_state_that_says_nothing_warns_and_refuses_nothing(db, monkeypatch, published):
    _serve(monkeypatch, published)
    with db.get_conn() as conn:
        answer = plan(conn, {"OCR_LANG": "deu"})
    assert answer["valid"] is True and answer["errors"] == {}
    assert [w["key"] for w in answer["warnings"]] == ["OCR_LANG"]
    assert save_checked(_conn(db), {"OCR_LANG": "deu"}, expected_revision=None, author_id=None,
                        reason="").revision == 1


def test_the_warning_of_an_unknown_state_says_which_state_it_is(db, monkeypatch):
    _serve(monkeypatch, _answer(_ocr(status="engine_missing", installed=[])))
    with db.get_conn() as conn:
        answer = plan(conn, {"OCR_LANG": "deu"})
    assert answer["warnings"] == [{"key": "OCR_LANG",
                                   "message": "a worker's OCR state is engine_missing: the languages are not checked "
                                              "on it"}]


def test_the_change_of_the_language_is_said_before_and_after(db, monkeypatch):
    _serve(monkeypatch, None)
    with db.get_conn() as conn:
        assert plan(conn, {"OCR_LANG": "eng"})["ocr_lang_change"] == {"old": "auto", "new": "eng"}
        assert plan(conn, {"OCR_LANG": "auto"})["ocr_lang_change"] is None
    store_revision(_conn(db), {"OCR_LANG": "fra"}, expected_revision=None, author_id=None)
    with db.get_conn() as conn:
        assert plan(conn, {"OCR_LANG": "eng"})["ocr_lang_change"] == {"old": "fra", "new": "eng"}


# ── The languages a worker reads, as its diagnostic states them ───────────────────

def test_the_diagnostic_lists_the_languages_the_worker_has_and_the_used_ones(tesseract, monkeypatch):
    monkeypatch.setenv("OCR_LANG", "eng+deu")
    state = llm_diagnostic._ocr_state(True)
    assert state["status"] == "language_missing"
    assert state["missing_languages"] == ["deu"]
    assert state["used"] == "eng"
    assert state["installed_languages"] == ["eng", "fra"]
    assert state["max_pages"] == 500


def test_a_language_with_no_data_at_all_is_read_as_set(tesseract, monkeypatch):
    monkeypatch.setenv("OCR_LANG", "deu")
    assert llm_diagnostic._ocr_state(True)["used"] == "deu"


def test_auto_is_ok_and_a_zero_page_cap_is_no_limit(tesseract, monkeypatch):
    monkeypatch.setenv("OCR_MAX_PAGES", "0")
    state = llm_diagnostic._ocr_state(True)
    assert (state["status"], state["used"], state["max_pages"]) == ("ok", "auto", 0)


@pytest.mark.parametrize(("which", "missing"), [
    ({"tesseract", "pdftoppm"}, ["tesseract", "pdftoppm"]),
    ({"pdftoppm"}, ["tesseract"]),
])
def test_a_missing_engine_part_is_named_and_no_language_is_judged(tesseract, monkeypatch, which, missing):
    present = {"tesseract", "pdftoppm"} - set(missing)
    monkeypatch.setattr(llm_diagnostic.shutil, "which", lambda name: f"/usr/bin/{name}" if name in present else None)
    state = llm_diagnostic._ocr_state(True)
    assert (state["status"], state["missing"], state["used"]) == ("engine_missing", missing, None)


def test_a_missing_python_binding_is_named(tesseract, monkeypatch):
    monkeypatch.setattr(ocr, "_OCR_AVAILABLE", False)
    assert llm_diagnostic._ocr_state(True)["missing"] == ["pytesseract/pdf2image"]


def test_an_unreadable_language_list_is_languages_unknown_and_is_not_kept(tesseract, monkeypatch):
    tesseract["error"] = "boom"
    state = llm_diagnostic._ocr_state(True)
    assert state["status"] == "languages_unknown" and "boom" in state["reason"]
    tesseract["error"] = None
    assert llm_diagnostic._ocr_state(True)["status"] == "ok"


def test_the_api_process_judges_nothing_and_calls_no_engine(tesseract, monkeypatch):
    tesseract["error"] = "must not be called"
    state = llm_diagnostic._ocr_state(False)
    assert (state["status"], state["used"], state["installed_languages"]) == ("not_probed", None, [])


def test_the_answer_of_the_api_process_carries_the_ocr_state_unprobed():
    answer = llm_diagnostic.from_environment("no worker")
    assert answer["ocr"]["status"] == "not_probed"


def test_a_published_answer_without_an_ocr_state_still_reads(tesseract):
    answer = llm_diagnostic.from_environment("no worker")
    earlier = {key: value for key, value in answer.items() if key != "ocr"}
    assert _published(llm_diagnostic.encode_published(earlier)) == earlier
    assert _published(llm_diagnostic.encode_published(answer)) == answer


# ── A job keeps the limits and the language of its revision ───────────────────────

def _start_job(job_id: str) -> None:
    """Start a job now: it takes the active revision."""
    path = uploads_dir() / f"{job_id}.txt"
    path.write_text("a report", encoding="utf-8")
    start_job(job_id, path, "r.txt", None, None)


def test_a_job_keeps_the_ocr_language_it_was_submitted_with(db, fake_queue, monkeypatch):
    store_revision(_conn(db), {"OCR_LANG": "eng"}, expected_revision=None, author_id=None)
    _start_job("job-1452-a")
    store_revision(_conn(db), {"OCR_LANG": "deu"}, expected_revision=1, author_id=None)
    _start_job("job-1452-b")
    assert admin.apply_job_settings("job-1452-a") == {"OCR_LANG": "eng"}
    assert os.environ["OCR_LANG"] == "eng"
    assert admin.apply_job_settings("job-1452-b") == {"OCR_LANG": "deu"}
    assert os.environ["OCR_LANG"] == "deu"


def test_a_job_keeps_the_page_cap_and_the_vision_timeout_it_was_submitted_with(db, fake_queue, monkeypatch):
    store_revision(_conn(db), {"OCR_MAX_PAGES": 10, "VISION_TIMEOUT_S": 200}, expected_revision=None, author_id=None)
    _start_job("job-1452-c")
    store_revision(_conn(db), {"OCR_MAX_PAGES": 20, "VISION_TIMEOUT_S": 300}, expected_revision=1, author_id=None)
    admin.apply_job_settings("job-1452-c")
    assert ocr._ocr_max_pages() == 10
    assert os.environ["VISION_TIMEOUT_S"] == "200.0"


def test_a_restore_of_a_revision_with_an_ocr_language_appends_it_and_leaves_it_out_on_request(db):
    store_revision(_conn(db), {"OCR_LANG": "eng"}, expected_revision=None, author_id=None)
    store_revision(_conn(db), {"OCR_LANG": "auto"}, expected_revision=1, author_id=None)
    written = restore(_conn(db), 1, leave_out=[], expected_revision=2, author_id=None, reason="back")
    assert (written.revision, written.after) == (3, {"OCR_LANG": "eng"})
    left = restore(_conn(db), 1, leave_out=["OCR_LANG"], expected_revision=3, author_id=None, reason="")
    assert (left.revision, left.after) == (4, {})


def test_a_restore_of_a_language_a_worker_lacks_is_refused_like_a_save(db, monkeypatch):
    store_revision(_conn(db), {"OCR_LANG": "deu"}, expected_revision=None, author_id=None)
    _serve(monkeypatch, _answer(_ocr(installed=["eng"])))
    with pytest.raises(SettingsRejected) as refused:
        restore(_conn(db), 1, leave_out=[], expected_revision=1, author_id=None, reason="")
    assert set(refused.value.errors) == {"OCR_LANG"}
    assert _revisions(db) == 1


# ── The routes: what they answer, and who may ask ──────────────────────────────────

def test_the_settings_route_answers_the_ocr_language_and_its_source(temp_db_client, monkeypatch):
    body = temp_db_client.get("/api/settings/llm").json()
    assert body["ocr_lang"] == {"value": "auto", "source": "default", "deployment_value": "auto"}
    monkeypatch.setenv("OCR_LANG", "fra")
    assert temp_db_client.get("/api/settings/llm").json()["ocr_lang"] == {
        "value": "fra", "source": "deployment", "deployment_value": "fra"}


def test_the_preview_route_refuses_a_language_a_worker_lacks_and_shows_the_change(temp_db_client, monkeypatch):
    _serve(monkeypatch, _answer(_ocr(installed=["eng"])))
    refused = temp_db_client.post("/api/settings/llm/preview", json={"values": {"OCR_LANG": "deu"}}).json()
    assert refused["valid"] is False and "deu" in refused["errors"]["OCR_LANG"]
    assert refused["ocr_lang_change"] == {"old": "auto", "new": "deu"}
    _serve(monkeypatch, _answer(_ocr(installed=["eng", "deu"])))
    accepted = temp_db_client.post("/api/settings/llm/preview", json={"values": {"OCR_LANG": "deu"}}).json()
    assert accepted["valid"] is True and accepted["ocr_lang_change"] == {"old": "auto", "new": "deu"}


def test_the_save_route_refuses_a_language_a_worker_lacks_and_writes_nothing(temp_db_client, monkeypatch, db):
    _serve(monkeypatch, _answer(_ocr(installed=["eng"])))
    response = temp_db_client.put("/api/settings/llm", json={
        "values": {"OCR_LANG": "deu"}, "expected_revision": None, "reason": ""})
    assert response.status_code == 422 and "deu" in response.json()["errors"]["OCR_LANG"]
    assert _revisions(db) == 0


@pytest.mark.parametrize("role", ["reader", "analyst"])
def test_only_an_administrator_previews_or_saves_the_ocr_language(auth_client, db, make_user, sign_in, role):
    headers = sign_in(make_user(role))
    assert auth_client.post("/api/settings/llm/preview", headers=headers,
                            json={"values": {"OCR_LANG": "eng"}}).status_code == 403
    assert auth_client.put("/api/settings/llm", headers=headers, json={
        "values": {"OCR_LANG": "eng"}, "expected_revision": None, "reason": ""}).status_code == 403
    assert _revisions(db) == 0


def test_every_running_worker_is_asked_not_only_the_newest_answer(db, monkeypatch):
    """Two workers, and the older answer is the one with no French: the set is refused, and the diagnostic names
    the divergence.  A third one that has published nothing is a warning, not a refusal."""
    from api.routes import llm as routes_llm
    from pipeline.llm_diagnostic import encode_published, from_environment

    monkeypatch.setenv("CTIPARSOR_ROLE", "api")
    base = from_environment(reason="not probed")
    with db.get_conn() as conn:
        for worker, installed, built in (("old", ["eng"], "2026-12-01T00:00:00+00:00"),
                                         ("new", ["eng", "fra"], db.now_iso()), ("mute", None, None)):
            conn.execute("INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, "
                         "heartbeat_at) VALUES (?,?,?,?,?,?)", (worker, "worker", 1, "1", db.now_iso(), db.now_iso()))
            if installed is not None:
                answer = {**base, "ocr": _ocr(installed=installed)}
                conn.execute("INSERT INTO worker_diagnostics (worker_id, result_json, built_at) VALUES (?,?,?)",
                             (worker, encode_published(answer), built))
        conn.commit()
        answer = admin.plan(conn, {"OCR_LANG": "eng+fra"})
        assert "fra" in answer["errors"]["OCR_LANG"] and "eng" not in answer["errors"]["OCR_LANG"].split(":")[0]
        assert [w["key"] for w in answer["warnings"]] == ["OCR_LANG"]
        assert admin.plan(conn, {"OCR_LANG": "eng"})["valid"]
    assert "ocr.installed_languages" in routes_llm._from_workers()["evaluated_by"]["divergent"]


@pytest.mark.parametrize("raw, read", [("", 40), ("7", 7), ("0", 0), ("-3", 0), ("x", 40)])
def test_the_figure_cap_is_read_when_a_report_is_and_within_its_bounds(monkeypatch, raw, read):
    from pipeline import stage1f_figures

    monkeypatch.setenv("FIGURES_MAX_READ", raw)
    assert stage1f_figures._max_figures() == read


# ── Lot B: the figures' provider and model (ADR-0155) ────────────────────────────

VLLM = {"LLM_PROVIDER": "vllm", "VLLM_MODEL": "org/chosen-model"}
FIGURES = {"VISION_PROVIDER": "ollama", "VISION_MODEL": "figure-1452"}
#: The figures' pair a test of which is proved below.
VCHOSEN = llm_choice.Choice("ollama", "figure-1452")


@pytest.fixture()
def listed(monkeypatch):
    """The providers an administrator may choose: ollama and vllm, beside the deployment's own text provider."""
    monkeypatch.setenv("LLM_ADMIN_PROVIDERS", "ollama,vllm")


def _put(db, values: dict, expected: int | None = None) -> int | None:
    """Save `values` as the next revision, as the route does, and answer its number."""
    return admin.save(_conn(db), values, expected_revision=expected, author_id=None, reason="")


def _proof(db, text_pair: llm_choice.Choice | None = None, figures: llm_choice.Choice | None = VCHOSEN, *,
           vision: str = "ok", text: str = "ok", waived: bool | None = None, age_s: int = 0,
           read_with: llm_choice.Choice | None = None) -> None:
    """A finished inference test that asked for `text_pair` and `figures`: its text step answered `text`, its vision
    step `vision`, and `waived` is the probe flag of both steps; `age_s` puts its end that far back.
    `read_with` is the pair the vision step says it used, the one asked for unless given."""
    with _conn(db) as conn:
        conn.execute("DELETE FROM inference_tests")
    asked = it.request_test(text_pair, figures)
    it.take("w-1452")

    def step(status: str, pair: llm_choice.Choice | None) -> dict:
        """A step's answer, with the fields a stored one carries."""
        provider, model = pair or (None, None)
        return {"status": status, "provider": provider, "model": model, "duration_ms": 1, "detail": "",
                "structured": "json_schema", "probe_waived": waived}
    it._write(asked["request_id"], step(text, text_pair), step(vision, read_with or figures), finished=True)
    if age_s:
        with _conn(db) as conn:
            conn.execute("UPDATE inference_tests SET finished_at = "
                         "(finished_at::timestamptz - make_interval(secs => ?))::text", (age_s,))


# ── The combinations of the pair ─────────────────────────────────────────────────

@pytest.mark.parametrize(("values", "refused"), [
    ({}, set()),
    ({"VISION_PROVIDER": "none"}, set()),
    ({"VISION_PROVIDER": "none", "VISION_MODEL": "figure-1452"}, {"VISION_MODEL"}),
    ({"VISION_PROVIDER": "auto"}, set()),
    ({"VISION_PROVIDER": "auto", "VISION_MODEL": "figure-1452"}, set()),
    ({"VISION_PROVIDER": "auto", "VISION_MODEL": ""}, {"VISION_MODEL"}),
    ({"VISION_PROVIDER": "ollama", "VISION_MODEL": "figure-1452"}, set()),
    ({"VISION_PROVIDER": "ollama"}, {"VISION_MODEL"}),
    ({"VISION_MODEL": "figure-1452"}, {"VISION_MODEL"}),
    ({"VISION_PROVIDER": "vllm", "VISION_MODEL": "https://host/figure-1452"}, {"VISION_MODEL"}),
    ({"VISION_PROVIDER": "ollama", "VISION_MODEL": "token=abc123"}, {"VISION_MODEL"}),
    ({"VISION_PROVIDER": "anthropic", "VISION_MODEL": "claude-x"}, set()),
    ({"VISION_PROVIDER": "gemini", "VISION_MODEL": "figure-1452"}, {"VISION_PROVIDER"}),
    ({"VISION_PROVIDER": "mistral", "VISION_MODEL": "figure-1452"}, {"VISION_PROVIDER"}),
    ({"VISION_PROVIDER": 3}, {"VISION_PROVIDER"}),
])
def test_the_figure_pair_is_one_of_the_combinations_the_rules_allow(monkeypatch, values, refused):
    monkeypatch.setenv("LLM_ADMIN_PROVIDERS", "ollama,vllm")
    clean, errors = llm_choice.vision_check(values)
    assert set(errors) == refused
    if not refused:
        assert clean == values


def test_the_figure_keys_are_not_administrable_settings_of_the_registry():
    with pytest.raises(SettingsRejected) as info:
        validate_settings({"VISION_ASSUME_CAPABLE": "1", "VISION_PROVIDER": "auto"})
    assert set(info.value.errors) == {"VISION_ASSUME_CAPABLE"}


def test_an_installation_without_a_figure_setting_asks_for_nothing(db, monkeypatch):
    monkeypatch.setenv("VISION_PROVIDER", "none")
    assert plan(_conn(db), {})["vision_choice_change"] is None
    assert _put(db, {"LLM_TIMEOUT": 200}) == 1
    assert vlm.vision_provider_name() is None


# ── The proof of a pair before it is saved ───────────────────────────────────────

def test_a_figure_pair_no_test_answered_for_is_refused_by_the_preview_and_the_save(db, listed):
    answer = plan(_conn(db), FIGURES)
    assert answer["valid"] is False and "run the inference test" in answer["errors"]["VISION_PROVIDER"]
    assert answer["vision_choice_change"]["new"] == {
        "provider": "ollama", "model": "figure-1452", "source": "revision",
        "figures_provider": "ollama", "figures_model": "figure-1452"}
    with pytest.raises(SettingsRejected):
        _put(db, FIGURES)
    assert _revisions(db) == 0


def test_a_figure_pair_the_vision_step_answered_ok_for_is_saved(db, listed):
    _proof(db, None, VCHOSEN)
    assert _put(db, FIGURES) == 1


@pytest.mark.parametrize("proof", [
    {"figures": None},
    {"text_pair": VCHOSEN, "figures": None},
    {"figures": llm_choice.Choice("ollama", "another-model")},
    {"figures": llm_choice.Choice("vllm", "figure-1452")},
    {"age_s": 901},
    {"vision": "incompatible"},
    {"vision": "not_configured"},
    {"vision": "disabled"},
    {"vision": "egress_refused"},
    {"vision": "timeout"},
    {"vision": "failed"},
    {"waived": True, "vision": "incompatible"},
    # A worker of the previous version ignores the pair asked for and reads the image with the active one.
    {"read_with": llm_choice.Choice("vllm", "active-model")},
    {"read_with": llm_choice.Choice("ollama", "another-model")},
])
def test_a_test_of_something_else_or_not_ok_or_old_proves_no_figure_pair(db, listed, proof):
    _proof(db, **proof)
    with pytest.raises(SettingsRejected) as info:
        _put(db, FIGURES)
    assert "VISION_PROVIDER" in info.value.errors
    assert _revisions(db) == 0


def test_the_refusal_names_the_status_of_the_vision_step(db, listed):
    _proof(db, None, VCHOSEN, vision="incompatible")
    with pytest.raises(SettingsRejected) as info:
        _put(db, FIGURES)
    assert info.value.errors["VISION_PROVIDER"].endswith("(incompatible)")


def test_a_probe_waived_with_an_ok_vision_step_is_a_proof(db, listed):
    _proof(db, None, VCHOSEN, waived=True)
    assert _put(db, FIGURES) == 1


def test_one_test_proves_the_text_and_the_figures_when_it_asks_for_both(db, listed):
    _proof(db, llm_choice.Choice("vllm", "org/chosen-model"), VCHOSEN)
    assert _put(db, {**VLLM, **FIGURES}) == 1


def test_a_text_test_proves_no_figure_pair_and_a_figure_test_no_text_pair(db, listed):
    _proof(db, llm_choice.Choice("vllm", "org/chosen-model"), None)
    with pytest.raises(SettingsRejected) as info:
        _put(db, {**VLLM, **FIGURES})
    assert set(info.value.errors) == {"VISION_PROVIDER"}
    _proof(db, None, VCHOSEN)
    with pytest.raises(SettingsRejected) as info:
        _put(db, {**VLLM, **FIGURES})
    assert set(info.value.errors) == {"LLM_PROVIDER"}


def test_a_change_of_the_text_alone_needs_no_figure_test(db, listed):
    _proof(db, llm_choice.Choice("vllm", "org/chosen-model"), None)
    assert _put(db, VLLM) == 1


@pytest.mark.parametrize("values", [{"VISION_PROVIDER": "none"}, {"VISION_PROVIDER": "auto"}])
def test_none_and_auto_without_a_model_need_no_test(db, listed, values):
    assert _put(db, values) == 1


def test_going_back_to_the_deployment_s_figures_needs_no_test(db, monkeypatch):
    monkeypatch.setenv("VISION_PROVIDER", "ollama")
    monkeypatch.setenv("VISION_MODEL", "figure-1452")
    assert _put(db, {"VISION_PROVIDER": "none"}) == 1
    assert _put(db, {}, 1) == 2


def test_a_text_change_under_auto_warns_that_the_figures_move_and_needs_no_test_of_them(db, listed, monkeypatch):
    """#1450 stays as it was: the figures' own setting did not change, so only the text is proved."""
    monkeypatch.setenv("VISION_MODEL", "figure-1452")
    _proof(db, llm_choice.Choice("vllm", "org/chosen-model"), None, vision="incompatible")
    answer = plan(_conn(db), VLLM)
    assert answer["vision_choice_change"]["new"]["figures_provider"] == "vllm"
    assert answer["valid"], answer["errors"]
    assert any("figures follow the text provider" in w["message"] for w in answer["warnings"])
    assert _put(db, VLLM) == 1


def test_a_withdrawn_vision_provider_stops_neither_the_text_test_nor_the_test_of_the_next_one(db, listed, monkeypatch):
    _proof(db)
    assert _put(db, {**FIGURES, "LLM_TIMEOUT": 240}) == 1
    monkeypatch.setenv("LLM_ADMIN_PROVIDERS", "vllm")                            # ollama is withdrawn
    seen: list[dict] = []
    monkeypatch.setattr(it, "_run_step", lambda step, budget, settings: seen.append(settings) or {"status": "ok"})
    text, figures = llm_choice.Choice("vllm", "org/chosen-model"), llm_choice.Choice("vllm", "org/figures")
    assert it._step_safely("text", 5, text)["status"] == "ok"
    assert it._step_safely("vision", 5, text, figures)["status"] == "ok"
    assert [s.get("VISION_PROVIDER") for s in seen] == [None, "vllm"]
    assert all(s["LLM_TIMEOUT"] == "240" for s in seen)
    # Without a candidate the test is of the active settings, and a new analysis fails on them.
    assert it._step_safely("vision", 5, text)["status"] == "failed"
    assert it._step_safely("text", 5)["status"] == "failed"
    assert len(seen) == 2


# ── A job, the rules of the deployment, and the figures it keeps ────────────────────

def test_the_figure_model_of_the_deployment_never_serves_another_provider(db, fake_queue, monkeypatch):
    monkeypatch.setenv("VISION_MODEL", "deployment-model")
    store_revision(_conn(db), {"VISION_PROVIDER": "auto"}, expected_revision=None, author_id=None)
    _start_job("job-1452-auto")
    admin.apply_job_settings("job-1452-auto")
    assert os.environ["VISION_PROVIDER"] == "auto" and os.environ["VISION_MODEL"] == ""
    with vlm.vision_choice(("auto", "")):
        assert vlm._vision_model_name() == ""


def test_a_job_keeps_the_figures_it_was_submitted_with(db, fake_queue, listed):
    _proof(db, None, VCHOSEN)
    _put(db, FIGURES)
    _start_job("job-1452-figures")
    _put(db, {"VISION_PROVIDER": "none"}, 1)
    admin.apply_job_settings("job-1452-figures")
    assert (os.environ["VISION_PROVIDER"], os.environ["VISION_MODEL"]) == ("ollama", "figure-1452")


def test_a_figure_provider_no_longer_allowed_fails_the_job_and_reads_no_figure(db, fake_queue, listed, monkeypatch):
    _proof(db, None, VCHOSEN)
    _put(db, FIGURES)
    _start_job("job-1452-withdrawn")
    monkeypatch.setenv("LLM_ADMIN_PROVIDERS", "vllm")
    monkeypatch.setattr(vlm, "_resolve_backend", lambda *args, **kwargs: pytest.fail("no figure may be read"))
    with pytest.raises(SettingsRejected) as info:
        admin.apply_job_settings("job-1452-withdrawn")
    assert set(info.value.errors) == {"VISION_PROVIDER"}
    assert "LLM_ADMIN_PROVIDERS" in info.value.errors["VISION_PROVIDER"]


def test_the_withdrawn_figure_provider_is_the_diagnostic_s_vision_status(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "vllm")
    monkeypatch.setenv("LLM_ADMIN_PROVIDERS", "vllm")
    with vlm.vision_choice(("anthropic", "claude-x")):
        assert llm_diagnostic._vision_status(probe=False)["status"] == "withdrawn"


def test_the_figure_settings_read_the_figure_provider_of_the_revision(monkeypatch):
    ollama = {item["key"]: item for item in effective_settings(
        {"VISION_PROVIDER": "ollama", "VISION_MODEL": "figure-1452"}, environ={})}
    assert ollama["VISION_CONCURRENCY"]["has_effect"] is True
    anthropic = {item["key"]: item for item in effective_settings(
        {"VISION_PROVIDER": "anthropic", "VISION_MODEL": "claude-x"}, environ={"VISION_CONCURRENCY": "4"})}
    assert anthropic["VISION_CONCURRENCY"]["has_effect"] is False


def test_a_figure_setting_with_no_effect_for_the_revision_s_provider_is_warned(db, listed):
    warnings = plan(_conn(db), {"VISION_CONCURRENCY": 4, "VISION_PROVIDER": "anthropic",
                                "VISION_MODEL": "claude-x"})["warnings"]
    assert {"key": "VISION_CONCURRENCY", "message": "has no effect with the anthropic vision provider"} in warnings


def test_a_remote_figure_provider_is_announced_before_the_save(db, listed):
    warnings = plan(_conn(db), {"VISION_PROVIDER": "anthropic", "VISION_MODEL": "claude-x"})["warnings"]
    remote = [w["message"] for w in warnings if w["key"] == "VISION_PROVIDER"]
    assert len(remote) == 1 and "remote provider" in remote[0] and "TLP:CLEAR or TLP:GREEN" in remote[0]


# ── The backend and the context of the figures (never os.environ of a long-lived process) ──────────

def test_the_figure_choice_of_a_context_replaces_the_process_environment(monkeypatch):
    monkeypatch.setenv("VISION_PROVIDER", "anthropic")
    monkeypatch.setenv("VISION_MODEL", "deployment-model")
    with vlm.vision_choice(("ollama", "figure-1452")):
        assert (vlm._setting(), vlm._vision_model_name()) == ("ollama", "figure-1452")
    assert (vlm._setting(), vlm._vision_model_name()) == ("anthropic", "deployment-model")
    assert os.environ["VISION_MODEL"] == "deployment-model"


def test_the_cached_backend_and_diagnostic_of_another_figure_choice_are_not_served(monkeypatch):
    built: list[str] = []

    class FakeBackend:
        """A vision backend that is available and keeps the model it was built with."""

        def __init__(self, provider, base, model, **kwargs):
            self.name, self.model, self.max_concurrency = provider, model, 1
            built.append(model)

        def available(self):
            """Always available: the cache is what this test is about."""
            return True

    monkeypatch.setattr(vlm, "OpenAICompatVisionBackend", FakeBackend)
    monkeypatch.setenv("VISION_PROVIDER", "vllm")
    monkeypatch.setenv("VISION_MODEL", "deployment-model")
    with vlm.vision_choice(("ollama", "figure-1452")):
        assert vlm.get_backend().model == "figure-1452"
        assert vlm.get_backend().model == "figure-1452"        # kept for the choice it was resolved from
        key_a = llm_diagnostic._env_key()
    assert vlm.get_backend().model == "deployment-model"
    with vlm.vision_choice(("ollama", "other-figure")):
        assert llm_diagnostic._env_key() != key_a
    assert built == ["figure-1452", "deployment-model"]


def test_the_vision_step_of_the_worker_reads_the_figure_with_the_pair_it_was_given(monkeypatch):
    code = "WWWWWW"
    monkeypatch.setattr(it, "_new_code", lambda: code)
    monkeypatch.setenv("VISION_PROVIDER", "ollama")
    monkeypatch.setenv("VISION_MODEL", "figure-1452")
    seen: list[str] = []

    class FakeBackend:
        """A backend that reads the code it was sent in the figure."""

        model = "figure-1452"
        last_error = None
        last_at_ceiling = False

        def read_figure(self, png, prompt=None, max_tokens=None):
            """The code, as the figure shows it."""
            return vlm.FigureRead(kind="table", verbatim_text=[code], edges=[], iocs=[], provider="ollama",
                                  model=self.model, elapsed_s=0.1)

    def resolve(timeout_s=None):
        """The backend of the pair the child's environment names."""
        seen.append(vlm._vision_model_name())
        return FakeBackend(), "", True

    class Pipe:
        """The child's pipe: it keeps nothing, the test reads the step it returns."""

        def send(self, message):
            """Nothing to keep."""

    monkeypatch.setattr(vlm, "_resolve_backend", resolve)
    step = it._vision_step(Pipe(), 5)
    assert (step["status"], step["provider"], step["model"]) == ("ok", "ollama", "figure-1452")
    assert seen == ["figure-1452"]


def test_the_worker_refuses_a_figure_provider_it_does_not_allow_and_sends_nothing(db, monkeypatch):
    monkeypatch.setenv("LLM_ADMIN_PROVIDERS", "vllm")
    monkeypatch.setattr(it, "_run_step", lambda *args: pytest.fail("nothing may be sent"))
    step = it._step_safely("vision", 5, None, VCHOSEN)
    assert (step["status"], step["provider"], step["model"]) == ("not_allowed", "ollama", "figure-1452")


def test_the_vision_candidate_is_the_pair_the_vision_step_runs_with(db, monkeypatch, listed):
    seen: list[dict] = []
    monkeypatch.setattr(it, "_run_step", lambda step, budget, settings: seen.append(settings) or {"status": "ok"})
    it._step_safely("vision", 5, None, VCHOSEN)
    it._step_safely("text", 5, None, VCHOSEN)
    assert seen == [{"VISION_PROVIDER": "ollama", "VISION_MODEL": "figure-1452"}, {}]


# ── The routes: the answers, the test request, the TLP rule, who may ask ───────────────

def test_the_settings_route_answers_the_figure_choice_and_its_source(temp_db_client, listed, monkeypatch):
    body = temp_db_client.get("/api/settings/llm").json()
    assert body["vision_choice"] == {
        "provider": "auto", "model": None, "source": "deployment", "deployment_provider": "auto",
        "deployment_model": None, "allowed": ["anthropic", "ollama", "vllm"], "refused": False}
    monkeypatch.setenv("VISION_PROVIDER", "ollama")
    monkeypatch.setenv("VISION_MODEL", "figure-1452")
    assert temp_db_client.get("/api/settings/llm").json()["vision_choice"] == {
        "provider": "ollama", "model": "figure-1452", "source": "deployment", "deployment_provider": "ollama",
        "deployment_model": "figure-1452", "allowed": ["anthropic", "ollama", "vllm"], "refused": False}


def test_the_preview_route_refuses_a_figure_pair_without_a_test_and_shows_the_change(temp_db_client, listed):
    answer = temp_db_client.post("/api/settings/llm/preview", json={"values": FIGURES}).json()
    assert answer["valid"] is False and "VISION_PROVIDER" in answer["errors"]
    assert answer["vision_choice_change"]["new"]["provider"] == "ollama"


@pytest.mark.parametrize("role", ["reader", "analyst"])
def test_only_an_administrator_previews_or_saves_the_figures(auth_client, db, make_user, sign_in, role):
    headers = sign_in(make_user(role))
    assert auth_client.post("/api/settings/llm/preview", headers=headers,
                            json={"values": FIGURES}).status_code == 403
    assert auth_client.put("/api/settings/llm", headers=headers, json={
        "values": FIGURES, "expected_revision": None, "reason": ""}).status_code == 403
    assert _revisions(db) == 0


def test_the_test_route_takes_a_figure_pair_and_an_old_body_still_works(auth_client, db, make_user, sign_in,
                                                                      monkeypatch, listed):
    monkeypatch.setattr(it, "worker_running", lambda: True)
    headers = sign_in(make_user("admin"))
    old = {"provider": "vllm", "model": "org/chosen-model"}
    assert auth_client.post("/api/llm/inference-test", headers=headers, json=old).status_code == 202
    assert auth_client.get("/api/llm/inference-test", headers=headers).json()["vision_candidate"] is None
    with _conn(db) as conn:
        conn.execute("DELETE FROM inference_tests")
    refused = auth_client.post("/api/llm/inference-test", headers=headers,
                               json={"provider": "vllm", "model": "org/chosen-model", "vision_model": "figure-1452"})
    assert refused.status_code == 422
    assert it.status()["state"] == "none"
    body = {**old, "vision_provider": "ollama", "vision_model": "figure-1452"}
    assert auth_client.post("/api/llm/inference-test", headers=headers, json=body).status_code == 202
    status = auth_client.get("/api/llm/inference-test", headers=headers).json()
    assert status["vision_candidate"] == {"provider": "ollama", "model": "figure-1452"}
    assert status["candidate"] == {"provider": "vllm", "model": "org/chosen-model"}


def test_the_test_route_refuses_a_figure_provider_the_deployment_does_not_allow(auth_client, db, make_user, sign_in,
                                                                             monkeypatch):
    monkeypatch.setattr(it, "worker_running", lambda: True)
    headers = sign_in(make_user("admin"))
    for vision in ({"vision_provider": "ollama", "vision_model": "figure-1452"},
                   {"vision_provider": "none"}, {"vision_provider": "auto", "vision_model": "figure-1452"}):
        body = {"provider": "anthropic", "model": "claude-x", **vision}
        assert auth_client.post("/api/llm/inference-test", headers=headers, json=body).status_code == 422
    assert it.status()["state"] == "none"


def test_the_tlp_rule_follows_the_figure_provider(temp_db_client, db, listed):
    store_revision(_conn(db), {"VISION_PROVIDER": "anthropic", "VISION_MODEL": "claude-x"},
                   expected_revision=None, author_id=None)
    assert temp_db_client.get("/api/llm/egress", params={"tlp": "AMBER"}).json()["figures"]["allowed"] is False
    store_revision(_conn(db), {"VISION_PROVIDER": "ollama", "VISION_MODEL": "figure-1452"},
                   expected_revision=1, author_id=None)
    assert temp_db_client.get("/api/llm/egress", params={"tlp": "AMBER"}).json()["figures"]["allowed"] is True


@pytest.mark.parametrize("name", ["VISION_PROVIDER", "VISION_MODEL"])
def test_a_restore_leaves_out_the_figure_pair_together(db, listed, name):
    _proof(db, None, VCHOSEN)
    _put(db, {**FIGURES, "LLM_TIMEOUT": 200})
    _put(db, {}, 1)
    with _conn(db) as conn:
        conn.execute("DELETE FROM inference_tests")
    with pytest.raises(SettingsRejected):
        admin.restore(_conn(db), 1, leave_out=[], expected_revision=2, author_id=None, reason="")
    written = admin.restore(_conn(db), 1, leave_out=[name], expected_revision=2, author_id=None, reason="")
    assert written.after == {"LLM_TIMEOUT": "200"}


def test_the_history_names_the_figure_keys_as_administrable():
    changes = admin.diff_values({}, {"VISION_PROVIDER": "ollama", "VISION_MODEL": "figure-1452"})
    assert {change["key"]: change["administrable"] for change in changes} == {
        "VISION_PROVIDER": True, "VISION_MODEL": True}


# ── The record of a rebuild, and the schema ────────────────────────────────────────────

def test_the_record_of_a_rebuild_names_the_figures_it_used():
    from api.run_config import build_record

    with vlm.vision_choice(("ollama", "figure-1452")):
        record = build_record(None, kind="finalize")
    assert (record["env"]["VISION_PROVIDER"], record["env"]["VISION_MODEL"]) == ("ollama", "figure-1452")


def test_the_migration_adds_the_figure_columns_and_a_test_reads_them_back(db):
    assert it.request_test(None, VCHOSEN) is not None
    assert it.status()["vision_candidate"] == {"provider": "ollama", "model": "figure-1452"}
    assert it.status()["candidate"] is None
    assert _conn(db).execute("SELECT candidate_vision_provider FROM inference_tests").fetchone()[0] == "ollama"


def test_a_language_installed_after_the_first_probe_is_seen_by_the_next_one(tesseract, monkeypatch):
    monkeypatch.setenv("OCR_LANG", "deu")
    assert llm_diagnostic._ocr_state(True)["status"] == "language_missing"
    tesseract["installed"].append("deu")
    assert llm_diagnostic._ocr_state(True)["status"] == "ok"
