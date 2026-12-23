"""#1450 — choose the provider and the model of the text among those the deployment allows (ADR-0152).

What is pinned here:
- the deployment decides which providers may be chosen; a revision holds the pair or nothing, never an address
  or a key, and a model name is checked before it is stored;
- a new pair is saved only after a worker's test of that very pair passed, less than 15 minutes ago; going back
  to the deployment's own pair never needs a test; a restore follows the same rule;
- an analysis asks the model of the revision it was submitted with, in its process and in its later rebuilds;
- a provider the deployment no longer allows fails the analysis: no other provider takes its place;
- the TLP rule applies to the provider chosen, not to the deployment's.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import api.admin_settings as admin
from api import inference_test as it
from api import llm_choice
from api.admin_settings import SettingsRejected, plan, save, store_revision, validate_settings
from api.llm_choice import Choice
from api.paths import uploads_dir
from api.routes._common import start_job
from pipeline import egress, llm_diagnostic, stage3_llm, vlm
from pipeline.stage3_llm import text_choice

REPO = Path(__file__).resolve().parent.parent
MODEL = "org/chosen-model"
VLLM = {"LLM_PROVIDER": "vllm", "VLLM_MODEL": MODEL}
CHOSEN = Choice("vllm", MODEL)
#: Not a real credential: a value that must never leave the process.
FAKE_KEY = "ctp-fake-KEY-1450dddd"

_ENV_VARS = (
    "LLM_PROVIDER", "LLM_ADMIN_PROVIDERS", "ANTHROPIC_MODEL", "GEMINI_MODEL", "MISTRAL_MODEL", "OLLAMA_MODEL",
    "LMSTUDIO_MODEL", "VLLM_MODEL", "VLLM_BASE_URL", "VLLM_API_KEY", "ANTHROPIC_API_KEY", "MISTRAL_API_KEY",
    "GEMINI_API_KEY", "ANTHROPIC_BASE_URL", "OLLAMA_BASE_URL", "LMSTUDIO_BASE_URL", "VISION_PROVIDER",
    "VISION_MODEL", "VISION_ASSUME_CAPABLE", "STIX_TLP", "LLM_LOCAL_HOSTS", "CTIPARSOR_ROLE",
    "PIPELINE_DISABLED_STAGES", "WORKER_JOB_TIMEOUT", "NO_PROXY", "no_proxy", "HTTPS_PROXY", "HTTP_PROXY",
    "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy", *(spec.key for spec in admin.REGISTRY),
)


@pytest.fixture(autouse=True)
def _egress_open():
    """The real rule, not conftest's allow-all (same name: it overrides that fixture)."""


@pytest.fixture(autouse=True)
def _deployment(monkeypatch):
    """A deployment on Anthropic that also allows vLLM."""
    import api.main  # noqa: F401 — the whole chain first, so the deletions below hold

    for name in _ENV_VARS:
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setenv("LLM_ADMIN_PROVIDERS", "vllm")
    monkeypatch.setattr(admin, "_APPLIED_REVISION", None)
    monkeypatch.setattr(stage3_llm, "_PROVIDER", "anthropic")
    monkeypatch.setattr(stage3_llm, "_vllm_client", None)
    egress._WARNED.clear()
    vlm.reset_backend_cache()
    llm_diagnostic.reset_cache()


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True, exist_ok=True)
    return temp_db


@pytest.fixture()
def fake_queue(monkeypatch):
    monkeypatch.setattr("api.worker.run_pipeline_async", lambda *args, **kwargs: "queued")


@pytest.fixture()
def vllm_server():
    """An OpenAI-style server on 127.0.0.1 that lists MODEL, echoes the test's code and keeps each chat request."""
    chats: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def _send(self, payload: dict) -> None:
            data = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._send({"object": "list", "data": [{"id": MODEL, "object": "model"}]})

        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            chats.append(asked)
            code = json.dumps(asked).partition("field: ")[2][:6]
            self._send({"id": "x", "object": "chat.completion", "created": 0, "model": asked["model"], "choices": [
                {"index": 0, "finish_reason": "stop",
                 "message": {"role": "assistant", "content": json.dumps({"code": code})}}]})

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", chats
    httpd.shutdown()
    httpd.server_close()


def _conn(db):
    return db.get_conn()


def _proof(db, candidate: Choice | None = CHOSEN, *, text: str = "ok", vision: str = "ok",
           age_s: int = 0) -> None:
    """A finished inference test of `candidate`, `age_s` seconds old on the database clock."""
    with _conn(db) as conn:
        conn.execute("DELETE FROM inference_tests")
    asked = it.request_test(candidate)
    it.take("w-1450")
    step = {"provider": "vllm", "model": MODEL, "duration_ms": 1, "detail": "", "structured": "none",
            "probe_waived": None}
    it._write(asked["request_id"], {**step, "status": text}, {**step, "status": vision}, finished=True)
    if age_s:
        with _conn(db) as conn:
            conn.execute("UPDATE inference_tests SET finished_at = "
                         "(finished_at::timestamptz - make_interval(secs => ?))::text", (age_s,))


def _save(db, values: dict, expected: int | None = None) -> int | None:
    return save(_conn(db), values, expected_revision=expected, author_id="a", reason="test")


def _heartbeat(db) -> None:
    with _conn(db) as conn:
        conn.execute(
            "INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, heartbeat_at) "
            "VALUES (?,?,?,?,?,?)", ("w-1450", "worker", 1, "0", db.now_iso(), db.now_iso()))


# ── What may be chosen ──────────────────────────────────────────────────────────

@pytest.mark.parametrize(("listed", "own", "allowed"), [
    ("", "anthropic", ["anthropic"]),
    ("vllm", "anthropic", ["anthropic", "vllm"]),
    (" VLLM , ollama,unknown,, ", "Anthropic", ["anthropic", "ollama", "vllm"]),
    ("anthropic", "not-a-provider", ["anthropic"]),
])
def test_the_deployment_decides_which_providers_may_be_chosen(listed, own, allowed):
    assert llm_choice.allowed_providers({"LLM_ADMIN_PROVIDERS": listed, "LLM_PROVIDER": own}) == allowed


def test_the_pair_is_accepted_whole():
    assert validate_settings({**VLLM, "LLM_TIMEOUT": 200}) == {**VLLM, "LLM_TIMEOUT": "200"}


@pytest.mark.parametrize(("values", "refused"), [
    ({"LLM_PROVIDER": "vllm"}, "VLLM_MODEL"),
    ({"VLLM_MODEL": MODEL}, "VLLM_MODEL"),
    ({"LLM_PROVIDER": "vllm", "OLLAMA_MODEL": MODEL}, "OLLAMA_MODEL"),
    ({**VLLM, "ANTHROPIC_MODEL": "claude-x"}, "ANTHROPIC_MODEL"),
    ({"LLM_PROVIDER": "mistral", "MISTRAL_MODEL": "m"}, "LLM_PROVIDER"),       # known, not allowed here
    ({"LLM_PROVIDER": "VLLM", "VLLM_MODEL": MODEL}, "LLM_PROVIDER"),
    ({"LLM_PROVIDER": ["vllm"], "VLLM_MODEL": MODEL}, "LLM_PROVIDER"),
    ({"LLM_PROVIDER": None, "VLLM_MODEL": MODEL}, "LLM_PROVIDER"),
])
def test_half_a_pair_or_a_provider_not_allowed_is_refused(values, refused):
    with pytest.raises(SettingsRejected) as info:
        validate_settings(values)
    assert refused in info.value.errors


@pytest.mark.parametrize("name", ["LLM_ADMIN_PROVIDERS", "VLLM_BASE_URL", "VLLM_API_KEY", "ANTHROPIC_API_KEY",
                                  "LLM_LOCAL_HOSTS"])
def test_the_list_an_address_and_a_key_stay_in_the_deployment(name):
    with pytest.raises(SettingsRejected) as info:
        validate_settings({name: "x"})
    assert name in info.value.errors


@pytest.mark.parametrize("name", ["claude-sonnet-5-5", "Inferact/Qwen3.8-27B-NVFP4", "llama3.2:8b-q4_K_M",
                                  "/models/qwen", "a", "m" * 200, "org/model@rev+1"])
def test_a_model_name_as_servers_list_them_is_accepted(name):
    assert llm_choice.model_problem(name) is None


@pytest.mark.parametrize("name", ["", " ", "a b", "a\n", "http://host/model", "http:/host", "//host/model",
                                  "../etc/passwd", "m" * 201, "-flag", "é", "a?b=c", "a;b", "user:pass@host",
                                  3, None, True])
def test_anything_else_is_refused(name):
    assert llm_choice.model_problem(name)


# ── A worker answers before the pair is saved ───────────────────────────────────

def test_an_untested_pair_is_refused_by_the_preview_and_by_the_save(db):
    answer = plan(_conn(db), VLLM)
    assert answer["valid"] is False and "run the inference test" in answer["errors"]["LLM_PROVIDER"]
    assert answer["choice_change"]["new"] == {"provider": "vllm", "model": MODEL, "source": "revision"}
    with pytest.raises(SettingsRejected):
        _save(db, VLLM)
    assert _conn(db).execute("SELECT count(*) FROM admin_setting_revisions").fetchone()[0] == 0


def test_a_pair_a_worker_answered_for_is_saved(db):
    _proof(db)
    assert plan(_conn(db), VLLM)["valid"] is True
    assert _save(db, VLLM) == 1


def test_a_text_only_model_may_be_chosen(db):
    _proof(db, vision="incompatible")
    assert _save(db, VLLM) == 1


@pytest.mark.parametrize("proof", [
    {"candidate": None}, {"candidate": Choice("vllm", "another")}, {"candidate": Choice("ollama", MODEL)},
    {"text": "model_absent"}, {"text": "timeout"}, {"text": "egress_refused"}, {"age_s": 901},
])
def test_a_test_of_something_else_failed_or_old_proves_nothing(db, proof):
    _proof(db, **proof)
    with pytest.raises(SettingsRejected) as info:
        _save(db, VLLM)
    assert "LLM_PROVIDER" in info.value.errors


def test_a_test_still_running_proves_nothing(db):
    it.request_test(Choice("vllm", MODEL))
    it.take("w-1450")
    with pytest.raises(SettingsRejected):
        _save(db, VLLM)


def test_the_active_pair_is_not_tested_again_for_another_setting(db):
    _proof(db)
    _save(db, VLLM)
    with _conn(db) as conn:
        conn.execute("DELETE FROM inference_tests")
    assert _save(db, {**VLLM, "LLM_TIMEOUT": 200}, 1) == 2


def test_going_back_to_the_deployment_needs_no_worker(db):
    _proof(db)
    _save(db, VLLM)
    with _conn(db) as conn:
        conn.execute("DELETE FROM inference_tests")
    change = plan(_conn(db), {})["choice_change"]
    assert (change["old"]["provider"], change["new"]["provider"]) == ("vllm", "anthropic")
    assert _save(db, {}, 1) == 2


def test_a_restore_of_another_pair_needs_a_test_too(db):
    _proof(db)
    _save(db, VLLM)
    _save(db, {}, 1)
    with _conn(db) as conn:
        conn.execute("DELETE FROM inference_tests")
    assert admin.restore_plan(_conn(db), 1, [])["valid"] is False
    with pytest.raises(SettingsRejected):
        admin.restore(_conn(db), 1, leave_out=[], expected_revision=2, author_id="a", reason="")
    _proof(db)
    assert admin.restore(_conn(db), 1, leave_out=[], expected_revision=2, author_id="a", reason="").revision == 3


@pytest.mark.parametrize("name", ["LLM_PROVIDER", "VLLM_MODEL"])
def test_a_restore_leaves_out_the_provider_and_its_model_together(db, monkeypatch, name):
    _proof(db)
    _save(db, {**VLLM, "LLM_TIMEOUT": 200})
    _save(db, {}, 1)
    monkeypatch.delenv("LLM_ADMIN_PROVIDERS")
    assert "LLM_PROVIDER" in admin.restore_plan(_conn(db), 1, [])["errors"]
    assert admin.restore_plan(_conn(db), 1, [name])["errors"] == {}
    written = admin.restore(_conn(db), 1, leave_out=[name], expected_revision=2, author_id="a", reason="")
    assert written.after == {"LLM_TIMEOUT": "200"}


def test_a_remote_provider_is_announced_before_the_save(db, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "vllm")
    monkeypatch.setenv("VLLM_BASE_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("LLM_ADMIN_PROVIDERS", "mistral")
    messages = [w["message"] for w in plan(_conn(db), {"LLM_PROVIDER": "mistral", "MISTRAL_MODEL": "m"})["warnings"]]
    assert any("remote provider" in m and "TLP:CLEAR" in m for m in messages)
    assert any("figures follow the text provider" in m for m in messages)


# ── The test of a pair before it is saved ───────────────────────────────────────

def test_the_candidate_is_what_the_server_is_asked_and_the_active_settings_stay(db, monkeypatch, vllm_server):
    url, chats = vllm_server
    monkeypatch.setenv("VLLM_BASE_URL", url)
    store_revision(_conn(db), {"LLM_TEMPERATURE": 0.7}, expected_revision=None, author_id=None)
    step = it._step_safely("text", 20, Choice("vllm", MODEL))
    assert (step["status"], step["provider"], step["model"]) == ("ok", "vllm", MODEL), step
    assert chats[0]["model"] == MODEL and chats[0]["temperature"] == 0.7
    assert "LLM_PROVIDER" not in os.environ


def test_the_worker_checks_its_own_list(db, monkeypatch):
    monkeypatch.setattr(it, "_run_step", lambda *args: pytest.fail("nothing may be sent"))
    assert it._step_safely("text", 5, Choice("mistral", "m"))["status"] == "not_allowed"


def test_a_candidate_is_tested_although_the_active_pair_is_no_longer_allowed(db, monkeypatch):
    store_revision(_conn(db), VLLM, expected_revision=None, author_id=None)
    monkeypatch.setenv("LLM_ADMIN_PROVIDERS", "ollama")
    seen = []
    monkeypatch.setattr(it, "_run_step", lambda step, budget, settings: seen.append(settings) or {"status": "ok"})
    it._step_safely("text", 5, Choice("ollama", "llama3.2"))
    assert seen == [{"LLM_PROVIDER": "ollama", "OLLAMA_MODEL": "llama3.2"}]


def test_the_routes_test_and_save_a_pair(auth_client, db, make_user, sign_in):
    _heartbeat(db)
    headers = sign_in(make_user("admin"))
    pair = {"provider": "vllm", "model": MODEL}
    assert auth_client.post("/api/llm/inference-test", headers=headers, json=pair).status_code == 202
    assert auth_client.get("/api/llm/inference-test", headers=headers).json()["candidate"] == pair
    _proof(db)
    saved = auth_client.put("/api/settings/llm", headers=headers,
                            json={"values": VLLM, "expected_revision": None, "reason": ""})
    assert saved.status_code == 200, saved.text
    choice = saved.json()["choice"]
    assert (choice["provider"], choice["model"], choice["source"]) == ("vllm", MODEL, "revision")
    assert (choice["deployment_provider"], choice["allowed"]) == ("anthropic", ["anthropic", "vllm"])
    assert choice["model_keys"] == {"anthropic": "ANTHROPIC_MODEL", "vllm": "VLLM_MODEL"}
    history = auth_client.get("/api/settings/llm/revisions", headers=headers).json()["revisions"][0]
    assert {c["key"]: (c["new_value"], c["administrable"]) for c in history["changes"]} == {
        "LLM_PROVIDER": ("vllm", True), "VLLM_MODEL": (MODEL, True)}


@pytest.mark.parametrize("body", [
    {"provider": "mistral", "model": "m"}, {"provider": "nope", "model": "m"}, {"provider": "vllm", "model": "a b"},
    {"provider": "vllm", "model": "http://evil/x"}, {"provider": "vllm"}, {"provider": "vllm", "model": MODEL,
                                                                          "base_url": "http://evil"}])
def test_a_candidate_the_deployment_does_not_allow_is_refused(auth_client, db, make_user, sign_in, body):
    _heartbeat(db)
    response = auth_client.post("/api/llm/inference-test", headers=sign_in(make_user("admin")), json=body)
    assert response.status_code == 422
    assert _conn(db).execute("SELECT count(*) FROM inference_tests").fetchone()[0] == 0


def test_only_an_administrator_tests_or_saves_a_pair(auth_client, db, make_user, sign_in):
    _heartbeat(db)
    _proof(db)
    for role in ("reader", "analyst"):
        headers = sign_in(make_user(role))
        assert auth_client.post("/api/llm/inference-test", headers=headers,
                                json={"provider": "vllm", "model": MODEL}).status_code == 403
        assert auth_client.put("/api/settings/llm", headers=headers, json={
            "values": VLLM, "expected_revision": None, "reason": ""}).status_code == 403


def test_a_save_that_changes_the_pair_asks_for_a_new_diagnostic(auth_client, db, make_user, sign_in, monkeypatch):
    asked = []
    monkeypatch.setattr("api.routes.admin_settings.ask_for_diagnostic", lambda: asked.append(1))
    headers = sign_in(make_user("admin"))
    _proof(db)
    for revision, values in ((None, {"LLM_TIMEOUT": 200}), (1, VLLM), (2, {**VLLM, "LLM_TIMEOUT": 200})):
        assert auth_client.put("/api/settings/llm", headers=headers, json={
            "values": values, "expected_revision": revision, "reason": ""}).status_code == 200
    assert asked == [1]


# ── The pair an analysis uses ───────────────────────────────────────────────────

_JOB = r"""
import json, sys
import api.db as db
db.DATABASE_URL, db._PG_SCHEMA = sys.argv[1], sys.argv[2]
db.reset_connections()
from api.admin_settings import SettingsRejected, apply_job_settings
try:
    apply_job_settings(sys.argv[3])
except SettingsRejected as exc:
    print("REFUSED " + json.dumps(exc.errors)); raise SystemExit
assert "pipeline.stage3_llm" not in sys.modules
from pipeline import stage3_llm
stage3_llm._call_llm("system", "user")
print("USED " + json.dumps([stage3_llm.text_provider(), stage3_llm.provider_model()]))
"""


def _analyse(db, job_id: str) -> str:
    done = subprocess.run([sys.executable, "-c", _JOB, db.DATABASE_URL, db._PG_SCHEMA, job_id], cwd=REPO,
                          capture_output=True, text=True, timeout=120, env={**os.environ, "PYTHONPATH": str(REPO)})
    lines = [line for line in done.stdout.splitlines() if line.startswith(("USED ", "REFUSED "))]
    assert lines, done.stderr[-1500:]
    return lines[-1]


def _start(db, job_id: str) -> None:
    path = uploads_dir() / f"{job_id}.txt"
    path.write_text("a report", encoding="utf-8")
    start_job(job_id, path, "r.txt", None, None)


def test_a_new_analysis_asks_the_chosen_model_and_an_earlier_one_keeps_its_own(
        db, fake_queue, monkeypatch, vllm_server):
    url, chats = vllm_server
    monkeypatch.setenv("VLLM_BASE_URL", url)
    _proof(db)
    _save(db, VLLM)
    _start(db, "job-first")
    _proof(db, Choice("vllm", "org/second"))
    _save(db, {"LLM_PROVIDER": "vllm", "VLLM_MODEL": "org/second"}, 1)
    _start(db, "job-second")
    assert _analyse(db, "job-second") == 'USED ["vllm", "org/second"]'
    assert _analyse(db, "job-first") == f'USED ["vllm", "{MODEL}"]'
    assert [chat["model"] for chat in chats] == ["org/second", MODEL]


def test_a_provider_no_longer_allowed_fails_the_analysis_and_is_not_replaced(db, fake_queue, monkeypatch):
    _proof(db)
    _save(db, VLLM)
    _start(db, "job-withdrawn")
    monkeypatch.delenv("LLM_ADMIN_PROVIDERS")
    answer = _analyse(db, "job-withdrawn")
    assert answer.startswith("REFUSED") and "LLM_ADMIN_PROVIDERS" in answer


@pytest.mark.parametrize(("stored", "expected"), [
    (None, (None, False)), ("{}", (None, False)), ('{"LLM_TIMEOUT": "200"}', (None, False)),
    (json.dumps(VLLM), (Choice("vllm", MODEL), False)),
    ('{"LLM_PROVIDER": "mistral", "MISTRAL_MODEL": "m"}', (None, True)), ("not json", (None, True)),
    ("[]", (None, True))])
def test_a_rebuild_reads_the_pair_the_analysis_was_submitted_with(stored, expected):
    assert llm_choice.frozen_choice(stored) == expected


@pytest.mark.parametrize(("settings", "used", "long_distance"), [
    (VLLM, ("vllm", MODEL), True),
    (None, ("anthropic", stage3_llm._DEFAULT_ANTHROPIC_MODEL), True),
    ({"LLM_PROVIDER": "mistral", "MISTRAL_MODEL": "m"}, ("anthropic", stage3_llm._DEFAULT_ANTHROPIC_MODEL), False)])
def test_the_rebuild_asks_that_pair_or_nothing(db, monkeypatch, settings, used, long_distance):
    from api import worker

    with _conn(db) as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, tlp_level, pap_level, "
                     "pipeline_mode, created_at, updated_at, settings_revision, settings_json) VALUES "
                     "('job-r', 'r.txt', 'completed', 'a report', 'CLEAR', 'CLEAR', 'full', ?, ?, ?, ?)",
                     (db.now_iso(), db.now_iso(), 1 if settings else None, json.dumps(settings) if settings else None))
    seen = []

    class Stop(Exception):
        pass

    def build(*args, **kwargs):
        seen.append(((stage3_llm.text_provider(), stage3_llm.provider_model()), kwargs["long_distance"]))
        raise Stop

    monkeypatch.setattr(worker, "build_bundle", build)
    with pytest.raises(Stop):
        worker.re_run_final_stages("job-r", quick=True)
    assert seen == [(used, long_distance)]


def test_the_record_of_a_rebuild_names_the_pair_it_used():
    from api.run_config import build_record

    with text_choice(("vllm", MODEL)):
        record = build_record(None, kind="finalize")
    assert (record["env"]["LLM_PROVIDER"], record["env"]["VLLM_MODEL"]) == ("vllm", MODEL)
    assert MODEL in record["manifest"]["llm"]["model"]
    assert build_record(None, kind="finalize")["env"].get("VLLM_MODEL") is None


def test_a_finalize_stores_the_pair_of_its_analysis(db):
    from api import worker

    with _conn(db) as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, tlp_level, pap_level, "
                     "pipeline_mode, created_at, updated_at, settings_revision, settings_json) VALUES "
                     "('job-f', 'r.txt', 'completed', 'a report', 'CLEAR', 'CLEAR', 'full', ?, ?, 1, ?)",
                     (db.now_iso(), db.now_iso(), json.dumps(VLLM)))
    worker.re_run_final_stages("job-f", quick=True)
    stored = _conn(db).execute("SELECT bundle_build_json FROM jobs WHERE id = 'job-f'").fetchone()[0]
    assert MODEL in json.loads(stored)["manifest"]["llm"]["model"]


# ── The context: provider, model, TLP, figures ──────────────────────────────────

def test_the_context_replaces_the_process_pair_and_ends():
    with text_choice(("vllm", MODEL)):
        assert (stage3_llm.text_provider(), stage3_llm.provider_model()) == ("vllm", MODEL)
        assert stage3_llm.provider_model("anthropic") == stage3_llm._DEFAULT_ANTHROPIC_MODEL
        assert vlm._text_provider() == "vllm"
        assert vlm._default_model("vllm") == MODEL
    assert (stage3_llm.text_provider(), vlm._text_provider()) == ("anthropic", "anthropic")


def test_the_tlp_rule_follows_the_chosen_provider(auth_client, db, make_user, sign_in, monkeypatch):
    monkeypatch.setenv("VLLM_BASE_URL", "http://127.0.0.1:9")
    headers = sign_in(make_user("admin"))
    before = auth_client.get("/api/llm/egress?tlp=AMBER", headers=headers).json()["text"]
    _proof(db)
    _save(db, VLLM)
    after = auth_client.get("/api/llm/egress?tlp=AMBER", headers=headers).json()["text"]
    assert (before["allowed"], after["allowed"]) == (False, True)
    assert after["provider"] == "vllm"


def test_the_diagnostic_lists_the_allowed_providers_and_calls_only_the_local_one(monkeypatch, vllm_server):
    url, _ = vllm_server
    monkeypatch.setenv("VLLM_BASE_URL", url)
    monkeypatch.setenv("VLLM_API_KEY", FAKE_KEY)
    answer = llm_diagnostic.diagnostic(fresh=True)
    choices = {c["provider"]: c for c in answer["choices"]}
    assert sorted(choices) == ["anthropic", "vllm"]
    assert choices["vllm"]["local"] is True and choices["vllm"]["model_probe"]["available_models"] == [MODEL]
    assert choices["anthropic"]["local"] is False and choices["anthropic"]["model_probe"]["probed"] is False
    assert "ANTHROPIC_API_KEY" in " ".join(choices["anthropic"]["missing"])
    assert FAKE_KEY not in json.dumps(answer)


def test_a_withdrawn_provider_is_shown_as_what_new_analyses_fail_on(auth_client, db, make_user, sign_in, monkeypatch):
    monkeypatch.setenv("VLLM_BASE_URL", "http://127.0.0.1:9")
    _proof(db)
    _save(db, VLLM)
    monkeypatch.delenv("LLM_ADMIN_PROVIDERS")
    headers = sign_in(make_user("admin"))
    llm = auth_client.get("/api/llm/diagnostic", headers=headers).json()
    assert (llm["provider"], llm["provider_configured"], llm["stage3"]["would_run"]) == ("vllm", False, False)
    assert "LLM_ADMIN_PROVIDERS" in llm["missing"]
    assert auth_client.get("/api/llm/egress?tlp=AMBER", headers=headers).json()["text"]["provider"] == "vllm"
    settings = auth_client.get("/api/settings/llm", headers=headers).json()
    assert settings["choice"]["refused"] is True and settings["choice"]["allowed"] == ["anthropic"]
    back = auth_client.put("/api/settings/llm", headers=headers,
                           json={"values": {}, "expected_revision": 1, "reason": ""})
    assert back.status_code == 200 and back.json()["choice"]["refused"] is False


def test_the_probe_thread_reads_the_context_pair(monkeypatch, vllm_server):
    monkeypatch.setenv("VLLM_BASE_URL", vllm_server[0])
    with text_choice(("vllm", MODEL)):
        answer = llm_diagnostic.diagnostic(fresh=True)
    assert (answer["provider"], answer["model"], answer["model_probe"]["status"]) == ("vllm", MODEL, "ok")


def test_the_cached_diagnostic_of_another_pair_is_not_served(monkeypatch):
    first = llm_diagnostic.diagnostic()
    with text_choice(("vllm", MODEL)):
        second = llm_diagnostic.diagnostic()
    assert (first["provider"], second["provider"]) == ("anthropic", "vllm")
