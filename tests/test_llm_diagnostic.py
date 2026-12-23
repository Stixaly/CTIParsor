"""GET /api/llm/diagnostic (ADR-0112, issue #939) and the run config of
GET /api/jobs/{id} (ADR-0094 item 13 read from the interface).

No network and no LLM: the local-server probes are monkeypatched, the hosted
providers are never called (asserted).
"""
import json
import urllib.error

import pytest

from pipeline import egress


@pytest.fixture(autouse=True)
def _egress_open():
    """The real rule, not conftest's allow-all (same name: it overrides that fixture)."""


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    # Several modules call load_dotenv() at import (api.db, pipeline.stage3_llm,
    # and what api.main pulls in), which fills os.environ from a .env found above
    # the checkout.  Import the whole chain FIRST, then delete, so the deletions
    # hold when temp_db_client later imports api.main.  The test process's
    # environment is the only one read here — no .env file is ever opened by
    # this module.
    import api.main  # noqa: F401

    for var in ("LLM_PROVIDER", "LLM_LOCAL_HOSTS", "STIX_TLP", "VLLM_BASE_URL", "OLLAMA_BASE_URL",
                "LMSTUDIO_BASE_URL", "ANTHROPIC_BASE_URL", "VLLM_MODEL", "VISION_PROVIDER", "VISION_MODEL",
                "VISION_ASSUME_CAPABLE", "PIPELINE_DISABLED_STAGES", "ANTHROPIC_API_KEY", "GEMINI_API_KEY",
                "MISTRAL_API_KEY", "VLLM_API_KEY", "ANTHROPIC_MODEL", "GEMINI_MODEL", "MISTRAL_MODEL",
                "OLLAMA_MODEL", "LMSTUDIO_MODEL", "NO_PROXY", "no_proxy",
                *(v for p in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY") for v in (p, p.lower()))):
        monkeypatch.delenv(var, raising=False)
    egress._WARNED.clear()
    from pipeline import llm_diagnostic
    llm_diagnostic.reset_cache()


def _provider(monkeypatch, name, **env):
    monkeypatch.setattr("pipeline.stage3_llm._PROVIDER", name)
    monkeypatch.setenv("LLM_PROVIDER", name)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    from pipeline import llm_diagnostic
    llm_diagnostic.reset_cache()


def _get(temp_db_client):
    resp = temp_db_client.get("/api/llm/diagnostic")
    assert resp.status_code == 200
    return resp


# ── a fresh install: anthropic as shipped, no key, default AMBER ─────────────

def test_a_fresh_install_reports_no_llm_and_why(temp_db_client, monkeypatch):
    _provider(monkeypatch, "anthropic")
    body = _get(temp_db_client).json()

    assert body["provider"] == "anthropic"
    assert body["model"] == "claude-sonnet-5-5"
    assert body["provider_configured"] is False
    assert body["missing"] == ["ANTHROPIC_API_KEY"]

    # The model is not probed: the provider is not configured, and it is hosted anyway.
    assert body["model_probe"] == {"probed": False, "reachable": None,
                                   "detail": "not probed: the provider is not configured (missing: ANTHROPIC_API_KEY)",
                                   "status": "not_probed", "timeout_s": None, "available_models": [],
                                   "suggestion": None}

    # Figures follow the text provider under `auto`; with no key the probe cannot pass.
    assert body["vision"]["provider"] == "anthropic"
    assert body["vision"]["image_probe"] is False
    assert body["vision"]["probed"] is False
    assert body["vision"]["reason"] == "no ANTHROPIC_API_KEY"

    # The default marking AMBER is refused to the hosted provider.
    assert body["egress"]["tlp"] == "AMBER"
    assert body["egress"]["text"]["allowed"] is False
    assert body["egress"]["text"]["host"] == "api.anthropic.com"
    assert body["egress"]["figures"]["allowed"] is False

    assert body["stage3"]["would_run"] is False
    assert body["stage3"]["provider_ready"] is False
    assert body["stage3"]["egress_allowed"] is False
    assert any("ANTHROPIC_API_KEY" in r for r in body["stage3"]["reasons"])
    assert any(r.startswith("TLP:AMBER forbids") for r in body["stage3"]["reasons"])
    assert body["configuration_doc"] == "docs/configuration.md#qualified-for-10"


def test_the_diagnostic_never_returns_a_secret(temp_db_client, monkeypatch):
    _provider(monkeypatch, "anthropic", ANTHROPIC_API_KEY="sk-ant-SECRETVALUE", STIX_TLP="GREEN")
    raw = _get(temp_db_client).text

    assert "sk-ant" not in raw
    assert "SECRETVALUE" not in raw
    assert "://" not in raw          # no base URL of any provider
    body = json.loads(raw)
    # Configured now, and the default marking GREEN may go: Stage 3 would run.
    assert body["provider_configured"] is True
    assert body["missing"] == []
    assert body["stage3"]["would_run"] is True
    assert body["stage3"]["reasons"] == []
    # Hosted: still not probed from the diagnostic.
    assert body["model_probe"]["probed"] is False
    assert body["model_probe"]["reachable"] is None
    assert body["vision"]["image_probe"] is None     # hosted with a key: not probed here


# ── a local vLLM: probed, and the probe answer carries no URL ─────────────────

def test_a_local_vllm_is_probed_and_answers(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="Inferact/Qwen3.8-27B-NVFP4")
    calls = []

    def fake_served(base_url, auth_header, timeout):
        calls.append(base_url)
        return ["Inferact/Qwen3.8-27B-NVFP4", "other-model"]

    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", fake_served)
    body = _get(temp_db_client).json()

    assert body["provider_configured"] is True        # vllm needs no key
    assert body["missing"] == []
    assert body["model_probe"] == {"probed": True, "reachable": True, "detail": "", "status": "ok",
                                   "timeout_s": 3.0, "available_models": ["Inferact/Qwen3.8-27B-NVFP4", "other-model"],
                                   "suggestion": None}
    assert calls == ["http://127.0.0.1:8000"]
    # AMBER may go to a local server: Stage 3 would run.
    assert body["egress"]["text"] == {"tlp": "AMBER", "provider": "vllm", "host": "127.0.0.1",
                                      "local": True, "allowed": True, "reason": ""}
    assert body["stage3"]["would_run"] is True
    assert json.dumps(body).count("://") == 0        # the base URL is nowhere in the answer


def test_a_local_server_that_does_not_serve_the_model(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="wrong-model")
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda base, auth, timeout: ["someone-else"])
    body = _get(temp_db_client).json()
    assert body["model_probe"] == {"probed": True, "reachable": False,
                                   "detail": "the server does not list wrong-model at /v1/models",
                                   "status": "model_absent", "timeout_s": 3.0, "available_models": ["someone-else"],
                                   "suggestion": None}
    # The provider is configured and local, so Stage 3 would still run: the run's
    # stage report is what records the model mismatch (a 404 on every call).
    assert body["stage3"]["would_run"] is True


def test_a_local_server_that_does_not_answer(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:9", VLLM_MODEL="m")

    def boom(base, auth, timeout):
        raise urllib.error.URLError(f"connection refused to {base}")

    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", boom)
    raw = _get(temp_db_client).text
    body = json.loads(raw)
    assert body["model_probe"]["probed"] is True
    assert body["model_probe"]["reachable"] is False
    assert body["model_probe"]["detail"] == "URLError on /v1/models"
    assert "127.0.0.1:9" not in raw and "://" not in raw   # the failing URL is not leaked


def test_the_image_probe_of_a_local_vision_server(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="vlm")

    class Backend:
        unavailable_reason = ""

        def __init__(self, ok):
            self.ok = ok
            if not ok:
                self.unavailable_reason = "the model reports no image input"

        def available(self):
            return self.ok

    monkeypatch.setattr("pipeline.vlm._resolve_backend",
                        lambda timeout_s=None: (Backend(True), "", True))
    body = _get(temp_db_client).json()
    assert body["vision"] == {"provider": "vllm", "model": "vlm", "image_probe": True,
                              "probed": True, "waived": False, "reason": "", "model_source": "VLLM_MODEL",
                              "status": "ok", "timeout_s": 10.0, "available_models": [], "suggestion": None}

    monkeypatch.setattr("pipeline.vlm._resolve_backend",
                        lambda timeout_s=None: (Backend(False), "", True))
    from pipeline import llm_diagnostic
    llm_diagnostic.reset_cache()
    body = _get(temp_db_client).json()
    assert body["vision"]["image_probe"] is False
    assert body["vision"]["reason"] == "the model reports no image input"


def test_no_vision_backend_and_a_waived_probe(temp_db_client, monkeypatch):
    _provider(monkeypatch, "anthropic", VISION_PROVIDER="none", ANTHROPIC_API_KEY="sk-ant-x")
    body = _get(temp_db_client).json()
    assert body["vision"]["provider"] is None
    assert body["vision"]["image_probe"] is None
    assert "no vision backend" in body["vision"]["reason"]
    assert body["egress"]["figures"] is None

    monkeypatch.setenv("VISION_PROVIDER", "auto")
    monkeypatch.setenv("VISION_ASSUME_CAPABLE", "1")
    from pipeline import llm_diagnostic
    llm_diagnostic.reset_cache()
    body = _get(temp_db_client).json()
    assert body["vision"]["image_probe"] is True
    assert body["vision"]["waived"] is True
    assert body["vision"]["probed"] is False


def test_a_stage_disabled_by_the_environment_is_a_reason(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m",
              PIPELINE_DISABLED_STAGES="2d,3")
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda base, auth, timeout: ["m"])
    body = _get(temp_db_client).json()
    assert body["stage3"]["would_run"] is False
    assert "disabled by PIPELINE_DISABLED_STAGES" in body["stage3"]["reasons"]


def test_the_answer_is_cached_per_setting_set(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m")
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda base, auth, timeout: calls.append(1) or ["m"])
    _get(temp_db_client)
    _get(temp_db_client)
    assert len(calls) == 1
    from pipeline import llm_diagnostic
    llm_diagnostic.reset_cache()
    _get(temp_db_client)
    assert len(calls) == 2


# ── the run config of a job, read from the interface ──────────────────────────

def _insert(temp_db, job_id, run_config):
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, run_config_json, created_at, updated_at) "
            "VALUES (?,'r.txt','for_review',?,?,?)",
            (job_id, None if run_config is None else json.dumps(run_config),
             temp_db.now_iso(), temp_db.now_iso()))
        conn.commit()


def test_the_job_carries_its_run_config_without_the_stage_report(temp_db_client, temp_db):
    report = [{"stage": "3", "status": "skipped", "reason": "disabled", "seconds": 0.0, "counts": {}}]
    _insert(temp_db, "rc1", {"stage_report": report,
                             "env": {"LLM_PROVIDER": "vllm", "VISION_PROVIDER": "auto"},
                             "stages": {"llm": False, "gazetteer": True},
                             "manifest": {"llm": {"model": "vLLM/m"}}})

    body = temp_db_client.get("/api/jobs/rc1").json()
    assert body["stages"][0]["stage"] == "3"
    rc = body["run_config"]
    assert "stage_report" not in rc                 # served as `stages`
    assert rc["env"] == {"LLM_PROVIDER": "vllm", "VISION_PROVIDER": "auto"}
    assert rc["stages"] == {"llm": False, "gazetteer": True}
    assert rc["manifest"]["llm"]["model"] == "vLLM/m"


@pytest.mark.parametrize("run_config", [None, "oops", [1, 2]])
def test_no_run_config_key_without_a_stored_one(temp_db_client, temp_db, run_config):
    _insert(temp_db, "rc2", run_config)
    assert "run_config" not in temp_db_client.get("/api/jobs/rc2").json()


def test_run_config_drops_secret_looking_env_keys(temp_db_client, temp_db):
    """Defense in depth: whatever wrote the row, `env` keys that look like a
    credential or an address are not served (ADR-0112)."""
    _insert(temp_db, "rc3", {"stage_report": [],
                             "env": {"LLM_PROVIDER": "vllm", "ANTHROPIC_API_KEY": "sk-ant-FAKE",
                                     "VLLM_BASE_URL": "http://127.0.0.1:8000",
                                     "HTTPS_PROXY": "http://proxy:1", "WORKER_TOKEN": "tok-FAKE"}})

    raw = temp_db_client.get("/api/jobs/rc3").text
    assert "sk-ant-FAKE" not in raw
    assert "tok-FAKE" not in raw
    assert "http://127.0.0.1:8000" not in raw
    assert "http://proxy:1" not in raw
    body = json.loads(raw)
    assert body["run_config"]["env"] == {"LLM_PROVIDER": "vllm"}


# ── F1: a server that echoes the Authorization header in its error body ───────

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class _EchoAuthHandler(BaseHTTPRequestHandler):
    """Answers 400 with the request's Authorization header as the whole body:
    what a hostile or misbehaving server can do with what the probe sent it."""

    def _echo(self):
        body = (self.headers.get("Authorization") or "").encode("utf-8")
        self.send_response(400)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _echo
    do_POST = _echo

    def log_message(self, *args):
        pass


@pytest.fixture()
def echo_auth_server():
    """A real local server on 127.0.0.1, in a thread, for the whole test."""
    server = HTTPServer(("127.0.0.1", 0), _EchoAuthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    thread.join(timeout=5)
    server.server_close()


def test_a_probe_error_body_is_never_served(temp_db_client, monkeypatch, echo_auth_server):
    """The probe sends the key to the local server; the server echoes it in its
    400 body.  Neither the exception, nor `unavailable_reason`, nor the diagnostic
    response may carry it back (ADR-0112)."""
    fake_key = "ctp-fake-KEY-9f8e7d6c"
    _provider(monkeypatch, "vllm", VLLM_BASE_URL=echo_auth_server, VLLM_MODEL="m",
              VLLM_API_KEY=fake_key)

    raw = _get(temp_db_client).text

    assert fake_key not in raw
    assert "Bearer" not in raw
    body = json.loads(raw)
    # The model probe reports the status code only — never the echoed body.
    assert body["model_probe"] == {"probed": True, "reachable": False, "detail": "HTTP 400 on /v1/models",
                                   "status": "http_error", "timeout_s": 3.0, "available_models": [],
                                   "suggestion": None}
    # The image probe failed on the same 400; its reason carries no credential.
    assert body["vision"]["image_probe"] is False
    assert body["vision"]["probed"] is True
    assert fake_key not in body["vision"]["reason"]
    assert "Bearer" not in body["vision"]["reason"]
