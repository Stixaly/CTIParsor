"""Edge cases of issue #939 (ADR-0112): the install-level LLM diagnostic
`GET /api/llm/diagnostic`, the probes behind it, and the run config served by
`GET /api/jobs/{id}` — at their limits.

Each test pins one behavior the review of #939 asked for: a hosted provider is
never probed (even with a loopback base URL), an unknown LLM_PROVIDER, the
diagnostic cache keyed on the settings, a rotated API key never served,
LLM_LOCAL_HOSTS and the proxy interplay, the real probe timeouts, the run-config
secret filter, a server that echoes the Authorization header in its error body,
and the vision / stage-3 switches.

No network and no real credential: the only sockets opened are loopback servers
this module starts itself, and every key below is a fake.  The test process's
environment is the only one read — no .env file is ever opened by this module
(several modules call load_dotenv() at import, so the chain is imported FIRST
and the variables deleted right after, as in tests/test_llm_diagnostic.py).
"""
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pipeline import egress


@pytest.fixture(autouse=True)
def _egress_open():
    """The real rule, not conftest's allow-all (same name: it overrides that fixture)."""


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    import api.main  # noqa: F401 — import the load_dotenv chain first, then delete

    for var in ("LLM_PROVIDER", "LLM_LOCAL_HOSTS", "STIX_TLP", "VLLM_BASE_URL", "OLLAMA_BASE_URL",
                "LMSTUDIO_BASE_URL", "ANTHROPIC_BASE_URL", "VLLM_MODEL", "VISION_PROVIDER", "VISION_MODEL",
                "VISION_ASSUME_CAPABLE", "VISION_TIMEOUT_S", "PIPELINE_DISABLED_STAGES", "ANTHROPIC_API_KEY",
                "GEMINI_API_KEY", "MISTRAL_API_KEY", "VLLM_API_KEY", "OLLAMA_API_KEY", "LMSTUDIO_API_KEY",
                "ANTHROPIC_MODEL", "GEMINI_MODEL", "MISTRAL_MODEL", "OLLAMA_MODEL", "LMSTUDIO_MODEL",
                "NO_PROXY", "no_proxy",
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


def _insert_raw(temp_db, job_id, run_config_json):
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, run_config_json, created_at, updated_at) "
            "VALUES (?,'r.txt','for_review',?,?,?)",
            (job_id, run_config_json, temp_db.now_iso(), temp_db.now_iso()))
        conn.commit()


def _insert(temp_db, job_id, run_config):
    _insert_raw(temp_db, job_id, None if run_config is None else json.dumps(run_config))


# ── 1. a hosted provider with a loopback base URL is never probed ─────────────

def test_a_hosted_provider_with_a_loopback_base_url_is_never_probed(temp_db_client, monkeypatch):
    calls = []

    def no_network(*args, **kwargs):
        calls.append(args)
        raise AssertionError("the diagnostic opened a network connection")

    monkeypatch.setattr("urllib.request.urlopen", no_network)
    _provider(monkeypatch, "anthropic", ANTHROPIC_API_KEY="sk-ant-EDGE939",
              ANTHROPIC_BASE_URL="http://127.0.0.1:9")
    raw = _get(temp_db_client).text
    body = json.loads(raw)

    assert body["provider"] == "anthropic"
    assert body["provider_configured"] is True
    assert body["missing"] == []
    # anthropic is not a local kind, so even a loopback ANTHROPIC_BASE_URL is not
    # probed from the diagnostic route: no connection, no crash.
    assert body["model_probe"]["probed"] is False
    assert body["model_probe"]["reachable"] is None
    assert "not probed" in body["model_probe"]["detail"]
    assert calls == []
    assert body["vision"]["provider"] == "anthropic"
    assert body["vision"]["probed"] is False
    assert body["vision"]["image_probe"] is None
    assert calls == []
    # The egress record carries the host (already public via /api/llm/egress), never the URL.
    assert body["egress"]["text"]["host"] == "127.0.0.1"
    assert "://" not in raw
    assert "127.0.0.1:9" not in raw
    assert "sk-ant-EDGE939" not in raw


# ── 2. an unknown LLM_PROVIDER ────────────────────────────────────────────────

def test_an_unknown_llm_provider_is_not_configured_and_crashes_nothing(temp_db_client, monkeypatch):
    _provider(monkeypatch, "foo")
    raw = _get(temp_db_client).text
    body = json.loads(raw)

    assert body["provider"] == "foo"
    assert body["model"] == "foo"
    assert body["provider_configured"] is False
    assert body["missing"] == []
    assert body["model_probe"] == {"probed": False, "reachable": None,
                                   "detail": "not probed: the provider is not configured",
                                   "status": "not_probed", "timeout_s": None, "available_models": [],
                                   "suggestion": None}
    assert body["vision"]["provider"] is None
    assert body["stage3"]["would_run"] is False
    assert body["stage3"]["provider_ready"] is False
    assert body["stage3"]["egress_allowed"] is False
    assert any("the foo provider is not configured" in r for r in body["stage3"]["reasons"])


# ── 3. the diagnostic cache is keyed on the settings, not on a reset ──────────

def test_the_cache_follows_the_settings_without_a_reset(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m1")
    calls = []

    def fake(base, auth, timeout):
        calls.append(base)
        return [os.environ["VLLM_MODEL"]]

    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", fake)

    body = _get(temp_db_client).json()
    assert body["model"] == "m1"
    assert body["model_probe"]["reachable"] is True
    assert len(calls) == 1

    # A changed setting is a NEW cache entry: no reset_cache, no stale answer,
    # and no leak from one setting set into another.
    monkeypatch.setenv("VLLM_MODEL", "m2")
    body = _get(temp_db_client).json()
    assert body["model"] == "m2"
    assert len(calls) == 2
    from pipeline import llm_diagnostic
    assert len(llm_diagnostic._CACHE) >= 2

    # An API key enters the key by PRESENCE only, never by value.
    monkeypatch.setenv("VLLM_API_KEY", "ctp-edge-PRESENCE-1")
    key1 = llm_diagnostic._env_key()
    assert "ctp-edge-PRESENCE-1" not in key1
    monkeypatch.setenv("VLLM_API_KEY", "ctp-edge-PRESENCE-2")
    key2 = llm_diagnostic._env_key()
    assert key1 == key2
    monkeypatch.delenv("VLLM_API_KEY")
    assert llm_diagnostic._env_key() != key1


# ── 4. a rotated API key value never reaches the response ─────────────────────

def test_a_rotated_api_key_value_never_reaches_the_response(temp_db_client, monkeypatch):
    k1 = "ctp-edge-ROTATE-111-aaa"
    k2 = "ctp-edge-ROTATE-222-bbb"
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m",
              VLLM_API_KEY=k1)
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda b, a, t: calls.append((b, a)) or ["m"])

    raw1 = _get(temp_db_client).text
    # Rotate the key WITHOUT reset_cache: presence is unchanged, the cached answer
    # is reused — and it carries no key.
    monkeypatch.setenv("VLLM_API_KEY", k2)
    raw2 = _get(temp_db_client).text
    assert len(calls) == 1
    assert raw1 == raw2
    assert k1 not in raw1 and k2 not in raw1
    assert k1 not in raw2 and k2 not in raw2

    # Even with a reset — a fresh probe that really sends the key — no key comes back.
    from pipeline import llm_diagnostic
    llm_diagnostic.reset_cache()
    raw3 = _get(temp_db_client).text
    assert len(calls) == 2
    assert calls[0][1] == k1 and calls[1][1] == k2    # the probe did send each key...
    assert k1 not in raw3 and k2 not in raw3          # ...and neither is served
    assert "://" not in raw3


# ── 5. LLM_LOCAL_HOSTS and the proxy ──────────────────────────────────────────

def test_llm_local_hosts_makes_an_arbitrary_name_probeable(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://gpu-box:8000", VLLM_MODEL="m",
              LLM_LOCAL_HOSTS="gpu-box, other-box")
    monkeypatch.setattr("pipeline.egress._resolves_locally", lambda name: True)     # no DNS has a gpu-box
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda b, a, t: calls.append(b) or ["m"])
    raw = _get(temp_db_client).text
    body = json.loads(raw)

    assert calls == ["http://gpu-box:8000"]
    assert body["model_probe"] == {"probed": True, "reachable": True, "detail": "", "status": "ok",
                                   "timeout_s": 3.0, "available_models": ["m"], "suggestion": None}
    assert body["egress"]["text"]["host"] == "gpu-box"
    assert body["egress"]["text"]["local"] is True
    assert body["egress"]["text"]["allowed"] is True    # AMBER may go to a declared local name
    assert body["stage3"]["would_run"] is True
    assert "://" not in raw


def test_an_llm_local_hosts_entry_with_a_port_is_ignored(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://gpu-box:8000", VLLM_MODEL="m",
              LLM_LOCAL_HOSTS="gpu-box:8000")
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda b, a, t: calls.append(b) or ["m"])
    body = _get(temp_db_client).json()
    assert calls == []
    assert body["model_probe"]["probed"] is False
    assert body["model_probe"]["reachable"] is None


def test_a_proxy_without_no_proxy_disables_the_probe(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m",
              HTTP_PROXY="http://proxy.corp:3128")
    calls = []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda b, a, t: calls.append(b) or ["m"])

    body = _get(temp_db_client).json()
    # The request would leave for the proxy, which may be anywhere: no probe, and
    # the egress refusal says why.
    assert calls == []
    assert body["model_probe"]["probed"] is False
    assert body["egress"]["text"]["allowed"] is False
    assert "proxy" in body["egress"]["text"]["reason"]
    assert body["stage3"]["would_run"] is False

    # NO_PROXY covering the host restores both (the cache key covers the proxy vars).
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    body = _get(temp_db_client).json()
    assert calls == ["http://127.0.0.1:8000"]
    assert body["model_probe"]["probed"] is True
    assert body["egress"]["text"]["allowed"] is True
    assert body["stage3"]["would_run"] is True


# ── 6. the timeouts the probes really receive ─────────────────────────────────

def test_the_model_probe_carries_a_3_second_timeout(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m")
    timeouts = []
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models",
                        lambda b, a, t: timeouts.append(t) or ["m"])
    body = _get(temp_db_client).json()
    from pipeline import llm_diagnostic
    assert llm_diagnostic._MODEL_PROBE_TIMEOUT_S == 3.0
    assert timeouts == [3.0]
    assert body["model_probe"]["reachable"] is True


def test_the_vision_probe_gets_a_10_second_total_deadline(temp_db_client, monkeypatch):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m",
              VISION_PROVIDER="vllm", VISION_MODEL="m", VISION_TIMEOUT_S="120")
    from pipeline import llm_diagnostic, vlm

    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda b, a, t: ["m"])
    req_timeouts = []
    monkeypatch.setattr("pipeline.vlm._http_get_json",
                        lambda url, headers, timeout: req_timeouts.append(timeout) or {"data": [{"id": "m"}]})
    monkeypatch.setattr("pipeline.vlm._http_json",
                        lambda url, payload, headers, timeout: req_timeouts.append(timeout) or {"choices": []})

    captured = {}
    real_resolve = vlm._resolve_backend

    def wrapper(timeout_s=None):
        captured["timeout_s"] = timeout_s
        backend, reason, final = real_resolve(timeout_s=timeout_s)
        captured["backend"] = backend
        return backend, reason, final

    monkeypatch.setattr("pipeline.vlm._resolve_backend", wrapper)

    body = _get(temp_db_client).json()

    # The diagnostic bounds the WHOLE image probe at 10 s — not VISION_TIMEOUT_S
    # (120 s here) per request: the backend gets a monotonic deadline, and every
    # probe request takes what remains of it.
    assert llm_diagnostic._VISION_PROBE_TIMEOUT_S == 10.0
    assert captured["timeout_s"] == 10.0
    backend = captured["backend"]
    assert backend is not None
    assert backend.timeout == 10.0
    assert backend.deadline is not None
    assert 0.0 < backend.deadline - time.monotonic() <= 10.0
    assert len(req_timeouts) == 2                      # /models, then the one-image probe
    assert all(0.5 <= t <= 10.0 for t in req_timeouts)
    assert body["vision"]["probed"] is True
    assert body["vision"]["image_probe"] is True
    assert body["vision"]["waived"] is False


# ── 7. the run config served by GET /api/jobs/{id} ────────────────────────────

def test_run_config_filters_every_secret_looking_env_key(temp_db_client, temp_db):
    secrets = {
        "ANTHROPIC_API_KEY": "sk-ant-EDGE939",
        "anthropic_api_key": "sk-ant-lower-EDGE939",
        "VLLM_API_KEY": "vllm-EDGE939",
        "WORKER_TOKEN": "tok-EDGE939",
        "SESSIONTOKEN": "tok2-EDGE939",
        "client_secret": "sec-EDGE939",
        "MY_SECRET": "sec2-EDGE939",
        "VLLM_BASE_URL": "http://127.0.0.1:9-EDGE939",
        "ollama_base_url": "http://127.0.0.1:10-EDGE939",
        "HTTP_PROXY": "http://proxy-EDGE939:3128",
        "http_proxy": "http://proxy-EDGE939:3129",
        "ALL_PROXY": "socks5://proxy-EDGE939",
        "NO_PROXY": "proxy-EDGE939",
    }
    keep = {"LLM_PROVIDER": "vllm", "STIX_TLP": "GREEN", "VISION_PROVIDER": "auto",
            "LLM_TIMEOUT": "30", "PIPELINE_DISABLED_STAGES": "2d"}
    # The filter is a substring search on the key name: `..._TOKENS` contains
    # TOKEN, so it is dropped too (fail-closed, pinned here).
    also_dropped = {"LLM_MAX_OUTPUT_TOKENS": "512-EDGE939"}
    _insert(temp_db, "e939-s", {"stage_report": [], "env": {**secrets, **keep, **also_dropped},
                                "manifest": {"llm": {"model": "m"}}})

    raw = temp_db_client.get("/api/jobs/e939-s").text
    for key, value in {**secrets, **also_dropped}.items():
        assert value not in raw, key
        assert key not in raw, key
    body = json.loads(raw)
    rc = body["run_config"]
    assert rc["env"] == keep
    assert "stage_report" not in rc                       # served as `stages`... which is empty here
    assert body.get("stages") == []
    assert rc["manifest"] == {"llm": {"model": "m"}}


@pytest.mark.parametrize("raw_json", [None, "oops", "[1, 2]", "42", '"str"', "null", "true"])
def test_a_malformed_or_absent_run_config_is_not_served(temp_db_client, temp_db, raw_json):
    _insert_raw(temp_db, "e939-m", raw_json)
    body = temp_db_client.get("/api/jobs/e939-m").json()
    assert "run_config" not in body
    assert "stages" not in body


def test_a_run_config_with_a_malformed_stage_report_keeps_the_rest(temp_db_client, temp_db):
    _insert(temp_db, "e939-r", {"stage_report": "not-a-list", "env": {"LLM_PROVIDER": "vllm"}})
    body = temp_db_client.get("/api/jobs/e939-r").json()
    assert "stages" not in body
    assert body["run_config"] == {"env": {"LLM_PROVIDER": "vllm"}}


def test_a_run_config_with_a_non_dict_env_is_served_without_a_crash(temp_db_client, temp_db):
    _insert(temp_db, "e939-e", {"env": "oops", "note": "x"})
    assert temp_db_client.get("/api/jobs/e939-e").json()["run_config"]["env"] == "oops"
    _insert(temp_db, "e939-f", {"env": ["A"]})
    assert temp_db_client.get("/api/jobs/e939-f").json()["run_config"]["env"] == ["A"]


# ── 8. a server that echoes the Authorization header in its error body ────────

class _EchoAuthHandler(BaseHTTPRequestHandler):
    """Answers 400 with the request's Authorization header as the whole body:
    what a hostile or misbehaving server can do with what the probe sent it."""

    def _echo(self):
        auth = self.headers.get("Authorization") or ""
        self.server.auth_seen.append(auth)
        body = auth.encode("utf-8")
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
    """A real loopback server, in a thread, for the whole test."""
    server = HTTPServer(("127.0.0.1", 0), _EchoAuthHandler)
    server.auth_seen = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=5)
    server.server_close()


def test_a_server_echoing_the_authorization_header_cannot_leak_it(temp_db_client, monkeypatch,
                                                                  echo_auth_server):
    fake_key = "ctp-edge-ECHO-9f8e7d6c"
    _provider(monkeypatch, "vllm",
              VLLM_BASE_URL=f"http://127.0.0.1:{echo_auth_server.server_address[1]}",
              VLLM_MODEL="m", VLLM_API_KEY=fake_key, VISION_PROVIDER="vllm", VISION_MODEL="m")

    raw = _get(temp_db_client).text
    body = json.loads(raw)

    # The probes really sent the key (the server saw it)...
    assert f"Bearer {fake_key}" in echo_auth_server.auth_seen
    # ...and nothing of it — nor of the echoed 400 body — comes back.
    assert fake_key not in raw
    assert "Bearer" not in raw
    assert body["model_probe"] == {"probed": True, "reachable": False, "detail": "HTTP 400 on /v1/models",
                                   "status": "http_error", "timeout_s": 3.0, "available_models": [],
                                   "suggestion": None}
    assert body["vision"]["probed"] is True
    assert body["vision"]["image_probe"] is False
    assert body["vision"]["reason"].endswith("(the probe failed)")     # no server text at all
    assert fake_key not in body["vision"]["reason"]
    assert "Bearer" not in body["vision"]["reason"]
    assert "://" not in raw


def test_a_reflected_credential_in_a_probe_exception_is_redacted(monkeypatch, caplog):
    from pipeline import llm_diagnostic, vlm

    key = "ctp-edge-REFLECT-31337"
    monkeypatch.setenv("VISION_PROVIDER", "vllm")
    monkeypatch.setenv("VLLM_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("VISION_MODEL", "m")

    def reflected(url, headers, timeout):
        raise RuntimeError(f"HTTP 400: server echoed 'Authorization: Bearer {key}' and 'api_key={key}'")

    monkeypatch.setattr("pipeline.vlm._http_get_json", reflected)
    with caplog.at_level(logging.DEBUG, logger="pipeline.vlm"):
        backend, reason, final = vlm._resolve_backend(timeout_s=10.0)
    assert backend is None
    assert key not in reason and "HTTP 400" not in reason      # the reason carries no exception text
    assert key not in caplog.text and "<redacted>" in caplog.text   # the log has it, redacted

    # The redactors themselves, on the shapes a hostile server or a URL can produce.
    for nasty in (f"Bearer {key}", f"authorization: Bearer {key}", f"api_key={key}",
                  f"token: '{key}'", f"secret={key}", f"password: {key}",
                  f"http://user:{key}@127.0.0.1:8000/v1"):
        assert key not in vlm._redact(nasty), nasty
        assert key not in llm_diagnostic._redact(nasty), nasty


# ── 9. the vision and stage-3 switches ────────────────────────────────────────

def test_vision_provider_none_or_unknown_names_no_backend(temp_db_client, monkeypatch):
    _provider(monkeypatch, "anthropic", ANTHROPIC_API_KEY="sk-ant-EDGE939", VISION_PROVIDER="none")
    body = _get(temp_db_client).json()
    assert body["vision"] == {"provider": None, "model": None, "image_probe": None,
                              "probed": False, "waived": False,
                              "reason": "VISION_PROVIDER names no vision backend: no figure is ever sent",
                              "model_source": None, "status": "no_backend", "timeout_s": None,
                              "available_models": [], "suggestion": None}
    assert body["egress"]["figures"] is None

    monkeypatch.setenv("VISION_PROVIDER", "foo")     # the cache key covers it
    body = _get(temp_db_client).json()
    assert body["vision"]["provider"] is None
    assert "no vision backend" in body["vision"]["reason"]


def test_vision_assume_capable_waives_the_probe_without_any_network(temp_db_client, monkeypatch):
    calls = []

    def no_network(*args, **kwargs):
        calls.append(args)
        raise AssertionError("the waived probe must not open a connection")

    monkeypatch.setattr("urllib.request.urlopen", no_network)
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda b, a, t: ["m"])
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:9", VLLM_MODEL="m",
              VISION_PROVIDER="vllm", VISION_ASSUME_CAPABLE="1")

    body = _get(temp_db_client).json()
    assert body["vision"] == {"provider": "vllm", "model": "m", "image_probe": True,
                              "probed": False, "waived": True,
                              "reason": "VISION_ASSUME_CAPABLE waives the image probe",
                              "model_source": "VLLM_MODEL", "status": "waived", "timeout_s": None,
                              "available_models": [], "suggestion": None}
    assert calls == []
    # The text model probe still ran (local vLLM) and passed.
    assert body["model_probe"] == {"probed": True, "reachable": True, "detail": "", "status": "ok",
                                   "timeout_s": 3.0, "available_models": ["m"], "suggestion": None}


@pytest.mark.parametrize("value,disabled", [("3", True), (" 3 ", True), ("2,3", True), ("1, 2 ,3", True),
                                            ("2", False), ("", False), ("4", False), ("33", False)])
def test_stage3_disabled_by_the_switch_only(temp_db_client, monkeypatch, value, disabled):
    _provider(monkeypatch, "vllm", VLLM_BASE_URL="http://127.0.0.1:8000", VLLM_MODEL="m",
              PIPELINE_DISABLED_STAGES=value)
    monkeypatch.setattr("pipeline.llm_diagnostic._served_models", lambda b, a, t: ["m"])
    body = _get(temp_db_client).json()
    assert body["stage3"]["would_run"] is (not disabled)
    if disabled:
        assert "disabled by PIPELINE_DISABLED_STAGES" in body["stage3"]["reasons"]
    else:
        assert body["stage3"]["reasons"] == []
