"""The inference settings of the Administration page (#1451): what they show, and what the model server receives."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from api import admin_settings as admin
from api.admin_settings import REGISTRY, check_combination, effective_settings, plan

REPO = Path(__file__).resolve().parents[1]


def _shown(values=None, **environ) -> dict[str, dict]:
    return {item["key"]: item for item in effective_settings(values or {}, environ)}


# ── The total retry time follows the timeout ─────────────────────────────────────

@pytest.mark.parametrize("values, environ, expected", [
    ({}, {}, (360, "default", 360)),
    ({}, {"LLM_TIMEOUT": "200"}, (600, "default", 600)),
    ({"LLM_TIMEOUT": "100"}, {"LLM_TIMEOUT": "200"}, (300, "default", 600)),
    ({"LLM_RETRY_MAX_DELAY": "50"}, {"LLM_TIMEOUT": "200"}, (50, "revision", 600)),
    ({}, {"LLM_RETRY_MAX_DELAY": "90"}, (90, "deployment", 90)),
    ({}, {"LLM_RETRY_MAX_DELAY": "0"}, (360, "default", 360)),       # out of its bounds: the code reads its default
])
def test_the_total_retry_time_shown_is_the_one_the_code_reads(values, environ, expected):
    item = _shown(values, **environ)["LLM_RETRY_MAX_DELAY"]
    assert (item["value"], item["source"], item["deployment_value"]) == expected


def test_the_number_of_attempts_shown_is_the_code_s():
    from pipeline import stage3_llm

    assert admin.MAX_ATTEMPTS == stage3_llm._MAX_RETRIES


def test_a_retry_time_beyond_the_job_is_refused_and_one_below_the_timeout_warned(temp_db):
    assert "LLM_RETRY_MAX_DELAY" in check_combination({"LLM_RETRY_MAX_DELAY": "1000"}, {"WORKER_JOB_TIMEOUT": "900"})
    assert check_combination({"LLM_RETRY_MAX_DELAY": "1000"}, {"WORKER_JOB_TIMEOUT": "0"}) == {}
    from api.db import get_conn

    with get_conn() as conn:
        answer = plan(conn, {"LLM_RETRY_MAX_DELAY": 100}, {})
    assert answer["valid"] and [w["key"] for w in answer["warnings"]] == ["LLM_RETRY_MAX_DELAY"]


@pytest.mark.parametrize("values, environ, said", [
    ({"LLM_TIMEOUT": 400}, {"WORKER_JOB_TIMEOUT": "900"}, "is 1200 s, above WORKER_JOB_TIMEOUT"),
    ({"LLM_TIMEOUT": 400}, {"WORKER_JOB_TIMEOUT": "0"}, None),
    ({"LLM_TIMEOUT": 300}, {"LLM_RETRY_MAX_DELAY": "200"}, "is not above LLM_TIMEOUT"),
    ({"LLM_PARALLELISM": 2}, {"LLM_RETRY_MAX_DELAY": "50"}, None),          # nothing about the time in the set
])
def test_a_new_timeout_warns_about_the_total_time_it_gives(temp_db, values, environ, said):
    from api.db import get_conn

    with get_conn() as conn:
        answer = plan(conn, values, environ)
    assert answer["valid"]
    assert [w["key"] for w in answer["warnings"]] == (["LLM_RETRY_MAX_DELAY"] if said else [])
    assert said is None or answer["warnings"][0]["message"].startswith(said)


# ── What the active provider ignores ─────────────────────────────────────────────

_VLLM_ONLY = {"VLLM_ENABLE_THINKING", "VLLM_TOP_P", "VLLM_TOP_K", "VLLM_THINKING_BUDGET_TOKENS"}


@pytest.mark.parametrize("provider, ignored", [
    ("anthropic", {"LLM_SEED", *_VLLM_ONLY}), ("gemini", {"LLM_SEED", *_VLLM_ONLY}),
    ("ollama", _VLLM_ONLY), ("vLLM", set()),
])
def test_a_setting_the_provider_ignores_says_so(provider, ignored):
    items = _shown(LLM_PROVIDER=provider)
    ignored_text = {key for key, item in items.items() if not item["has_effect"] and item["group"].startswith("llm.")}
    assert ignored_text == ignored                                  # the figures' settings: test_issue_1452.py
    assert items["LLM_SEED"]["providers"] == ["lmstudio", "ollama", "vllm"]
    assert items["LLM_TIMEOUT"]["providers"] is None
    assert all(item["description"] for item in items.values())


@pytest.mark.parametrize("environ, seed, thinking", [
    ({"ENABLE_CONSENSUS": "true", "CONSENSUS_PROVIDER": "vllm"}, True, True),
    ({"ENABLE_CONSENSUS": "false", "CONSENSUS_PROVIDER": "vllm"}, False, False),
    ({"VISION_PROVIDER": "vllm"}, False, True),                             # figures are read without a seed
])
def test_the_second_and_the_vision_providers_count(environ, seed, thinking):
    items = _shown(LLM_PROVIDER="anthropic", **environ)
    assert (items["LLM_SEED"]["has_effect"], items["VLLM_ENABLE_THINKING"]["has_effect"]) == (seed, thinking)


def test_the_route_names_the_provider_and_the_attempts(temp_db_client, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "vllm")
    answer = temp_db_client.get("/api/settings/llm").json()
    assert (answer["provider"], answer["max_attempts"]) == ("vllm", 3)
    assert [item["key"] for item in answer["settings"]] == [spec.key for spec in REGISTRY]


# ── What a model server really receives ──────────────────────────────────────────

class _Server(ThreadingHTTPServer):
    """A model server that answers an empty extraction and keeps every request."""

    def __init__(self) -> None:
        self.received: list[dict] = []
        super().__init__(("127.0.0.1", 0), _Handler)


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.received.append(body)
        text = json.dumps({"id": "1", "object": "chat.completion", "created": 0, "model": "m", "choices": [
            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "{}"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def server():
    srv = _Server()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


_CALL = """
import json, os, sys
os.environ.update(json.loads(sys.argv[1]))
from pipeline import stage3_llm as s3
s3.enrich_chunk("APT29 used the WellMess malware against research centres. " * 6, [])
print(json.dumps({"timeout": s3._LLM_TIMEOUT, "retry": s3._RETRY_MAX_DELAY, "answer": s3._MAX_RESPONSE_LENGTH}))
"""


def _run(server: _Server, values: dict) -> tuple[dict, dict]:
    """One extraction call in a fresh interpreter, under a revision's values applied before the import, as a
    job's process does.  What the server received, and the limits the code holds."""
    env = {k: v for k, v in os.environ.items() if k not in {spec.key for spec in REGISTRY}}
    env |= {"LLM_PROVIDER": "vllm", "VLLM_MODEL": "m", "SKIP_HEAVY_MODELS": "1",
            "PYTHON_DOTENV_DISABLED": "1",          # a developer's .env must not come back in the child
            "VLLM_BASE_URL": f"http://127.0.0.1:{server.server_port}"}
    done = subprocess.run([sys.executable, "-c", _CALL, json.dumps(admin.validate_settings(values))], env=env,
                          cwd=REPO, capture_output=True, text=True, timeout=90, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return server.received[-1], json.loads(done.stdout.strip().splitlines()[-1])


def test_the_model_server_receives_the_saved_values(server):
    sent, limits = _run(server, {
        "LLM_TEMPERATURE": 0.3, "LLM_SEED": 7, "LLM_MAX_OUTPUT_TOKENS": 9000, "LLM_JSON_SCHEMA": False,
        "VLLM_ENABLE_THINKING": True, "LLM_TIMEOUT": 45, "LLM_RETRY_MAX_DELAY": 70,
        "LLM_MAX_RESPONSE_LENGTH": 40000})
    assert (sent["temperature"], sent["seed"], sent["max_tokens"]) == (0.3, 7, 9000)
    assert "response_format" not in sent
    assert sent["chat_template_kwargs"]["enable_thinking"] is True
    assert limits == {"timeout": 45, "retry": 70, "answer": 40000}


def test_a_new_timeout_moves_the_total_time_the_code_holds(server):
    _, limits = _run(server, {"LLM_TIMEOUT": 45})
    assert (limits["timeout"], limits["retry"]) == (45, 135)


def test_after_a_reset_the_model_server_receives_the_deployment_s_values(server):
    sent, limits = _run(server, {})
    assert "temperature" not in sent and "seed" not in sent
    assert sent["max_tokens"] == 8192 and sent["response_format"]["type"] == "json_schema"
    assert sent["chat_template_kwargs"]["enable_thinking"] is False
    assert limits == {"timeout": 120, "retry": 360, "answer": 48000}
