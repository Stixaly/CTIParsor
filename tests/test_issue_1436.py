"""#1436 — three optional vLLM request settings for the text calls: VLLM_TOP_P, VLLM_TOP_K and
VLLM_THINKING_BUDGET_TOKENS.

The requests are read as the server receives them, from a fake server on the loopback.
"""
from __future__ import annotations

import contextlib
import json
import logging
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import openai
import pytest

import pipeline.stage3_llm as s3
import pipeline.vllm_options as options
import pipeline.vlm as vlm
from api.admin_settings import REGISTRY, SettingsRejected, _warnings, effective_settings, validate_settings
from api.run_config import build_manifest, build_run_config, captured_env
from api.run_config_overrides import OverridesRejected, validate_run_config_overrides
from pipeline.vllm_options import vllm_extra_body, vllm_text_options

_NEW = ("VLLM_TOP_P", "VLLM_TOP_K", "VLLM_THINKING_BUDGET_TOKENS")
_REPORT = "Copper Heron used QuartzLoader against a bank."


@pytest.fixture(autouse=True)
def _unset(monkeypatch):
    for name in (*_NEW, "VLLM_ENABLE_THINKING", "LLM_TEMPERATURE", "LLM_SEED", "ENABLE_CONSENSUS",
                 "CONSENSUS_PROVIDER", "VISION_PROVIDER"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LLM_PROVIDER", "vllm")
    monkeypatch.setattr(s3, "_PROVIDER", "vllm")
    # No test of this file may reach a hosted provider.
    monkeypatch.setattr(s3, "_call_anthropic", lambda *a, **k: pytest.fail("a call left for Anthropic"))
    monkeypatch.setenv("VLLM_MODEL", "a-model")
    monkeypatch.setattr(options, "_warned", set())
    monkeypatch.setattr(s3, "_MAX_OUTPUT_TOKENS", 8192)


class _Server(ThreadingHTTPServer):
    seen: list[bytes]
    status = 200


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self.server.seen.append(self.rfile.read(int(self.headers["Content-Length"])))  # type: ignore[attr-defined]
        status = self.server.status  # type: ignore[attr-defined]
        body = ({"error": {"message": "thinking_token_budget needs --reasoning-config"}} if status != 200 else
                {"id": "x", "object": "chat.completion", "created": 0, "model": "a-model", "choices": [
                    {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "{}"}}]})
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def server(monkeypatch) -> Iterator[_Server]:
    httpd = _Server(("127.0.0.1", 0), _Handler)
    httpd.seen = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    client = openai.OpenAI(api_key="vllm", base_url=f"http://127.0.0.1:{httpd.server_port}/v1", max_retries=0)
    monkeypatch.setattr(s3, "_vllm_client", client)
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def _sent(server: _Server, **call: object) -> dict:
    s3._call_llm("system", _REPORT, **call)  # type: ignore[arg-type]
    return json.loads(server.seen[-1])


# ── The request ──────────────────────────────────────────────────────────────

def test_without_an_option_the_body_is_the_one_of_before(server):
    s3._call_openai_compatible(s3._vllm_client, "a-model", "system", _REPORT, "vLLM",
                               extra_body=vllm_extra_body(), sampling={})
    s3._call_llm("system", _REPORT)
    assert server.seen[1] == server.seen[0]
    assert not {"top_p", "top_k", "thinking_token_budget"} & set(json.loads(server.seen[1]))


@pytest.mark.parametrize("name, raw, field, value", [
    ("VLLM_TOP_P", "0.9", "top_p", 0.9),
    ("VLLM_TOP_P", "1", "top_p", 1.0),
    ("VLLM_TOP_K", "40", "top_k", 40),
    ("VLLM_THINKING_BUDGET_TOKENS", "0", "thinking_token_budget", 0),
    ("VLLM_THINKING_BUDGET_TOKENS", "8191", "thinking_token_budget", 8191),
])
def test_each_option_is_sent_under_its_own_field(server, monkeypatch, name, raw, field, value):
    before = _sent(server)
    monkeypatch.setenv("VLLM_ENABLE_THINKING", "true")
    before["chat_template_kwargs"] = {"enable_thinking": True}
    monkeypatch.setenv(name, raw)
    assert _sent(server) == {**before, field: value}
    assert "reasoning_budget_tokens" not in server.seen[-1].decode()


@pytest.mark.parametrize("name, raw", [
    ("VLLM_TOP_P", "0"), ("VLLM_TOP_P", "1.01"), ("VLLM_TOP_P", "nan"), ("VLLM_TOP_P", "inf"), ("VLLM_TOP_P", "high"),
    ("VLLM_TOP_K", "0"), ("VLLM_TOP_K", "1000001"), ("VLLM_TOP_K", "2.5"),
    ("VLLM_THINKING_BUDGET_TOKENS", "-1"), ("VLLM_THINKING_BUDGET_TOKENS", "1000001"),
    ("VLLM_THINKING_BUDGET_TOKENS", "lots"),
])
def test_an_invalid_value_is_warned_about_once_and_not_sent(server, monkeypatch, caplog, name, raw):
    monkeypatch.setenv("VLLM_ENABLE_THINKING", "true")
    monkeypatch.setenv(name, raw)
    with caplog.at_level(logging.WARNING, logger=options.__name__):
        first, second = _sent(server), _sent(server)
    assert first == second and not {"top_p", "top_k", "thinking_token_budget"} & set(first)
    assert caplog.text.count(f"{name}={raw!r} is not sent") == 1
    (state,) = vllm_text_options(8192).values()
    assert (state["state"], bool(state["reason"])) == ("not_sent", True)


def test_a_budget_is_not_sent_when_thinking_is_off(server, monkeypatch, caplog):
    monkeypatch.setenv("VLLM_THINKING_BUDGET_TOKENS", "100")
    with caplog.at_level(logging.WARNING, logger=options.__name__):
        assert "thinking_token_budget" not in _sent(server)
        assert "thinking_token_budget" not in _sent(server)
    assert caplog.text.count("thinking is off") == 1


@pytest.mark.parametrize("budget, call_ceiling", [("8192", None), ("9000", None), ("4096", 4096)])
def test_a_budget_not_below_the_ceiling_of_the_call_is_not_sent(server, monkeypatch, caplog, budget, call_ceiling):
    monkeypatch.setenv("VLLM_ENABLE_THINKING", "true")
    monkeypatch.setenv("VLLM_THINKING_BUDGET_TOKENS", budget)
    with caplog.at_level(logging.WARNING, logger=options.__name__):
        assert "thinking_token_budget" not in _sent(server, max_output_tokens=call_ceiling)
        assert "thinking_token_budget" not in _sent(server, max_output_tokens=call_ceiling)
    assert caplog.text.count("is not below the output ceiling") == 1


def test_the_options_go_with_the_json_schema_and_the_sampling(server, monkeypatch):
    monkeypatch.setenv("LLM_TEMPERATURE", "0.6")
    monkeypatch.setenv("VLLM_TOP_P", "0.9")
    monkeypatch.setenv("VLLM_TOP_K", "40")
    body = _sent(server, response_schema={"title": "answer", "type": "object"})
    assert (body["temperature"], body["top_p"], body["top_k"]) == (0.6, 0.9, 40)
    assert body["response_format"]["type"] == "json_schema"
    assert body["chat_template_kwargs"] == {"enable_thinking": False}


def test_the_consensus_pass_through_vllm_sends_them(server, monkeypatch):
    monkeypatch.setattr(s3, "_PROVIDER", "anthropic")
    monkeypatch.setenv("VLLM_TOP_K", "40")
    assert _sent(server, provider="vllm")["top_k"] == 40


@pytest.mark.parametrize("provider", ["anthropic", "gemini", "mistral", "ollama", "lmstudio"])
def test_the_other_providers_do_not_change(monkeypatch, provider):
    calls: list = []

    def record(*args: object, **kwargs: object) -> str:
        calls.append((args[1:], kwargs))        # without the system prompt or the client
        return ""

    monkeypatch.setattr(s3, "_call_anthropic", record)
    monkeypatch.setattr(s3, "_call_openai_compatible", record)
    for name in ("gemini", "mistral", "ollama", "lmstudio"):
        monkeypatch.setattr(s3, f"_get_{name}_client", lambda: None)
    s3._call_llm("system", _REPORT, provider=provider)
    for name, raw in zip(_NEW, ("0.9", "40", "100"), strict=True):
        monkeypatch.setenv(name, raw)
    s3._call_llm("system", _REPORT, provider=provider)
    assert calls[1] == calls[0]


def test_the_figure_reads_do_not_change(monkeypatch):
    for name, raw in zip(_NEW, ("0.9", "40", "100"), strict=True):
        monkeypatch.setenv(name, raw)
    monkeypatch.setenv("VLLM_ENABLE_THINKING", "true")
    monkeypatch.setenv("VISION_PROVIDER", "vllm")
    monkeypatch.setenv("VISION_MODEL", "a-model")
    bodies: list[dict] = []

    def record(*args, extra_body=None, **kwargs):
        bodies.append(extra_body)
        raise RuntimeError("stop before the probe")

    monkeypatch.setattr(vlm, "OpenAICompatVisionBackend", record)
    with contextlib.suppress(RuntimeError):
        vlm._resolve_backend()
    assert bodies == [{"chat_template_kwargs": {"enable_thinking": True}}]


def test_a_refused_request_is_logged_without_the_report(server, monkeypatch, caplog):
    server.status = 400
    monkeypatch.setenv("VLLM_ENABLE_THINKING", "true")
    monkeypatch.setenv("VLLM_THINKING_BUDGET_TOKENS", "100")
    with caplog.at_level(logging.DEBUG, logger=s3.__name__):
        assert s3._call_llm("system", _REPORT) == ""
    assert "HTTP 400" in caplog.text or "400" in caplog.text
    assert "Copper Heron" not in caplog.text and "QuartzLoader" not in caplog.text


# ── Records: the checkpoint fingerprint and the run config ───────────────────

def _stage3() -> dict:
    return s3.stage3_settings(consensus=False, verify_rels=False, verify_ttps=False)


def test_the_fingerprint_changes_with_what_is_sent_only(monkeypatch):
    before = _stage3()
    assert before["vllm"] == {"chat_template_kwargs": {"enable_thinking": False}}
    monkeypatch.setenv("VLLM_THINKING_BUDGET_TOKENS", "100")     # not sent: thinking is off
    assert _stage3() == before
    monkeypatch.setenv("VLLM_TOP_P", "0.9")
    assert _stage3()["vllm"] == {**before["vllm"], "top_p": 0.9}
    monkeypatch.setattr(s3, "_PROVIDER", "ollama")
    assert _stage3()["vllm"] == {}


def test_the_fingerprint_holds_what_the_consensus_calls_send(monkeypatch):
    monkeypatch.setattr(s3, "_PROVIDER", "anthropic")
    monkeypatch.setenv("CONSENSUS_PROVIDER", "vllm")
    def fingerprint() -> dict:
        return s3.stage3_settings(consensus=True, verify_rels=False, verify_ttps=False)["vllm"]

    assert fingerprint() == {}
    monkeypatch.setenv("VLLM_TOP_K", "40")
    assert fingerprint() == {"top_k": 40}


def test_the_run_config_says_what_was_sent_and_what_was_not(monkeypatch):
    assert "vllm_options" not in build_run_config(None)
    monkeypatch.setenv("VLLM_TOP_P", "0.9")
    monkeypatch.setenv("VLLM_TOP_K", "0")
    monkeypatch.setenv("VLLM_THINKING_BUDGET_TOKENS", "100")
    recorded = build_run_config(None)["vllm_options"]
    assert recorded["top_p"] == {"value": 0.9, "state": "sent"}
    assert recorded["top_k"]["value"] == "0" and recorded["top_k"]["state"] == "not_sent"
    assert recorded["thinking_token_budget"] == {"value": 100, "state": "not_sent",
                                                 "reason": "thinking is off (VLLM_ENABLE_THINKING)"}
    assert {name: captured_env()[name] for name in _NEW} == dict(zip(_NEW, ("0.9", "0", "100"), strict=True))
    monkeypatch.setattr(s3, "_PROVIDER", "ollama")
    assert build_run_config(None)["vllm_options"]["top_p"] == {
        "value": 0.9, "state": "not_sent", "reason": "no text call goes to vllm"}


def test_the_manifest_names_the_options_that_are_sent(monkeypatch):
    assert build_manifest()["llm"]["sampling"] == "provider default"
    monkeypatch.setenv("VLLM_TOP_P", "0.5")
    monkeypatch.setenv("VLLM_TOP_K", "0")                    # out of range: not sent
    assert build_manifest()["llm"]["sampling"] == {"top_p": 0.5}


# ── Rerun and administration ─────────────────────────────────────────────────

@pytest.mark.parametrize("values, said", [
    ({"VLLM_THINKING_BUDGET_TOKENS": 100}, "is not sent: VLLM_ENABLE_THINKING is off"),
    ({"VLLM_THINKING_BUDGET_TOKENS": 8192, "VLLM_ENABLE_THINKING": True},
     "is not sent: it is not below LLM_MAX_OUTPUT_TOKENS"),
    ({"VLLM_THINKING_BUDGET_TOKENS": 100, "VLLM_ENABLE_THINKING": True}, None),
])
def test_the_administration_warns_about_a_budget_that_is_not_sent(values, said):
    env = {"LLM_PROVIDER": "vllm"}
    clean = validate_settings(values)
    now = {item["key"]: item for item in effective_settings(clean, env)}
    messages = [w["message"] for w in _warnings(clean, now, env) if w["key"] == "VLLM_THINKING_BUDGET_TOKENS"]
    assert messages == ([said] if said else [])


def test_a_rerun_and_the_administration_take_the_three_options():
    values = {"VLLM_TOP_P": 0.9, "VLLM_TOP_K": 40, "VLLM_THINKING_BUDGET_TOKENS": 100}
    as_text = {"VLLM_TOP_P": "0.9", "VLLM_TOP_K": "40", "VLLM_THINKING_BUDGET_TOKENS": "100"}
    assert validate_run_config_overrides(values) == as_text
    assert validate_settings(values) == as_text
    specs = {spec.key: spec for spec in REGISTRY}
    for name in values:
        assert specs[name].default is None
        assert specs[name].providers == frozenset({"vllm"})


@pytest.mark.parametrize("name, value", [("VLLM_TOP_P", 0), ("VLLM_TOP_P", 1.5), ("VLLM_TOP_K", 0),
                                         ("VLLM_TOP_K", "many")])
def test_a_rerun_and_the_administration_refuse_a_value_out_of_range(name, value):
    with pytest.raises(OverridesRejected) as rerun:
        validate_run_config_overrides({name: value})
    assert rerun.value.rejected == [name] and "[" in rerun.value.reason
    with pytest.raises(SettingsRejected) as saved:
        validate_settings({name: value})
    assert name in saved.value.errors


def test_a_refused_deployment_value_is_shown_as_not_set(monkeypatch):
    monkeypatch.setenv("VLLM_TOP_P", "7")
    shown = next(s for s in effective_settings({}) if s["key"] == "VLLM_TOP_P")
    assert (shown["value"], shown["source"], shown["has_effect"]) == (None, "default", True)


# ── The inference comparison (#1435) ─────────────────────────────────────────

def test_the_comparison_takes_the_three_parameters(monkeypatch):
    from evaluation.llm_inference_bench import ALLOWED_PARAMETERS, MatrixValidationError
    from evaluation.llm_inference_live import check_params, check_vllm_params

    params = {"top_p": 0.9, "top_k": 40, "thinking_token_budget": 100}
    assert set(params) <= ALLOWED_PARAMETERS
    check_params(params, "v")
    for bad in ({"top_p": 0}, {"top_k": 0}, {"top_k": 1.5}, {"thinking_token_budget": -1}):
        with pytest.raises(MatrixValidationError):
            check_params(bad, "v")
    with pytest.raises(MatrixValidationError, match="vllm only"):
        check_vllm_params({"top_k": 40}, "ollama", "v")
    with pytest.raises(MatrixValidationError, match="VLLM_ENABLE_THINKING"):
        check_vllm_params(params, "vllm", "v")
    monkeypatch.setenv("VLLM_ENABLE_THINKING", "true")
    check_vllm_params(params, "vllm", "v")
    with pytest.raises(MatrixValidationError, match="below the output ceiling"):
        check_vllm_params({**params, "max_output_tokens": 100}, "vllm", "v")


def test_the_comparison_sets_and_unsets_the_variables(monkeypatch):
    import os

    from evaluation.llm_inference_live import LocalStage3

    for name in _NEW:
        monkeypatch.setenv(name, "1")
    live = LocalStage3.__new__(LocalStage3)
    live._stage3, live._default_ceiling = s3, 8192
    live._apply({"top_p": 0.9, "top_k": 40, "thinking_token_budget": 100})
    assert [os.environ.get(name) for name in _NEW] == ["0.9", "40", "100"]
    live._apply({})
    assert [os.environ.get(name) for name in _NEW] == [None, None, None]
