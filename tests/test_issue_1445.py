"""Issue #1445: the on-demand inference test of the worker (ADR-0112 amendment).

The API records a request; a queue loop takes it and runs the text step and the vision step against the
providers the settings name.  The providers here are real HTTP servers on 127.0.0.1 that play vLLM, and the
steps call the real clients.  Most steps run in a child process, as they do in production (the spawn, the
kill, the environment that the child sets before `pipeline` is imported).  Where a test must read back the
code a step drew, the step runs in this process with `_new_code` replaced: a child cannot receive that.
"""
import base64
import io
import json
import multiprocessing as mp
import os
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from api import inference_test as it
from api import queue_loop
from pipeline import egress, llm_stats, vlm

#: The model name a server lists: a name, not a secret.
MODEL = "Inferact/Qwen3.8-27B-NVFP4"
#: Not a real credential: a value that must never leave the process.
FAKE_KEY = "ctp-fake-KEY-1445cccc"
#: What the text step puts in its prompt: the code it expects back.
CODE_RE = re.compile(r"field: ([ACDEFHJKLMNPRTUVWXY34679]{6})")

_ENV_VARS = (
    "LLM_PROVIDER", "VLLM_BASE_URL", "VLLM_MODEL", "VLLM_API_KEY", "VISION_PROVIDER", "VISION_MODEL",
    "VISION_ASSUME_CAPABLE", "PIPELINE_DISABLED_STAGES", "STIX_TLP", "LLM_LOCAL_HOSTS", "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL", "NO_PROXY", "no_proxy", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
    "https_proxy", "http_proxy", "all_proxy", "CTIPARSOR_ROLE", "INFERENCE_TEST_TIMEOUT_S",
    "LLM_JSON_SCHEMA", "VISION_CONCURRENCY", "LLM_TIMEOUT", "LLM_RETRY_MAX_DELAY",
)


@pytest.fixture(autouse=True)
def _egress_open():
    """The real rule, not conftest's allow-all (same name: it overrides that fixture)."""


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    import api.main  # noqa: F401 — the whole chain first, so the deletions below hold

    for var in _ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    egress._WARNED.clear()
    vlm.reset_backend_cache()
    monkeypatch.setattr("pipeline.stage3_llm._vllm_client", None)


class VllmServer:
    """A vLLM-style server on 127.0.0.1.  `reply(path, body)` gives (status, payload bytes); every request
    it gets is kept, with its body, so a test can check what was sent."""

    def __init__(self, reply):
        self.reply = reply
        self.requests: list[tuple[str, str]] = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, body: str) -> None:
                server.requests.append((self.path, body))
                status, payload = server.reply(self.path, body)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._answer("")

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                self._answer(self.rfile.read(length).decode("utf-8"))

            def log_message(self, *args):
                pass                                   # the test output stays quiet

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def chats(self) -> list[dict]:
        """The chat requests received, parsed."""
        return [json.loads(body) for path, body in self.requests if path.endswith("/chat/completions")]


@pytest.fixture()
def fake_servers():
    made: list[VllmServer] = []

    def make(reply) -> VllmServer:
        server = VllmServer(reply)
        made.append(server)
        return server

    yield make
    for server in made:
        server.close()


class Sink:
    """Where a step sends its names and its answer, kept in this process."""

    def __init__(self):
        self.messages: list[dict] = []

    def send(self, message):
        self.messages.append(message)


def chat(content: str, finish: str = "stop") -> bytes:
    return json.dumps({
        "id": "chatcmpl-1445", "object": "chat.completion", "created": 0, "model": MODEL,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": finish}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }).encode("utf-8")


def figure(verbatim: list[str]) -> bytes:
    kind = sorted(vlm.FIGURE_KINDS)[0]
    return chat(json.dumps({"figure_kind": kind, "verbatim_text": verbatim, "edges": [], "iocs": []}))


MODELS = json.dumps({"object": "list", "data": [{"id": MODEL, "object": "model"}]}).encode("utf-8")


def serving(chat_reply):
    """A server that lists MODEL, and answers each chat request with `chat_reply(body)`."""
    def reply(path, body):
        if path.endswith("/models"):
            return 200, MODELS
        return chat_reply(body)

    return reply


def echo(body: str):
    """A text model that answers the code it was given; a figure gets an empty code."""
    found = CODE_RE.search(body)
    return 200, chat(json.dumps({"code": found.group(1) if found else ""}))


def refuse_images(body: str):
    """A text-only model: an image is a 400, text is answered."""
    if "image_url" in body:
        return 400, json.dumps({"error": {"message": "image input is not supported"}}).encode("utf-8")
    return echo(body)


def _vllm(monkeypatch, url: str, **env: str) -> None:
    """The providers: vLLM for the text and for the vision, at `url`, for MODEL.  The child process reads
    the same environment when it starts, so this covers it too."""
    monkeypatch.setattr("pipeline.stage3_llm._PROVIDER", "vllm")
    monkeypatch.setenv("LLM_PROVIDER", "vllm")
    monkeypatch.setenv("VLLM_BASE_URL", url)
    monkeypatch.setenv("VLLM_MODEL", MODEL)
    monkeypatch.setenv("VISION_PROVIDER", "vllm")
    monkeypatch.setenv("VISION_MODEL", MODEL)
    for key, value in env.items():
        monkeypatch.setenv(key, value)


def _closed_url() -> str:
    """A 127.0.0.1 address with nothing listening on it."""
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return f"http://127.0.0.1:{port}"


def _heartbeat(temp_db, worker_id: str = "w-1445") -> None:
    """A queue loop that runs now: a worker_heartbeats row with the database clock."""
    conn = temp_db.get_conn()
    conn.execute(
        "INSERT INTO worker_heartbeats (worker_id, role, max_concurrent, app_version, started_at, heartbeat_at) "
        "VALUES (?,?,?,?,?,?)",
        (worker_id, "worker", 1, "0.2.0", temp_db.now_iso(), temp_db.now_iso()))


def _ago(seconds: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()


def _row(temp_db):
    return temp_db.get_conn().execute("SELECT * FROM inference_tests WHERE id = 1").fetchone()


def _set(temp_db, **columns) -> None:
    assignments = ", ".join(f"{name} = ?" for name in columns)
    temp_db.get_conn().execute(f"UPDATE inference_tests SET {assignments} WHERE id = 1", tuple(columns.values()))


# ── the two steps, against real HTTP servers ──────────────────────────────────

def test_the_text_step_answers_ok_from_a_child_process(monkeypatch, fake_servers):
    server = fake_servers(serving(lambda body: echo(body)))
    _vllm(monkeypatch, server.url)
    step = it._run_step("text", 10)
    assert step["status"] == "ok", step
    assert (step["provider"], step["model"], step["structured"]) == ("vllm", MODEL, "json_schema")
    assert step["probe_waived"] is None and step["duration_ms"] > 0
    assert step["detail"] == it._DETAIL["ok"]


def test_the_text_step_sends_its_schema_only_where_the_settings_allow_it(monkeypatch, fake_servers):
    server = fake_servers(serving(echo))
    _vllm(monkeypatch, server.url, LLM_JSON_SCHEMA="false")
    sink = Sink()
    step = it._text_step(sink)
    assert step["status"] == "ok" and step["structured"] == "none"
    assert "response_format" not in server.chats()[0]


def test_the_vision_step_reads_back_the_code_it_drew(monkeypatch, fake_servers):
    code = "KPRT34"
    server = fake_servers(serving(lambda body: (200, figure([code]))))
    _vllm(monkeypatch, server.url)
    monkeypatch.setattr(it, "_new_code", lambda: code)
    sink = Sink()
    step = it._vision_step(sink, 10)
    assert step["status"] == "ok", step
    assert (step["provider"], step["model"], step["structured"], step["probe_waived"]) == (
        "vllm", MODEL, "json_schema", False)
    assert {"names": {"model": MODEL}} in sink.messages
    read = [payload for payload in server.chats() if "image_url" in json.dumps(payload)][-1]
    assert read["max_tokens"] == 512                    # the step's own ceiling, not the analysis's 4000
    image = read["messages"][0]["content"][1]["image_url"]["url"]
    from PIL import Image
    picture = Image.open(io.BytesIO(base64.b64decode(image.split(",", 1)[1])))
    assert picture.height == 220 and picture.width > 400


@pytest.mark.parametrize("code", ["WWWWWW", "JJJJJJ"])
def test_the_whole_code_is_drawn_whatever_its_letters(code):
    from PIL import Image, ImageOps
    picture = Image.open(io.BytesIO(it._figure_png(code))).convert("L")
    left, top, right, bottom = ImageOps.invert(picture).getbbox()
    assert left >= 20 and top >= 20 and right <= picture.width - 20 and bottom <= picture.height - 20


def test_the_child_freezes_the_step_s_budget_not_the_analysis_s():
    """stage3_llm reads LLM_TIMEOUT once, at import: importing the child's module must not import it first."""
    probe = ("import sys\n"
             "from api import inference_test as it\n"
             "assert 'pipeline.stage3_llm' not in sys.modules\n"
             "def step(send):\n"
             "    from pipeline import stage3_llm\n"
             "    return [stage3_llm._LLM_TIMEOUT, stage3_llm._RETRY_MAX_DELAY]\n"
             "it._text_step = step\n"
             "class Send:\n"
             "    def send(self, message): print('SENT', message['step'])\n"
             "it._child_entry('text', 17, Send())\n")
    env = {**os.environ, "LLM_TIMEOUT": "200"}
    done = subprocess.run([sys.executable, "-c", probe], cwd=Path(__file__).resolve().parent.parent, env=env,
                          capture_output=True, text=True, timeout=60)
    assert "SENT [17, 17]" in done.stdout, done.stderr[-2000:]


def test_the_test_runs_under_the_active_settings_but_keeps_its_own_budget(temp_db, monkeypatch, fake_servers):
    from api.admin_settings import store_revision

    server = fake_servers(serving(echo))
    _vllm(monkeypatch, server.url, LLM_TEMPERATURE="0")
    store_revision(temp_db.get_conn(), {"LLM_TEMPERATURE": 0.7, "LLM_JSON_SCHEMA": False, "LLM_TIMEOUT": 600},
                   expected_revision=None, author_id=None)
    step = it._step_safely("text", 10)
    assert (step["status"], step["structured"]) == ("ok", "none"), step
    chat_request = server.chats()[0]
    assert chat_request["temperature"] == 0.7 and "response_format" not in chat_request
    assert os.environ["LLM_TEMPERATURE"] == "0"          # the worker's own environment is untouched


def test_a_stored_revision_the_registry_refuses_fails_the_step_as_it_fails_a_job(temp_db, monkeypatch):
    monkeypatch.setattr(it, "active_environment", lambda conn: (_ for _ in ()).throw(ValueError("refused")))
    monkeypatch.setattr(it, "_run_step", lambda *args: pytest.fail("the step must not run"))
    assert it._step_safely("text", 10)["status"] == "failed"


def test_an_image_answer_cut_inside_its_json_is_truncated(monkeypatch, fake_servers):
    server = fake_servers(serving(lambda body: (200, chat('{"figure_kind": "x", "verb', finish="length"))))
    _vllm(monkeypatch, server.url)
    assert it._vision_step(Sink(), 10)["status"] == "truncated"


def test_an_image_read_without_its_code_is_a_wrong_answer(monkeypatch, fake_servers):
    server = fake_servers(serving(lambda body: (200, figure(["another text"]))))
    _vllm(monkeypatch, server.url)
    assert it._vision_step(Sink(), 10)["status"] == "wrong_answer"


def test_the_code_counts_in_an_edge_label_or_an_ioc_too():
    def read(**fields):
        return vlm._to_read({"figure_kind": sorted(vlm.FIGURE_KINDS)[0], **fields}, "vllm", MODEL, 0.0, None, None)
    assert it._shows(read(edges=[{"src": "a", "dst": "b", "label": "kp-rt 34"}]), "KPRT34")
    assert it._shows(read(iocs=["KPRT34"]), "KPRT34")
    assert not it._shows(read(verbatim_text=["KPRT", "34"]), "KPRT34")


@pytest.mark.parametrize(("reply", "status"), [
    (401, "access_denied"), (404, "model_absent"), (500, "http_error"), (None, "unreachable"),
    ({"image_input": {"supported": False}}, "incompatible")])
def test_a_failed_anthropic_probe_says_why(monkeypatch, fake_servers, reply, status):
    def answer(path, body):
        if isinstance(reply, int):
            return reply, b'{"type": "error", "error": {"type": "x", "message": "no"}}'
        return 200, json.dumps({"id": "claude-x", "type": "model", "display_name": "x",
                                "created_at": "2026-01-01T00:00:00Z", "capabilities": reply}).encode()
    url = _closed_url() if reply is None else fake_servers(answer).url
    for name, value in {"VISION_PROVIDER": "anthropic", "VISION_MODEL": "claude-x", "ANTHROPIC_API_KEY": FAKE_KEY,
                        "ANTHROPIC_BASE_URL": url, "STIX_TLP": "CLEAR"}.items():
        monkeypatch.setenv(name, value)
    step = it._vision_step(Sink(), 10)
    assert step["status"] == status, step
    assert FAKE_KEY not in json.dumps(step) and url not in json.dumps(step)


def test_a_text_only_model_refuses_the_image_and_the_step_says_incompatible(monkeypatch, fake_servers):
    server = fake_servers(serving(refuse_images))
    _vllm(monkeypatch, server.url)
    step = it._run_step("vision", 10)
    assert step["status"] == "incompatible", step
    assert step["probe_waived"] is False


def test_a_waived_probe_is_not_a_pass_when_the_read_fails(monkeypatch, fake_servers):
    server = fake_servers(serving(refuse_images))
    _vllm(monkeypatch, server.url, VISION_ASSUME_CAPABLE="1")
    step = it._vision_step(Sink(), 10)
    assert step["status"] == "incompatible", step
    assert step["probe_waived"] is True
    assert not any(path.endswith("/models") for path, _ in server.requests)   # the probe was waived


@pytest.mark.parametrize("name", ["text", "vision"])
def test_a_step_that_outlives_its_budget_is_killed(monkeypatch, fake_servers, name):
    def slow(body):
        time.sleep(30)
        return 200, chat("")

    server = fake_servers(serving(slow))
    _vllm(monkeypatch, server.url)
    monkeypatch.setattr(it, "_grace_s", lambda: 1.0)
    step = it._run_step(name, 10)
    assert step["status"] == "timeout", step
    assert step["provider"] == "vllm" and "10 s" in step["detail"]
    assert mp.active_children() == []                  # the child is gone, not left running


# ── the classes of failure, read in this process against the same kind of servers ──

@pytest.mark.parametrize(("reply", "status"), [
    (lambda body: (200, chat("")), "empty_answer"),
    (lambda body: (200, chat("not json at all")), "invalid_answer"),
    (lambda body: (200, chat("```json\n" + echo(body)[1].decode() + "\n```")), "invalid_answer"),
    (lambda body: (200, chat(json.dumps({"code": "ZZZZZZ"}))), "wrong_answer"),
    (lambda body: (200, chat('{"code": "', finish="length")), "truncated"),
    (lambda body: (401, b'{"error": {"message": "invalid key"}}'), "access_denied"),
    (lambda body: (404, b'{"error": {"message": "model not found"}}'), "model_absent"),
    (lambda body: (400, b'{"error": {"message": "bad request"}}'), "http_error"),
], ids=["empty", "invalid", "other-json", "wrong", "truncated", "401", "404", "400"])
def test_the_text_answer_is_classified(monkeypatch, fake_servers, reply, status):
    server = fake_servers(serving(lambda body: reply(body)))
    _vllm(monkeypatch, server.url)
    step = it._text_step(Sink())
    assert step["status"] == status, step


def test_a_json_answer_in_a_markdown_fence_is_accepted_as_in_an_analysis(monkeypatch, fake_servers):
    def fenced(body):
        code = CODE_RE.search(json.loads(body)["messages"][1]["content"])[1]
        return 200, chat('```json\n{"code": "' + code + '"}\n```')

    server = fake_servers(serving(fenced))
    _vllm(monkeypatch, server.url)
    assert it._text_step(Sink())["status"] == "ok"


def test_a_refused_connection_is_unreachable(monkeypatch):
    _vllm(monkeypatch, _closed_url())
    step = it._text_step(Sink())
    assert step["status"] == "unreachable", step


def test_a_disabled_stage_sends_nothing(monkeypatch, fake_servers):
    server = fake_servers(serving(echo))
    _vllm(monkeypatch, server.url, PIPELINE_DISABLED_STAGES="3,1f")
    assert it._text_step(Sink())["status"] == "disabled"
    assert it._vision_step(Sink(), 10)["status"] == "disabled"
    assert server.requests == []


# ── what leaves the process ────────────────────────────────────────────────────

def test_a_tlp_that_forbids_the_provider_sends_nothing(monkeypatch, fake_servers):
    server = fake_servers(serving(echo))
    # Hosted, so never local: the default marking (AMBER) forbids it, whatever base URL the SDK is given.
    monkeypatch.setattr("pipeline.stage3_llm._PROVIDER", "anthropic")
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", server.url)
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_KEY)
    assert it._text_step(Sink())["status"] == "egress_refused"
    assert it._vision_step(Sink(), 10)["status"] == "egress_refused"
    assert server.requests == []


def test_the_vision_code_is_in_no_text_request(monkeypatch, fake_servers):
    server = fake_servers(serving(echo))
    _vllm(monkeypatch, server.url)
    codes = iter(["ACDEFH", "KPRT34"])
    monkeypatch.setattr(it, "_new_code", lambda: next(codes))
    it._text_step(Sink())
    it._vision_step(Sink(), 10)
    text_bodies = [body for path, body in server.requests if path.endswith("/chat/completions")
                   and "image_url" not in body]
    assert text_bodies and any("ACDEFH" in body for body in text_bodies)
    assert not any("KPRT34" in body for body in text_bodies)


def test_a_normal_figure_read_keeps_its_token_budget(monkeypatch, fake_servers):
    server = fake_servers(serving(lambda body: (200, figure([]))))
    backend = vlm.OpenAICompatVisionBackend("vllm", server.url + "/v1", MODEL)
    backend.read_figure(b"not really a png")
    assert server.chats()[-1]["max_tokens"] == vlm._MAX_TOKENS == 4000


def test_the_database_and_the_answer_keep_no_key_no_url_and_no_model_text(temp_db, monkeypatch, fake_servers):
    raw = "RAW-ANSWER-1445 says nothing useful"
    conn = temp_db.get_conn()
    tables = [r["tablename"] for r in conn.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()").fetchall()]

    def counts():
        return {t: conn.execute(f'SELECT COUNT(*) AS n FROM "{t}"').fetchone()["n"] for t in tables}
    before = counts()
    server = fake_servers(serving(lambda body: echo(body) if "image_url" not in body else (200, chat(raw))))
    _vllm(monkeypatch, server.url, VLLM_API_KEY=FAKE_KEY)
    asked = it.request_test()
    assert it.take("w-1445") == asked["request_id"]
    it.run(asked["request_id"])
    status = it.status()
    stored = _row(temp_db)["result_json"]
    for shown in (json.dumps(status), stored):
        assert FAKE_KEY not in shown and server.url not in shown and "127.0.0.1" not in shown
        assert raw not in shown
    assert status["state"] == "done" and status["text"]["status"] == "ok"
    assert status["vision"]["status"] == "invalid_answer"
    # No job, no entity, no bundle: the test's own row is the only one written.
    after = counts()
    assert "jobs" in before and {t for t in tables if before[t] != after[t]} == {"inference_tests"}


# ── the request, the take, the end, the expiry (database) ─────────────────────

def test_a_request_is_refused_while_one_is_queued_or_running(temp_db):
    first = it.request_test()
    assert first is not None and len(first["request_id"]) == 32
    assert it.request_test() is None
    it.take("w-1445")
    assert it.request_test() is None
    assert it.status()["state"] == "running"


def test_two_workers_take_one_request_once(temp_db):
    asked = it.request_test()
    assert it.take("w-a") == asked["request_id"]
    assert it.take("w-b") is None
    assert _row(temp_db)["worker_id"] == "w-a"


def test_a_late_end_does_not_overwrite_a_newer_request(temp_db):
    old = it.request_test()
    it.take("w-1445")
    _set(temp_db, finished_at=_ago(120))
    new = it.request_test()
    assert new is not None and new["request_id"] != old["request_id"]
    it._write(old["request_id"], {"status": "ok"}, {"status": "ok"}, finished=True)
    row = _row(temp_db)
    assert row["request_id"] == new["request_id"] and row["result_json"] is None and row["finished_at"] is None


def test_a_queued_request_nobody_takes_expires_after_a_minute(temp_db):
    it.request_test()
    assert it.status()["state"] == "queued"
    _set(temp_db, requested_at=_ago(120))
    assert it.status()["state"] == "expired"
    assert it.request_test() is not None


def test_a_taken_request_that_never_ends_expires_after_twice_the_budget(temp_db, monkeypatch):
    monkeypatch.setenv("INFERENCE_TEST_TIMEOUT_S", "10")
    it.request_test()
    it.take("w-1445")
    _set(temp_db, started_at=_ago(40))                  # 2 x 10 + 30 = 50 s
    assert it.status()["state"] == "running"
    _set(temp_db, started_at=_ago(60))
    assert it.status()["state"] == "expired"
    assert it.request_test() is not None


def test_a_finished_request_frees_the_next_one_after_the_cooldown(temp_db):
    it.request_test()
    it.take("w-1445")
    it._write(_row(temp_db)["request_id"], {"status": "ok"}, None, finished=True)
    assert it.request_test() is None
    _set(temp_db, finished_at=_ago(40))
    assert it.request_test() is not None


def test_an_answer_that_does_not_read_serves_no_step(temp_db):
    it.request_test()
    _set(temp_db, finished_at=_ago(1), result_json="not json")
    status = it.status()
    assert status["state"] == "done" and status["text"] is None and status["vision"] is None
    _set(temp_db, result_json=json.dumps({"schema": 1, "text": {"status": "ok"}, "vision": None}))
    assert it.status()["text"] is None                  # a step without its fields is not served


def test_the_budget_is_read_within_its_bounds(monkeypatch):
    assert it.budget_s() == 60
    monkeypatch.setenv("INFERENCE_TEST_TIMEOUT_S", "120")
    assert it.budget_s() == 120
    monkeypatch.setenv("INFERENCE_TEST_TIMEOUT_S", "5")  # below the bound: the default, with a warning
    assert it.budget_s() == 60


def test_a_run_whose_children_cannot_start_ends_as_failed(temp_db, monkeypatch):
    def broken(*args):
        raise RuntimeError("the step broke")

    monkeypatch.setattr(it, "_run_step", broken)
    asked = it.request_test()
    it.take("w")
    it.run(asked["request_id"])
    status = it.status()
    assert status["state"] == "done"
    assert (status["text"]["status"], status["vision"]["status"]) == ("failed", "failed")


def test_a_run_that_cannot_write_does_not_raise(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("no database")

    monkeypatch.setattr(it, "_run_step", lambda *args: it._step("ok", time.monotonic()))
    monkeypatch.setattr(it, "_write", broken)
    assert it.run("0" * 32) is None


def test_the_loop_runs_one_test_thread_at_a_time(monkeypatch):
    gate = threading.Event()
    started = []
    monkeypatch.setattr(it, "take", lambda worker_id: "req-1445")
    monkeypatch.setattr(it, "run", lambda request_id: (started.append(request_id), gate.wait(5)))
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-1445")
    assert loop.inference_test_if_due(now=100.0) is True
    assert loop.inference_test_if_due(now=200.0) is False       # the thread is still running
    gate.set()
    loop._inference_thread.join(5)
    assert started == ["req-1445"]


def test_the_loop_checks_the_queue_at_most_every_interval(monkeypatch):
    calls = []
    monkeypatch.setattr(it, "take", lambda worker_id: calls.append(worker_id) and None)
    loop = queue_loop.WorkerLoop(max_concurrent=1, worker_id="w-1445")
    assert loop.inference_test_if_due(now=100.0) is False
    assert loop.inference_test_if_due(now=100.5) is False
    assert calls == ["w-1445"]


def test_the_last_error_of_a_call_is_its_exception_and_a_success_clears_it():
    llm_stats.reset_last_call()
    error = None
    try:
        raise ValueError("boom")
    except ValueError as exc:
        error = exc
        llm_stats.record_call(str(exc))
    assert llm_stats.last_call_error() is error
    llm_stats.record_call()
    assert llm_stats.last_call_error() is None


# ── the routes ─────────────────────────────────────────────────────────────────

def _admin_headers(sign_in, make_user):
    return sign_in(make_user("admin"))


def test_the_post_without_a_worker_is_refused_and_writes_nothing(auth_client, temp_db, make_user, sign_in):
    headers = _admin_headers(sign_in, make_user)
    response = auth_client.post("/api/llm/inference-test", headers=headers)
    assert response.status_code == 409
    assert "no worker is running" in response.json()["detail"]
    assert _row(temp_db) is None


def test_only_an_admin_asks_for_the_test(auth_client, temp_db, make_user, sign_in):
    _heartbeat(temp_db)
    for role in ("reader", "analyst"):
        headers = sign_in(make_user(role))
        assert auth_client.post("/api/llm/inference-test", headers=headers).status_code == 403
    assert auth_client.post("/api/llm/inference-test", headers=_admin_headers(sign_in, make_user)).status_code == 202


def test_a_second_request_is_refused_while_one_is_in_progress(auth_client, temp_db, make_user, sign_in):
    _heartbeat(temp_db)
    headers = _admin_headers(sign_in, make_user)
    accepted = auth_client.post("/api/llm/inference-test", headers=headers)
    assert accepted.status_code == 202 and len(accepted.json()["request_id"]) == 32
    again = auth_client.post("/api/llm/inference-test", headers=headers)
    assert again.status_code == 409 and "already in progress" in again.json()["detail"]


def test_a_test_that_ended_less_than_thirty_seconds_ago_is_refused_with_retry_after(
        auth_client, temp_db, make_user, sign_in):
    _heartbeat(temp_db)
    it.request_test()
    it.take("w-1445")
    it._write(_row(temp_db)["request_id"], None, None, finished=True)
    response = auth_client.post("/api/llm/inference-test", headers=_admin_headers(sign_in, make_user))
    assert response.status_code == 429
    assert 1 <= int(response.headers["Retry-After"]) <= 31


def test_the_get_serves_the_answer_and_writes_nothing(auth_client, temp_db, make_user, sign_in):
    _heartbeat(temp_db)
    it.request_test()
    it.take("w-1445")
    text = {"status": "ok", "provider": "vllm", "model": MODEL, "duration_ms": 12, "detail": it._DETAIL["ok"],
            "structured": "json_schema", "probe_waived": None}
    vision = dict(text, status="wrong_answer", detail=it._DETAIL["wrong_answer"], probe_waived=False)
    it._write(_row(temp_db)["request_id"], text, vision, finished=True)
    before = dict(_row(temp_db))
    jobs_before = temp_db.get_conn().execute("SELECT count(*) AS n FROM jobs").fetchone()["n"]
    reader = sign_in(make_user("reader"))
    body = auth_client.get("/api/llm/inference-test", headers=reader).json()
    assert body["state"] == "done" and body["text"]["status"] == "ok" and body["vision"]["status"] == "wrong_answer"
    assert dict(_row(temp_db)) == before
    assert temp_db.get_conn().execute("SELECT count(*) AS n FROM jobs").fetchone()["n"] == jobs_before
