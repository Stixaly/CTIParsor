"""#1234 — a model server's answer was read whole, without any size limit.

pipeline/vlm.py's `_http_json`/`_http_get_json` did `resp.read()` and then
`json.loads`: a misconfigured or compromised model server (Ollama, vLLM, a
Mistral-compatible endpoint) could answer with gigabytes and OOM the worker.
The body is now read in chunks under a byte cap (`VISION_MAX_RESPONSE_BYTES`,
default 10 MiB) and one byte past the cap raises `_ResponseTooLarge`;
Content-Length is only used to refuse early, never to allow.

The tests run against a loopback HTTP server of this process, like
tests/test_issue_1092.py: the normal answers (/api/tags, /api/show, /v1/models,
chat completions carrying an image) must pass unchanged, and an oversized answer
must be refused without being read whole — the server records how many bytes of
the huge body it managed to send before the client aborted the read.
"""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from pipeline import vlm
from pipeline.vlm import FigureEdge, OpenAICompatVisionBackend, _http_get_json, _http_json

_HUGE = 64 * 1024 * 1024   # 64 MiB: far above any test cap, sent over loopback in well under a second
_CAP = 4096


@pytest.fixture(autouse=True)
def _no_cap_in_the_environment(monkeypatch):
    """A developer's .env must not decide the cap these tests run under."""
    monkeypatch.delenv("VISION_MAX_RESPONSE_BYTES", raising=False)


class _ModelServer:
    """A loopback Ollama/vLLM-ish server.

    `huge_written` counts the bytes of the oversized body the client let
    through before the connection broke; `huge_total` is the body's size.
    """

    def __init__(self):
        self.hits: list[tuple[str, str, bytes]] = []
        self.huge_written = 0
        self.huge_total = 0
        self.oversized_chat = False
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(length) if length else b""

            def _json(self, obj, status: int = 200):
                out = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def _huge(self, *, declared: bool):
                total = _HUGE
                owner.huge_total = total
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                if declared:
                    self.send_header("Content-Length", str(total))
                else:
                    self.send_header("Connection", "close")   # no length: the body ends at EOF
                self.end_headers()
                chunk = b"x" * (1 << 20)
                written = 0
                try:
                    while written < total:
                        self.wfile.write(chunk)
                        written += len(chunk)
                except (BrokenPipeError, ConnectionResetError):
                    pass   # the client aborted the read — exactly what #1234 wants to see
                owner.huge_written = written

            def do_GET(self):
                path = urlsplit(self.path).path
                owner.hits.append(("GET", path, b""))
                if path == "/api/tags":
                    # no `capabilities` here, so the probe must ask /api/show
                    self._json({"models": [{"name": "m:latest"}]})
                elif path == "/models":
                    self._json({"object": "list", "data": [{"id": "m", "object": "model"}]})
                elif path == "/huge":
                    self._huge(declared=True)
                elif path == "/huge-no-length":
                    self._huge(declared=False)
                elif path == "/pad":
                    # /pad?n=N answers exactly N bytes of valid JSON (space-padded)
                    n = int(parse_qs(urlsplit(self.path).query)["n"][0])
                    out = json.dumps({"ok": True}).encode()
                    out += b" " * max(0, n - len(out))
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                elif path == "/boom":
                    # echoes the Authorization header back, as a hostile server would
                    echo = f"nope, Authorization: {self.headers.get('Authorization')}"
                    out = json.dumps({"error": echo}).encode()
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                else:
                    self._json({"error": "not found"}, status=404)

            def do_POST(self):
                path = urlsplit(self.path).path
                body = self._read_body()
                owner.hits.append(("POST", path, body))
                if path == "/api/show":
                    self._json({"capabilities": ["vision"]})
                elif path == "/chat/completions":
                    req = json.loads(body)
                    if req.get("max_tokens") == 1:          # the capability probe
                        self._json({"choices": [{"message": {"content": "{}"}}]})
                    elif owner.oversized_chat:
                        self._huge(declared=True)
                    else:
                        self._json({
                            "choices": [{"message": {"content": json.dumps({
                                "figure_kind": "network-diagram",
                                "verbatim_text": ["A talks to B"],
                                "edges": [{"src": "A", "dst": "B", "label": "https"}],
                                "iocs": ["1.2.3.4"],
                            })}}],
                            "usage": {"prompt_tokens": 11, "completion_tokens": 22},
                        })
                elif path == "/huge":
                    self._huge(declared=True)
                else:
                    self._json({"error": "not found"}, status=404)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture()
def server():
    s = _ModelServer()
    yield s
    s.close()


def _assert_too_large(exc_info, cap) -> None:
    """The explicit oversized-response error — not the JSONDecodeError a full
    read of a huge non-JSON body ends in on the base code."""
    assert type(exc_info.value).__name__ == "_ResponseTooLarge", (
        f"expected _ResponseTooLarge, got {type(exc_info.value).__name__}: {exc_info.value}"
    )
    assert str(cap) in str(exc_info.value)


# ── Oversized answers are refused, and not read whole ──────────────────────

def test_get_over_the_cap_is_refused_and_not_read_whole(server, monkeypatch):
    monkeypatch.setenv("VISION_MAX_RESPONSE_BYTES", str(_CAP))
    with pytest.raises((ValueError, RuntimeError)) as exc_info:
        _http_get_json(f"{server.url}/huge", {}, timeout=10.0)
    _assert_too_large(exc_info, _CAP)
    # the client aborted the read at the cap: the server never got the body out
    assert server.huge_written < server.huge_total


def test_post_over_the_cap_is_refused_and_not_read_whole(server, monkeypatch):
    monkeypatch.setenv("VISION_MAX_RESPONSE_BYTES", str(_CAP))
    with pytest.raises((ValueError, RuntimeError)) as exc_info:
        _http_json(f"{server.url}/huge", {"model": "m"}, {}, timeout=10.0)
    _assert_too_large(exc_info, _CAP)
    assert server.huge_written < server.huge_total


def test_a_body_without_content_length_is_still_capped(server, monkeypatch):
    """No Content-Length (body ends at connection close): the chunked read still caps it."""
    monkeypatch.setenv("VISION_MAX_RESPONSE_BYTES", str(_CAP))
    with pytest.raises((ValueError, RuntimeError)) as exc_info:
        _http_get_json(f"{server.url}/huge-no-length", {}, timeout=10.0)
    _assert_too_large(exc_info, _CAP)
    assert server.huge_written < server.huge_total


def test_the_default_cap_is_10_mib_and_refuses_a_64_mib_body(server):
    assert vlm._max_response_bytes() == 10 * 1024 * 1024
    with pytest.raises((ValueError, RuntimeError)) as exc_info:
        _http_get_json(f"{server.url}/huge", {}, timeout=10.0)
    _assert_too_large(exc_info, 10 * 1024 * 1024)
    assert server.huge_written < server.huge_total


def test_the_cap_is_configurable_and_the_boundary_is_exact(server, monkeypatch):
    monkeypatch.setenv("VISION_MAX_RESPONSE_BYTES", "1024")
    assert vlm._max_response_bytes() == 1024
    # exactly the cap passes...
    assert _http_get_json(f"{server.url}/pad?n=1024", {}, timeout=10.0) == {"ok": True}
    # ...one byte over is refused
    with pytest.raises((ValueError, RuntimeError)) as exc_info:
        _http_get_json(f"{server.url}/pad?n=1025", {}, timeout=10.0)
    _assert_too_large(exc_info, 1024)


def test_a_bad_cap_value_falls_back_to_the_default(monkeypatch):
    for bad in ("abc", "", "0", "-5", "10.5"):
        monkeypatch.setenv("VISION_MAX_RESPONSE_BYTES", bad)
        assert vlm._max_response_bytes() == 10 * 1024 * 1024, bad


# ── Normal answers pass unchanged ──────────────────────────────────────────

def test_the_usual_endpoints_answer_unchanged(server):
    assert _http_get_json(f"{server.url}/api/tags", {}, timeout=10.0) == {"models": [{"name": "m:latest"}]}
    assert _http_json(f"{server.url}/api/show", {"model": "m"}, {}, 10.0) == {"capabilities": ["vision"]}
    assert _http_get_json(f"{server.url}/models", {}, timeout=10.0) == {
        "object": "list", "data": [{"id": "m", "object": "model"}]
    }
    assert _http_get_json(f"{server.url}/pad?n=100", {}, timeout=10.0) == {"ok": True}


def test_an_http_error_still_raises_the_status_only(server):
    """ADR-0112 locked: the body (which echoes the Authorization header) never
    reaches the exception."""
    with pytest.raises(RuntimeError) as exc_info:
        _http_get_json(f"{server.url}/boom", {"Authorization": "Bearer sekrit"}, timeout=10.0)
    assert str(exc_info.value) == "HTTP 500"
    assert "sekrit" not in str(exc_info.value)


def test_the_ollama_probe_passes_unchanged(server):
    b = OpenAICompatVisionBackend("ollama", server.url, "m", api_key="ollama", timeout=10.0)
    assert b.available() is True
    hits = [(method, path) for method, path, _ in server.hits]
    assert ("GET", "/api/tags") in hits
    assert ("POST", "/api/show") in hits   # tags carried no capabilities, so /api/show was asked


def test_a_chat_completion_with_an_image_passes_unchanged(server):
    b = OpenAICompatVisionBackend("vllm", server.url, "m", api_key="k", timeout=10.0)
    assert b.available() is True
    png = b"\x89PNG-fake-bytes"
    r = b.read_figure(png)
    assert r.error is None
    assert r.kind == "network-diagram"
    assert r.verbatim_text == ["A talks to B"]
    assert r.edges == [FigureEdge("A", "B", "https")]
    assert r.iocs == ["1.2.3.4"]
    assert r.input_tokens == 11
    assert r.output_tokens == 22
    # the image went out as a data URL, unchanged
    posts = [body for method, path, body in server.hits if method == "POST" and path == "/chat/completions"]
    payload = json.loads(posts[-1])
    url = payload["messages"][0]["content"][1]["image_url"]["url"]
    assert url.startswith("data:image/png;base64,")
    assert base64.b64decode(url.split(",", 1)[1]) == png


def test_an_oversized_chat_answer_is_an_explicit_unread_not_a_crash(server, monkeypatch):
    """Through the public path: read_figure reports the refusal as the unread
    error, instead of dying (or reading gigabytes) inside json.loads."""
    monkeypatch.setenv("VISION_MAX_RESPONSE_BYTES", str(_CAP))
    server.oversized_chat = True
    b = OpenAICompatVisionBackend("vllm", server.url, "m", timeout=10.0)
    assert b.available() is True            # the small probe answer still passes
    r = b.read_figure(b"\x89PNG-fake-bytes")
    assert r.kind == "unread"
    assert r.error is not None
    assert "_ResponseTooLarge" in r.error
    assert str(_CAP) in r.error
    assert server.huge_written < server.huge_total
