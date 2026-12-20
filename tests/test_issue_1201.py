# tests/test_issue_1201.py
"""
A response body must not be read past CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES in memory (#1201).

`route.fetch` cannot stream: `response.body()` decodes and returns the whole body, so on the
base a gzip answer — chunked, hence without a Content-Length for `_refuse_declared_length`
to catch — was decompressed into memory before the cap was applied.  A few MiB of gzip can
decode to GiB.  The fix asks every fetch for `accept-encoding: identity` and refuses a
response that carries a `Content-Encoding` with no `Content-Length` before its body is read.
(The rule's exact semantics — what is refused, what still passes — are unit-tested in
tests/test_web_capture.py, which runs without a browser.)

These run a real headless Chromium against a loopback HTTP server, like
test_web_capture_redirects_801.py: 127.0.0.1 stands for the public host and `validate_url`
is replaced so that only it is public.  Nothing leaves the machine.
"""
import gzip
import logging
import resource
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from pipeline import web_capture
from pipeline.web_capture import CaptureError, capture_url_to_pdf

_CHROMIUM_PROBLEM = web_capture.check_chromium_installed()
pytestmark = pytest.mark.skipif(
    _CHROMIUM_PROBLEM is not None,
    reason=f"needs a real Chromium: {_CHROMIUM_PROBLEM}",
)

# The cap under test, set through the variable the capture reads per run, and the fixed margin
# the memory measurement allows on top of it.
_CAP = 1 * 1024 * 1024
_MEM_MARGIN = 16 * 1024 * 1024
# Decoded size of the gzip bomb: above cap + margin, so a body read into memory is caught by the
# measurement, and small enough to decode quickly on a loaded machine.
_BOMB_DECODED = 64 * 1024 * 1024

# Long enough that the rendered text clears the capture's minimum (200 characters).
ARTICLE = "Threat actor campaign analysis with indicators and observables. " * 8


@pytest.fixture(autouse=True)
def _capture_direct_allowed(monkeypatch):
    """The URL capture is refused without its egress proxy; these tests run it without one."""
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")
    monkeypatch.setenv("CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES", str(_CAP))


@pytest.fixture
def only_127_0_0_1_is_public(monkeypatch):
    """Replace the URL policy: 127.0.0.1 is public, every other host is refused."""

    def fake_validate(raw_url):
        host = urlsplit(raw_url).hostname
        if host != "127.0.0.1":
            raise CaptureError(f"test policy refuses {host}")
        return raw_url

    monkeypatch.setattr(web_capture, "validate_url", fake_validate)
    monkeypatch.delenv(web_capture._CAPTURE_PROXY_ENV, raising=False)


def _html(text: str) -> str:
    return f"<html><head><title>t</title></head><body><p>{text}</p></body></html>"


def _write_chunked(handler, data: bytes) -> None:
    for i in range(0, len(data), 65536):
        chunk = data[i : i + 65536]
        handler.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
    handler.wfile.write(b"0\r\n\r\n")


def _serve_chunked_gzip(handler, payload: bytes) -> None:
    """A gzip answer sent chunked: Content-Encoding, no Content-Length at all."""
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Encoding", "gzip")
    handler.send_header("Transfer-Encoding", "chunked")
    handler.end_headers()
    _write_chunked(handler, gzip.compress(payload, compresslevel=6))


def _serve_gzip_bomb(handler) -> None:
    """A gzip answer that decodes to _BOMB_DECODED bytes, streamed so this process never holds
    the decoded size: only the compressed stream passes through here."""
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Encoding", "gzip")
    handler.send_header("Transfer-Encoding", "chunked")
    handler.end_headers()
    compressor = zlib.compressobj(6, zlib.DEFLATED, 16 + 15)  # gzip wrapper
    block = b"A" * (1024 * 1024)
    remaining = _BOMB_DECODED
    while remaining > 0:
        n = min(remaining, len(block))
        piece = compressor.compress(block[:n])
        remaining -= n
        if piece:
            handler.wfile.write(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
    tail = compressor.flush()
    if tail:
        handler.wfile.write(f"{len(tail):x}\r\n".encode() + tail + b"\r\n")
    handler.wfile.write(b"0\r\n\r\n")


def _serve_plain(handler, text: str) -> None:
    body = _html(text).encode()
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class _Server:
    """A loopback HTTP server that answers from `routes` and records the Accept-Encoding of
    every request it serves."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.seen_accept_encoding: list[str | None] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def do_GET(self):
                owner.seen_accept_encoding.append(self.headers.get("accept-encoding"))
                route = owner.routes.get(self.path)
                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                route(self)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture
def make_server():
    servers: list[_Server] = []

    def make(routes: dict) -> _Server:
        server = _Server(routes)
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.close()


def _peak_rss_bytes() -> int:
    """Peak RSS of this process; ru_maxrss is in KiB on Linux."""
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024


def _refused_for_encoding(caplog) -> bool:
    """Whether the route filter logged a refusal that names the Content-Encoding — a refusal
    measured after reading the body logs its size instead."""
    return any("content-encoding" in rec.getMessage() for rec in caplog.records)


def test_a_gzip_body_decoding_past_the_cap_is_refused_without_being_read(
    make_server, only_127_0_0_1_is_public, tmp_path, caplog
):
    """A chunked gzip answer that decodes to 64 MiB against a 1 MiB cap is refused, and the
    process peak RSS grows by less than cap + margin: the body is never decoded into memory
    (#1201).  On the base the same answer is refused only AFTER being read whole, so the
    memory assertion fails there."""
    server = make_server({"/bomb": _serve_gzip_bomb})

    before = _peak_rss_bytes()
    with caplog.at_level(logging.INFO, logger="pipeline.web_capture"):
        with pytest.raises(CaptureError):
            capture_url_to_pdf(f"{server.url}/bomb", tmp_path / "out.pdf", timeout_ms=120_000)
    growth = _peak_rss_bytes() - before

    assert growth <= _CAP + _MEM_MARGIN, (
        f"peak RSS grew {growth / 2**20:.1f} MiB during the capture, above the "
        f"{_CAP / 2**20:.0f} MiB cap + {_MEM_MARGIN / 2**20:.0f} MiB margin: the gzip body "
        "was decoded into memory before the cap was applied"
    )
    assert _refused_for_encoding(caplog), (
        "the refusal must name the Content-Encoding, not a size measured after reading the body"
    )


def test_content_encoding_without_content_length_is_refused(
    make_server, only_127_0_0_1_is_public, tmp_path, caplog
):
    """A small chunked gzip answer — Content-Encoding and no Content-Length — is refused before
    its body is read, even though decoding it would stay under the cap.  On the base it is read
    and served, so the capture succeeds and this test fails."""
    server = make_server({"/small-gzip": lambda h: _serve_chunked_gzip(h, _html(ARTICLE).encode())})

    with caplog.at_level(logging.INFO, logger="pipeline.web_capture"):
        with pytest.raises(CaptureError):
            capture_url_to_pdf(f"{server.url}/small-gzip", tmp_path / "out.pdf", timeout_ms=30_000)

    assert _refused_for_encoding(caplog)
    assert server.seen_accept_encoding, "the server saw no request"
    assert all(ae == "identity" for ae in server.seen_accept_encoding), (
        f"the fetch must ask for identity encoding, saw {server.seen_accept_encoding}"
    )


def test_an_identity_response_under_the_cap_is_captured_and_fetched_as_identity(
    make_server, only_127_0_0_1_is_public, tmp_path
):
    """The fix does not break the normal path: a plain response under the cap is captured, and
    the fetch asked the server for identity encoding (#1201)."""
    server = make_server({"/article": lambda h: _serve_plain(h, ARTICLE)})

    result = capture_url_to_pdf(f"{server.url}/article", tmp_path / "out.pdf", timeout_ms=30_000)

    assert result.bytes_written > 0
    assert result.blocked_requests == 0
    assert "Threat actor campaign" in result.dom_text
    assert server.seen_accept_encoding, "the server saw no request"
    assert all(ae == "identity" for ae in server.seen_accept_encoding), (
        f"the fetch must ask for identity encoding, saw {server.seen_accept_encoding}"
    )
