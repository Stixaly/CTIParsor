# tests/test_issue_1201.py
"""
No process of a capture holds a response body past CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES (#1201).

Playwright's `route.fetch` receives and decompresses the whole body in its own driver
process before it returns, so a check made afterwards on the headers or on the body comes
too late, whatever this process measures of itself.  The memory is therefore measured
here on the driver.  The client that replaces it is tested in test_capture_fetch.py.

These run a real headless Chromium against a loopback HTTP server, like
test_web_capture_redirects_801.py: 127.0.0.1 stands for the public host and `validate_url`
is replaced so that only it is public.  Nothing leaves the machine.
"""
import gzip
import logging
import os
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from pipeline import web_capture
from pipeline.capture_fetch import PER_HOST
from pipeline.web_capture import CaptureError, capture_url_to_pdf

_CHROMIUM_PROBLEM = web_capture.check_chromium_installed()
pytestmark = pytest.mark.skipif(
    _CHROMIUM_PROBLEM is not None,
    reason=f"needs a real Chromium: {_CHROMIUM_PROBLEM}",
)

# The cap under test, set through the variable the capture reads per run, and the growth
# allowed on top of it: the driver's own memory varies by tens of MiB during a capture.
_CAP = 1 * 1024 * 1024
_MEM_MARGIN = 100 * 1024 * 1024
# Decoded size of the gzip bomb, far above cap + margin.
_BOMB_DECODED = 400 * 1024 * 1024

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


def _bomb() -> bytes:
    compressor = zlib.compressobj(6, wbits=31)
    block = bytes(1024 * 1024)
    pieces = [compressor.compress(block) for _ in range(_BOMB_DECODED // len(block))]
    return b"".join(pieces) + compressor.flush()


def _serve_gzip_bomb(handler) -> None:
    """The bomb with its Content-Length, which is under the cap: only decoding shows its size."""
    body = _bomb()
    assert len(body) < _CAP
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Encoding", "gzip")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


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


class _DriverMemory:
    """Samples the resident memory of Playwright's driver, a child process, during a capture."""

    def __init__(self):
        self.sizes: list[int] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sample, daemon=True)

    @staticmethod
    def _driver_rss() -> int:
        for process in Path("/proc").glob("[0-9]*"):
            try:
                command = (process / "cmdline").read_bytes()
                if b"playwright" not in command or b"run-driver" not in command:
                    continue
                status = (process / "status").read_text()
            except OSError:
                continue    # the process ended while it was read
            fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
            if int(fields["PPid"]) == os.getpid() and "VmRSS" in fields:
                return int(fields["VmRSS"].split()[0]) * 1024
        return 0

    def _sample(self):
        while not self._stop.is_set():
            size = self._driver_rss()
            if size:
                self.sizes.append(size)
            time.sleep(0.02)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join()


def test_a_compressed_body_past_the_cap_reaches_neither_the_driver_nor_the_page(
    make_server, only_127_0_0_1_is_public, tmp_path, caplog
):
    """400 MiB in a gzip of 400 KiB, against a cap of 1 MiB: the driver does not grow (#1201)."""
    server = make_server({"/bomb": _serve_gzip_bomb, "/article": lambda h: _serve_plain(h, ARTICLE)})

    with _DriverMemory() as normal:
        capture_url_to_pdf(f"{server.url}/article", tmp_path / "ok.pdf", timeout_ms=60_000)
    with caplog.at_level(logging.INFO, logger="pipeline.web_capture"):
        with _DriverMemory() as attacked, pytest.raises(CaptureError):
            capture_url_to_pdf(f"{server.url}/bomb", tmp_path / "out.pdf", timeout_ms=60_000)

    assert normal.sizes and attacked.sizes, "the driver process was not found: nothing was measured"
    growth = max(attacked.sizes) - max(normal.sizes)
    assert growth <= _CAP + _MEM_MARGIN, f"the driver grew by {growth / 2**20:.0f} MiB"
    assert any("once decompressed" in rec.getMessage() for rec in caplog.records)


def test_a_small_compressed_page_is_captured(make_server, only_127_0_0_1_is_public, tmp_path):
    """A server that compresses although it was asked for identity still gives a page (#1201)."""
    server = make_server({"/small-gzip": lambda h: _serve_chunked_gzip(h, _html(ARTICLE).encode())})

    result = capture_url_to_pdf(f"{server.url}/small-gzip", tmp_path / "out.pdf", timeout_ms=30_000)

    assert "Threat actor campaign" in result.dom_text
    assert result.blocked_requests == 0
    assert set(server.seen_accept_encoding) == {"identity"}


def _serve_slow_image(handler) -> None:
    time.sleep(0.5)
    handler.send_response(200)
    handler.send_header("Content-Type", "image/svg+xml")
    body = b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def test_the_images_of_a_page_are_fetched_side_by_side(make_server, only_127_0_0_1_is_public, tmp_path):
    """A fetch that blocked Playwright's loop would load them one after the other (#1201)."""
    lock = threading.Lock()
    busy = [0, 0]   # now, most at once

    def image(handler):
        with lock:
            busy[0] += 1
            busy[1] = max(busy)
        try:
            _serve_slow_image(handler)
        finally:
            with lock:
                busy[0] -= 1

    tags = "".join(f'<img src="/{n}.svg">' for n in range(12))
    routes = {f"/{n}.svg": image for n in range(12)}
    routes["/article"] = lambda h: _serve_plain(h, ARTICLE + tags)
    server = make_server(routes)

    result = capture_url_to_pdf(f"{server.url}/article", tmp_path / "out.pdf", timeout_ms=30_000)

    assert result.blocked_requests == 0
    assert len(server.seen_accept_encoding) == 13
    assert busy[1] == PER_HOST


def test_an_image_that_never_answers_does_not_hold_the_capture(
    make_server, only_127_0_0_1_is_public, tmp_path
):
    """The page is archived without it, and closing the browser does not wait for it (#1201)."""
    released = threading.Event()
    server = make_server({
        "/article": lambda h: _serve_plain(h, ARTICLE + '<img src="/never.png">'),
        "/never.png": lambda h: released.wait(60),
    })

    start = time.monotonic()
    try:
        result = capture_url_to_pdf(f"{server.url}/article", tmp_path / "out.pdf", timeout_ms=50_000)
    finally:
        released.set()

    assert "Threat actor campaign" in result.dom_text
    assert time.monotonic() - start < 45


@pytest.mark.parametrize("images", [0, 8])
def test_requests_in_progress_at_the_end_are_let_go(
    make_server, only_127_0_0_1_is_public, tmp_path, caplog, images
):
    """Killed with the browser instead, each left a CancelledError traceback in the log (#1201)."""
    # check_chromium_installed silences this logger, which is where the traceback goes.
    caplog.set_level(logging.ERROR, logger="asyncio")
    released = threading.Event()
    routes = {f"/{n}.png": lambda h: released.wait(60) for n in range(images)}
    if images:
        tags = "".join(f'<img src="/{n}.png">' for n in range(images))
        routes["/page"] = lambda h: _serve_plain(h, ARTICLE + tags)
    else:
        routes["/page"] = lambda h: released.wait(60)
    server = make_server(routes)

    try:
        if images:
            capture_url_to_pdf(f"{server.url}/page", tmp_path / "out.pdf", timeout_ms=50_000)
        else:
            with pytest.raises(CaptureError, match="Timeout"):
                capture_url_to_pdf(f"{server.url}/page", tmp_path / "out.pdf", timeout_ms=2_000)
    finally:
        released.set()

    assert not [r for r in caplog.records if r.exc_info and "CancelledError" in repr(r.exc_info[1])]


def test_a_silent_host_does_not_hide_the_figures_of_the_page(
    make_server, only_127_0_0_1_is_public, tmp_path, monkeypatch
):
    """Six images that never come, on another host, do not keep the site's own from loading (#1201)."""
    monkeypatch.setattr(web_capture, "validate_url", lambda raw_url: raw_url)
    released = threading.Event()
    served = threading.Event()

    def figure(handler):
        served.set()
        _serve_slow_image(handler)

    silent = make_server({f"/{n}.png": lambda h: released.wait(60) for n in range(PER_HOST)})
    tags = "".join(f'<img src="http://localhost:{silent.port}/{n}.png">' for n in range(PER_HOST))
    server = make_server({
        "/article": lambda h: _serve_plain(h, ARTICLE + tags + '<img src="/figure.svg">'),
        "/figure.svg": figure,
    })

    try:
        capture_url_to_pdf(f"{server.url}/article", tmp_path / "out.pdf", timeout_ms=50_000)
    finally:
        released.set()

    assert served.is_set()


def test_a_page_that_sets_a_cookie_and_redirects_to_itself_is_captured(
    make_server, only_127_0_0_1_is_public, tmp_path
):
    """The cookie of a redirect is sent back, as a browser does; without it this loops (#1201)."""
    seen = []

    def page(handler):
        cookie = handler.headers.get("cookie") or ""
        seen.append(cookie)
        if "visited=1" in cookie:
            _serve_plain(handler, ARTICLE)
            return
        handler.send_response(302)
        handler.send_header("Location", "/article")
        handler.send_header("Set-Cookie", "visited=1; Path=/")
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    server = make_server({"/article": page})
    result = capture_url_to_pdf(f"{server.url}/article", tmp_path / "out.pdf", timeout_ms=30_000)

    assert "Threat actor campaign" in result.dom_text
    assert seen == ["", "visited=1"]


def test_a_redirect_and_a_cookie_in_raw_utf8_are_followed_as_a_browser_does(
    make_server, only_127_0_0_1_is_public, tmp_path
):
    """Sites write both headers in raw UTF-8; the browser sends the same bytes back (#1201)."""
    seen = []

    def entry(handler):
        handler.wfile.write("HTTP/1.1 302 Found\r\nLocation: /café\r\nSet-Cookie: city=Montréal; Path=/\r\n"
                            "Content-Length: 0\r\n\r\n".encode())

    def article(handler):
        seen.append(handler.headers.get("cookie").encode("latin-1"))
        _serve_plain(handler, ARTICLE)

    server = make_server({"/entry": entry, "/caf%C3%A9": article})
    result = capture_url_to_pdf(f"{server.url}/entry", tmp_path / "out.pdf", timeout_ms=30_000)

    assert "Threat actor campaign" in result.dom_text
    assert seen == ["city=Montréal".encode()]
