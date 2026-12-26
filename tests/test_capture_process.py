"""A URL capture runs in a process that is stopped at its deadline, with its browser (#1700)."""
from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from api import capture_process
from pipeline import web_capture
from pipeline.web_capture import CaptureError, CaptureResult, CaptureUnavailable

# Kept before the fixture of conftest.py replaces it.
_run = capture_process.run

ARTICLE = "Threat actor campaign analysis with indicators and observables. " * 8
# Twenty requests every 5 ms: far more than the route filter can answer.
FLOOD = ("<script>setInterval(() => { for (let i = 0; i < 20; i++) fetch('/x' + Math.random()); }, 5)"
         "</script>")


# What the process runs: it imports this module, so a function of a test would not do.

def _result(url: str, dest: Path, *, text: str = "") -> CaptureResult:
    dest.write_bytes(b"%PDF-1.4")
    return CaptureResult(
        pdf_path=dest, final_url=url, title=os.environ["TMPDIR"], bytes_written=8, js_enabled=False,
        blocked_requests=0, rendered_chars=len(text), dom_text=text, publication=[],
    )


def _unavailable(url: str, dest: Path) -> CaptureResult:
    raise CaptureUnavailable("no browser here")


def _broken(url: str, dest: Path) -> CaptureResult:
    raise ValueError("unexpected")


def _dies(url: str, dest: Path) -> CaptureResult:
    os.kill(os.getpid(), signal.SIGKILL)
    raise AssertionError("not reached")


def _hangs(url: str, dest: Path) -> CaptureResult:
    child = subprocess.Popen(["sleep", "60"])  # noqa: S607 — stands for Playwright's driver
    dest.write_text(f"{os.getpid()} {child.pid}")
    time.sleep(60)
    raise AssertionError("not reached")


def _capture_loopback(url: str, dest: Path, **options) -> CaptureResult:
    web_capture.validate_url = lambda raw_url: raw_url
    return web_capture.capture_url_to_pdf(url, dest, **options)


def _alive(pid: int) -> bool:
    try:
        return "\nState:\tZ" not in Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return False


def _gone(pid: int) -> bool:
    end = time.monotonic() + 5
    while _alive(pid) and time.monotonic() < end:
        time.sleep(0.05)
    return not _alive(pid)


def test_the_result_comes_back_and_the_temporary_directory_goes(tmp_path):
    text = "x" * 1_000_000  # more than a pipe holds
    result = _run(_result, "https://example.com/a", tmp_path / "a.pdf", deadline_s=60, text=text)

    assert result.dom_text == text
    assert (tmp_path / "a.pdf").exists()
    assert Path(result.title).name.startswith("cti-capture-") and not Path(result.title).exists()


@pytest.mark.parametrize(("capture", "error", "message"), [
    (_unavailable, CaptureUnavailable, "no browser here"),
    (_broken, RuntimeError, "ValueError: unexpected"),
    (_dies, CaptureError, "ended without a result"),
])
def test_a_failure_keeps_its_type(tmp_path, capture, error, message):
    with pytest.raises(error, match=message):
        _run(capture, "https://example.com/a", tmp_path / "a.pdf", deadline_s=60)


def test_the_error_of_a_process_that_cannot_start_is_not_hidden(tmp_path, monkeypatch):
    def no_process(self):
        raise BlockingIOError("no process left")

    monkeypatch.setattr("multiprocessing.context.SpawnProcess.start", no_process)
    with pytest.raises(BlockingIOError, match="no process left"):
        _run(_result, "https://example.com/a", tmp_path / "a.pdf", deadline_s=60)


def test_a_capture_that_never_ends_is_killed_with_what_it_started(tmp_path):
    dest = tmp_path / "a.pdf"
    with pytest.raises(CaptureError, match="timed out after 15s"):
        _run(_hangs, "https://example.com/a", dest, deadline_s=15)

    pids = [int(pid) for pid in dest.read_text().split()]
    assert len(pids) == 2 and all(_gone(pid) for pid in pids)


def _says_where(url: str, dest: Path, **options) -> CaptureResult:
    raise CaptureUnavailable(f"process {os.getpid()} of {os.getppid()}, temporary {os.environ['TMPDIR']}")


def test_the_route_runs_the_capture_in_its_own_process(temp_db_client, tmp_path, monkeypatch):
    deadlines = []

    def run(*args, deadline_s, **options):
        deadlines.append(deadline_s)
        return _run(*args, deadline_s=deadline_s, **options)

    monkeypatch.setattr(capture_process, "run", run)
    monkeypatch.setattr(web_capture, "capture_url_to_pdf", _says_where)
    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "validate_url", lambda raw_url: raw_url)
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")
    monkeypatch.setenv("CTIPARSOR_UPLOADS_DIR", str(tmp_path))

    response = temp_db_client.post("/api/ingest/url", json={"url": "https://example.com/a"})
    assert response.status_code == 503
    assert f" of {os.getpid()}, temporary " in response.json()["detail"]
    assert "cti-capture-" in response.json()["detail"]
    assert 40 < deadlines[0] <= 45


_CHROMIUM_PROBLEM = web_capture.check_chromium_installed()


@pytest.mark.skipif(_CHROMIUM_PROBLEM is not None, reason=f"needs a real Chromium: {_CHROMIUM_PROBLEM}")
def test_a_page_that_sends_requests_without_end_does_not_hold_the_capture(tmp_path, monkeypatch):
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")
    monkeypatch.delenv(web_capture._CAPTURE_PROXY_ENV, raising=False)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    served = [0]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            served[0] += 1
            page = self.path == "/article"
            self.send_response(200)
            self.send_header("Content-Type", "text/html" if page else "text/plain")
            self.end_headers()
            self.wfile.write(f"<html><body><p>{ARTICLE}</p>{FLOOD}</body></html>".encode() if page else b"ok")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        start = time.monotonic()
        with pytest.raises(CaptureError, match="timed out after 15s"):
            _run(_capture_loopback, f"http://127.0.0.1:{server.server_port}/article", tmp_path / "a.pdf",
                 deadline_s=15, enable_js=True, timeout_ms=5_000)
        assert time.monotonic() - start < 25

        time.sleep(1)
        at_the_end = served[0]
        time.sleep(1)
        assert at_the_end > 1 and served[0] == at_the_end, "requests are still sent after the end"
    finally:
        server.shutdown()
    assert not list(tmp_path.glob("cti-capture-*"))
