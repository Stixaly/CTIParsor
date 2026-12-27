"""A local proxy that gives the same answer to the same request (issues #935, #981).  Measurement only.

    python -m evaluation.llm_replay_proxy --upstream http://127.0.0.1:8000 --dir /tmp/draw-1 --port 8990

At temperature 0 a model server still gives different answers from one run to the next, because the requests
are batched differently.  Two runs that differ by one rule then differ by that noise too.  Behind this proxy
the first run records each answer, and the second run gets the same answer to each request that is the same,
byte for byte.  Only the requests that the change under test modifies go to the model.  One folder is one draw
of the model: use a new one for each repetition.  `counts.json` holds the tokens and the seconds of the model
for every request since the start, a replayed one counted at what it first cost: the difference between two
readings is the cost of the run between them.

The folder holds the requests' answers, which can quote a report: keep it out of the repository.  The proxy
listens on 127.0.0.1 only.  Point the client at it (`VLLM_BASE_URL=http://127.0.0.1:8990`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

#: Longer than the longest generation of a stage.
TIMEOUT_S = 900
_PASSED = ("content-type", "authorization")
#: The only paths passed on.  A free path could name another host: "http://model" + "@other/".
PATHS = ("/v1/chat/completions", "/v1/completions", "/v1/models")


class ReplayProxy(ThreadingHTTPServer):
    """Forwards to `upstream`; a POST answered 200 is kept in `folder` and served again."""
    daemon_threads = True

    def __init__(self, upstream: str, folder: Path, port: int = 0):
        if not upstream.startswith(("http://", "https://")):
            raise ValueError("the upstream must be an http(s) address")
        super().__init__(("127.0.0.1", port), _Handler)
        self.upstream, self.folder = upstream.rstrip("/"), folder
        folder.mkdir(parents=True, exist_ok=True)
        self.counts: dict[str, float] = {"replayed": 0, "asked": 0, "failed": 0,
                                         "prompt_tokens": 0, "completion_tokens": 0, "model_seconds": 0.0}
        before = folder / "counts.json"
        if before.is_file():             # a proxy started again goes on counting
            self.counts.update(json.loads(before.read_text(encoding="utf-8")))
        self._counts_lock = threading.Lock()

    def bump(self, name: str, answer: bytes = b"", seconds: float = 0.0) -> None:
        """Count one request, with the tokens its answer declares and the time the model took to write it."""
        try:
            usage = json.loads(answer).get("usage") or {}
        except (ValueError, AttributeError):
            usage = {}
        with self._counts_lock:
            self.counts[name] += 1
            for key in ("prompt_tokens", "completion_tokens"):
                self.counts[key] += usage.get(key) or 0
            self.counts["model_seconds"] = round(self.counts["model_seconds"] + seconds, 1)
            (self.folder / "counts.json").write_text(json.dumps(self.counts), encoding="utf-8")


class _Handler(BaseHTTPRequestHandler):
    server: ReplayProxy

    def log_message(self, format: str, *args) -> None:
        """Silent: the requests hold the text of a report."""

    def _answer(self, status: int, kind: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _ask(self, body: bytes | None) -> tuple[int, str, bytes]:
        path = next((known for known in PATHS if known == self.path), None)
        if path is None:
            return 404, "application/json", b'{"error": "path not passed on by this proxy"}'
        headers = {k: v for k, v in self.headers.items() if k.lower() in _PASSED}
        request = urllib.request.Request(  # noqa: S310 - the scheme is checked in ReplayProxy
            self.server.upstream + path, data=body, headers=headers, method=self.command)
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_S) as reply:  # noqa: S310
                return reply.status, reply.headers.get("Content-Type", "application/json"), reply.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Content-Type", "application/json"), exc.read()
        except OSError as exc:
            return 502, "application/json", json.dumps({"error": type(exc).__name__}).encode()

    def do_GET(self) -> None:
        self._answer(*self._ask(None))

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        kept = self.server.folder / (hashlib.sha256(self.path.encode() + b"\0" + body).hexdigest() + ".json")
        took = kept.with_suffix(".seconds")
        if kept.is_file():
            answer = kept.read_bytes()
            self.server.bump("replayed", answer, float(took.read_text()))
            self._answer(200, "application/json", answer)
            return
        begin = time.monotonic()
        status, kind, answer = self._ask(body)
        seconds = time.monotonic() - begin
        if status == 200:
            took.write_text(f"{seconds:.2f}")
            part = kept.with_suffix(f".{threading.get_ident()}.part")
            part.write_bytes(answer)
            os.replace(part, kept)
        self.server.bump("asked" if status == 200 else "failed", answer, seconds)
        self._answer(status, kind, answer)


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--upstream", required=True, help="address of the model server")
    parser.add_argument("--dir", type=Path, required=True, help="folder of one draw, outside the repository")
    parser.add_argument("--port", type=int, default=8990)
    args = parser.parse_args()
    with ReplayProxy(args.upstream, args.dir, args.port) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
