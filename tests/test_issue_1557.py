"""The OpenCTI preview tries the other addresses of the destination (#1557)."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from api import opencti_client
from api.opencti_client import OpenCTIClient, ResponseError

DOWN, UP = "127.0.0.2", "127.0.0.1"  # nothing listens on the first one


@pytest.fixture()
def server():
    """A GraphQL server on UP; `answers` is False when it closes the connection instead."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_POST(self):
            httpd.seen += 1
            self.rfile.read(int(self.headers["Content-Length"]))
            if httpd.answers:
                self.send_response(200)
                self.send_header("Content-Length", "11")
                self.end_headers()
                self.wfile.write(b'{"data": 1}')

    httpd = ThreadingHTTPServer((UP, 0), Handler)
    httpd.seen, httpd.answers = 0, True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture()
def client_of(monkeypatch, server):
    def make(*ips):
        monkeypatch.setenv("OPENCTI_DEV_ALLOWLIST", "opencti.example")
        monkeypatch.setattr(opencti_client, "_resolve_all", lambda host, port: list(ips))
        return OpenCTIClient(f"http://opencti.example:{server.server_port}", token="t")
    return make


@pytest.fixture()
def dialed(monkeypatch):
    seen = []
    real = OpenCTIClient._post

    def post(self, dest, ip, *args, **kwargs):
        seen.append((ip, kwargs["dial_s"]))
        return real(self, dest, ip, *args, **kwargs)

    monkeypatch.setattr(OpenCTIClient, "_post", post)
    return seen


def _preview(client):
    return client.graphql("query", {}, deadline=time.monotonic() + 20)


def test_the_next_address_is_tried_and_kept(client_of, dialed):
    client = client_of(DOWN, UP)

    assert _preview(client) == {"data": 1}
    assert dialed == [(DOWN, 5.0), (UP, 10.0)]
    dialed.clear()
    assert _preview(client) == {"data": 1}
    assert [ip for ip, _ in dialed] == [UP]


def test_a_single_address_keeps_its_whole_time(client_of, dialed):
    assert _preview(client_of(UP)) == {"data": 1}
    assert dialed == [(UP, 10.0)]


def test_a_request_that_was_sent_is_not_sent_again(client_of, dialed, server):
    server.answers = False
    with pytest.raises(ResponseError, match="cannot reach the destination"):
        _preview(client_of(UP, UP))
    assert len(dialed) == 1 and server.seen == 1


def test_no_address_answers(client_of, dialed):
    with pytest.raises(ResponseError, match="destination: ConnectionRefusedError"):
        _preview(client_of(DOWN, "127.0.0.3"))
    assert [ip for ip, _ in dialed] == [DOWN, "127.0.0.3"]


def test_the_export_still_tries_every_address(client_of, dialed):
    assert client_of(DOWN, UP).graphql("query", {}) == {"data": 1}
    assert dialed == [(DOWN, 10.0), (UP, 10.0)]
