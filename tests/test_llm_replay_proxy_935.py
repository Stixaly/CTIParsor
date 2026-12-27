"""#935: the replay proxy gives the first answer again, and keeps no failure."""
import json
import socket
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from evaluation.llm_replay_proxy import ReplayProxy


@pytest.fixture()
def model():
    """A model server that never gives the same answer twice, and fails when it is asked to."""
    asked: list[bytes] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            asked.append(self.rfile.read(int(self.headers["Content-Length"])))
            body = json.dumps({"n": len(asked), "usage": {"prompt_tokens": 7}}).encode()
            self.send_response(500 if b"fail" in asked[-1] else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", asked
    server.shutdown()


@pytest.fixture()
def ask(model, tmp_path):
    proxy = ReplayProxy(model[0], tmp_path / "draw")
    threading.Thread(target=proxy.serve_forever, daemon=True).start()

    def post(body: bytes, path: str = "/v1/chat/completions"):
        request = urllib.request.Request(f"http://127.0.0.1:{proxy.server_port}{path}", data=body)
        with urllib.request.urlopen(request, timeout=10) as reply:
            return json.loads(reply.read())["n"]

    post.proxy = proxy
    yield post
    proxy.shutdown()


def test_the_same_request_gets_the_same_answer(ask, model):
    assert [ask(b"a"), ask(b"b"), ask(b"a")] == [1, 2, 1]
    assert ask(b"a", "/v1/completions") == 3
    assert len(model[1]) == 3
    counts = ask.proxy.counts
    assert (counts["replayed"], counts["asked"], counts["failed"]) == (1, 3, 0)
    assert counts["prompt_tokens"] == 4 * 7, "a replayed answer costs what it first cost"


def test_a_failure_is_passed_on_and_asked_again(ask, model):
    for _ in range(2):
        with pytest.raises(urllib.error.HTTPError) as error:
            ask(b"fail")
        assert error.value.code == 500
    assert len(model[1]) == 2 and ask.proxy.counts["failed"] == 2


def test_a_server_that_does_not_answer_is_a_502(tmp_path):
    proxy = ReplayProxy("http://127.0.0.1:9", tmp_path)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(f"http://127.0.0.1:{proxy.server_port}/v1/completions", data=b"a", timeout=10)
    assert error.value.code == 502
    proxy.shutdown()


def test_a_path_that_could_name_another_host_is_not_passed_on(ask, model):
    with socket.create_connection(("127.0.0.1", ask.proxy.server_port), timeout=10) as raw:
        raw.sendall(b"POST @127.0.0.1:9/v1/models HTTP/1.0\r\nContent-Length: 1\r\n\r\na")
        assert b" 404 " in raw.recv(100).split(b"\r\n")[0]
    assert model[1] == []


def test_only_an_http_address_is_accepted(tmp_path):
    with pytest.raises(ValueError):
        ReplayProxy("file:///etc", tmp_path)


def test_a_proxy_started_again_goes_on_counting(ask, model, tmp_path):
    ask(b"a")
    again = ReplayProxy(model[0], tmp_path / "draw")
    assert again.counts == ask.proxy.counts and again.counts["asked"] == 1
    again.server_close()
