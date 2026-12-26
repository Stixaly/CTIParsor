# tests/test_capture_fetch.py
"""
The capture's own HTTP client: a body is bounded while it is received (#1201).

Each test talks to a socket server on 127.0.0.1 that sends the exact bytes it is given.
"""
import asyncio
import gzip
import socket
import socketserver
import threading
import time
import tracemalloc
import zlib

import httpx
import pytest

from pipeline import capture_fetch
from pipeline.capture_fetch import CaptureFetcher, ResponseTooLarge, UnsupportedEncoding

LIMIT = 100_000
TEXT = b"Threat actor campaign analysis. " * 100


class _Server:
    """Answers each connection with `answer(connection)` and keeps the requests it received."""

    def __init__(self, answer):
        self.requests: list[bytes] = []
        self._answer = answer
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            with connection:
                request = b""
                while b"\r\n\r\n" not in request:
                    piece = connection.recv(65536)
                    if not piece:
                        break
                    request += piece
                self.requests.append(request)
                try:
                    self._answer(connection)
                except OSError:
                    pass    # the client dropped the response, which several tests expect

    def close(self):
        self._listener.close()


@pytest.fixture
def serve():
    servers = []

    def start(answer) -> _Server:
        if isinstance(answer, bytes):
            servers.append(_Server(lambda connection: connection.sendall(answer)))
        else:
            servers.append(_Server(answer))
        return servers[-1]

    yield start
    for server in servers:
        server.close()


def _response(body: bytes, *headers: str, status: str = "200 OK", length: bool = True) -> bytes:
    lines = [f"HTTP/1.1 {status}", *headers]
    if length:
        lines.append(f"Content-Length: {len(body)}")
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + body


def _fetch(url, *, timeout_s=20, max_bytes=LIMIT, proxy="", **request):
    async def run():
        fetcher = CaptureFetcher(timeout_s=timeout_s, max_bytes=max_bytes, proxy=proxy)
        try:
            return await fetcher.fetch(url, **request)
        finally:
            await fetcher.close()

    return asyncio.run(run())


def _get(server, path="/", **kwargs):
    return _fetch(f"http://127.0.0.1:{server.port}{path}", **kwargs)


def _chunked(*pieces: bytes, headers=()):
    """An answer whose chunks arrive one by one."""
    def answer(connection):
        connection.sendall("\r\n".join(["HTTP/1.1 200 OK", *headers, "Transfer-Encoding: chunked"]).encode()
                           + b"\r\n\r\n")
        for piece in pieces:
            connection.sendall(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
            time.sleep(0.05)
        connection.sendall(b"0\r\n\r\n")
    return answer


def _raw_deflate(data: bytes) -> bytes:
    z = zlib.compressobj(wbits=-15)
    return z.compress(data) + z.flush()


# --- What comes back ----------------------------------------------------------------

@pytest.mark.parametrize("encoding, body", [
    ("identity", TEXT),
    ("gzip", gzip.compress(TEXT)),
    ("gzip", gzip.compress(TEXT[:1000]) + gzip.compress(TEXT[1000:])),
    ("gzip", gzip.compress(TEXT) + b"\0" * 20),
    ("deflate", zlib.compress(TEXT)),
    ("deflate", _raw_deflate(TEXT)),
], ids=["identity", "gzip", "two-members", "padding", "deflate", "raw-deflate"])
@pytest.mark.parametrize("length", [True, False], ids=["declared", "until-close"])
def test_a_body_under_the_limit_comes_back_decoded(serve, encoding, body, length):
    """A server that compresses although it was asked not to is still read (#1201)."""
    server = serve(_response(body, f"Content-Encoding: {encoding}", length=length))
    assert _get(server).body == TEXT


def test_a_body_of_exactly_the_limit_is_kept(serve):
    """The limit is the largest size accepted, compressed or not (#1201)."""
    data = b"x" * LIMIT
    assert _get(serve(_response(data))).body == data
    assert _get(serve(_response(gzip.compress(data), "Content-Encoding: gzip"))).body == data


def test_a_redirect_comes_back_unread(serve):
    """The body of a redirect is dropped, and its Location is not followed."""
    server = serve(_response(b"moved", "Location: /next", status="302 Found"))
    response = _get(server)
    assert (response.status, response.headers["location"], response.body) == (302, "/next", b"")
    assert len(server.requests) == 1


def test_repeated_headers_are_joined_as_playwright_does(serve):
    """Set-Cookie values keep one line each: a comma may be part of a cookie's date."""
    server = serve(_response(b"", "Set-Cookie: a=1", "Set-Cookie: b=2", "Vary: A", "Vary: B"))
    headers = _get(server).headers
    assert headers["set-cookie"] == "a=1\nb=2"
    assert headers["vary"] == "A, B"


def test_the_request_is_sent_as_given(serve):
    """Method, headers, body and an escaped path, with one Host and one Accept-Encoding."""
    server = serve(_response(b"ok"))
    _get(server, "/caf\u00e9 bar?q=%41 b", method="POST", headers={"accept-encoding": "identity"}, body=b"data")
    head, _, body = server.requests[0].partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    assert lines[0] == "POST /caf%C3%A9%20bar?q=%41%20b HTTP/1.1"
    assert sorted(lines[1:]) == [
        "Content-Length: 4", f"Host: 127.0.0.1:{server.port}", "accept-encoding: identity",
    ], "nothing is added, and above all no python-httpx User-Agent"
    assert body in (b"data", b"")   # the body may arrive in a later packet


@pytest.mark.parametrize("cut", range(0, 60, 7))
def test_a_gzip_member_ending_anywhere_does_not_end_the_body(serve, cut):
    """One member per chunk, or cut anywhere: no part of the page is lost in silence (#1201)."""
    first, second = gzip.compress(TEXT[:1000]), gzip.compress(TEXT[1000:])
    both = first + second
    split = len(first) + cut
    server = serve(_chunked(both[:split], both[split:], headers=["Content-Encoding: gzip"]))
    assert _get(server).body == TEXT


@pytest.mark.parametrize("encoding, body", [("gzip", gzip.compress(TEXT)), ("deflate", zlib.compress(TEXT))])
def test_a_compressed_body_cut_short_is_an_error(serve, encoding, body):
    """Closed early with no declared length, only the compression shows that the end is missing (#1201)."""
    server = serve(_response(body[:-12], f"Content-Encoding: {encoding}", length=False))
    with pytest.raises(httpx.RemoteProtocolError, match="before its end"):
        _get(server)


def test_an_empty_body_marked_as_compressed_is_accepted(serve):
    assert _get(serve(_response(b"", "Content-Encoding: gzip"))).body == b""


@pytest.mark.parametrize("status", [204, 304])
def test_a_response_without_a_body_comes_back(serve, status):
    server = serve(f"HTTP/1.1 {status} X\r\nContent-Encoding: gzip\r\n\r\n".encode())
    response = _get(server)
    assert (response.status, response.body) == (status, b"")


def test_a_head_answer_may_declare_any_length(serve):
    """The length is that of the body a GET would have: nothing is received (#1201)."""
    server = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n")
    assert _get(server, method="HEAD").status == 200


def test_early_hints_are_not_the_response(serve):
    """A 103 comes before the real answer (#1201)."""
    server = serve(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n" + _response(b"page"))
    response = _get(server)
    assert (response.status, response.body) == (200, b"page")


def test_a_response_with_hundreds_of_headers_is_read(serve):
    server = serve(_response(b"page", *[f"Set-Cookie: c{n}={n}" for n in range(300)]))
    assert len(_get(server).headers["set-cookie"].split("\n")) == 300


def test_a_malformed_header_does_not_hide_the_others(serve):
    """Read, or refused; never a page of compressed bytes taken for text (#1201)."""
    server = serve(_response(gzip.compress(TEXT), "X-Bad : 1", "Content-Encoding: gzip"))
    try:
        assert _get(server).body == TEXT
    except httpx.RemoteProtocolError:
        pass


# --- The limit ----------------------------------------------------------------------

def test_a_declared_length_above_the_limit_is_refused_unread(serve):
    server = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n")
    with pytest.raises(ResponseTooLarge, match="declared 999999999"):
        _get(server)


def _endless(piece: bytes, *headers: str):
    """An answer that never ends, sent chunked; stops when the client leaves."""
    def answer(connection):
        connection.sendall("\r\n".join(["HTTP/1.1 200 OK", *headers, "Transfer-Encoding: chunked"]).encode()
                           + b"\r\n\r\n")
        while True:
            connection.sendall(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
    return answer


def test_an_endless_body_is_cut_at_the_limit(serve):
    """No declared length and no encoding: the case that was read whole before (#1201)."""
    with pytest.raises(ResponseTooLarge, match="received"):
        _get(serve(_endless(b"x" * 1000)))


def test_an_endless_compressed_stream_of_nothing_is_cut(serve):
    """Empty deflate blocks decode to no byte: what is received has its own limit (#1201)."""
    empty_block = b"\x00\x00\x00\xff\xff"
    with pytest.raises(ResponseTooLarge, match="received"):
        _get(serve(_endless(empty_block * 200, "Content-Encoding: deflate")))


@pytest.mark.parametrize("length", [True, False], ids=["declared", "until-close"])
@pytest.mark.parametrize("encoding, wbits", [("gzip", 31), ("deflate", 15)])
def test_a_decompression_bomb_is_refused_within_the_limit(serve, encoding, wbits, length):
    """200 MB of zeros in 200 KB, with or without Content-Length, never exists in memory (#1201)."""
    z = zlib.compressobj(9, wbits=wbits)
    bomb = b"".join(z.compress(bytes(1_000_000)) for _ in range(200)) + z.flush()
    server = serve(_response(bomb, f"Content-Encoding: {encoding}", length=length))
    limit = 1_000_000

    tracemalloc.start()
    try:
        with pytest.raises(ResponseTooLarge, match="once decompressed"):
            _get(server, max_bytes=limit)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak < 4 * limit, f"{peak} bytes held for a limit of {limit}"


@pytest.mark.parametrize("encoding", ["br", "zstd", "gzip, gzip"])
def test_an_encoding_without_a_bounded_decoder_is_refused(serve, encoding):
    """Refused by name rather than handed to the browser as if it were text (#1201)."""
    with pytest.raises(UnsupportedEncoding, match=encoding):
        _get(serve(_response(b"xx", f"Content-Encoding: {encoding}")))


# --- Time ---------------------------------------------------------------------------

def _drip(prefix: bytes):
    """Sends `prefix`, then one byte every 50 ms: no single read ever times out."""
    def answer(connection):
        connection.sendall(prefix)
        while True:
            connection.sendall(b"a")
            time.sleep(0.05)
    return answer


@pytest.mark.parametrize("prefix", [
    b"HTTP/1.1 200 OK\r\nX-Slow: ",
    b"HTTP/1.1 200 OK\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n",
], ids=["headers", "body-until-close", "body-declared"])
def test_the_time_limit_covers_the_whole_request(serve, prefix):
    """A server that sends one byte at a time is cut when the time is over (#1201)."""
    server = serve(_drip(prefix))
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        _get(server, timeout_s=0.6)
    assert time.monotonic() - start < 5


def test_a_host_that_never_answers_holds_back_no_other(serve):
    """Six requests wait on one host; the seventh, for another, is served meanwhile (#1201)."""
    async def run():
        fetcher = CaptureFetcher(timeout_s=60, max_bytes=LIMIT)
        waiting = [asyncio.create_task(fetcher.fetch(f"http://127.0.0.1:{silent.server_address[1]}/"))
                   for _ in range(2 * capture_fetch.PER_HOST)]
        await asyncio.sleep(0.2)
        response = await asyncio.wait_for(fetcher.fetch(f"http://localhost:{healthy.port}/"), 10)
        for task in waiting:
            task.cancel()
        await asyncio.gather(*waiting, return_exceptions=True)
        await fetcher.close()
        return response

    healthy = serve(_response(b"figure"))
    silent = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Silent)
    silent.daemon_threads = True
    threading.Thread(target=silent.serve_forever, daemon=True).start()
    try:
        assert asyncio.run(run()).body == b"figure"
    finally:
        silent.shutdown()
        silent.server_close()


class _Silent(socketserver.BaseRequestHandler):
    def handle(self):
        while self.request.recv(1024):
            pass


def test_a_truncated_body_is_an_error(serve):
    """Half a document must not be captured as if it were whole."""
    with pytest.raises(httpx.RemoteProtocolError):
        _get(serve(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"))


# --- The proxy ----------------------------------------------------------------------

def test_an_http_request_goes_to_the_proxy_with_the_full_url(serve):
    """The site's name is given to the proxy and never looked up here (#801)."""
    proxy = serve(_response(b"via proxy"))
    response = _fetch("http://site.invalid/a?b=c", proxy=f"http://127.0.0.1:{proxy.port}")
    assert response.body == b"via proxy"
    assert proxy.requests[0].startswith(b"GET http://site.invalid/a?b=c HTTP/1.1\r\nHost: site.invalid\r\n")


def test_an_https_request_asks_the_proxy_for_a_tunnel(serve):
    """A CONNECT the proxy refuses ends the request: nothing goes direct (#801)."""
    proxy = serve(b"HTTP/1.1 403 Forbidden\r\n\r\n")
    with pytest.raises(httpx.ProxyError, match="403"):
        _fetch("https://site.invalid/", proxy=f"127.0.0.1:{proxy.port}")
    assert proxy.requests[0].startswith(b"CONNECT site.invalid:443 HTTP/1.1\r\n")


def test_the_proxy_of_the_environment_is_not_used(serve, monkeypatch):
    """Only CTIPARSOR_CAPTURE_PROXY decides where the capture goes (#801)."""
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:1")
    assert _get(serve(_response(b"direct"))).body == b"direct"


@pytest.mark.parametrize("proxy", ["socks5://p:1080", "ftp://p", "http://"])
def test_another_kind_of_proxy_is_not_accepted(proxy):
    with pytest.raises(ValueError, match="not an http:// or https:// proxy"):
        capture_fetch.proxy_url(proxy)


# --- The address contacted ------------------------------------------------------------

@pytest.mark.parametrize("url, host", [
    ("https://b\u00fccher.example/", "xn--bcher-kva.example"),
    ("https://stra\u00dfe.example/", "strasse.example"),
    ("https://A.Example:8443/x", "a.example"),
    ("https://[2606:4700::1111]/", "2606:4700::1111"),
])
def test_the_host_contacted_is_the_one_the_policy_resolved(url, host):
    """Same reading of the host as validate_url, and the encoding of socket.getaddrinfo (#801)."""
    sent = capture_fetch._sendable(url)
    assert sent.raw_host.decode() == host


@pytest.mark.parametrize("url", [
    "https://a.example\\@b.example/", "https://a.example%2f@b.example/", "https://a.example%00.b.example/",
    "https://a.example b.example/",
])
def test_a_url_with_an_ambiguous_host_reaches_no_other_host(url):
    from urllib.parse import urlsplit
    try:
        sent = capture_fetch._sendable(url)
    except (httpx.InvalidURL, ValueError):
        return
    assert sent.host == urlsplit(url).hostname


# ── Defects found in review ──────────────────────────────────────────────────

def test_a_header_value_that_is_not_ascii_is_sent_as_utf8(serve):
    server = serve(_response(TEXT))
    assert _get(server, headers={"cookie": "city=Montréal"}).body == TEXT
    assert "city=Montréal".encode() in server.requests[0]


def test_no_byte_of_a_response_header_is_lost(serve):
    server = serve(b"HTTP/1.1 302 Found\r\nLocation: /caf\xc3\xa9\r\nX-Raw: \xe9\r\nContent-Length: 0\r\n\r\n")
    response = _get(server)
    assert response.headers["location"].encode("latin-1") == b"/caf\xc3\xa9"
    assert response.headers["x-raw"].encode("latin-1") == b"\xe9"


def test_small_slow_bodies_hold_back_no_other(serve):
    release = threading.Event()

    def slow(connection):
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx")
        release.wait(20)

    slow_servers = [serve(slow) for _ in range(capture_fetch.PER_HOST)]
    healthy = serve(_response(TEXT))

    async def run():
        fetcher = CaptureFetcher(timeout_s=20, max_bytes=LIMIT)
        pending = [asyncio.ensure_future(fetcher.fetch(f"http://127.0.0.1:{s.port}/")) for s in slow_servers]
        try:
            while not all(s.requests for s in slow_servers):
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.2)
            return await asyncio.wait_for(fetcher.fetch(f"http://localhost:{healthy.port}/"), 5)
        finally:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            await fetcher.close()

    try:
        assert asyncio.run(run()).body == TEXT
    finally:
        release.set()


def test_large_bodies_are_received_a_few_at_a_time(serve, monkeypatch):
    monkeypatch.setattr(capture_fetch, "_SMALL_BODY", 1000)
    monkeypatch.setattr(capture_fetch, "_LARGE_BODIES_AT_ONCE", 1)
    bodies = [serve(_chunked(*[bytes([65 + n]) * 900] * 4)) for n in range(3)]

    async def run():
        fetcher = CaptureFetcher(timeout_s=20, max_bytes=LIMIT)
        try:
            return await asyncio.gather(*[fetcher.fetch(f"http://127.0.0.1:{s.port}/") for s in bodies])
        finally:
            await fetcher.close()

    assert [len(r.body) for r in asyncio.run(run())] == [3600] * 3


def test_an_ipv6_address_is_not_sent_to_the_proxy_without_its_brackets(serve):
    server = serve(_response(TEXT))
    with pytest.raises(httpx.UnsupportedProtocol):
        _fetch("http://[2001:db8::1]:8080/", proxy=f"http://127.0.0.1:{server.port}")
    assert server.requests == []


def test_the_url_of_a_request_is_not_written_in_the_log(serve, caplog):
    caplog.set_level("INFO")
    _get(serve(_response(TEXT)), "/?token=secret-value")
    assert "secret-value" not in caplog.text
