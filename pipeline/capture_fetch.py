"""
The HTTP requests of the web capture, with their size bounded while they are received (#1201).

Playwright's `route.fetch` cannot do this: its driver receives and decompresses the
whole body before it hands anything back, so a gzip answer of 1.5 MB took the driver
to 3 GB before the capture could look at a header.  Here the body is read in pieces and
decompressed in pieces, and the request is dropped at the first byte over the limit.

A fetch is one request and follows nothing.  Which address may be contacted, and whether
a redirect may be followed, is decided by the caller, `pipeline.web_capture`.
"""
from __future__ import annotations

import asyncio
import ssl
import zlib
from collections import defaultdict
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

import httpx

# Requests in progress at once to one host, as a browser does.  Counted per host so that
# a host that never answers holds back its own files and no others.
PER_HOST = 6

# Bodies over _SMALL_BODY received at once: each may reach the size limit.  A smaller one
# waits for nobody, so that a host sending a few bytes at a time does not hold back the others.
_LARGE_BODIES_AT_ONCE = 6
_SMALL_BODY = 1024 * 1024

# Characters of a URL sent as they are.  `%` is one: what is already escaped stays so.
_URL_SAFE = "!#$%&'()*+,/:;=?@[]~"

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class ResponseRefused(Exception):
    """The response breaks a limit of the capture; the message says which one."""


class ResponseTooLarge(ResponseRefused):
    """The response is above the size limit, as declared, as received or once decompressed."""


class UnsupportedEncoding(ResponseRefused):
    """The body is compressed in a way that cannot be decompressed under a limit here."""


@dataclass(frozen=True)
class FetchedResponse:
    """
    A response held in memory.  Header names are lower case; a repeated header is joined
    with ", ", and Set-Cookie with a newline, which is how Playwright represents it.
    Values are read as Latin-1, one character per byte, so no byte is lost.
    `body` is decompressed, and empty for a redirect: nobody reads it.
    """

    status: int
    headers: dict[str, str]
    body: bytes


class _Decoder:
    """Decompresses gzip or deflate piece by piece, never past the room it is given."""

    def __init__(self, encoding: str):
        self._gzip = encoding != "deflate"
        self._head = b""
        self._z = zlib.decompressobj(31) if self._gzip else None
        self._padding = False

    @property
    def complete(self) -> bool:
        """Whether the compressed data reached its own end."""
        return self._z is not None and self._z.eof

    def feed(self, data: bytes, room: int) -> bytes:
        """What `data` decompresses to, cut at `room` + 1 bytes: one byte over proves the excess."""
        if self._z is None:
            # "deflate" is sent with or without its zlib header; two bytes tell which.
            data = self._head + data
            if len(data) < 2:
                self._head = data
                return b""
            zlib_header = data[0] & 0x0F == 8 and int.from_bytes(data[:2], "big") % 31 == 0
            self._z = zlib.decompressobj(15 if zlib_header else -15)
        out = bytearray()
        while data and not self._padding and len(out) <= room:
            if self._z.eof:
                # A gzip body may be several members in a row, and the next may come in a
                # later piece.  Anything else after the end is padding, ignored by browsers.
                if not self._gzip or data[:1] != b"\x1f":
                    self._padding = True
                    break
                self._z = zlib.decompressobj(31)
            out += self._z.decompress(data, room + 1 - len(out))
            data = self._z.unused_data if self._z.eof else self._z.unconsumed_tail
        return bytes(out)


def _decoder_for(content_encoding: str) -> _Decoder | None:
    names = [n.strip().lower() for n in content_encoding.split(",")]
    names = [n for n in names if n and n != "identity"]
    if not names:
        return None
    if len(names) > 1 or names[0] not in ("gzip", "x-gzip", "deflate"):
        raise UnsupportedEncoding(
            f"content-encoding {content_encoding!r} cannot be decompressed under a size limit"
        )
    return _Decoder(names[0])


def _join_headers(headers: httpx.Headers) -> dict[str, str]:
    joined: dict[str, str] = {}
    for raw_name, raw_value in headers.raw:
        name, value = raw_name.decode("latin-1").lower(), raw_value.decode("latin-1")
        if name in joined:
            joined[name] += ("\n" if name == "set-cookie" else ", ") + value
        else:
            joined[name] = value
    return joined


def proxy_url(proxy: str) -> str:
    """
    `proxy` as a URL; `host:port` alone means http, as it does for Chromium.
    ValueError for a kind the fetcher cannot use: the caller must refuse to run rather
    than go without the proxy.
    """
    url = proxy if "://" in proxy else f"http://{proxy}"
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not an http:// or https:// proxy: {proxy!r}")
    return url


def _tls() -> ssl.SSLContext:
    context = ssl.create_default_context()
    # Python 3.13 refuses certificates for flaws of form that no browser refuses; the
    # chain, the dates and the host name are still checked.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context


class CaptureFetcher:
    """Sends the requests of one capture.  Used from one event loop, then closed there."""

    def __init__(self, *, timeout_s: float, max_bytes: int, proxy: str = ""):
        """`timeout_s` is the time of a whole request: a server that sends one byte at a
        time is cut when it is over.  `max_bytes` bounds the body of each response."""
        self._timeout_s = timeout_s
        self._max_bytes = max_bytes
        self._proxied = bool(proxy)
        # The transport and not a client: a client writes the URL of each request in the log,
        # with the tokens it may carry.
        self._transport = httpx.AsyncHTTPTransport(
            verify=_tls(),
            proxy=httpx.Proxy(proxy_url(proxy)) if proxy else None,
            # The proxy of the process environment is not the capture's.
            trust_env=False,
            limits=httpx.Limits(max_connections=None, max_keepalive_connections=20),
        )
        self._hosts: defaultdict[str, asyncio.Semaphore] = defaultdict(lambda: asyncio.Semaphore(PER_HOST))
        self._large_bodies = asyncio.Semaphore(_LARGE_BODIES_AT_ONCE)

    async def close(self) -> None:
        """Close the connections that are kept open."""
        await self._transport.aclose()

    async def fetch(
        self, url: str, *, method: str = "GET", headers: dict[str, str] | None = None, body: bytes | None = None,
    ) -> FetchedResponse:
        """
        Send one request and return its response.  Raises ResponseRefused when a limit is
        broken, and TimeoutError or httpx.HTTPError when the request fails.
        """
        target = _sendable(url)
        if self._proxied and target.scheme == "http" and ":" in target.host:
            # httpcore writes the address to the proxy without its brackets: another address.
            raise httpx.UnsupportedProtocol(f"http to an IPv6 address through the proxy: {url!r}")
        request = httpx.Request(
            method, target, content=body,
            # As bytes, or httpx refuses a value that is not ASCII, such as a cookie of the page.
            headers=[(name.encode("ascii"), value.encode("utf-8")) for name, value in (headers or {}).items()],
            extensions={"timeout": httpx.Timeout(self._timeout_s).as_dict()},
        )
        async with self._hosts[request.url.host], asyncio.timeout(self._timeout_s):
            response = await self._transport.handle_async_request(request)
            try:
                received = _join_headers(response.headers)
                declared = received.get("content-length", "").strip()
                if declared.isdigit() and int(declared) > self._max_bytes and method != "HEAD":
                    raise ResponseTooLarge(f"declared {declared} bytes, above the {self._max_bytes}-byte limit")
                content = b""
                if not (response.status_code in _REDIRECT_STATUSES and received.get("location")):
                    content = await self._read(response, received.get("content-encoding", ""))
                return FetchedResponse(response.status_code, received, content)
            finally:
                await response.aclose()

    async def _read(self, response: httpx.Response, content_encoding: str) -> bytes:
        limit = self._max_bytes
        decoder = _decoder_for(content_encoding)
        received = 0
        body = bytearray()
        large = False
        try:
            async for piece in response.aiter_raw():
                received += len(piece)
                # Counted apart from the body: a compressed stream can go on for ever and give nothing.
                if received > limit:
                    raise ResponseTooLarge(f"more than {limit} bytes received, the limit")
                body += piece if decoder is None else decoder.feed(piece, limit - len(body))
                if len(body) > limit:
                    raise ResponseTooLarge(
                        f"content-encoding {content_encoding!r}: more than {limit} bytes once "
                        "decompressed, the limit"
                    )
                if not large and len(body) > _SMALL_BODY:
                    await self._large_bodies.acquire()
                    large = True
        finally:
            if large:
                self._large_bodies.release()
        if decoder is not None and received and not decoder.complete:
            raise httpx.RemoteProtocolError("the compressed body stops before its end")
        return bytes(body)


def _sendable(url: str) -> httpx.URL:
    """
    `url` escaped for sending.  The caller checked the host that urlsplit reads in it, so a
    URL in which httpx would read another host is refused.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    if not host.isascii():
        host = host.encode("idna").decode("ascii")      # the encoding socket.getaddrinfo uses
    port = "" if parts.port is None else f":{parts.port}"
    netloc = f"[{host}]" if ":" in host else host
    query = "?" + quote(parts.query, safe=_URL_SAFE) if parts.query else ""
    sent = httpx.URL(f"{parts.scheme}://{netloc}{port}{quote(parts.path or '/', safe=_URL_SAFE)}{query}")
    if sent.raw_host.decode("ascii") != host or sent.userinfo:
        raise httpx.InvalidURL(f"ambiguous host in {url!r}")
    return sent
