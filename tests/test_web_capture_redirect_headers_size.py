# tests/test_web_capture_redirect_headers_size.py
"""
Two limits on what a capture sends to other hosts and keeps from them.

A redirect that leaves the origin of the hop before it does not carry the
caller's credentials (Cookie, Authorization, Proxy-Authorization) with it, as a
browser would not send them there.  A response larger than
CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES is refused, declared in Content-Length or read, and
its request is blocked the way a filtered resource is.

No browser runs here.  The redirect helper is called with a fake route, and the
route filter is driven through a fake Playwright that asks for one image.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from pipeline import web_capture
from pipeline.web_capture import _fetch_following_redirects, _ResponseTooLarge

ONE_MB = 1_000_000
CREDENTIALS = {
    "Cookie": "session=secret",
    "authorization": "Basic c2VjcmV0",
    "Proxy-Authorization": "Basic cHJveHk=",
    "Accept": "*/*",
}
CREDENTIAL_NAMES = {"cookie", "authorization", "proxy-authorization"}


@pytest.fixture(autouse=True)
def _every_url_passes_the_policy(monkeypatch):
    """The URL policy is not under test here: every URL is accepted."""
    monkeypatch.setattr(web_capture, "validate_url", lambda raw_url: raw_url)


class _Response:
    def __init__(self, status=200, headers=None, body=b""):
        self.status = status
        self.headers = {name.lower(): value for name, value in (headers or {}).items()}
        self._body = body
        self.body_reads = 0

    def body(self):
        self.body_reads += 1
        return self._body


def _redirect(location, headers=None):
    return _Response(302, {"Location": location, **(headers or {})})


class _Site:
    """A route whose fetch() answers from a table of URL -> response and records each hop sent."""

    def __init__(self, answers):
        self.answers = answers
        self.sent: list[dict] = []

    def fetch(self, **kwargs):
        self.sent.append(kwargs)
        return self.answers.get(kwargs["url"], _Response(200, body=b"ok"))


class _Request:
    def __init__(self, url, headers, resource_type="document"):
        self.url = url
        self.method = "GET"
        self.headers = headers
        self.post_data_buffer = None
        self.resource_type = resource_type

    def is_navigation_request(self):
        return False


def _names(kwargs) -> set[str]:
    return {name.lower() for name in kwargs["headers"]}


def _follow(site, start, *, max_bytes=ONE_MB):
    return _fetch_following_redirects(
        site, _Request(start, dict(CREDENTIALS)), timeout_ms=1000, max_bytes=max_bytes,
    )


# --- Credentials across redirects ------------------------------------------------

def test_a_redirect_to_another_host_is_sent_without_the_credentials():
    """The hop to another host carries no Cookie, Authorization or Proxy-Authorization (F3)."""
    site = _Site({
        "https://a.example/start": _redirect("https://b.example/landing"),
    })

    response, final_url, hops = _follow(site, "https://a.example/start")

    assert final_url == "https://b.example/landing"
    assert hops == 1
    first, second = site.sent
    assert CREDENTIAL_NAMES <= _names(first), "the page's own request must keep its credentials"
    assert _names(second).isdisjoint(CREDENTIAL_NAMES)
    assert second["headers"]["Accept"] == "*/*", "the other headers still travel"


@pytest.mark.parametrize("target", [
    "https://a.example/next",
    "https://a.example:443/next",
])
def test_a_redirect_within_the_same_origin_keeps_the_credentials(target):
    """Same scheme, host and port, with or without the default port spelled out: a browser keeps them (F3)."""
    site = _Site({
        "https://a.example/start": _redirect(target),
    })

    _follow(site, "https://a.example/start")

    second = site.sent[1]
    assert CREDENTIAL_NAMES <= _names(second)


@pytest.mark.parametrize("target", [
    "http://a.example/next",
    "https://a.example:8443/next",
    "https://b.example/next",
])
def test_a_change_of_scheme_port_or_host_counts_as_another_origin(target):
    """Each of scheme, port and host alone makes the hop another origin (F3)."""
    site = _Site({
        "https://a.example/start": _redirect(target),
    })

    _follow(site, "https://a.example/start")

    assert _names(site.sent[1]).isdisjoint(CREDENTIAL_NAMES)


def test_returning_to_the_original_origin_does_not_bring_the_credentials_back():
    """a -> b -> a: once the chain has left the origin, the credentials stay dropped (F3)."""
    site = _Site({
        "https://a.example/start": _redirect("https://b.example/landing"),
        "https://b.example/landing": _redirect("https://a.example/again"),
    })

    response, final_url, hops = _follow(site, "https://a.example/start")

    assert final_url == "https://a.example/again"
    assert hops == 2
    assert _names(site.sent[1]).isdisjoint(CREDENTIAL_NAMES)
    assert _names(site.sent[2]).isdisjoint(CREDENTIAL_NAMES)


# --- Size limit -------------------------------------------------------------------

def test_a_declared_length_above_the_limit_is_refused_without_reading_the_body():
    """Content-Length above the limit: refused, and the body is never read (F5)."""
    big = _Response(200, {"Content-Length": "100"}, body=b"x" * 100)
    site = _Site({"https://a.example/big": big})

    with pytest.raises(_ResponseTooLarge):
        _follow(site, "https://a.example/big", max_bytes=10)

    assert big.body_reads == 0


def test_a_redirect_declared_above_the_limit_is_refused_too():
    """A 3xx hop is checked the same way, before its Location is followed (F5)."""
    site = _Site({
        "https://a.example/start": _redirect("https://a.example/next", {"Content-Length": "100"}),
    })

    with pytest.raises(_ResponseTooLarge):
        _follow(site, "https://a.example/start", max_bytes=10)

    assert len(site.sent) == 1


def test_a_normal_response_is_returned_unchanged():
    """A response within the limit comes back as it was fetched (F5)."""
    ok = _Response(200, {"Content-Length": "3"}, body=b"PNG")
    site = _Site({"https://a.example/pic.png": ok})

    response, final_url, hops = _follow(site, "https://a.example/pic.png", max_bytes=10)

    assert response is ok
    assert final_url == "https://a.example/pic.png"
    assert hops == 0


# --- The route filter, through a fake Playwright ----------------------------------

class _Route:
    """What the route filter sees of a Playwright route: fetch() answers, and the outcome is recorded."""

    def __init__(self, answer):
        self.answer = answer
        self.fulfilled: list[dict] = []
        self.aborted: list[tuple] = []

    def fetch(self, **kwargs):
        return self.answer

    def fulfill(self, **kwargs):
        self.fulfilled.append(kwargs)

    def abort(self, *args):
        self.aborted.append(args)


class _Document:
    url = "https://example.com/article"
    status = 200


def _capture_page_with_one_image(monkeypatch, tmp_path, image):
    """Capture a page that loads one image answered by `image`; return (result, the image's route)."""
    image_route = _Route(image)
    handlers: list = []

    class _Page:
        def goto(self, url, **kw):
            # The page asks for one image, which the filter sees before the document answers.
            handlers[0](image_route, _Request("https://example.com/pic.png", {"Accept": "image/*"}, "image"))
            return _Document()

        def wait_for_load_state(self, *a, **kw):
            return None

        def emulate_media(self, **kw):
            return None

        def title(self):
            return "Article"

        def inner_text(self, selector):
            return "x" * 500

        def evaluate(self, script):
            if "data-src" in script or "CODEISH" in script or "position" in script:
                return 0
            return 5000

        def pdf(self, **kw):
            Path(kw["path"]).write_bytes(b"%PDF-1.4 fake\n")

    class _Context:
        def set_default_timeout(self, *a):
            return None

        def route(self, pattern, handler):
            handlers.append(handler)

        def new_page(self):
            return _Page()

    class _Browser:
        version = "1.0"

        def new_context(self, **kw):
            return _Context()

        def close(self):
            return None

    class _Chromium:
        def launch(self, **kw):
            return _Browser()

    class _Playwright:
        chromium = _Chromium()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", lambda: _Playwright(), raising=False)
    monkeypatch.setattr(web_capture, "_resolve_all", lambda host: ["93.184.216.34"])
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")
    monkeypatch.delenv("CTIPARSOR_CAPTURE_PROXY", raising=False)

    result = web_capture.capture_url_to_pdf("https://example.com/article", tmp_path / "out.pdf")
    return result, image_route


def test_a_response_within_the_limit_reaches_the_browser(monkeypatch, tmp_path):
    """Through the filter, a normal image is fulfilled with its body and nothing is blocked (F5)."""
    monkeypatch.setenv("CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES", "1000")
    image = _Response(200, {"Content-Type": "image/png", "Content-Length": "3"}, body=b"PNG")

    result, image_route = _capture_page_with_one_image(monkeypatch, tmp_path, image)

    assert image_route.aborted == []
    assert [call["body"] for call in image_route.fulfilled] == [b"PNG"]
    assert image_route.fulfilled[0]["status"] == 200
    assert result.blocked_requests == 0


def test_a_decoded_body_is_fulfilled_without_its_encoding_and_length_headers(monkeypatch, tmp_path):
    """Playwright has decoded the gzip body, so content-encoding and content-length are not sent with it."""
    monkeypatch.setenv("CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES", "1000")
    image = _Response(
        200,
        {"Content-Type": "image/png", "Content-Encoding": "gzip", "Content-Length": "23"},
        body=b"PNG",
    )

    result, image_route = _capture_page_with_one_image(monkeypatch, tmp_path, image)

    assert image_route.aborted == []
    sent = image_route.fulfilled[0]
    assert sent["body"] == b"PNG"
    names = {name.lower() for name in sent["headers"]}
    assert "content-encoding" not in names
    assert "content-length" not in names
    assert sent["headers"]["content-type"] == "image/png"


def test_a_declared_length_above_the_limit_is_blocked_at_the_filter(monkeypatch, tmp_path):
    """The filter aborts the request as blocked when Content-Length is above the limit, reading nothing (F5)."""
    monkeypatch.setenv("CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES", "10")
    image = _Response(200, {"Content-Length": "100"}, body=b"x" * 100)

    result, image_route = _capture_page_with_one_image(monkeypatch, tmp_path, image)

    assert image_route.aborted == [("blockedbyclient",)]
    assert image_route.fulfilled == []
    assert image.body_reads == 0
    assert result.blocked_requests == 1


def test_a_body_above_the_limit_is_blocked_at_the_filter(monkeypatch, tmp_path):
    """With no Content-Length, a body that is above the limit once read is blocked like a filtered resource (F5)."""
    monkeypatch.setenv("CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES", "10")
    image = _Response(200, {}, body=b"x" * 100)

    result, image_route = _capture_page_with_one_image(monkeypatch, tmp_path, image)

    assert image.body_reads == 1
    assert image_route.aborted == [("blockedbyclient",)]
    assert image_route.fulfilled == []
    assert result.blocked_requests == 1
