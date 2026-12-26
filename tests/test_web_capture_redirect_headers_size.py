# tests/test_web_capture_redirect_headers_size.py
"""
Two limits on what a capture sends to other hosts and keeps from them.

A redirect that leaves the origin of the hop before it does not carry the
caller's credentials (Cookie, Authorization, Proxy-Authorization) with it, as a
browser would not send them there.  A response larger than
CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES is refused, and
its request is blocked the way a filtered resource is.

No browser runs here.  The redirect helper is called with a fake sender, and the
route filter is driven through a fake Playwright that asks for one image.  How the
size is measured is tested in test_capture_fetch.py.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from pipeline import web_capture
from pipeline.capture_fetch import FetchedResponse, ResponseTooLarge
from pipeline.web_capture import _fetch_following_redirects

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


def _answer(status=200, headers=None, body=b""):
    return FetchedResponse(status, {name.lower(): value for name, value in (headers or {}).items()}, body)


def _redirect(location, headers=None):
    return _answer(302, {"Location": location, **(headers or {})})


class _Site:
    """A sender that answers from a table of URL -> response and records each hop sent."""

    def __init__(self, answers):
        self.answers = answers
        self.sent: list[dict] = []

    def send(self, url, **kwargs):
        self.sent.append(kwargs)
        return self.answers.get(url, _answer(200, body=b"ok"))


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


def _follow(site, start, *, headers=CREDENTIALS, cookies=None):
    return _fetch_following_redirects(_Request(start, dict(headers)), site.send, cookies)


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


# --- Cookies the browser holds ------------------------------------------------------

class _Context:
    """A browser context that records the cookies it is given."""

    def __init__(self):
        self.added: list[dict] = []

    def cookies(self, urls):
        host = urls[0].split("/")[2]
        return [c for c in self.added if c["domain"].lstrip(".") == host]

    def add_cookies(self, cookies):
        self.added.extend(cookies)

    def clear_cookies(self, *, name, domain, path):
        self.added = [c for c in self.added if (c["name"], c["domain"], c["path"]) != (name, domain, path)]


def test_a_cookie_set_by_a_redirect_is_sent_to_the_next_hop_of_that_host():
    """A site that sets a cookie and redirects gets it back; another host does not (#1201)."""
    context = _Context()
    site = _Site({
        "https://a.example/start": _redirect("https://a.example/again", {"Set-Cookie": "seen=1; Path=/; HttpOnly"}),
        "https://a.example/again": _redirect("https://b.example/landing"),
    })

    _follow(site, "https://a.example/start", headers={"Accept": "*/*"},
            cookies=web_capture._ContextCookies(context))

    assert [hop["headers"].get("cookie") for hop in site.sent] == [None, "seen=1", None]
    assert context.added[0]["httpOnly"] is True


@pytest.mark.parametrize("scope", ["", "; Domain=a.example"])
@pytest.mark.parametrize("ending", ["Max-Age=0", "Expires=Thu, 01 Jan 1970 00:00:00 GMT"])
def test_a_cookie_the_site_deletes_is_no_longer_sent(scope, ending):
    """A site deletes a cookie by setting it already expired (#1201)."""
    context = _Context()
    cookies = web_capture._ContextCookies(context)
    cookies.store("https://a.example/", f"gate=1; Path=/{scope}\nkept=2; Path=/")
    assert cookies.header_for("https://a.example/") == "gate=1; kept=2"

    cookies.store("https://a.example/", f"gate=; Path=/{scope}; {ending}")

    assert cookies.header_for("https://a.example/") == "kept=2"


def test_a_site_cannot_delete_the_cookie_of_another():
    context = _Context()
    cookies = web_capture._ContextCookies(context)
    cookies.store("https://a.example/", "gate=1; Path=/; Domain=a.example")
    cookies.store("https://b.example/", "gate=; Path=/; Domain=a.example; Max-Age=0")
    assert cookies.header_for("https://a.example/") == "gate=1"


def test_a_cookie_for_another_domain_is_not_kept():
    """a.example cannot plant a cookie for b.example (#1201)."""
    context = _Context()
    web_capture._ContextCookies(context).store(
        "https://a.example/", "evil=1; Domain=b.example\ngood=2; Domain=a.example",
    )
    assert [c["name"] for c in context.added] == ["good"]


# --- The route filter, through a fake Playwright ----------------------------------

class _Route:
    """What the route filter sees of a Playwright route: the outcome is recorded."""

    def __init__(self):
        self.fulfilled: list[dict] = []
        self.aborted: list[tuple] = []

    def fulfill(self, **kwargs):
        self.fulfilled.append(kwargs)

    def abort(self, *args):
        self.aborted.append(args)


class _Document:
    url = "https://example.com/article"
    status = 200


def _capture_page_with_one_image(monkeypatch, tmp_path, image):
    """Capture a page that loads one image; `image` is its response, or the exception of its fetch.
    Returns (result, the image's route)."""
    image_route = _Route()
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

    class _PageContext(_Context):
        def set_default_timeout(self, *a):
            return None

        def route(self, pattern, handler):
            handlers.append(handler)

        def new_page(self):
            return _Page()

    class _Browser:
        version = "1.0"

        def new_context(self, **kw):
            return _PageContext()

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

    async def fetch(self, url, **kwargs):
        if isinstance(image, Exception):
            raise image
        return image

    monkeypatch.setattr(web_capture.CaptureFetcher, "fetch", fetch)
    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", lambda: _Playwright(), raising=False)
    monkeypatch.setattr(web_capture, "_resolve_all", lambda host: ["93.184.216.34"])
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")
    monkeypatch.delenv("CTIPARSOR_CAPTURE_PROXY", raising=False)

    result = web_capture.capture_url_to_pdf("https://example.com/article", tmp_path / "out.pdf")
    return result, image_route


def test_a_response_within_the_limit_reaches_the_browser(monkeypatch, tmp_path):
    """Through the filter, a normal image is fulfilled with its body and nothing is blocked (F5)."""
    image = _answer(200, {"Content-Type": "image/png", "Content-Length": "3"}, body=b"PNG")

    result, image_route = _capture_page_with_one_image(monkeypatch, tmp_path, image)

    assert image_route.aborted == []
    assert [call["body"] for call in image_route.fulfilled] == [b"PNG"]
    assert image_route.fulfilled[0]["status"] == 200
    assert result.blocked_requests == 0


def test_a_decoded_body_is_fulfilled_without_its_encoding_and_length_headers(monkeypatch, tmp_path):
    """The gzip body is decoded already, so content-encoding and content-length are not sent with it."""
    image = _answer(
        200,
        {"Content-Type": "image/png", "Content-Encoding": "gzip", "Content-Length": "23"},
        body=b"PNG",
    )

    result, image_route = _capture_page_with_one_image(monkeypatch, tmp_path, image)

    assert image_route.aborted == []
    sent = image_route.fulfilled[0]
    assert sent["body"] == b"PNG"
    assert sent["headers"] == {"content-type": "image/png"}


def test_a_response_above_the_limit_is_blocked_at_the_filter(monkeypatch, tmp_path):
    """A response refused for its size is blocked and counted like a filtered resource (F5)."""
    result, image_route = _capture_page_with_one_image(monkeypatch, tmp_path, ResponseTooLarge("too large"))

    assert image_route.aborted == [("blockedbyclient",)]
    assert image_route.fulfilled == []
    assert result.blocked_requests == 1
