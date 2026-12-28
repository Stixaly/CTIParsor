"""
Render an arbitrary web page to PDF, safely enough to point at a URL found in a
report.

The page is hostile until proven otherwise: it is chosen by whoever wrote the
report, not by the analyst.  Three boundaries stand between it and the host —
the URL policy in `validate_url` (scheme, port, and every IP the host resolves
to), the request filter installed on the browser context (resource types, and
the same URL policy re-applied to every subresource and to every redirect hop),
and the Chromium renderer
sandbox, which `capture_url_to_pdf` turns back ON because Playwright ships it
off by default.

JavaScript is disabled unless the caller asks for it, which removes the entire
script attack surface and the beacons with it.  See ADR-0029.
"""
from __future__ import annotations

import asyncio
import http.cookiejar
import ipaddress
import logging
import os
import re
import socket
import unicodedata
import urllib.request
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from email.message import Message
from functools import lru_cache
from html import escape as _html_escape
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from api.logging_config import get_logger
from pipeline.capture_fetch import CaptureFetcher, FetchedResponse, ResponseRefused, proxy_url
from pipeline.env_flags import env_bool, env_int

if TYPE_CHECKING:
    # Type-only: `new_context(viewport=…)` wants the ViewportSize TypedDict, and
    # a plain dict[str, int] does not satisfy it.  Imported under TYPE_CHECKING
    # so the module still loads when Playwright is not installed.
    from playwright.sync_api import Page, ViewportSize

logger = get_logger(__name__)

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright
    _PLAYWRIGHT_AVAILABLE = True
except Exception as _exc:  # ImportError, or a broken native install
    _PLAYWRIGHT_AVAILABLE = False
    if not isinstance(_exc, ModuleNotFoundError):   # absent is a choice; broken is not
        logger.warning(f"[capture] Playwright is installed but does not load, URL capture is "
                       f"off: {type(_exc).__name__}: {_exc}")

    class PlaywrightError(Exception):  # type: ignore[no-redef]
        """Stand-in so except clauses stay valid when Playwright is absent."""


class CaptureError(Exception):
    """A URL could not be captured — invalid, blocked, unreachable, or too large."""


class CaptureUnavailable(CaptureError):
    """
    The capability itself is not usable — the browser is missing or cannot start.

    Separate from CaptureError so the API can answer 503 (this server cannot do
    captures) rather than 502 (this page could not be captured) without parsing
    an exception message to tell them apart.
    """


# ── SSRF policy ───────────────────────────────────────────────────────────────
# A capture request is attacker-influenced by construction: the analyst pastes a
# URL found in a report.  Everything below exists to keep that URL from reaching
# the machine the analyst is sitting on, or its network.

_ALLOWED_SCHEMES = frozenset({"http", "https"})

# Only the ports a public site actually serves on.  Anything else is far more
# likely to be an internal service (5432, 6379, 9200, 11434…) than a CTI blog.
_ALLOWED_PORTS = frozenset({80, 443, 8080, 8443})

# Hostnames that never resolve to a public host, blocked before DNS so a
# resolver that answers them cannot be used as the bypass.
_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".intranet",
    ".home.arpa",
)

# Metadata endpoints of the major clouds — public-looking names that hand out
# credentials.  169.254.169.254 is already caught by the link-local rule; listed
# again so the intent survives a refactor of the IP checks.
_BLOCKED_LITERAL_HOSTS = frozenset({
    "localhost",
    "metadata.google.internal",
    "169.254.169.254",
    "fd00:ec2::254",
})

# Carrier-grade NAT (RFC 6598).  `ipaddress` counts it as neither private nor
# global, and Alibaba Cloud's metadata endpoint, 100.100.100.200, sits inside it.
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")

# Redirect statuses the request filter follows itself (see _fetch_following_redirects).
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

# Hops followed before a redirect chain is refused.  Ten is far more than a
# legitimate chain needs (http to https to the www host to the page path is three).
_MAX_REDIRECT_HOPS = 10

# Request headers not copied to a followed hop: Host names the old origin, and
# Content-Length belongs to the request whose body was dropped or replaced.
_HOP_DROPPED_REQUEST_HEADERS = frozenset({"host", "content-length"})

# Request headers that carry the caller's credentials.  A followed hop to another
# origin is sent without them, as a browser sends them only to the origin they
# belong to; a hop within the same origin keeps them.
_CROSS_ORIGIN_DROPPED_REQUEST_HEADERS = frozenset({"cookie", "authorization", "proxy-authorization"})

# Default ports of the schemes a capture follows, to compare origins by.
_DEFAULT_PORTS = {"http": 80, "https": 443}

# Response headers not copied when the body is handed to the browser: the body is
# already decoded, so the encoding and length of the original are wrong, and the
# connection they speak of is not the browser's.
_REWRITTEN_RESPONSE_HEADERS = frozenset({
    "content-length", "content-encoding", "transfer-encoding", "connection", "keep-alive",
})

# Resource types Chromium may fetch while rendering.  `script` is added only
# when JavaScript is explicitly enabled by the caller.
_ALLOWED_RESOURCE_TYPES = frozenset({
    "document",
    "stylesheet",
    "image",
    "font",
})

# Chromium flags.  Note what is NOT here: `--no-sandbox`.  The renderer sandbox
# is the single most important boundary between a hostile page and the host, and
# disabling it is the usual "fix" for running as root in a container — do not.
_CHROMIUM_ARGS = (
    "--disable-dev-shm-usage",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-sync",
    "--disable-default-apps",
    "--disable-client-side-phishing-detection",
    "--no-first-run",
    "--no-default-browser-check",
    "--mute-audio",
)

# Fallback only.  The UA actually sent is built from the launched browser's own
# version by _user_agent_for(): bot filters in front of sites like sophos.com
# compare the version the UA claims against the TLS/HTTP-2 fingerprint and the
# Sec-CH-UA hints Chromium sends, and a hard-coded "Chrome/125" on a newer
# Chromium is a mismatch they answer by resetting the stream
# (net::ERR_HTTP2_PROTOCOL_ERROR) or stalling the response until timeout.
_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/125.0.0.0 Safari/537.36"
)

# Network errors that, on a host that otherwise answers, mean the site's bot
# protection refused the headless browser rather than the site being down.
_REFUSAL_ERRORS = (
    "ERR_HTTP2_PROTOCOL_ERROR",
    "ERR_CONNECTION_RESET",
    "ERR_CONNECTION_CLOSED",
    "ERR_EMPTY_RESPONSE",
    "ERR_HTTP2_PING_FAILED",
    "Timeout",
)

# Playwright's launch() defaults `chromium_sandbox` to False — it appends
# --no-sandbox itself, so writing careful args above is not enough.  The sandbox
# is what keeps a renderer exploit from becoming host code execution, so it is
# forced back on.  It needs unprivileged user namespaces; a container that
# cannot grant them can set this variable, and gets a loud warning for it.
_UNSANDBOXED_ENV = "CTIPARSOR_CAPTURE_UNSANDBOXED"

# Forward proxy the capture's traffic through (e.g. http://capture-proxy:3128
# in compose.yaml), Chromium's requests and the request filter's own fetches
# alike (#801) -- an independent, network-layer re-check of the SSRF
# policy below. See _dns_pin_arg's docstring for the gap this closes: a
# subresource on a different host is re-validated by _route_filter, but
# Chromium then resolves and connects to it entirely on its own, a second,
# uncoordinated DNS lookup a hostile nameserver can answer differently
# (rebinding). Routed through a proxy, the resolution that decides whether a
# destination is reachable and the connection that uses it happen in the same
# step, closing that window. Optional and unset by default: a host install
# with no proxy in front of it captures exactly as before.
_CAPTURE_PROXY_ENV = "CTIPARSOR_CAPTURE_PROXY"

# Development and tests only: capture without the proxy.  Without the proxy the
# DNS-rebinding gap is open for every request (see _dns_pin_arg), so a capture
# is refused unless this is set, and then it logs a warning each time.
_ALLOW_DIRECT_ENV = "CTIPARSOR_CAPTURE_ALLOW_DIRECT"

_DEFAULT_TIMEOUT_MS = 30_000
_MAX_PDF_BYTES = 50 * 1024 * 1024

# Largest response the capture keeps, in bytes (CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES; 0 or below
# is unset).  It bounds the bytes received and the decompressed body, while they are received:
# see pipeline.capture_fetch (#1201).
_DEFAULT_MAX_RESPONSE_BYTES = 50 * 1024 * 1024

# How long the end of a capture waits for the requests it has just cancelled to be let go.
_CLOSING_S = 5.0

_VIEWPORT: ViewportSize = {"width": 1280, "height": 1696}

# A client-rendered page yields a PDF that is a valid file and a blank sheet.
# cert.gov.ua is one: with JavaScript off its body is 0 characters, and the
# capture produced a 944-byte PDF from which Stage 1 extracts nothing.  Checking
# only for a zero-byte file lets that through, and the pipeline then runs five
# stages to build an empty bundle.  Measured against the rendered DOM rather
# than the PDF, because that is where the emptiness actually is.
# The menus, the header and the footer of the site do not count (#983): on a page
# whose article did not load they are the whole text, and often over the limit.
_MIN_RENDERED_CHARS = 200

# The length of the visible text in the menus, headers, footers and side columns
# that belong to the site: not in an article, and holding none.  An element that is
# not rendered is left out, since its innerText is then its whole source text.
_FURNITURE_CHARS_JS = """() => {
  const tags = 'nav, header, footer, aside, [role=navigation], [role=banner], [role=contentinfo]';
  const article = 'article, main, [role=main]';
  const counted = [];
  let total = 0;
  for (const el of document.querySelectorAll(tags)) {
    if (el.closest(article) || el.querySelector(article) || counted.some((c) => c.contains(el))) continue;
    if (!el.getClientRects().length) continue;
    counted.push(el);
    total += el.innerText.length;
  }
  return total;
}"""

# A PDF page may not exceed 14,400 points — 200 inches — and stay readable by
# Acrobat.  At 96 dpi that is 19,200 CSS pixels.  Rendering the whole document
# on one sheet is the goal, because every page boundary is a place an image or a
# paragraph gets cut in half; the cap is what keeps that sheet a legal PDF.
# Measured: a 20,636px article becomes 2 pages of exactly 14,400pt instead of 25
# A4 pages, so 24 cut boundaries become 1.
_MAX_PDF_PAGE_PX = 19_200

# Elements pinned to the viewport are repainted onto every printed page, landing
# on top of the text.  Page 9 of an uncorrected capture reads "Cloud BloSgleep
# Prior tCoo InEtCac-1t 0s4ales" — a sticky nav bar interleaved with the article
# character by character.  Neutralising position before printing is the fix;
# emulate_media("print") is not, and was measured to change nothing at all.
#
# The page's own statement of when it was published (ADR-0063 §4): <meta>
# names/properties, JSON-LD blocks, and <time> elements that say what they
# date (itemprop).  The pipeline ingests the DOM TEXT, which has none of this,
# so it is read here, while the browser still has the markup.  Like the others,
# it runs through page.evaluate() and needs no page JavaScript.
_PUBLICATION_META_JS = """
(() => {
  const metas = [];
  for (const m of document.querySelectorAll('meta')) {
    const key = m.getAttribute('property') || m.getAttribute('name') || m.getAttribute('itemprop');
    const content = m.getAttribute('content');
    if (key && content) metas.push([key, content]);
  }
  const jsonld = [];
  for (const s of document.querySelectorAll('script[type="application/ld+json"]')) {
    if (s.textContent && s.textContent.length < 200000) jsonld.push(s.textContent);
  }
  const times = [];
  for (const t of document.querySelectorAll('time[itemprop][datetime]')) {
    times.push([t.getAttribute('itemprop'), t.getAttribute('datetime')]);
  }
  return {metas: metas.slice(0, 400), jsonld: jsonld.slice(0, 20), times: times.slice(0, 50)};
})()
"""

# This runs through page.evaluate(), which works even when the context has
# java_script_enabled=False: that flag stops the page's own scripts, not
# Playwright's injected evaluation.
_UNSTICK_JS = """
(() => {
  let n = 0;
  for (const el of document.querySelectorAll('*')) {
    const pos = getComputedStyle(el).position;
    if (pos === 'fixed' || pos === 'sticky') {
      el.style.setProperty('position', 'static', 'important');
      n += 1;
    }
  }
  return n;
})()
"""


# JavaScript lazy-loaders park the real URL in `data-src` and copy it into `src`
# only when their own script decides the image is near the viewport.  With page
# scripts disabled that copy never happens, `src` is never set, and the browser
# never requests the image — so the figures are simply absent from the archive.
#
# Measured on unit42.paloaltonetworks.com/aeternum-blockchain-c2-analysis, which
# uses lozad.js: 31 of 98 images had no `src` at all.  The capture embedded 11
# distinct images, all icons and logos.  Doing the copy here brings it to 32
# distinct images, every one a figure of the report, and the file from 2.8 MB to
# 9.5 MB.
#
# This is the copy the page's own script would have made — it does not run any
# of that script, and the fetched URLs still go through the request filter.
_EAGER_IMAGES_JS = """
(() => {
  let n = 0;
  const move = (el, from, to) => {
    const v = el.getAttribute(from);
    if (v && !el.getAttribute(to)) { el.setAttribute(to, v); return 1; }
    return 0;
  };
  for (const el of document.querySelectorAll('img, source')) {
    let touched = 0;
    touched += move(el, 'data-src', 'src');
    touched += move(el, 'data-lazy-src', 'src');
    touched += move(el, 'data-original', 'src');
    touched += move(el, 'data-srcset', 'srcset');
    touched += move(el, 'data-lazy-srcset', 'srcset');
    if (el.tagName === 'IMG') el.loading = 'eager';
    if (touched) n += 1;
  }
  return n;
})()
"""

# Bound on waiting for those images to arrive.  One straggler that never
# completes must not hold the capture: the deadline expires and the page prints
# with whatever loaded.
_IMAGE_SETTLE_MS = 15_000


# A container that scrolls on screen is a container that is CUT on paper: the
# reader can drag a code block sideways, the PDF just loses what is past the
# edge.  Measured on a Google Cloud Threat Intelligence post — two <pre> blocks
# 952px and 1071px wide inside a 739px column, so 22% and 31% of two command
# listings were missing from the archive.  Expanding them recovered 530
# characters of code.
#
# `pre` and `nowrap` also get `pre-wrap`, because making the container visible
# is not enough when the content itself refuses to wrap: the line would run off
# the sheet instead of off the box.  Wrapping changes where the lines break; it
# is the only way to keep the characters.
#
# Deliberately not touching `overflow: hidden`: that one is usually a layout
# decision — a decorative element clipped on purpose — rather than content
# parked behind a scrollbar.
_UNCLIP_JS = """
(() => {
  const CODEISH = new Set(['PRE', 'CODE', 'TABLE', 'SAMP', 'KBD']);
  let n = 0;
  for (const el of document.querySelectorAll('*')) {
    const s = getComputedStyle(el);
    const scrollable = ['auto', 'scroll'].includes(s.overflowX)
                    || ['auto', 'scroll'].includes(s.overflowY);
    const overflows = el.scrollWidth > el.clientWidth + 2
                   || el.scrollHeight > el.clientHeight + 2;
    if (!scrollable && !(overflows && CODEISH.has(el.tagName))) continue;
    el.style.setProperty('overflow', 'visible', 'important');
    el.style.setProperty('max-height', 'none', 'important');
    if (['pre', 'nowrap'].includes(s.whiteSpace)) {
      el.style.setProperty('white-space', 'pre-wrap', 'important');
      el.style.setProperty('word-break', 'break-word', 'important');
    }
    n += 1;
  }
  return n;
})()
"""


@dataclass(frozen=True)
class CaptureResult:
    pdf_path: Path
    final_url: str          # after redirects
    title: str              # page <title>, stripped; "" when the page has none
    bytes_written: int
    js_enabled: bool
    blocked_requests: int   # subresource requests refused by the route filter
    rendered_chars: int = 0  # visible DOM text at render time — see _MIN_RENDERED_CHARS
    # The visible DOM text.  This, not the PDF, is what the pipeline ingests:
    # the PDF is the archive the analyst reviews, but its text layer destroys
    # 28% of the observables (ADR-0029).
    dom_text: str = ""
    # Publication-date candidates from the page's own metadata (ADR-0063 §4),
    # as pipeline.temporal.publication_candidates returns them.
    publication: list = field(default_factory=list)
    # The publisher the page declares as og:site_name (#978); None when it declares none.  Never guessed.
    site_name: str | None = None


def _host_is_blocked(host: str) -> bool:
    """Check if a hostname is explicitly blocked by policy."""
    if host in _BLOCKED_LITERAL_HOSTS:
        return True
    for suffix in _BLOCKED_HOST_SUFFIXES:
        if host.endswith(suffix):
            return True
    return False


def _ip_is_public(ip: str) -> bool:
    """Check if an IP address is public and not in a reserved range."""
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return False

    if isinstance(obj, ipaddress.IPv6Address) and obj.ipv4_mapped is not None:
        return _ip_is_public(str(obj.ipv4_mapped))

    if (
        obj.is_private
        or obj.is_loopback
        or obj.is_link_local
        or obj.is_reserved
        or obj.is_multicast
        or obj.is_unspecified
        or obj in _SHARED_ADDRESS_SPACE
        or getattr(obj, "is_site_local", False)      # fec0::/10, IPv6 only
    ):
        return False

    return True


@lru_cache(maxsize=512)
def _resolve_all(host: str) -> list[str]:
    """
    Resolve a hostname to every address it answers with.

    Cached because the request filter re-validates every subresource, and a page
    with sixty images would otherwise pay sixty resolutions for one host.  The
    cache also pins a host to the answer it first gave, so a DNS record that
    flips to a private address mid-render cannot be used to walk past the check
    that already passed.
    """
    # CPython before 3.16 truncates a host at a NUL byte (CVE-2026-116566):
    # "public.example\0.internal" would be checked as one host and fetched
    # as another.  No host name holds one, so it is refused before resolving.
    if "\x00" in host:
        raise CaptureError("Host contains a NUL byte")
    try:
        results = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError) as e:
        raise CaptureError(f"Cannot resolve host: {host}") from e

    seen: set[str] = set()
    unique_ips: list[str] = []
    for entry in results:
        # sockaddr is (host, port) for AF_INET and a 4-tuple for AF_INET6, so
        # typeshed widens element 0 to `str | int`.  It is always the address
        # string for the two families asked for here; str() makes that explicit
        # rather than leaving the list typed `list[str | int]`.
        ip = str(entry[4][0])
        if ip not in seen:
            seen.add(ip)
            unique_ips.append(ip)
    return unique_ips


def _render_pdf(page: "Page", dest: Path) -> None:
    """
    Print the page to `dest` as one tall sheet.

    Two things are undone first, because both are invisible on screen and
    destructive on paper: elements pinned to the viewport, which repaint over
    the text, and containers that scroll, whose overflow is simply cut off.

    Falls back to A4 pagination if the document height cannot be measured — a
    wrong height would produce a blank or clipped sheet, and A4 at least yields
    something readable.
    """
    # First, because the images have to be fetched before anything is measured:
    # they change the document height, and they are what the archive is for.
    try:
        eager = page.evaluate(_EAGER_IMAGES_JS)
    except PlaywrightError:
        eager = 0

    if eager:
        try:
            page.wait_for_function(
                '[...document.querySelectorAll("img")].every(i => i.complete)',
                timeout=_IMAGE_SETTLE_MS,
            )
        except PlaywrightError:
            pass  # a straggler that never completes must not block the capture

    try:
        unstuck = page.evaluate(_UNSTICK_JS)
    except PlaywrightError:
        unstuck = 0

    try:
        expanded = page.evaluate(_UNCLIP_JS)
    except PlaywrightError:
        expanded = 0

    try:
        height = int(page.evaluate(
            "Math.ceil(Math.max("
            "document.documentElement.scrollHeight,"
            "document.body ? document.body.scrollHeight : 0))"
        ))
    except (PlaywrightError, TypeError, ValueError):
        height = 0

    if height <= 0:
        logger.warning("Document height could not be measured; falling back to A4 pagination")
        page.pdf(
            path=str(dest),
            format="A4",
            print_background=True,
            margin={"top": "12mm", "bottom": "12mm", "left": "10mm", "right": "10mm"},
        )
        return

    page_height = min(height, _MAX_PDF_PAGE_PX)
    page.pdf(
        path=str(dest),
        print_background=True,
        width=f"{_VIEWPORT['width']}px",
        height=f"{page_height}px",
        margin={"top": "0", "bottom": "0", "left": "0", "right": "0"},
    )
    logger.debug(
        "Eager-loaded %d images, unstuck %d elements, expanded %d scrollers; "
        "document height %dpx; page height %dpx",
        eager, unstuck, expanded, height, page_height,
    )


# Shared with `check_chromium_installed`, which needs the same wording but has
# no launch exception to append an "Underlying error" clause to.
_CHROMIUM_MISSING_HINT = (
    "Chromium is not installed for the account running this API "
    "(browsers live under that account's HOME, so an install done as a "
    "different user is invisible here). Run, as that account: "
    "python -m playwright install chromium."
)


def _launch_hint(exc: Exception, *, sandboxed: bool) -> str:
    """
    Turn a Chromium launch failure into the one sentence that fixes it.

    Three causes look identical from the outside and need opposite fixes, so the
    underlying Playwright reason is always included rather than swallowed — the
    first version of this message said only "could not start" and sent the
    reader looking in the wrong place.
    """
    lines = str(exc).strip().splitlines()
    reason = (lines[0] if lines else type(exc).__name__)[:200]
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0

    if is_root and sandboxed:
        return (
            "Chromium cannot start: this API is running as root, and Chromium "
            "refuses to run as root with its sandbox enabled. Either run the API "
            "as a normal user (recommended — the sandbox is what contains a "
            f"malicious page), or set {_UNSANDBOXED_ENV}=1 to render without it "
            f"and accept that risk. Underlying error: {reason}"
        )
    if "Executable doesn't exist" in reason or "playwright install" in reason:
        return f"{_CHROMIUM_MISSING_HINT} Underlying error: {reason}"
    return (
        "Chromium could not start. If this mentions a missing shared library, "
        "run: sudo python -m playwright install-deps chromium. "
        f"Underlying error: {reason}"
    )


def _headless_shell_for(exe_path: str) -> Path | None:
    """
    The headless shell Playwright runs for `headless=True`, installed beside the
    full build it reports as `executable_path`:
    …/chromium-1248/chrome-linux64/chrome →
    …/chromium_headless_shell-1248/chrome-headless-shell-linux64/chrome-headless-shell.
    The image installs only the shell (`--only-shell` in the Dockerfile).
    """
    build = next((d for d in Path(exe_path).parents if d.name.startswith("chromium-")), None)
    if build is None:
        return None
    shell_dir = build.with_name("chromium_headless_shell-" + build.name.removeprefix("chromium-"))
    return next(iter(sorted(shell_dir.glob("chrome-headless-shell-*/chrome-headless-shell*"))), None)


def check_chromium_installed() -> str | None:
    """
    Non-invasive startup probe, meant to be called once at process boot so a
    missing browser is a log line at startup instead of a 500 on the first
    capture request. Never launches a browser or touches the network — it
    only resolves where Playwright expects Chromium to live and checks the
    filesystem for the full build or the headless shell captures launch.
    """
    if not _PLAYWRIGHT_AVAILABLE:
        return (
            "Web capture is unavailable — Playwright is not installed. "
            "Run: pip install playwright && python -m playwright install chromium"
        )
    # Opening and immediately closing the driver connection races its own
    # background asyncio loop: garbage-collecting the dangling init task logs
    # a "Task was destroyed but it is pending!" TargetClosedError on the
    # `asyncio` logger, at a GC-determined moment that can land well after this
    # function returns — a `finally` block cannot reliably bracket it. Since
    # this probe runs exactly once, at process startup, before any request is
    # served, raising the level here for the rest of the process (rather than
    # restoring it) is what actually suppresses it; only `asyncio`'s own
    # internal logger is affected, never the application's.
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)
    try:
        with sync_playwright() as p:
            exe_path = p.chromium.executable_path
    except Exception as exc:
        return f"Could not verify the Chromium install: {type(exc).__name__}: {exc}"
    if not Path(exe_path).exists() and _headless_shell_for(exe_path) is None:
        return _CHROMIUM_MISSING_HINT
    return None


def _slugify(text: str, *, max_len: int = 80) -> str:
    """Convert a string to a URL-safe slug."""
    # 1. Normalize and strip accents
    normalized = unicodedata.normalize("NFKD", text)
    ascii_text = normalized.encode("ascii", "ignore").decode("ascii")

    # 2. Replace non-alphanumeric sequences with a single hyphen
    slug = re.sub(r"[^A-Za-z0-9]+", "-", ascii_text)

    # 3. Strip leading/trailing hyphens
    slug = slug.strip("-")

    # 4. Truncate and strip trailing hyphens again
    slug = slug[:max_len].rstrip("-")

    # 5. Lowercase
    return slug.lower()


def validate_url(raw_url: str) -> str:
    """Validate and normalize a URL for safe capture."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise CaptureError("Empty URL")

    url = raw_url.strip()
    if "\x00" in url:
        # See _resolve_all: getaddrinfo would read a host cut at the NUL.
        raise CaptureError("URL contains a NUL byte")
    if "://" not in url:
        url = f"https://{url}"

    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise CaptureError("Malformed URL") from exc

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise CaptureError(f"Unsupported scheme '{parsed.scheme}'. Only http and https are allowed.")

    if parsed.username or parsed.password:
        raise CaptureError("Credentials in URL are not allowed")

    host = parsed.hostname
    if not host:
        raise CaptureError("URL has no host")

    try:
        port = parsed.port
    except ValueError as exc:
        raise CaptureError("Invalid port") from exc

    if port is not None and port not in _ALLOWED_PORTS:
        raise CaptureError(f"Port {port} is not allowed. Allowed: 80, 443, 8080, 8443.")

    host_lower = host.lower()
    if _host_is_blocked(host_lower):
        raise CaptureError(f"Host '{host}' is not reachable from this service")

    # Check if it's a literal IP
    is_literal_ip = False
    try:
        ipaddress.ip_address(host)
        is_literal_ip = True
    except ValueError:
        pass

    if is_literal_ip:
        if not _ip_is_public(host):
            raise CaptureError(f"Address {host} is not a public address")
    else:
        resolved_ips = _resolve_all(host)
        if not resolved_ips:
            raise CaptureError(f"Host '{host}' resolves to a non-public address")
        for ip in resolved_ips:
            if not _ip_is_public(ip):
                raise CaptureError(f"Host '{host}' resolves to a non-public address")

    return urlunsplit((scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))


def _dns_pin_arg(host: str) -> str | None:
    """
    Build a `--host-resolver-rules` entry pinning *host* to the IPv4 address
    `validate_url` already validated as public, or None if there is nothing to
    pin (a literal IP needs no resolution; an IPv6-only answer is left
    unpinned rather than risk a malformed flag — Chromium's IPv6 support for
    this flag is inconsistent across versions).

    Why this exists: `validate_url` resolves the host and checks the answer
    with Python's `socket.getaddrinfo`, cached by `_resolve_all`. That proves
    the host was public *at check time*, but `page.goto()` below makes
    Chromium resolve the same hostname itself, independently and later — nothing
    ties the two resolutions together. An attacker's nameserver can return a
    public address to the first query and a private one (loopback, a cloud
    metadata address, another container on this host) to the second — classic
    DNS-rebinding TOCTOU — and every check in `validate_url` and the
    `_route_filter` re-check below would have passed while Chromium connects
    somewhere the policy meant to block. Pinning Chromium's resolver to the
    exact address already validated closes that gap for the navigated host.

    Residual gap, documented rather than silently assumed away: this pins only
    the hostname passed in *this* call, and only for Chromium's own resolver.
    Since #801 the request filter fetches every request itself, now with
    `pipeline.capture_fetch` (#1201), and the hostname of those fetches is
    resolved there, not by Chromium. This flag does not reach it, so the pin does
    not bind any request the filter makes, the navigated host included. Each
    request and each redirect hop is still checked by `validate_url` with its
    own lookup, so a nameserver that answers differently to the second lookup
    (rebinding) is not closed by anything in this module.

    Closed one layer out instead: CTIPARSOR_CAPTURE_PROXY (compose.yaml's
    `capture-proxy`, docker/squid/squid.conf) routes the capture's traffic
    through a Squid instance that applies the same IP-range policy as
    `_ip_is_public` and does its own resolution immediately before connecting.
    Squid resolves and connects in one step rather than two, which gives every
    request the same coupling this function gives the navigated host. The
    filter's fetches go through it too, with a CONNECT for each https one. Unset
    (a host install with no proxy in front), a DNS race between the check and the connection is open for every
    request the capture makes; this module does not close it on its own.
    """
    # A literal IP needs no pin. Otherwise the pin uses the first IPv4 answer of the cached
    # resolution, the one validate_url already checked. With no IPv4 answer, nothing is pinned.
    try:
        ipaddress.ip_address(host)
        return None  # literal IP in the URL — nothing to resolve, nothing to pin
    except ValueError:
        pass
    ips = _resolve_all(host)  # cached — the exact answer validate_url already checked
    for ip in ips:
        if ipaddress.ip_address(ip).version == 4:
            return f"MAP {host} {ip}"
    return None


def _user_agent_for(browser_version: str) -> str:
    """
    A desktop Chrome UA claiming the launched browser's real major version,
    reduced the way Chrome itself reports it ("141.0.0.0"), and without the
    "HeadlessChrome" token.  Falls back to _USER_AGENT if the version is unparsable.
    """
    major = (browser_version or "").split(".", 1)[0]
    if not major.isdigit():
        return _USER_AGENT
    return (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
        f"Chrome/{major}.0.0.0 Safari/537.36"
    )


def _load_error_message(url: str, exc: Exception) -> str:
    """The navigation error, plus what to do about it when the site refused us."""
    msg = f"Could not load {url}: {exc}"
    if any(marker in str(exc) for marker in _REFUSAL_ERRORS):
        msg += (
            " — the site dropped the connection, which usually means its bot "
            "protection refused the automated browser. Open the page in your own "
            "browser, save it as PDF (Print > Save as PDF) and upload that file, "
            "or paste the report text."
        )
    return msg


def capture_proxy() -> str:
    """The egress proxy the capture sends its traffic through, or "" when unset."""
    return os.environ.get(_CAPTURE_PROXY_ENV, "").strip()


def require_capture_egress() -> None:
    """
    Refuse a capture that would reach the network without the egress proxy.

    The proxy is what closes DNS rebinding for the requests the capture makes
    (see _dns_pin_arg), so it is required.  `CTIPARSOR_CAPTURE_ALLOW_DIRECT=1` is
    the escape hatch for development and tests; `capture_url_to_pdf` logs a
    warning for every capture that uses it.  Raises CaptureUnavailable, which the
    API answers with 503.  Makes no network call and starts no browser.
    """
    if capture_proxy() or env_bool(_ALLOW_DIRECT_ENV):
        return
    raise CaptureUnavailable(
        f"URL capture needs its egress proxy: set {_CAPTURE_PROXY_ENV} (compose sets "
        "it; see docs/configuration.md). For development and tests only, "
        f"{_ALLOW_DIRECT_ENV}=1 captures without the proxy."
    )


class _RedirectRefused(Exception):
    """A redirect hop, or the redirect chain as a whole, was refused by the capture policy."""


def _origin(url: str) -> tuple[str, str, int | None]:
    """The (scheme, host, port) that make up the origin of `url`, with the default port filled in."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port
    if port is None:
        port = _DEFAULT_PORTS.get(scheme)
    return scheme, (parts.hostname or "").lower(), port


def _utf8(header_value: str) -> str:
    """A header value read as Latin-1, read again as the UTF-8 that sites and browsers use."""
    return header_value.encode("latin-1", "replace").decode("utf-8", "replace")


def _decoded_body_headers(response: FetchedResponse) -> dict[str, str]:
    """The headers to fulfil with a body that is already decoded (see _REWRITTEN_RESPONSE_HEADERS)."""
    return {
        name: value for name, value in response.headers.items()
        if name not in _REWRITTEN_RESPONSE_HEADERS
    }


class _ContextCookies:
    """
    The browser context's cookies, read and written for the requests the filter makes itself.

    A page that sets a cookie and redirects to itself would loop without them.  The context
    keeps the only copy, so a cookie set by page JavaScript counts too.
    """

    def __init__(self, context: Any):
        self._context = context

    def header_for(self, url: str) -> str:
        """The Cookie header the browser would send to `url`, "" when it has none for it."""
        return "; ".join(f"{c['name']}={c['value']}" for c in self._context.cookies([url]))

    def store(self, url: str, set_cookie: str) -> None:
        """Keep the cookies of a response of `url`, given one Set-Cookie value per line."""
        answer = Message()
        for line in set_cookie.split("\n"):
            answer["Set-Cookie"] = line
        # The standard library's jar parses them and refuses a cookie for another domain.
        host = urlsplit(url).hostname or ""
        jar = _CookieChanges()
        request = urllib.request.Request(url)  # noqa: S310 — names the site to the jar, nothing is opened
        jar.extract_cookies(_CookieAnswer(answer), request)  # type: ignore[arg-type]
        for domain, path, name in jar.expired:
            if not domain.startswith("."):
                domain = host
            elif not f".{host}".endswith(domain):
                continue
            self._context.clear_cookies(name=name, domain=domain, path=path)
        for cookie in jar:
            try:
                self._context.add_cookies([{
                    "name": cookie.name,
                    "value": cookie.value or "",
                    "domain": cookie.domain if cookie.domain_specified else host,
                    "path": cookie.path,
                    "expires": cookie.expires if cookie.expires is not None else -1,
                    "httpOnly": cookie.has_nonstandard_attr("HttpOnly") or cookie.has_nonstandard_attr("httponly"),
                    "secure": cookie.secure,
                }])
            except PlaywrightError as exc:
                logger.debug(f"[capture] cookie {cookie.name!r} refused by the browser: {exc}")


class _CookieChanges(http.cookiejar.CookieJar):
    """
    The cookies one response sets, and in `expired` the (domain, path, name) it deletes: a
    site deletes a cookie by setting it already expired, which the jar answers with `clear`.
    """

    def __init__(self) -> None:
        super().__init__()
        self.expired: list[tuple[str, str, str]] = []

    def clear(self, domain: str | None = None, path: str | None = None, name: str | None = None) -> None:
        if domain and path and name:
            self.expired.append((domain, path, name))


class _CookieAnswer:
    """The one method http.cookiejar asks of a response."""

    def __init__(self, headers: Message):
        self._headers = headers

    def info(self) -> Message:
        return self._headers


class _FetchAbandoned(Exception):
    """The capture ended while a request was still in progress."""


def _run_on_playwright_loop(playwright_object: Any, work: Coroutine[Any, Any, Any]) -> Any:
    """
    The result of `work`, run on Playwright's event loop, which serves the page meanwhile.

    The synchronous API runs on a loop of its own, in this thread, so waiting the ordinary way
    in a handler would stop every other request of the page.  `_sync` is how each call of that
    API waits.  It is not a public name; a fake Playwright has no loop and gets one here.
    """
    sync = getattr(playwright_object, "_sync", None)
    return asyncio.run(work) if sync is None else sync(work)


class _RequestsInProgress:
    """The requests the filter is handling, so that none is left when the browser closes."""

    def __init__(self) -> None:
        self.ending = False
        self.handlers = 0
        self._fetches: set[asyncio.Task[Any]] = set()

    async def fetch(self, work: Coroutine[Any, Any, FetchedResponse]) -> FetchedResponse:
        """The result of `work`, or _FetchAbandoned when the capture ends first."""
        task = asyncio.ensure_future(work)
        self._fetches.add(task)
        try:
            return await task
        except asyncio.CancelledError:
            raise _FetchAbandoned("the capture ended before the response") from None
        finally:
            self._fetches.discard(task)

    async def end(self) -> None:
        """
        Cancel what is in progress and wait for its handlers to return.  One that is still
        running when the browser closes is killed with it and leaves a traceback in the log.
        """
        self.ending = True
        for task in self._fetches:
            task.cancel()
        deadline = asyncio.get_running_loop().time() + _CLOSING_S
        while self.handlers and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.01)


def _fetch_following_redirects(
    request: Any,
    send: Callable[..., FetchedResponse],
    cookies: _ContextCookies | None = None,
) -> tuple[FetchedResponse, str, int]:
    """
    Fetch the final response to `request`, checking every redirect hop first.

    `route.continue_()` hands the request to Chromium, and Chromium follows a
    server-side 3xx by itself without another route event, so a public URL could
    redirect to an address the policy refuses (#801).  Here each hop is one call of
    `send(url, method=, headers=, body=)`, which follows nothing.  A 3xx comes back
    with its `Location`, which is resolved against the URL that answered it and
    passed through `validate_url` before it is followed.

    A hop to another origin (scheme, host or port differing from the URL of the
    hop before it) is sent without Cookie, Authorization and Proxy-Authorization,
    and so is every hop after it: a redirect cannot hand the caller's credentials
    to a host the page never named.  A hop within the same origin keeps them.
    `cookies` adds to each hop the cookies the browser holds for that hop's own URL.

    Returns (response, final_url, hops).  Raises _RedirectRefused when a hop fails
    the policy or the chain is longer than _MAX_REDIRECT_HOPS, and lets through the
    ResponseRefused of a response above the size limit.
    """
    url = request.url
    method = request.method
    post_data = request.post_data_buffer
    headers = {
        name: value for name, value in request.headers.items()
        if name.lower() not in _HOP_DROPPED_REQUEST_HEADERS
    }
    # What the capture can decompress under a limit is less than what the browser offers, so
    # it asks for none.  A server that compresses anyway is handled by capture_fetch.
    headers = {name: value for name, value in headers.items() if name.lower() != "accept-encoding"}
    headers["accept-encoding"] = "identity"
    hops = 0
    while True:
        sent = headers
        if cookies is not None and not any(name.lower() == "cookie" for name in headers):
            held = cookies.header_for(url)
            if held:
                sent = {**headers, "cookie": held}
        response = send(url, method=method, headers=sent, body=post_data)
        if cookies is not None and response.headers.get("set-cookie"):
            cookies.store(url, _utf8(response.headers["set-cookie"]))
        location = response.headers.get("location")
        if response.status not in _REDIRECT_STATUSES or not location:
            return response, url, hops
        if hops >= _MAX_REDIRECT_HOPS:
            raise _RedirectRefused(f"more than {_MAX_REDIRECT_HOPS} redirects from {request.url}")
        target = urljoin(url, _utf8(location))
        try:
            next_url = validate_url(target)
        except CaptureError as exc:
            raise _RedirectRefused(f"redirect to {target} refused: {exc}") from exc
        if _origin(next_url) != _origin(url):
            headers = {
                name: value for name, value in headers.items()
                if name.lower() not in _CROSS_ORIGIN_DROPPED_REQUEST_HEADERS
            }
        url = next_url
        hops += 1
        # As a browser does: 303 always, and 301/302 after a POST, become a GET.
        if response.status == 303 or (response.status in (301, 302) and method == "POST"):
            method, post_data = "GET", None


_BASE_ELEMENT = re.compile(rb"<base\b", re.IGNORECASE)
_HEAD_START_TAG = re.compile(rb"<head\b[^>]*>", re.IGNORECASE)


def _with_base_href(body: bytes, base_url: str) -> bytes | None:
    """
    `body` with `<base href="base_url">` as the first element of its <head>.

    A document reached through a followed redirect keeps the URL it was requested
    at as its base in Chromium, so its relative subresources would resolve against
    the old address.  Returns None when the page already names a base (its own
    base is left in charge) or has no <head> to hold the element.
    """
    if _BASE_ELEMENT.search(body):
        return None
    head = _HEAD_START_TAG.search(body)
    if head is None:
        return None
    tag = f'<base href="{_html_escape(base_url, quote=True)}">'.encode("utf-8", "xmlcharrefreplace")
    return body[: head.end()] + tag + body[head.end():]


def capture_url_to_pdf(
    url: str,
    dest: Path,
    *,
    enable_js: bool = False,
    timeout_ms: int = _DEFAULT_TIMEOUT_MS,
    max_bytes: int = _MAX_PDF_BYTES,
) -> CaptureResult:
    """Capture a URL to a PDF file using Playwright."""
    if not _PLAYWRIGHT_AVAILABLE:
        raise CaptureUnavailable(
            "Web capture is unavailable — Playwright is not installed. "
            "Run: pip install playwright && python -m playwright install chromium"
        )

    # Before validate_url, which resolves the host: no DNS lookup and no browser
    # start happen for a capture that is refused here.
    require_capture_egress()
    if not capture_proxy():
        logger.warning(
            "%s is set and %s is not: the capture of %s goes direct and the "
            "DNS-rebinding gap is open for it",
            _ALLOW_DIRECT_ENV, _CAPTURE_PROXY_ENV, url,
        )

    proxy_server = capture_proxy()
    if proxy_server:
        try:
            proxy_url(proxy_server)
        except ValueError as exc:
            # Never direct instead: the proxy is what the capture is allowed to run behind.
            raise CaptureUnavailable(f"{_CAPTURE_PROXY_ENV} cannot be used: {exc}") from exc

    safe_url = validate_url(url)
    dest.parent.mkdir(parents=True, exist_ok=True)

    pin_host = urlsplit(safe_url).hostname or ""
    dns_pin = _dns_pin_arg(pin_host)
    chromium_args = list(_CHROMIUM_ARGS)
    if dns_pin:
        chromium_args.append(f"--host-resolver-rules={dns_pin}")

    blocked = [0]
    # The main document's URL after its redirects were followed; empty until the
    # filter sees the navigation.
    document_final: list[str] = []
    # Read once per capture, as the other capture settings are.
    # A value of 0 or below would block every request: it is taken as unset.
    max_response = env_int("CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES", default=_DEFAULT_MAX_RESPONSE_BYTES)
    if max_response <= 0:
        max_response = _DEFAULT_MAX_RESPONSE_BYTES
    fetcher = CaptureFetcher(timeout_s=timeout_ms / 1000, max_bytes=max_response, proxy=proxy_server)
    in_progress = _RequestsInProgress()

    def _route_filter(route, request):
        in_progress.handlers += 1
        try:
            _answer(route, request)
        finally:
            in_progress.handlers -= 1

    def _answer(route, request):
        def send(hop_url, *, method, headers, body):
            if in_progress.ending:
                raise _FetchAbandoned("the capture is over")
            return _run_on_playwright_loop(route, in_progress.fetch(
                fetcher.fetch(hop_url, method=method, headers=headers, body=body)
            ))

        try:
            allowed = set(_ALLOWED_RESOURCE_TYPES)
            if enable_js:
                allowed.update({"script", "xhr", "fetch"})

            if request.resource_type not in allowed:
                blocked[0] += 1
                route.abort()
                return

            # An inline `data:` URL carries its bytes in the request itself and
            # never reaches the network, so there is no address to validate (#511).
            # Only that scheme is exempt; the resource-type check above still
            # applies, and every http(s) subresource is re-checked here.
            if request.url.lower().startswith("data:"):
                route.continue_()
                return
            try:
                validate_url(request.url)
            except CaptureError:
                blocked[0] += 1
                route.abort()
                return

            # Every redirect hop is checked too (#801): the response is fetched
            # here, not by Chromium, so Chromium never follows a 3xx unchecked.
            # The body is bounded while it is received (CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES).
            try:
                response, final_url, hops = _fetch_following_redirects(
                    request, send, _ContextCookies(context),
                )
            except (_RedirectRefused, ResponseRefused) as exc:
                blocked[0] += 1
                logger.info(f"[capture] request refused: {exc}")
                route.abort("blockedbyclient")
                return

            if request.is_navigation_request() and request.frame.parent_frame is None:
                document_final[:] = [final_url]

            # Chromium would resolve the document's relative URLs against the URL it
            # asked for, so an HTML document reached by a redirect gets its final
            # URL as <base> (see _with_base_href).
            if (
                hops
                and request.resource_type == "document"
                and "html" in response.headers.get("content-type", "").lower()
            ):
                rewritten = _with_base_href(response.body, final_url)
                if rewritten is not None:
                    route.fulfill(
                        status=response.status,
                        headers=_decoded_body_headers(response),
                        body=rewritten,
                    )
                    return
            route.fulfill(
                status=response.status,
                headers=_decoded_body_headers(response),
                body=response.body,
            )
        except Exception as exc:
            logger.debug(f"[capture] request refused after an error in the route filter: {exc}")
            try:
                route.abort()
            except Exception:  # noqa: S110 — already handled or the page is gone: nothing loads either way
                pass

    sandboxed = os.environ.get(_UNSANDBOXED_ENV, "").strip().lower() not in {"1", "true", "yes"}
    if not sandboxed:
        logger.warning(
            "%s is set — Chromium will render %s WITHOUT its sandbox. A renderer "
            "exploit on that page becomes code execution on this host.",
            _UNSANDBOXED_ENV,
            safe_url,
        )

    with sync_playwright() as p:
        # The launch is the one call that fails for environment reasons rather
        # than page reasons: a browser that was never downloaded, downloaded
        # under a different HOME than the server runs as (uvicorn as root reads
        # /root/.cache, `playwright install` as a user writes ~/.cache), or
        # missing a system library.  Left unguarded it escapes as a 500 with an
        # ASGI traceback, which tells the analyst nothing — so it is converted
        # here into the same actionable message the 503 path already uses.
        launch_kwargs: dict = dict(
            headless=True,
            chromium_sandbox=sandboxed,
            args=chromium_args,
        )
        if proxy_server:
            launch_kwargs["proxy"] = {"server": proxy_server}
        try:
            browser = p.chromium.launch(**launch_kwargs)
        except PlaywrightError as exc:
            raise CaptureUnavailable(_launch_hint(exc, sandboxed=sandboxed)) from exc
        # Everything past the launch goes through this try/finally: a page that
        # 404s or times out must not leave an orphaned Chromium behind, and the
        # early raises below all sit inside it.
        try:
            context = browser.new_context(
                java_script_enabled=enable_js,
                accept_downloads=False,
                ignore_https_errors=False,
                bypass_csp=False,
                service_workers="block",
                user_agent=_user_agent_for(getattr(browser, "version", "")),
                viewport=_VIEWPORT,
                locale="en-US",
                extra_http_headers={"Accept-Language": "en-US,en;q=0.9"},
            )
            context.set_default_timeout(timeout_ms)
            context.route("**/*", _route_filter)

            page = context.new_page()

            try:
                response = page.goto(safe_url, wait_until="domcontentloaded", timeout=timeout_ms)
            except PlaywrightError as exc:
                raise CaptureError(_load_error_message(safe_url, exc)) from exc

            if response is None:
                raise CaptureError(f"No response from {safe_url}")

            if response.status >= 400:
                raise CaptureError(f"{safe_url} returned HTTP {response.status}")

            try:
                page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 10_000))
            except PlaywrightError:
                pass

            page.emulate_media(media="screen")

            try:
                title = (page.title() or "").strip()
            except PlaywrightError:
                title = ""

            # Read the rendered text before printing.  Two jobs: a page that
            # renders nothing still produces a perfectly valid, perfectly blank
            # PDF, and this text — not the PDF's — is what the pipeline ingests.
            # Measured over 6 CTI pages, the PDF keeps 99.6% of the characters
            # and only 72.2% of the observables: a 64-char hash in a narrow
            # table column wraps into 24-char fragments the text layer then
            # interleaves with the neighbouring cells.  The DOM has no columns.
            try:
                dom_text = page.inner_text("body")
            except PlaywrightError:
                dom_text = ""
            rendered_chars = len(dom_text)
            publication = publication_meta_from_page(page)
            site_name = site_name_from_page(page)

            furniture = _furniture_chars(page, rendered_chars)
            if rendered_chars >= _MIN_RENDERED_CHARS > rendered_chars - furniture:
                raise CaptureError(
                    f"{safe_url} rendered only the menus of the site: "
                    f"{max(0, rendered_chars - furniture)} characters of text outside them"
                    + (". Paste the report text instead." if enable_js else
                       " — the article may need JavaScript. Retry with 'Run page JavaScript' enabled, "
                       "or paste the report text.")
                )
            if rendered_chars < _MIN_RENDERED_CHARS:
                raise CaptureError(
                    f"{safe_url} rendered {rendered_chars} characters of text"
                    + ("" if enable_js else " — it needs JavaScript. Retry with "
                                            "'Run page JavaScript' enabled, or paste the report text.")
                )

            # The filter's own record of the document's final URL: Chromium still
            # reports the URL it was asked for, because the filter answered the request.
            final_url = (document_final[0] if document_final else "") or response.url or safe_url

            # No `page_ranges` cap: Chromium errors when the range runs past the
            # document, which would fail every capture shorter than the cap.
            # `max_bytes` below is the bound that actually holds.
            try:
                _render_pdf(page, dest)
            except PlaywrightError as exc:
                raise CaptureError(f"PDF rendering failed: {exc}") from exc
        finally:
            for ending in (in_progress.end(), fetcher.close()):
                try:
                    _run_on_playwright_loop(browser, ending)
                except Exception as exc:
                    logger.debug(f"[capture] ending the requests failed: {exc}")
            try:
                browser.close()
            except Exception as exc:
                logger.debug(f"[capture] closing the browser failed: {exc}")

    if not dest.exists() or dest.stat().st_size == 0:
        dest.unlink(missing_ok=True)
        raise CaptureError("PDF rendering produced an empty file")

    size = dest.stat().st_size
    if size > max_bytes:
        dest.unlink(missing_ok=True)
        raise CaptureError(f"Captured page is too large ({size} bytes, limit {max_bytes})")

    logger.info(
        "Captured %s -> %s (%d bytes, %d blocked requests, JS: %s)",
        final_url,
        dest,
        size,
        blocked[0],
        enable_js,
    )

    return CaptureResult(
        pdf_path=dest,
        final_url=final_url,
        title=title,
        bytes_written=size,
        js_enabled=enable_js,
        blocked_requests=blocked[0],
        rendered_chars=rendered_chars,
        dom_text=dom_text,
        publication=publication,
        site_name=site_name,
    )


# The publisher a page states about itself (#978): og:site_name, the only publisher field read.
_SITE_NAME_JS = """
Array.from(document.querySelectorAll('meta[property="og:site_name"]'), (m) => m.getAttribute('content') || '')
"""


def site_name_from_page(page) -> str | None:
    """The publisher the rendered page declares as og:site_name, or None.  Never raises, and nothing is inferred
    from the host name or the title."""
    try:
        for content in page.evaluate(_SITE_NAME_JS) or []:
            if isinstance(content, str) and content.strip():
                return content.strip()
    except Exception as exc:
        logger.debug("Site name unreadable: %s", exc)
    return None


def publication_meta_from_page(page) -> list[dict]:
    """Publication-date candidates the rendered page states about itself
    (ADR-0063 §4).  Never raises: a page with no metadata, or one that breaks
    the evaluation, simply has no candidate."""
    from pipeline.temporal import publication_candidates

    try:
        raw = page.evaluate(_PUBLICATION_META_JS) or {}
        return publication_candidates(
            [tuple(p) for p in raw.get("metas", []) if isinstance(p, list) and len(p) == 2],
            [s for s in raw.get("jsonld", []) if isinstance(s, str)],
            [tuple(p) for p in raw.get("times", []) if isinstance(p, list) and len(p) == 2],
        )
    except Exception as exc:
        logger.debug("Publication metadata unreadable: %s", exc)
        return []


def _furniture_chars(page, rendered_chars: int) -> int:
    """The characters of the visible text that is the site's and not the article's; 0 when the page
    does not say, or says more than the `rendered_chars` it has, so that a page is never refused on
    a failed count."""
    try:
        count = page.evaluate(_FURNITURE_CHARS_JS)
    except Exception as exc:
        logger.debug("Menus of the page not counted: %s", exc)
        return 0
    return count if isinstance(count, int) and 0 < count <= rendered_chars else 0


def suggest_filename(result: CaptureResult) -> str:
    """Suggest a filename for a captured PDF based on title or host."""
    slug = _slugify(result.title)
    if not slug:
        host = urlsplit(result.final_url).hostname or ""
        slug = _slugify(host)
    if not slug:
        slug = "captured-page"
    return f"{slug}.pdf"
