"""The web UI's pages carry a Content-Security-Policy in both serving modes, and the
nginx `proxy` profile adds HSTS (issue #1235).

Why this shape: the UI is served by the app itself (the SPA mount in `api/main.py`),
so a middleware there puts the CSP on the HTML pages in DIRECT mode too — the host
port `127.0.0.1:8000` has no nginx in front of it.  In PROXY mode nginx forwards the
app's headers unchanged (it hides none), so the same CSP arrives; the tests below
check that `docker/nginx/default.conf` neither hides nor duplicates it.  HSTS is the
proxy's alone: only nginx terminates TLS (the host port is plain HTTP, where a
browser ignores HSTS), so `default.conf` carries it and the app never does.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_NGINX_CONF = _ROOT / "docker" / "nginx" / "default.conf"

# The policy the UI's pages must carry (api/main.py, `_UI_CSP`).  Written out here on
# purpose: changing the policy is a security decision, it should break this test.
EXPECTED_CSP: dict[str, list[str]] = {
    "default-src": ["'self'"],
    "script-src": ["'self'"],
    "worker-src": ["'self'", "blob:"],
    "style-src": ["'self'", "'unsafe-inline'"],
    "img-src": ["'self'", "data:", "blob:"],
    "font-src": ["'self'", "data:"],
    "connect-src": ["'self'"],
    "frame-src": ["'self'", "blob:"],
    "object-src": ["'none'"],
    "base-uri": ["'none'"],
    "form-action": ["'self'"],
    "frame-ancestors": ["'self'"],
}


def _directives(header: str) -> dict[str, list[str]]:
    """A CSP header as {directive: [sources]}; sources keep their quotes."""
    out: dict[str, list[str]] = {}
    for part in header.split(";"):
        tokens = part.split()
        if tokens:
            out[tokens[0].lower()] = tokens[1:]
    return out


def _ui_page(client, path: str = "/"):
    """GET a UI page: an HTML answer, whatever the checkout built."""
    response = client.get(path)
    assert response.status_code == 200, response.text
    assert "text/html" in response.headers["content-type"].lower(), response.headers
    return response


# ── Direct mode: the app itself sends the CSP ─────────────────────────────────


def test_ui_page_carries_the_csp_in_direct_mode(api_client):
    """127.0.0.1:8000, plain HTTP, no nginx: the app's own answer has the policy."""
    response = _ui_page(api_client, "/")
    csp = response.headers.get("Content-Security-Policy")
    assert csp, "no Content-Security-Policy on the UI's HTML page in direct mode"
    assert _directives(csp) == EXPECTED_CSP


def test_csp_is_strict_where_it_must_be(api_client):
    """The load-bearing directives, asserted on their own so a loosened policy fails
    even if EXPECTED_CSP were edited along with it."""
    directives = _directives(_ui_page(api_client).headers["Content-Security-Policy"])
    # Scripts are same-origin only: no 'unsafe-inline', no 'unsafe-eval', no host source.
    assert directives["script-src"] == ["'self'"]
    assert directives["object-src"] == ["'none'"]
    assert directives["base-uri"] == ["'none'"]
    assert directives["frame-ancestors"] == ["'self'"]
    assert "*" not in sum(directives.values(), []), "no wildcard source anywhere"


def test_spa_fallback_route_carries_the_csp_too(api_client):
    """An unknown non-API path is served index.html by the SPA mount (hard refresh of
    /review/<id>): it is a UI page, so it carries the policy."""
    if not (_ROOT / "frontend" / "dist" / "index.html").exists():
        pytest.skip("frontend not built in this checkout: no SPA fallback to serve")
    response = _ui_page(api_client, "/review/no-such-job")
    assert 'id="root"' in response.text, "the fallback did not serve index.html"
    assert _directives(response.headers["Content-Security-Policy"]) == EXPECTED_CSP


def test_api_and_docs_answers_do_not_carry_the_ui_csp(api_client):
    """Only the UI's HTML pages get the policy: /api answers keep their own headers
    (the source/summary routes set a stricter CSP of their own, api/routes/jobs.py),
    and /docs (Swagger UI, assets from a CDN by default) stays exempt."""
    api = api_client.get("/api/health")
    assert "content-security-policy" not in api.headers
    docs = api_client.get("/docs")
    assert "text/html" in docs.headers["content-type"].lower()
    assert "content-security-policy" not in docs.headers, "the UI policy would break the CDN assets of /docs"


def test_the_app_never_sends_hsts(api_client):
    """HSTS over the plain-HTTP host port means nothing to a browser; the app leaves
    it to the proxy, which is the only TLS endpoint (checked below)."""
    response = _ui_page(api_client, "/")
    assert "strict-transport-security" not in response.headers


def test_proxy_simulated_request_keeps_the_csp_and_leaves_hsts_to_nginx(api_client):
    """Behind the proxy the app sees X-Forwarded-Proto: https.  It still sends only
    the CSP — nginx adds the HSTS on the TLS side (asserted on default.conf below),
    so the two headers never come from the same layer."""
    response = _ui_page(api_client, "/")
    response = api_client.get("/", headers={"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.50"})
    assert _directives(response.headers["Content-Security-Policy"]) == EXPECTED_CSP
    assert "strict-transport-security" not in response.headers


# ── Proxy mode: what docker/nginx/default.conf adds ────────────────────────────


def _server_block() -> str:
    conf = _NGINX_CONF.read_text(encoding="utf-8")
    blocks = re.findall(r"^server \{.*?^\}", conf, re.M | re.S)
    assert len(blocks) == 1, f"expected the one TLS server block, found {len(blocks)}"
    return blocks[0]


def test_nginx_proxy_profile_sends_hsts_on_its_tls_server():
    block = _server_block()
    assert "listen 8443 ssl" in block, "the HSTS must live on the TLS server, not elsewhere"
    match = re.search(r'add_header\s+Strict-Transport-Security\s+"([^"]+)"\s+always\s*;', block)
    assert match, "docker/nginx/default.conf sends no HSTS on the proxy's TLS server"
    max_age = re.search(r"max-age=(\d+)", match.group(1))
    assert max_age and int(max_age.group(1)) >= 31536000, f"HSTS max-age too short: {match.group(1)}"
    assert "includeSubDomains" not in match.group(1), "HSTS must not promise the whole domain, only this host"


def test_nginx_passes_the_app_csp_through_unchanged():
    """The proxy hides no CSP header and adds none of its own: the app's policy is the
    single source, so direct and proxy modes enforce exactly the same one."""
    conf = _NGINX_CONF.read_text(encoding="utf-8")
    hidden = [line for line in conf.splitlines() if "proxy_hide_header" in line.lower()]
    assert not any("content-security-policy" in line.lower() for line in hidden), hidden
    added = [line for line in conf.splitlines() if line.strip().startswith("add_header")
             and "content-security-policy" in line.lower()]
    assert not added, f"nginx adds its own CSP, the app's would arrive twice: {added}"


def test_nginx_keeps_its_other_security_headers():
    """The pre-existing hardening of the proxy profile is still there."""
    block = _server_block()
    for header in ("X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"):
        assert re.search(rf"add_header\s+{header}\s+\S+\s+always\s*;", block), header
