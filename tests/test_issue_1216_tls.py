"""#1216 point 1 — plain HTTP beyond loopback is refused at start (ADR-0097, Network posture).

ADR-0097 (line 136): "The API may listen beyond loopback only behind TLS".  check_startup used
to refuse only AUTH_MODE=off beyond loopback: with AUTH_MODE=local and API_HOST=0.0.0.0 the API
served sessions and tokens in clear text, and run_api.py only warned.  Now the start is refused
unless one of these holds:

- a TLS-terminating proxy is declared: FORWARDED_ALLOW_IPS names its addresses explicitly (the
  proxy then sends X-Forwarded-Proto, which api/auth/deps.py reads for the Secure cookie);
- ALLOW_PLAINTEXT_HTTP=1, the explicit escape hatch for a trusted network;
- the address that decides exposure (API_PUBLISHED_HOST, else API_HOST) is loopback.

FORWARDED_ALLOW_IPS=* does NOT declare a proxy when the port is published beyond loopback: uvicorn
then believes the first address of X-Forwarded-For (uvicorn/config.py, ProxyHeadersMiddleware),
so any direct client could forge the header and choose its own address — the per-address
sign-in rate limit and the per-(username, address) lockout key (#1216 point 2).  That is the
"point à vérifier" of the issue, confirmed here.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest

import run_api
from api.auth import config

EXPOSED_HOSTS = ["0.0.0.0", "::", "192.168.1.10", "cti.example.org"]


@pytest.fixture(autouse=True)
def _no_tls_declaration(monkeypatch):
    """Neither a proxy nor the plaintext escape hatch, whatever the developer's .env says."""
    monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
    monkeypatch.delenv("ALLOW_PLAINTEXT_HTTP", raising=False)
    monkeypatch.delenv("API_PUBLISHED_HOST", raising=False)


# ── check_startup ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("host", EXPOSED_HOSTS)
def test_plain_http_beyond_loopback_is_refused_without_a_tls_declaration(monkeypatch, host):
    monkeypatch.setenv("AUTH_MODE", "local")
    with pytest.raises(config.AuthConfigError) as exc:
        config.check_startup(host)
    message = str(exc.value)
    assert "plain HTTP" in message and "TLS" in message
    assert "FORWARDED_ALLOW_IPS" in message and "ALLOW_PLAINTEXT_HTTP" in message


def test_the_refusal_names_the_setting_that_decides_exposure(monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "local")
    with pytest.raises(config.AuthConfigError, match="API_HOST"):
        config.check_startup("0.0.0.0")
    monkeypatch.setenv("API_PUBLISHED_HOST", "0.0.0.0")      # compose publishes CTI_BIND here
    monkeypatch.delenv("API_HOST", raising=False)
    with pytest.raises(config.AuthConfigError, match="CTI_BIND"):
        config.check_startup()


@pytest.mark.parametrize("host", EXPOSED_HOSTS)
def test_a_declared_tls_proxy_allows_a_non_loopback_bind(monkeypatch, host):
    """FORWARDED_ALLOW_IPS lists the proxy addresses: TLS is terminated in front of the API."""
    monkeypatch.setenv("AUTH_MODE", "local")
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "172.18.0.5, 172.18.0.6")
    config.check_startup(host)


@pytest.mark.parametrize("value", ["1", "true", "yes", "on"])
def test_allow_plaintext_http_is_an_explicit_escape_hatch(monkeypatch, value):
    monkeypatch.setenv("AUTH_MODE", "local")
    monkeypatch.setenv("ALLOW_PLAINTEXT_HTTP", value)
    config.check_startup("0.0.0.0")


@pytest.mark.parametrize("value", ["0", "false", "no", "off", "maybe", ""])
def test_anything_but_a_yes_for_allow_plaintext_http_stays_refused(monkeypatch, value):
    monkeypatch.setenv("AUTH_MODE", "local")
    monkeypatch.setenv("ALLOW_PLAINTEXT_HTTP", value)
    with pytest.raises(config.AuthConfigError):
        config.check_startup("0.0.0.0")


@pytest.mark.parametrize("host", EXPOSED_HOSTS)
def test_a_wildcard_forwarded_allow_ips_does_not_count_when_the_port_is_published(monkeypatch, host):
    """FORWARDED_ALLOW_IPS=* + published port: any direct client forges X-Forwarded-For and
    picks its own address (rate limit, lockout key) — refused, named in the message."""
    monkeypatch.setenv("AUTH_MODE", "local")
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "*")
    with pytest.raises(config.AuthConfigError) as exc:
        config.check_startup(host)
    assert "X-Forwarded-For" in str(exc.value)


def test_a_wildcard_is_still_fine_on_loopback(monkeypatch):
    """Bound to loopback only this machine can connect directly, so `*` is safe there."""
    monkeypatch.setenv("AUTH_MODE", "local")
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "*")
    config.check_startup("127.0.0.1")


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "127.9.8.7"])
def test_loopback_needs_no_tls(monkeypatch, host):
    monkeypatch.setenv("AUTH_MODE", "local")
    config.check_startup(host)


# ── run_api.py ───────────────────────────────────────────────────────────────

def _run_api_main(monkeypatch, host: str):
    monkeypatch.setenv("DATABASE_URL", "postgresql://u@h/d")
    monkeypatch.setenv("API_HOST", host)
    monkeypatch.setenv("AUTH_MODE", "local")
    with patch("run_api.uvicorn.run") as serve, patch("run_api.load_dotenv"), \
            patch("run_api.role_banner", return_value=[]):
        try:
            code = run_api.main()
        except SystemExit as exc:
            return exc, serve
    return code, serve


def test_run_api_refuses_plain_http_beyond_loopback(monkeypatch):
    result, serve = _run_api_main(monkeypatch, "0.0.0.0")
    assert isinstance(result, SystemExit) and "refusing to start" in str(result)
    assert "TLS" in str(result) or "FORWARDED_ALLOW_IPS" in str(result)
    serve.assert_not_called()


def test_run_api_starts_beyond_loopback_when_a_proxy_is_declared(monkeypatch, capsys):
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "172.18.0.5")
    result, serve = _run_api_main(monkeypatch, "0.0.0.0")
    assert result == 0
    serve.assert_called_once()
    assert "AUTH_MODE=local" in capsys.readouterr().out


def test_run_api_starts_beyond_loopback_with_allow_plaintext_http(monkeypatch, capsys):
    monkeypatch.setenv("ALLOW_PLAINTEXT_HTTP", "1")
    result, serve = _run_api_main(monkeypatch, "0.0.0.0")
    assert result == 0
    serve.assert_called_once()
    out = capsys.readouterr().out
    assert "ALLOW_PLAINTEXT_HTTP=1" in out and "clear text" in out


def test_run_api_refuses_a_wildcard_forwarded_allow_ips_on_a_published_port(monkeypatch):
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "*")
    result, serve = _run_api_main(monkeypatch, "0.0.0.0")
    assert isinstance(result, SystemExit) and "X-Forwarded-For" in str(result)
    serve.assert_not_called()
