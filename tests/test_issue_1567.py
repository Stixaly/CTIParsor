"""An IPv6 address of API_ALLOWED_HOSTS is accepted in the Host header (#1567)."""
from __future__ import annotations

import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from api import main as api_main


def _status(allowed: list[str], host: str) -> int:
    app = Starlette(routes=[Route("/", lambda request: PlainTextResponse("ok"))])
    guard = api_main.HostGuard(app, allowed_hosts=allowed, www_redirect=False)
    return TestClient(guard).get("/", headers={"Host": host}).status_code


@pytest.mark.parametrize("host", ["[::1]", "[::1]:8000", "localhost:8000", "127.0.0.1"])
def test_the_default_hosts_are_served(monkeypatch, host):
    monkeypatch.delenv("API_ALLOWED_HOSTS", raising=False)
    assert _status(api_main.allowed_hosts(), host) == 200


@pytest.mark.parametrize("host", [
    "[::2]", "[2001:db8::1]:8000", "[::1", "[", "::1", "[::1].attacker.example", "[::1]:8000.attacker.example",
    "[::1]attacker.example", "[::1]:", "attacker.example:[::1]", "attacker.example",
])
def test_any_other_host_is_refused(host):
    assert _status(["localhost", "127.0.0.1", "[::1]"], host) == 400


def test_an_ipv6_address_that_is_not_listed_is_refused():
    assert _status(["localhost"], "[::1]:8000") == 400


def test_an_address_in_capitals_matches():
    assert _status(["[2001:db8::a]"], "[2001:DB8::A]:8000") == 200


def test_the_application_uses_the_guard(temp_db_client):
    assert temp_db_client.get("/api/health", headers={"Host": "[::1]:8000"}).status_code == 200
    assert temp_db_client.get("/api/health", headers={"Host": "[::2]:8000"}).status_code == 400
