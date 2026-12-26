"""The address a request arrives at is judged, whatever the start guard could know (#1579)."""
import pytest
from fastapi.testclient import TestClient

from api import main
from api.auth import config


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    for name in ("AUTH_MODE", "API_HOST", "API_PUBLISHED_HOST", "FORWARDED_ALLOW_IPS", "ALLOW_PLAINTEXT_HTTP"):
        monkeypatch.delenv(name, raising=False)
    config.reached_refusal.cache_clear()
    yield
    config.reached_refusal.cache_clear()


def _get(address, path="/api/health"):
    """GET `path` as if the connection had arrived at `address`."""
    async def app(scope, receive, send):
        await main.app({**scope, "server": (address, 8000)}, receive, send)

    return TestClient(app, base_url="http://localhost").get(path)


@pytest.mark.parametrize("address", ["192.168.1.10", "10.0.0.5", "2001:db8::1", "::ffff:192.168.1.10", "fe80::1%eth0"])
@pytest.mark.parametrize("path", ["/api/health", "/api/jobs", "/metrics", "/"])
def test_with_authentication_off_another_machine_is_refused(address, path, caplog):
    answer = _get(address, path)
    assert answer.status_code == 503 and "AUTH_MODE" not in answer.text
    assert "AUTH_MODE=off" in caplog.text


@pytest.mark.parametrize("address", ["127.0.0.1", "127.0.1.1", "::1", "::ffff:127.0.0.1", "testserver"])
def test_this_machine_is_served(address):
    assert config.reached_refusal(address) is None


def test_a_published_port_is_judged_at_start_not_here(monkeypatch):
    """In a container the connection arrives at an address of the Docker network."""
    monkeypatch.setenv("API_PUBLISHED_HOST", "127.0.0.1")
    assert config.reached_refusal("172.18.0.4") is None


def test_authentication_needs_a_declared_proxy_as_at_start(monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "local")
    assert "clear text" in config.reached_refusal("192.168.1.10")
    config.reached_refusal.cache_clear()
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "192.168.1.2")
    assert config.reached_refusal("192.168.1.10") is None


def test_the_reason_is_logged_once_per_address(caplog):
    for _ in range(3):
        config.reached_refusal("192.168.1.10")
    assert caplog.text.count("a request reached the API at 192.168.1.10") == 1
