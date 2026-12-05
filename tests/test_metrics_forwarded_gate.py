"""GET /metrics does not trust a client address that came through a proxy header.

A request with X-Forwarded-For, X-Real-IP or Forwarded may have its client
address set by uvicorn from that header (FORWARDED_ALLOW_IPS=*). So the loopback
rule does not apply to it: only METRICS_TOKEN opens it. Locks: a loopback client
without a header gets the metrics; with a proxy header it is refused without the
token and accepted with it; a non-loopback client without a token is still refused.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

_TOKEN = "canary-7a6b5c4d3e2f1a09-forwarded-gate"

PROXY_HEADERS = [
    pytest.param({"X-Forwarded-For": "127.0.0.1"}, id="x-forwarded-for"),
    pytest.param({"x-forwarded-for": "127.0.0.1"}, id="x-forwarded-for-lowercase"),
    pytest.param({"X-Real-IP": "127.0.0.1"}, id="x-real-ip"),
    pytest.param({"Forwarded": "for=127.0.0.1"}, id="forwarded"),
]


@pytest.fixture()
def loopback_client(temp_db, monkeypatch, tmp_path):
    """A client whose requests come from 127.0.0.1, with no backup status file."""
    from fastapi.testclient import TestClient

    import api.main

    monkeypatch.setenv("BACKUP_STATUS_FILE", str(tmp_path / "no-such-status.json"))
    monkeypatch.setenv("CTIPARSOR_STATE_DIR", str(tmp_path / "state"))
    with patch("api.main.init_db"), patch("api.queue_loop.start_embedded"):
        with TestClient(api.main.app, client=("127.0.0.1", 50000)) as client:
            yield client


def test_loopback_without_a_proxy_header_gets_metrics(loopback_client):
    assert loopback_client.get("/metrics").status_code == 200


@pytest.mark.parametrize("headers", PROXY_HEADERS)
def test_loopback_with_a_proxy_header_is_refused_without_a_token(loopback_client, headers):
    resp = loopback_client.get("/metrics", headers=headers)
    assert resp.status_code == 403
    assert "loopback" in resp.json()["detail"]


@pytest.mark.parametrize("headers", PROXY_HEADERS)
def test_loopback_with_a_proxy_header_and_the_token_is_accepted(loopback_client, monkeypatch, headers):
    monkeypatch.setenv("METRICS_TOKEN", _TOKEN)
    resp = loopback_client.get("/metrics", headers={**headers, "Authorization": f"Bearer {_TOKEN}"})
    assert resp.status_code == 200
    assert _TOKEN not in resp.text


@pytest.mark.parametrize("headers", PROXY_HEADERS)
def test_loopback_with_a_proxy_header_and_a_wrong_token_is_refused(loopback_client, monkeypatch, headers):
    monkeypatch.setenv("METRICS_TOKEN", _TOKEN)
    resp = loopback_client.get("/metrics", headers={**headers, "Authorization": "Bearer not-the-token"})
    assert resp.status_code == 403
    assert _TOKEN not in resp.text


def test_non_loopback_without_a_token_is_still_refused(temp_db_client):
    assert temp_db_client.get("/metrics").status_code == 403


def test_non_loopback_with_a_proxy_header_and_no_token_is_refused(temp_db_client):
    resp = temp_db_client.get("/metrics", headers={"X-Forwarded-For": "127.0.0.1"})
    assert resp.status_code == 403


def test_non_loopback_with_a_proxy_header_and_the_token_is_accepted(temp_db_client, monkeypatch):
    monkeypatch.setenv("METRICS_TOKEN", _TOKEN)
    resp = temp_db_client.get(
        "/metrics",
        headers={"X-Forwarded-For": "127.0.0.1", "Authorization": f"Bearer {_TOKEN}"},
    )
    assert resp.status_code == 200
