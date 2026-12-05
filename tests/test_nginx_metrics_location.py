"""The `proxy` profile lets a Prometheus bearer reach /metrics, gated by the app.

nginx's password gate takes `Authorization: Basic` only, so a scraper sending the
METRICS_TOKEN bearer was refused with 401 before the app could check it.  The one
path /metrics is now exempt from the password and forwarded with X-Forwarded-For
replaced; the app then serves it only with the token (test_metrics_forwarded_gate.py).
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONF = ROOT / "docker" / "nginx" / "default.conf"


def _blocks() -> dict[str, str]:
    """Each `location` block's body, keyed by its header (e.g. `= /metrics`).
    The blocks here hold no nested braces."""
    text = CONF.read_text(encoding="utf-8")
    return {m.group(1).strip(): m.group(2) for m in re.finditer(r"location\s+([^{]+)\{([^}]*)\}", text)}


def _directives(body: str) -> list[str]:
    return [line.strip() for line in body.splitlines() if line.strip() and not line.strip().startswith("#")]


def test_metrics_has_its_own_exact_location_without_the_password():
    blocks = _blocks()
    assert "= /metrics" in blocks, sorted(blocks)
    assert "auth_basic         off;" in _directives(blocks["= /metrics"])


def test_only_metrics_is_exempt_from_the_password():
    for header, body in _blocks().items():
        if header != "= /metrics":
            assert not any(d.startswith("auth_basic") for d in _directives(body)), header


def test_the_password_gate_still_covers_the_server():
    text = CONF.read_text(encoding="utf-8")
    server_level = text.split("location", 1)[0]
    assert 'auth_basic           "CTIParsor";' in server_level
    assert "auth_basic_user_file /etc/nginx/htpasswd;" in server_level


def test_metrics_is_forwarded_to_the_app_with_the_header_that_requires_the_token():
    directives = _directives(_blocks()["= /metrics"])
    assert "proxy_pass         http://app:8000;" in directives
    assert "proxy_set_header   X-Forwarded-For $remote_addr;" in directives
