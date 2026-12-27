"""The audit lines of anonymous refusals are bounded (#1578)."""
import json

import pytest

from api import audit


@pytest.fixture
def _lines(monkeypatch):
    """A fresh budget of 3 lines, a clock to move, and the lines written."""
    clock, written = [1000.0], []
    monkeypatch.setattr(audit, "ANONYMOUS_LINES_PER_MINUTE", 3)
    monkeypatch.setattr(audit, "anonymous_lines", audit._AnonymousLines())
    monkeypatch.setattr(audit.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(audit._audit_logger, "info", lambda text: written.append(json.loads(text)))
    return clock, written


def test_the_refusals_past_the_budget_are_counted(_lines, auth_client):
    clock, written = _lines
    for _ in range(10):
        assert auth_client.post("/api/x").status_code == 401
    assert [line["status"] for line in written] == [401] * 3
    clock[0] += 60
    auth_client.post("/api/x")
    assert written[3]["anonymous_refusals_not_written"] == 7 and written[3]["audit"] is True
    assert written[4]["route"] == "/api/x" and len(written) == 5


def test_a_failed_sign_in_is_always_written(_lines, auth_client):
    _, written = _lines
    for _ in range(5):
        auth_client.post("/api/x")
    assert auth_client.post("/api/auth/login", json={"username": "nobody", "password": "wrong-pass"}).status_code == 401
    assert written[-1]["route"] == "/api/auth/login"


def test_the_last_count_is_written_at_shutdown(_lines):
    _, written = _lines
    for _ in range(5):
        audit.anonymous_lines.allow()
    audit.anonymous_lines.flush()
    audit.anonymous_lines.flush()
    assert [line["anonymous_refusals_not_written"] for line in written] == [2]
