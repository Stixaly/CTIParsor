"""Issue #1232 — _launch_hint() raised IndexError when the Chromium launch
exception carried an empty (or whitespace-only) message:

    reason = str(exc).strip().splitlines()[0][:200]

``str(Exception("")).strip().splitlines()`` is ``[]``, so ``[0]`` blew up —
while the code was already building the error message for the launch failure,
turning a diagnosable capture error into a bare IndexError.

The fix falls back to the exception's type name when there is no first line,
so the hint still names something actionable.
"""
from __future__ import annotations

import pytest

from pipeline import web_capture


@pytest.fixture(autouse=True)
def _not_root(monkeypatch):
    """Pin geteuid so the branch taken does not depend on who runs the suite."""
    monkeypatch.setattr(web_capture.os, "geteuid", lambda: 1000, raising=False)


def test_empty_message_sandboxed_returns_hint_with_type_name():
    msg = web_capture._launch_hint(Exception(""), sandboxed=True)
    assert "Underlying error: Exception" in msg
    assert "playwright" in msg  # still a help message, not a crash


def test_whitespace_only_message_not_sandboxed_returns_hint_with_type_name():
    msg = web_capture._launch_hint(Exception("  \n "), sandboxed=False)
    assert "Underlying error: Exception" in msg


def test_empty_message_as_root_sandboxed_still_names_root_conflict(monkeypatch):
    """The root branch must not crash on an empty message either."""
    monkeypatch.setattr(web_capture.os, "geteuid", lambda: 0, raising=False)
    msg = web_capture._launch_hint(Exception(""), sandboxed=True)
    assert "running as root" in msg
    assert web_capture._UNSANDBOXED_ENV in msg
    assert "Underlying error: Exception" in msg


def test_empty_message_of_non_Exception_type_uses_that_type_name():
    msg = web_capture._launch_hint(TimeoutError("   "), sandboxed=False)
    assert "Underlying error: TimeoutError" in msg


def test_non_empty_message_is_unchanged():
    """Regression guard: a real Playwright message keeps its first line only."""
    msg = web_capture._launch_hint(
        Exception("first line\nsecond line that must be dropped"), sandboxed=False
    )
    assert "Underlying error: first line" in msg
    assert "second line" not in msg
