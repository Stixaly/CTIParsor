"""check_nlp_models check-updates --fail-on-drift is red when a model moved upstream,
and the weekly workflow asks for it (#1651)."""
from __future__ import annotations

from pathlib import Path

import pytest

from scripts import check_nlp_models as cnm

_WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "nlp-models-check.yml"


@pytest.mark.parametrize(("status", "approved", "licence", "flags", "code"), [
    ("update_available", "abc", False, ["--fail-on-drift"], 1),
    ("update_available", "", True, ["--fail-on-drift"], 1),
    ("update_available", "", False, ["--fail-on-drift"], 0),      # never pinned: nothing moved
    ("update_available", "abc", False, [], 0),
    ("up_to_date", "abc", False, ["--fail-on-drift"], 0),
])
def test_drift_is_an_error_only_when_asked(monkeypatch, status, approved, licence, flags, code):
    model = {"status": status, "approved_revision": approved, "license_changed": licence}
    report = {"models": [model], "source_errors": False}
    monkeypatch.setattr(cnm, "check_upstream_updates", lambda *a, **k: report)
    monkeypatch.setattr(cnm, "_emit_report", lambda *a: None)
    assert cnm.main(["check-updates", *flags]) == code


def test_the_weekly_workflow_fails_on_drift_and_on_an_unread_source():
    text = _WORKFLOW.read_text(encoding="utf-8")
    assert "check-updates --fail-on-drift --fail-on-error" in text
