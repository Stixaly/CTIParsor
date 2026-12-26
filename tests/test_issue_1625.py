"""build_detection_index --strict exits 1 on a partial store (#1625)."""
from __future__ import annotations

import sys

import pytest

from scripts import build_detection_index as build

_SKIPPED = {"skipped": ["sigma"], "skip_reasons": {"sigma": "missing clone"}}
_FILE_ERROR = {"file_errors": {"sigma": [{"path": "a.yml", "error": "bad"}]}}


@pytest.mark.parametrize(("partial", "flags", "code"), [
    (_SKIPPED, ["--strict"], 1),
    (_FILE_ERROR, ["--strict"], 1),
    ({}, ["--strict"], 0),
    (_SKIPPED | _FILE_ERROR, [], 0),
])
def test_strict_refuses_a_partial_store(monkeypatch, partial, flags, code):
    summary = {"skipped": [], "skip_reasons": {}, "file_errors": {}, "counts": [], "total": 0, "written": {}}
    monkeypatch.setattr(build, "init_db", lambda: None)
    monkeypatch.setattr(build, "get_rule_conn", lambda: None)
    monkeypatch.setattr(build, "load_corpora", lambda config: ["sigma"])
    monkeypatch.setattr(build, "rebuild_store", lambda *a, **k: summary | partial)
    monkeypatch.setattr(sys, "argv", ["build_detection_index.py", *flags])
    assert build.main() == code
