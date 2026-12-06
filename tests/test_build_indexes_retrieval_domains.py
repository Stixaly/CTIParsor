"""`build_indexes.py --only retrieval` refuses a corpus without the Mobile and ICS bundles (#1007).

Auto-discovery does not look in data/attack-stix/v<release>/, so the bare command used to rewrite
an Enterprise-only corpus without saying so."""
from __future__ import annotations

import sys

import pytest

from scripts import build_indexes as bi


def test_retrieval_without_mobile_and_ics_exits_before_writing(monkeypatch, tmp_path, capsys):
    def must_not_run(*args, **kwargs):
        raise AssertionError("build_retrieval must not run without the Mobile and ICS bundles")

    monkeypatch.setattr(bi, "_find_bundle", lambda key: None)
    monkeypatch.setattr(bi, "build_retrieval", must_not_run)
    monkeypatch.setattr(sys, "argv", ["build_indexes.py", "--only", "retrieval",
                                      "--enterprise", str(tmp_path / "enterprise-attack.json"),
                                      "--out-dir", str(tmp_path / "out")])
    with pytest.raises(SystemExit) as exc:
        bi.main()
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "mobile and ics" in err and "--mobile" in err and "--ics" in err
    assert not (tmp_path / "out").exists()


def test_retrieval_with_mobile_and_ics_builds(monkeypatch, tmp_path):
    calls: list[dict] = []
    monkeypatch.setattr(bi, "_find_bundle", lambda key: None)
    monkeypatch.setattr(bi, "build_retrieval", lambda bundles, **kwargs: calls.append(bundles))
    monkeypatch.setattr(sys, "argv", ["build_indexes.py", "--only", "retrieval",
                                      "--enterprise", str(tmp_path / "e.json"),
                                      "--mobile", str(tmp_path / "m.json"),
                                      "--ics", str(tmp_path / "i.json"),
                                      "--out-dir", str(tmp_path / "out")])
    bi.main()
    assert len(calls) == 1 and calls[0]["mobile"] and calls[0]["ics"]
