"""A bundle a run recorded is read bounded, as a score report: its size is checked
before it is read, in the shared reader and in calibration (#1659)."""
import hashlib
import json

from evaluation import __main__ as main_mod
from evaluation import calibration as calib


def _big_bundle(run_dir, name="bundles/b1.json"):
    path = run_dir / name
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps({"type": "bundle", "id": "bundle--1", "objects": [], "pad": "x" * 200}).encode()
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def test_a_bundle_over_the_cap_is_refused_before_it_is_read(tmp_path, monkeypatch):
    sha = _big_bundle(tmp_path)
    monkeypatch.setattr(main_mod, "MAX_SCORE_BYTES", 64)
    rec = {"bundle_file": "bundles/b1.json", "bundle_sha256": sha, "validation": "validated"}
    assert main_mod._bundle_json(tmp_path, rec) == (None, "bundle too large")
    assert main_mod._bundle_projection(tmp_path, rec, 2) == (None, "bundle too large")


def test_calibration_refuses_a_bundle_over_the_cap(tmp_path, monkeypatch):
    _big_bundle(tmp_path)
    monkeypatch.setattr(calib, "MAX_BUNDLE_BYTES", 64)
    items, problem = calib._relation_items(tmp_path, {"bundle_file": "bundles/b1.json"},
                                           type("D", (), {"gold": {"entities": [], "relations": []}})(), "d1")
    assert items == [] and problem == "bundle too large"
