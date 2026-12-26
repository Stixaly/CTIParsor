"""ioc_fp_958.diagnose_run: a run record written without a bundle has
`bundle_indicated: None`.  Its Indicator layer is not measured (as in
inhouse.score), so it must not crash and must not count every gold as missed (#1584)."""
import json

import pytest

from evaluation import ioc_fp_958


@pytest.fixture
def _run_without_bundle(tmp_path, monkeypatch):
    runs, inhouse_root = tmp_path / "runs", tmp_path / "inhouse"
    (runs / "r1" / "docs").mkdir(parents=True)
    (inhouse_root / "d1").mkdir(parents=True)
    (inhouse_root / "d1" / "gold.json").write_text(json.dumps(
        {"layers": ["iocs"], "iocs": [{"type": "ipv4", "value": "192.0.2.9"}]}), encoding="utf-8")
    (runs / "r1" / "docs" / "d1.json").write_text(json.dumps(
        {"entities": [{"type": "ipv4", "value": "192.0.2.1"}], "bundle_indicated": None}), encoding="utf-8")
    monkeypatch.setattr(ioc_fp_958, "RUNS", runs)
    monkeypatch.setattr(ioc_fp_958, "INHOUSE", inhouse_root)
    monkeypatch.setattr(ioc_fp_958, "_source_text", lambda doc_id, gold: "")


def test_a_run_record_without_bundle_is_diagnosed_and_its_indicator_layer_is_not_measured(_run_without_bundle):
    rep = ioc_fp_958.diagnose_run("r1")
    assert (rep["ioc_layer_entities"]["fp"], rep["ioc_layer_entities"]["fn"]) == (1, 1)
    assert rep["indicator_before_role"]["tp"] + rep["indicator_before_role"]["fn"] == 0
    assert rep["indicator_after_role"]["tp"] + rep["indicator_after_role"]["fn"] == 0
