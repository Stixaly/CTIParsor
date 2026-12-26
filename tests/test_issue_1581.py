"""calibration: an entity is right only when it is one of the one-to-one pairs of
evaluation.metrics.score_entities (#1581).  A second prediction that shares a
form with an entity the run already matched is a false positive."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from evaluation import calibration as calib
from evaluation import metrics


def _run(tmp_path, entities):
    run_dir = tmp_path / "run"
    (run_dir / "docs").mkdir(parents=True)
    (run_dir / "run.json").write_text("{}", encoding="utf-8")
    (run_dir / "docs" / "d1.json").write_text(json.dumps({"entities": entities}), encoding="utf-8")
    return run_dir


@pytest.fixture
def _no_catalogue(monkeypatch):
    monkeypatch.setattr(calib, "run_release", lambda meta: "test")
    monkeypatch.setattr(calib, "_canonical_fn", lambda release=None: ((lambda tid: None), None))


def test_two_predictions_of_one_gold_entity_are_one_right_and_one_wrong(tmp_path, monkeypatch, _no_catalogue):
    gold = [{"type": "malware", "value": "APT28", "aliases": ["Fancy Bear"]}]
    preds = [{"type": "malware", "value": "APT28", "source": "x", "confidence": 90},
             {"type": "malware", "value": "Fancy Bear", "source": "x", "confidence": 90}]
    # what the official scorer counts: one exact pair, one false positive
    official = metrics.score_entities([("malware", p["value"]) for p in preds],
                                      [("malware", e["value"], set(e["aliases"]) | {e["value"]}) for e in gold])
    assert (official["malware"].tp, official["malware"].fp) == (1, 1)

    run_dir = _run(tmp_path, preds)
    doc = SimpleNamespace(doc_id="d1", gold={"entities": gold, "relations": []})
    monkeypatch.setattr(calib.inhouse, "load", lambda *a, **k: [doc])
    items, _notes = calib.inhouse_items(run_dir, "run")
    right = [i for i in items if i.layer == "malware"]
    assert len(right) == 2
    assert sum(i.correct for i in right) == official["malware"].tp
