"""calibration: an IoC the run predicts that is neither in the in-house gold nor
an observable is a false positive, as in evaluation.inhouse.score (#1580).
An observable the run extracts is neither a hit nor a false positive."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from evaluation import calibration as calib


def _run(tmp_path, entities):
    run_dir = tmp_path / "run"
    (run_dir / "docs").mkdir(parents=True)
    (run_dir / "run.json").write_text("{}", encoding="utf-8")
    (run_dir / "docs" / "d1.json").write_text(json.dumps({"entities": entities}), encoding="utf-8")
    return run_dir


def _doc(**gold):
    return SimpleNamespace(doc_id="d1", gold={"entities": [], "relations": [], **gold})


@pytest.fixture
def _no_catalogue(monkeypatch):
    monkeypatch.setattr(calib, "run_release", lambda meta: "test")
    monkeypatch.setattr(calib, "_canonical_fn", lambda release=None: ((lambda tid: None), None))


def _ioc_items(monkeypatch, run_dir, doc):
    monkeypatch.setattr(calib.inhouse, "load", lambda *a, **k: [doc])
    items, _notes = calib.inhouse_items(run_dir, "run")
    return [i for i in items if i.layer == "iocs"]


def test_an_ioc_neither_in_the_gold_nor_an_observable_is_wrong(tmp_path, monkeypatch, _no_catalogue):
    run_dir = _run(tmp_path, [{"type": "ipv4", "value": "192.0.2.1", "source": "x", "confidence": 90}])
    items = _ioc_items(monkeypatch, run_dir, _doc())
    assert [i.correct for i in items] == [False]


def test_a_gold_ioc_the_run_extracts_is_right(tmp_path, monkeypatch, _no_catalogue):
    run_dir = _run(tmp_path, [{"type": "ipv4", "value": "192.0.2.9", "source": "x", "confidence": 90}])
    items = _ioc_items(monkeypatch, run_dir, _doc(iocs=[{"type": "ipv4", "value": "192.0.2.9"}]))
    assert [i.correct for i in items] == [True]


def test_a_gold_observable_the_run_extracts_is_not_scored(tmp_path, monkeypatch, _no_catalogue):
    run_dir = _run(tmp_path, [{"type": "ipv4", "value": "198.51.100.7", "source": "x", "confidence": 90}])
    doc = _doc(observables=[{"type": "ipv4", "value": "198.51.100.7"}])
    assert _ioc_items(monkeypatch, run_dir, doc) == []


def test_a_host_artifact_type_is_not_scored_unless_the_gold_annotates_it(tmp_path, monkeypatch, _no_catalogue):
    # mutex is opt-in: the official score leaves it out when the gold does not annotate it
    run_dir = _run(tmp_path, [{"type": "mutex", "value": "Global\\Foo", "source": "x", "confidence": 90}])
    assert _ioc_items(monkeypatch, run_dir, _doc()) == []


@pytest.mark.parametrize(("values", "expected"), [
    ([("domain", "evil[.]com"), ("domain", "evil.com")], [False]),           # one IoC, defanged once
    ([("url", "http://a.example/x"), ("url", "http://a.example/X")], [False, False]),   # two paths
])
def test_iocs_are_deduplicated_as_the_score_does(values, expected):
    pred = {"entities": [{"type": t, "value": v, "source": "ioc", "confidence": 1.0} for t, v in values]}
    assert [i.correct for i in calib._entity_items(pred, lambda t, v: False, "d1")] == expected
