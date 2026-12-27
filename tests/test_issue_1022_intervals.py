"""#1022: `inhouse-compare` gives a paired interval with each difference."""
import json
import sys

import pytest

from evaluation import __main__ as ev
from evaluation.metrics import Counts


def _report(run: str, relations: list[tuple[int, int, int]]) -> dict:
    docs = {}
    for n, (tp, fp, fn) in enumerate(relations):
        counts = Counts(tp, fp, fn).as_dict()
        docs[f"r{n}"] = {"iocs": counts, "techniques": counts, "entities": {},
                         "relations": {"stated": {"strict": counts}, "with_enrichment": {"strict": counts}}}
    return {"format": "inhouse-score/3", "source": "bundle", "run": run, "gold": {d: "sha" for d in docs},
            "per_document": docs, "micro": {}}


def _compare(tmp_path, monkeypatch, capsys, a, b) -> dict:
    for name, report in (("a", a), ("b", b)):
        (tmp_path / f"{name}.json").write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["evaluation", "inhouse-compare", str(tmp_path / "a.json"),
                                      str(tmp_path / "b.json")])
    ev.main()
    return json.loads(capsys.readouterr().out)


def test_a_gain_in_every_report_has_an_interval_above_zero(tmp_path, monkeypatch, capsys):
    out = _compare(tmp_path, monkeypatch, capsys, _report("a", [(5, 20, 5)] * 4), _report("b", [(5, 5, 5)] * 4))
    precision = out["bootstrap"]["relations.stated"]["precision"]
    assert precision["observed_diff"] == pytest.approx(0.3) and precision["ci95"][0] > 0
    assert out["bootstrap"]["relations.stated"]["recall"]["ci95"] == [0.0, 0.0]
    assert precision["documents"] == 4


def test_a_gain_of_one_report_has_an_interval_that_holds_zero(tmp_path, monkeypatch, capsys):
    a = _report("a", [(5, 5, 5)] * 5)
    b = _report("b", [(9, 1, 1), (4, 5, 6), (4, 5, 6), (5, 5, 5), (5, 5, 5)])
    low, high = _compare(tmp_path, monkeypatch, capsys, a, b)["bootstrap"]["relations.stated"]["f1"]["ci95"]
    assert low < 0 < high


def test_one_report_has_no_interval(tmp_path, monkeypatch, capsys):
    out = _compare(tmp_path, monkeypatch, capsys, _report("a", [(1, 1, 1)]), _report("b", [(1, 0, 1)]))
    assert out["bootstrap"] == {}
