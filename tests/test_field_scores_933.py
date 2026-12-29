"""A score for each optional field of the gold, and none where nothing can be compared (#933)."""
import json
from types import SimpleNamespace

import pytest

from evaluation import __main__ as cli
from evaluation import field_scores as fs
from evaluation import inhouse

STATUS = {"polarity": "affirmed", "modality": "probable", "epoch": "current", "source": "report"}


def _gold(relation=None, iocs=()):
    return {"entities": [{"type": "threat_actor", "value": "Orion", "aliases": ["Orion Group"]},
                         {"type": "malware", "value": "Nacre"}],
            "relations": [{"source": "Orion", "type": "uses", "target": "Nacre", **(relation or {})}],
            "iocs": [{"type": t, "value": v, **({"role": r} if r else {})} for t, v, r in iocs]}


def _projection(edge=None, iocs=(), indicated=()):
    row = {"source": ["Orion Group"], "type": "uses", "target": ["Nacre"], "polarity": "affirmed",
           "modality": "certain", "epoch": "current", "assertion_source": "report", "start_time": None,
           "stop_time": None}
    return {"iocs": [{"type": t, "value": v} for t, v in iocs],
            "indicated": [{"type": t, "value": v} for t, v in indicated],
            "relation_assertions": [] if edge is None else [{**row, **edge}]}


def test_a_field_nobody_annotated_is_not_scored_and_not_zero():
    scores = fs.total([fs.count(_gold(), _projection({}))])
    assert set(scores) == set(fs.NAMES)
    assert {s["score"] for s in scores.values()} == {None}
    assert {s["why"] for s in scores.values()} == {fs.NOT_ANNOTATED}
    assert fs.total([])["iocs.role"]["score"] is None


def test_each_word_of_the_status_has_its_own_score():
    scores = fs.total([fs.count(_gold({"status": STATUS}), _projection({}))])
    assert scores["relations.status.polarity"]["score"] == scores["relations.status.polarity"]["default"] == 1
    assert scores["relations.status.modality"] == {"annotated": 1, "compared": 1, "right": 0, "default": 0, "score": 0.0,
                                                  "why": None}


def test_an_annotated_entry_that_the_bundle_lacks_is_not_an_error():
    scores = fs.total([fs.count(_gold({"status": STATUS, "dates": []}), _projection())])
    assert scores["relations.dates"]["why"] == scores["relations.status.epoch"]["why"] == fs.NOT_FOUND
    assert scores["relations.dates"]["score"] is None


@pytest.mark.parametrize("dates, edge, right", [
    ([], {}, 1), ([], {"start_time": "2022-04-08T00:00:00Z"}, 0),
    ([{"role": "start", "date": "2022-04"}], {"start_time": "2022-04-08T00:00:00Z"}, 1),
    ([{"role": "start", "date": "2022-05"}], {"start_time": "2022-04-08T00:00:00Z"}, 0),
    ([{"role": "start", "date": "2022"}], {}, 0),
    ([{"role": "end", "date": "2022"}], {"start_time": "2022-04-08T00:00:00Z"}, 0),
    ([{"role": "observed", "date": "2022"}], {}, 1)])
def test_dates_agree_to_the_precision_annotated(dates, edge, right):
    counted = fs.count(_gold({"dates": dates}), _projection(edge))["relations.dates"]
    assert (counted["compared"], counted["right"]) == (1, right)


def test_the_role_is_read_from_what_becomes_an_indicator():
    iocs = [("domain", "Evil.example", "malicious"), ("domain", "sink.example", "neutralized"),
            ("domain", "victim.example", "victim"), ("domain", "doubt.example", "undetermined"),
            ("domain", "absent.example", "malicious"), ("domain", "plain.example", None)]
    shipped = [("domain", v) for v in ("evil.example", "sink.example", "victim.example", "doubt.example",
                                       "plain.example")]
    # The sinkhole should not be an Indicator, and is one.
    counted = fs.count(_gold(iocs=iocs), _projection(iocs=shipped, indicated=shipped[:2]))["iocs.role"]
    assert counted == {"annotated": 5, "compared": 3, "right": 2, "default": 1}


def test_a_field_without_counterpart_in_the_bundle_says_so():
    gold = _gold({"anaphora": False})
    gold["entities"][0] |= {"role": "subject", "type_quote": False, "dates": []}
    scores = fs.total([fs.count(gold, _projection({}))])
    assert {scores[n]["why"] for n in ("relations.anaphora", "entities.role", "entities.type_quote",
                                       "entities.dates")} == {fs.NOT_SHIPPED}


def test_inhouse_score_publishes_the_fields(tmp_path, monkeypatch, capsys):
    folder, run = tmp_path / "inhouse" / "d1", tmp_path / "inhouse-runs" / "r"
    folder.mkdir(parents=True)
    (run / "docs").mkdir(parents=True)
    (folder / "source.txt").write_text("text", encoding="utf-8")
    (folder / "gold.json").write_text(json.dumps({
        "doc_id": "d1", "annotator": "x", "guide_version": "3", "status": "gold", "layers": ["relations"],
        "techniques": [], "negatives": [], **_gold({"quote": "q", "status": STATUS})}), encoding="utf-8")
    (run / "run.json").write_text("{}", encoding="utf-8")
    (run / "docs" / "d1.json").write_text(json.dumps({"validation": "validated"}), encoding="utf-8")
    projection = {**_projection({}), "entities": [], "techniques": [], "unsupported_patterns": [], "problems": [],
                  "relations": [{"source": ["Orion"], "type": "uses", "target": ["Nacre"]}]}
    monkeypatch.setattr(cli, "OUT", tmp_path)
    monkeypatch.setattr(inhouse, "ROOT", tmp_path / "inhouse")
    monkeypatch.setattr(cli, "_canonical_fn", lambda _release: (lambda t: t, None))
    monkeypatch.setattr(cli, "_bundle_projection", lambda *_: (projection, ""))
    cli.cmd_inhouse_score(SimpleNamespace(name="r", source="bundle"))
    report = json.loads(capsys.readouterr().out)
    assert report["fields"]["relations.status.modality"]["score"] == 0.0
    assert report["fields"]["iocs.role"] == {"annotated": 0, "compared": 0, "right": 0, "default": 0,
                                             "score": None, "why": fs.NOT_ANNOTATED}
    assert report["per_document"]["d1"]["fields"]["relations.status.modality"]["compared"] == 1
