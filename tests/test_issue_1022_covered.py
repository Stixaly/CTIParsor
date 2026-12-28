"""#1022 — victims and detection rules are counted apart from the relations the annotation covers."""
from __future__ import annotations

import argparse
import json

from evaluation import __main__ as cli
from evaluation import bundle, inhouse

U = "00000000-0000-4000-8000-0000000000{:02d}"
GOLD = {
    "doc_id": "d1", "annotator": "x", "annotated_at": "2026-12-28", "guide_version": "3", "status": "gold",
    "format": inhouse.GOLD_FORMAT, "layers": ["relations"], "iocs": [], "techniques": [], "negatives": [],
    "entities": [{"type": "threat_actor", "value": "Orion"}, {"type": "malware", "value": "Nacre"}],
    "relations": [{"source": "Orion", "type": "uses", "target": "Nacre", "quote": "q", "assertion": "stated"},
                  {"source": "evil.example", "type": "indicates", "target": "Nacre", "quote": "q",
                   "assertion": "stated"},
                  {"source": "Orion", "type": "targets", "target": "Banks", "quote": "q", "assertion": "stated"}]}


def _bundle() -> dict:
    ids = {name: f"{kind}--{U.format(n)}" for n, (name, kind) in enumerate({
        "Orion": "threat-actor", "Nacre": "malware", "Banks": "identity", "Power": "identity", "rule": "indicator",
        "domain": "indicator"}.items())}
    objects = [{"type": i.split("--")[0], "id": i, "name": name} for name, i in ids.items()]
    objects[4] |= {"pattern_type": "yara", "pattern": "rule Nacre { condition: true }"}
    objects[5] |= {"pattern_type": "stix", "pattern": "[domain-name:value = 'evil.example']"}
    edges = [("Orion", "uses", "Nacre"), ("domain", "indicates", "Nacre"), ("rule", "indicates", "Nacre"),
             ("Orion", "targets", "Banks"), ("Orion", "targets", "Power"), ("Nacre", "uses", "Orion")]
    objects += [{"type": "relationship", "id": f"relationship--{U.format(50 + n)}", "relationship_type": verb,
                 "source_ref": ids[a], "target_ref": ids[b]} for n, (a, verb, b) in enumerate(edges)]
    return {"type": "bundle", "id": f"bundle--{U.format(99)}", "objects": objects}


def _doc(tmp_path) -> inhouse.InhouseDoc:
    folder = tmp_path / "inhouse" / "d1"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "gold.json").write_text(json.dumps(GOLD), encoding="utf-8")
    (folder / "source.txt").write_text("text", encoding="utf-8")
    [doc] = inhouse.load(tmp_path / "inhouse")
    return doc


def test_the_two_kinds_leave_the_score_and_are_counted(tmp_path):
    scored = inhouse.score_bundle(_doc(tmp_path), bundle.project(_bundle()), lambda t: t)
    stated, covered = scored["relations"]["stated"]["strict"], scored["relations_covered"]
    assert (stated.tp, stated.fp, stated.fn) == (3, 3, 0)                       # the historical score does not move
    assert (covered["strict"].tp, covered["strict"].fp, covered["strict"].fn) == (2, 1, 0)
    assert covered["set_aside"] == {"victim": {"found": 2, "annotated": 1},
                                    "detection_rule": {"found": 1, "annotated": 0}}


def test_an_indicator_whose_stix_pattern_gives_no_value_stays_in_the_score(tmp_path):
    written = _bundle()
    written["objects"][4] |= {"pattern_type": "stix", "pattern": "[domain-name:value LIKE 'evil%']"}
    covered = inhouse.score_bundle(_doc(tmp_path), bundle.project(written), lambda t: t)["relations_covered"]
    assert covered["set_aside"]["detection_rule"]["found"] == 0 and covered["strict"].fp == 2


def test_the_report_and_the_comparison_publish_both(tmp_path, monkeypatch, capsys):
    _doc(tmp_path)
    monkeypatch.setattr(cli, "OUT", tmp_path)
    monkeypatch.setattr(inhouse, "ROOT", tmp_path / "inhouse")
    monkeypatch.setattr(cli, "_canonical_fn", lambda _release: (lambda t: t, None))
    monkeypatch.setattr(cli, "_bundle_projection", lambda *_: (bundle.project(_bundle()), ""))
    for run in ("a", "b"):
        docs = tmp_path / "inhouse-runs" / run / "docs"
        docs.mkdir(parents=True)
        (docs / "d1.json").write_text(json.dumps({"validation": {}}), encoding="utf-8")
        (docs.parent / "run.json").write_text("{}", encoding="utf-8")
        cli.cmd_inhouse_score(argparse.Namespace(name=run, source="bundle"))
        capsys.readouterr()
    report = json.loads((tmp_path / "inhouse-runs" / "a" / "score-bundle.json").read_text(encoding="utf-8"))
    assert report["micro"]["relations.stated"]["fp"] == 3 and report["micro"]["relations.covered"]["fp"] == 1
    assert report["relations_covered"]["set_aside"]["victim"] == {"found": 2, "annotated": 1}

    old = tmp_path / "old.json"
    old.write_text(json.dumps({**report, "relations_covered": None, "micro": {
        k: v for k, v in report["micro"].items() if k != "relations.covered"}}), encoding="utf-8")
    cli.cmd_inhouse_compare(argparse.Namespace(a=str(old), b=str(old), allow_gold_change=False))
    assert json.loads(capsys.readouterr().out)["set_aside"] == {"a": None, "b": None}

    files = [str(tmp_path / "inhouse-runs" / run / "score-bundle.json") for run in ("a", "b")]
    cli.cmd_inhouse_compare(argparse.Namespace(a=files[0], b=files[1], allow_gold_change=False))
    out = json.loads(capsys.readouterr().out)
    assert out["set_aside"]["a"] == out["set_aside"]["b"] == report["relations_covered"]["set_aside"]
    assert out["micro"]["relations.covered"]["f1"]["delta"] == 0 and "relations.covered" in out["per_document"]["d1"]
