"""A score for each optional field of the gold, and none where nothing can be compared (#933)."""
import hashlib
import json
from types import SimpleNamespace

import pytest

from evaluation import __main__ as cli
from evaluation import field_scores as fs
from evaluation import inhouse

STATUS = {"polarity": "affirmed", "modality": "probable", "epoch": "current", "source": "report"}
U = "00000000-0000-4000-8000-0000000000{:02d}"
SHA = "a" * 64


def _gold(relation=None, iocs=()):
    return {"entities": [{"type": "threat_actor", "value": "Orion", "aliases": ["Orion Group"]},
                         {"type": "malware", "value": "Nacre"}],
            "relations": [{"source": "Orion", "type": "uses", "target": "Nacre", **(relation or {})}],
            "iocs": [{"type": t, "value": v, **({"role": r} if r else {})} for t, v, r in iocs]}


def _bundle(*edges, objects=()):
    """Orion Group uses Nacre, once for each of `edges` (its extra properties), and the other objects."""
    ends = [{"type": "threat-actor", "id": f"threat-actor--{U.format(1)}", "name": "Orion Group"},
            {"type": "malware", "id": f"malware--{U.format(2)}", "name": "Nacre"}]
    status = {"x_assertion_polarity": "affirmed", "x_assertion_modality": "certain", "x_assertion_epoch": "current",
              "x_assertion_source": "report"}
    return {"type": "bundle", "objects": [*ends, *objects, *(
        {"type": "relationship", "id": f"relationship--{U.format(10 + n)}", "relationship_type": "uses",
         "source_ref": ends[0]["id"], "target_ref": ends[1]["id"], **status, **edge}
        for n, edge in enumerate(edges))]}


def _times(*pairs):
    return {"x_temporal_assertions": [{"role": r, "value": v} for r, v in pairs]}


def _role(iocs, objects):
    return fs.count(_gold(iocs=iocs), _bundle(objects=objects))["iocs.role"]


def _domain(value, n, indicator):
    sco = {"type": "domain-name", "id": f"domain-name--{U.format(n)}", "value": value}
    return [sco, *([{"type": "indicator", "id": f"indicator--{U.format(n)}", "pattern_type": "stix",
                     "pattern": f"[domain-name:value = '{value}']"}] if indicator else [])]


def test_a_field_nobody_annotated_is_not_scored_and_not_zero():
    scores = fs.total([fs.count(_gold(), _bundle({}))])
    assert set(scores) == set(fs.NAMES)
    assert {s["score"] for s in scores.values()} == {None}
    assert {s["why"] for s in scores.values()} == {fs.NOT_ANNOTATED}
    assert fs.total([])["iocs.role"]["score"] is None


def test_each_word_of_the_status_has_its_own_score():
    scores = fs.total([fs.count(_gold({"status": STATUS}), _bundle({}))])
    assert scores["relations.status.polarity"]["score"] == scores["relations.status.polarity"]["default"] == 1
    modality = scores["relations.status.modality"]
    assert modality == {"annotated": 1, "compared": 1, "right": 0, "default": 0, "score": 0.0, "why": None}


def test_two_edges_of_one_triple_are_one_comparison():
    counted = fs.count(_gold({"status": STATUS, "dates": []}),
                       _bundle(_times(("start", "2022")), {"x_assertion_modality": "probable"}))
    for field in ("relations.status.modality", "relations.dates"):
        assert (counted[field]["compared"], counted[field]["right"]) == (1, 1)


@pytest.mark.parametrize("edges", [(), ({"x_assertion_polarity": None},)])
def test_an_annotated_status_that_the_bundle_lacks_is_not_an_error(edges):
    epoch = fs.total([fs.count(_gold({"status": STATUS}), _bundle(*edges))])["relations.status.epoch"]
    assert (epoch["why"], epoch["score"], epoch["annotated"]) == (fs.NOT_FOUND, None, 1)


@pytest.mark.parametrize("dates, shipped, right", [
    ([], [], 1), ([], [("start", "2022-04-08")], 0),
    ([("start", "2022-04")], [("start", "2022-04-08")], 1),
    ([("start", "2022-05")], [("start", "2022-04-08")], 0),
    ([("start", "2022-04-08")], [("start", "2022-04")], 0),
    ([("start", "2022")], [], 0), ([("end", "2022")], [("start", "2022")], 0),
    ([("during", "2022")], [("within", "2022")], 1), ([("during", "2022")], [("within", "2022-01/2022-04")], 1),
    ([("during", "2022-01")], [("within", "2022-01/2022-04")], 0),
    ([("observed", "2022")], [("observed", "2022"), ("end", "2023")], 0)])
def test_dates_agree_to_the_precision_annotated(dates, shipped, right):
    gold = _gold({"dates": [{"role": r, "date": d} for r, d in dates]})
    counted = fs.count(gold, _bundle(_times(*shipped)))["relations.dates"]
    assert (counted["compared"], counted["right"], counted["default"]) == (1, right, int(not dates))


def test_the_role_is_read_from_what_becomes_an_indicator():
    iocs = [("domain", "Evil.example", "malicious"), ("domain", "sink.example", "neutralized"),
            ("domain", "victim.example", "victim"), ("domain", "doubt.example", "undetermined"),
            ("domain", "absent.example", "malicious"), ("domain", "plain.example", None)]
    objects = [o for n, (_, value, role) in enumerate(iocs, 20) if value != "absent.example"
               for o in _domain(value.lower(), n, role in ("malicious", "neutralized"))]
    # The sinkhole should not be an Indicator, and is one.
    assert _role(iocs, objects) == {"annotated": 5, "compared": 3, "right": 2, "default": 1}


def test_a_name_beside_an_indicated_hash_is_not_indicated():
    file = {"type": "file", "id": f"file--{U.format(30)}", "name": "Helper.exe", "hashes": {"SHA-256": SHA}}
    indicator = {"type": "indicator", "id": f"indicator--{U.format(31)}", "pattern_type": "stix",
                 "pattern": f"[file:hashes.'SHA-256' = '{SHA}']"}
    based_on = {"type": "relationship", "id": f"relationship--{U.format(32)}", "relationship_type": "based-on",
                "source_ref": indicator["id"], "target_ref": file["id"]}
    counted = _role([("file", "helper.exe", "legitimate_abused"), ("sha256", SHA, "malicious")],
                    [file, indicator, based_on])
    assert (counted["compared"], counted["right"]) == (2, 2)


def test_a_cve_is_left_out_because_no_indicator_holds_one():
    cve = {"type": "vulnerability", "id": f"vulnerability--{U.format(50)}", "name": "CVE-2022-0001",
           "external_references": [{"source_name": "cve", "external_id": "CVE-2022-0001"}]}
    assert _role([("cve", "CVE-2022-0001", "malicious")], [cve])["compared"] == 0


def test_a_registry_key_is_found_whatever_its_hive_is_called():
    key = {"type": "windows-registry-key", "id": f"windows-registry-key--{U.format(40)}",
           "key": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Nacre"}
    counted = _role([("registry_key", "HKLM\\Software\\Nacre", "victim")], [key])
    assert (counted["compared"], counted["right"]) == (1, 1)


def test_a_field_without_counterpart_in_the_bundle_says_so():
    gold = _gold({"anaphora": False})
    gold["entities"][0] |= {"role": "subject", "type_quote": False, "dates": []}
    scores = fs.total([fs.count(gold, _bundle({}))])
    assert {scores[n]["why"] for n in ("relations.anaphora", "entities.role", "entities.type_quote",
                                       "entities.dates")} == {fs.NOT_SHIPPED}


def _run(tmp_path, monkeypatch, relation):
    folder, run = tmp_path / "inhouse" / "d1", tmp_path / "inhouse-runs" / "r"
    folder.mkdir(parents=True)
    (run / "docs").mkdir(parents=True)
    (folder / "source.txt").write_text("text", encoding="utf-8")
    (folder / "gold.json").write_text(json.dumps({
        "doc_id": "d1", "annotator": "x", "guide_version": "3", "status": "gold", "layers": ["relations"],
        "techniques": [], "negatives": [], **_gold({"quote": "q", **relation})}), encoding="utf-8")
    raw = json.dumps(_bundle({})).encode()
    (run / "b.json").write_bytes(raw)
    (run / "run.json").write_text('{"format": 2}', encoding="utf-8")
    (run / "docs" / "d1.json").write_text(json.dumps({
        "validation": "validated", "bundle_file": "b.json", "bundle_sha256": hashlib.sha256(raw).hexdigest()}),
        encoding="utf-8")
    monkeypatch.setattr(cli, "OUT", tmp_path)
    monkeypatch.setattr(inhouse, "ROOT", tmp_path / "inhouse")
    monkeypatch.setattr(cli, "_canonical_fn", lambda _release: (lambda t: t, None))
    cli.cmd_inhouse_score(SimpleNamespace(name="r", source="bundle"))


def test_inhouse_score_publishes_the_fields(tmp_path, monkeypatch, capsys):
    _run(tmp_path, monkeypatch, {"status": STATUS})
    report = json.loads(capsys.readouterr().out)
    assert report["fields"]["relations.status.modality"]["score"] == 0.0
    assert report["fields"]["iocs.role"]["why"] == fs.NOT_ANNOTATED
    assert report["per_document"]["d1"]["fields"]["relations.status.modality"]["compared"] == 1


@pytest.mark.parametrize("bad", [{"status": {"polarity": "affirmed"}}, {"status": None}, {"dates": [{"date": "2022"}]}])
def test_an_invalid_field_is_named_before_any_score(tmp_path, monkeypatch, bad):
    with pytest.raises(SystemExit, match=r"d1: relations\[0\]\.(status|dates) is not"):
        _run(tmp_path, monkeypatch, bad)
