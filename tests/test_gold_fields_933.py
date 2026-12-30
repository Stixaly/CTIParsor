"""#933: the optional fields of the in-house gold; one that nobody annotated is not scored, never zero."""
import copy
import hashlib
import json
import sys

import pytest

from evaluation import gold_fields as gf

STATUS = {"polarity": "affirmed", "modality": "certain", "epoch": "past", "source": "report"}
GOLD = {
    "iocs": [{"type": "domain", "value": "a.example", "role": "malicious"}, {"type": "domain", "value": "b.example"}],
    "entities": [{"type": "malware", "value": "Night", "role": "subject", "type_quote": "Night is a backdoor.",
                  "dates": [{"role": "observed", "date": "2022-04"}]}],
    "relations": [{"source": "X", "type": "uses", "target": "Night", "assertion": "stated", "status": STATUS,
                   "dates": [], "anaphora": {"end": "source", "words": "the group"}}],
    "techniques": [{"id": "T1059.001", "quote": "It runs PowerShell.", "level": {"fit": "supported"}}],
}


def test_a_field_nobody_annotated_is_not_scored():
    bare = {"iocs": [{"type": "domain", "value": "a.example"}]}
    for a, b in ((bare, bare), (GOLD, bare)):
        for row in gf.compare(a, b).values():
            assert row["agreement"] is None and row["same"] is None
    assert gf.problems(bare, "d") == []


def test_only_the_entries_both_annotated_count():
    other = copy.deepcopy(GOLD)
    other["iocs"] = [{"type": "domain", "value": "A.example", "role": "victim"},
                     {"type": "domain", "value": "b.example", "role": "victim"}]
    other["relations"][0]["anaphora"]["words"] = "the actor"
    result = gf.compare(GOLD, other)
    assert result["iocs.role"] == {"a": 1, "b": 2, "both": 1, "same": 0, "agreement": 0.0}
    assert result["relations.status"]["agreement"] == 1.0
    assert result["relations.anaphora"]["agreement"] == 1.0, "the words are free, the end is not"
    assert result["entities.type_quote"] == {"a": 1, "b": 1, "both": 1, "same": None, "agreement": None}


def test_two_annotators_agree_on_a_level_only_with_the_same_other_technique():
    one, other = copy.deepcopy(GOLD), copy.deepcopy(GOLD)
    one["techniques"][0]["level"] = {"fit": "ambiguous", "other": "T1204.002"}
    other["techniques"][0]["level"] = {"fit": "ambiguous", "other": "T1059"}
    assert gf.problems(one, "d") == [] and gf.compare(one, one)["techniques.level"]["agreement"] == 1.0
    assert gf.compare(one, other)["techniques.level"]["agreement"] == 0.0
    one["techniques"][0]["level"]["other"] = "T1059.001"
    assert gf.problems(one, "d") == ["d: techniques[0].level.other is the id of the entry itself"]


PLACE = {"quote": "a.example, seen in May", "role": "malicious", "dates": [{"role": "observed", "date": "2026-05"}]}
SEIZED = {"quote": "a.example was seized", "role": "neutralized", "dates": []}


def test_the_places_of_one_indicator_keep_their_own_role_and_date():
    one, other = copy.deepcopy(GOLD), copy.deepcopy(GOLD)
    one["iocs"][0]["places"] = [PLACE, SEIZED]
    other["iocs"][0]["places"] = [PLACE | {"quote": "another cut"}, SEIZED]
    assert gf.problems(one, "d") == [] and gf.compare(one, other)["iocs.places"]["agreement"] == 1.0
    other["iocs"][0]["places"] = [PLACE | {"dates": []}, SEIZED]
    assert gf.compare(one, other)["iocs.places"]["agreement"] == 0.0


def test_the_coverage_says_what_is_left_to_annotate():
    assert gf.coverage(GOLD)["iocs.role"] == {"entries": 2, "annotated": 1}


@pytest.mark.parametrize("layer, key, value", [
    ("iocs", "role", "bad"), ("iocs", "role", None), ("iocs", "role", ["malicious"]),
    ("iocs", "places", [PLACE]), ("iocs", "places", [PLACE, "a.example"]), ("iocs", "places", {"1": PLACE}),
    ("iocs", "places", [PLACE, SEIZED | {"role": "bad"}]), ("iocs", "places", [PLACE, SEIZED | {"dates": None}]),
    ("iocs", "places", [PLACE, SEIZED | {"quote": ""}]), ("iocs", "places", [PLACE, {"role": "victim", "dates": []}]),
    ("entities", "role", "malicious"), ("entities", "type_quote", ""), ("entities", "type_quote", True),
    ("entities", "dates", [{"role": "start", "date": "2022-13"}]), ("entities", "dates", [{"role": "start"}]),
    ("entities", "dates", [{"role": "start", "date": "April 2022"}]), ("entities", "dates", {}),
    ("relations", "status", {"polarity": "denied"}), ("relations", "status", STATUS | {"extra": 1}),
    ("relations", "status", STATUS | {"source": "named_third_party"}), ("relations", "status", "stated"),
    ("techniques", "level", "supported"), ("techniques", "level", {"fit": "ambiguous"}),
    ("techniques", "level", {"fit": "supported", "other": "T1059"}), ("techniques", "level", {"fit": "exact"}),
    ("techniques", "level", {"fit": "ambiguous", "other": "PowerShell"}),
    ("relations", "anaphora", True), ("relations", "anaphora", {"end": "both", "words": "it"}),
])
def test_a_value_out_of_the_guide_is_named(layer, key, value):
    gold = copy.deepcopy(GOLD)
    gold[layer][0][key] = value
    problem, = gf.problems(gold, "doc")
    assert problem.startswith(f"doc: {layer}[0].{key} ")


def test_the_gold_of_the_example_follows_the_guide():
    assert gf.problems(GOLD, "d") == []
    third = STATUS | {"source": "named_third_party", "source_name": "Vendor Z"}
    assert gf.problems({"relations": [{"status": third, "anaphora": False}]}, "d") == []


def test_the_words_are_those_of_the_pipeline():
    from models.schemas import AssertionEpoch, AssertionModality, AssertionPolarity, AssertionSource
    from pipeline import ioc_role as r

    assert gf.IOC_ROLES == (r.MALICIOUS, r.VICTIM, r.LEGITIMATE_ABUSED, r.NEUTRALIZED, r.REFERENCE, r.UNDETERMINED)
    for key, enum in (("polarity", AssertionPolarity), ("modality", AssertionModality),
                      ("epoch", AssertionEpoch), ("source", AssertionSource)):
        assert gf.STATUS[key] == tuple(m.value for m in enum)


LISTS = {
    "organisations": [{"name": "Port of X", "role": "targeted_organisation", "quote": "The port of X was hit."},
                      {"name": "Lab Y", "role": "report_author", "quote": "Lab Y wrote this."}],
    "recommendations": [{"action": "patch", "kind": "explicit_target", "target": "CVE-2024-0001", "quote": "Patch it."},
                        {"action": "train the staff", "kind": "general", "target": None, "quote": "Train them."}],
}


def test_an_empty_list_is_an_answer_and_an_absent_one_is_not():
    assert gf.problems(LISTS, "d") == gf.problems({}, "d") == []
    assert gf.list_coverage(LISTS) == {"organisations": 2, "recommendations": 2}
    assert gf.list_coverage({"organisations": []}) == {"organisations": 0, "recommendations": None}
    assert gf.compare_lists(LISTS, {"organisations": []}) == {
        "organisations": {"a": 2, "b": 0, "both": 0, "f1": 0.0}, "recommendations": None}


@pytest.mark.parametrize("key, change", [
    ("organisations", {"role": "victim"}), ("organisations", {"quote": " "}), ("organisations", {"note": "x"}),
    ("recommendations", {"target": None}), ("recommendations", {"kind": "general"}),
])
def test_a_wrong_entry_of_a_list_is_named(key, change):
    gold = copy.deepcopy(LISTS)
    gold[key][0].update(change)
    [found] = gf.problems(gold, "d")
    assert found.startswith(f"d: {key}[0] is not")
    assert gf.problems({key: "none"}, "d") == [f"d: {key} is not a list"]
    assert gf.problems({key: ["words"]}, "d")[0].startswith(f"d: {key}[0] is not")


def test_two_annotators_agree_on_the_part_and_not_on_the_words():
    other = copy.deepcopy(LISTS)
    other["organisations"][0] |= {"name": "port  of x", "quote": "Another sentence on the port of X."}
    other["organisations"][1]["role"] = "source"
    other["recommendations"][1]["action"] = "teach"
    assert gf.compare_lists(LISTS, other) == {"organisations": {"a": 2, "b": 2, "both": 1, "f1": 0.5},
                                              "recommendations": {"a": 2, "b": 2, "both": 2, "f1": 1.0}}
    other["recommendations"][0]["target"] = "CVE-2024-0002"
    assert gf.compare_lists(LISTS, other)["recommendations"]["both"] == 1


@pytest.fixture()
def root(tmp_path):
    folder = tmp_path / "doc"
    folder.mkdir()
    (folder / "source.txt").write_bytes(b"report")
    (folder / "gold.json").write_text(json.dumps(GOLD), encoding="utf-8")
    source = {"file": "source.txt", "sha256": hashlib.sha256(b"report").hexdigest()}
    (tmp_path / "manifest.json").write_text(json.dumps({"docs": [{"doc_id": "doc", "source": source}]}))
    return tmp_path


def test_a_source_that_is_not_the_annotated_file_is_named(root):
    assert gf.source_problems(root) == []
    (root / "doc" / "source.txt").write_bytes(b"another print")
    assert "not the file" in gf.source_problems(root)[0]
    (root / "doc" / "source.txt").unlink()
    assert "is missing" in gf.source_problems(root)[0]
    (root / "manifest.json").write_text('{"docs": [{"doc_id": "../x", "source": {"file": "f", "sha256": ""}}]}')
    assert "names a path" in gf.source_problems(root)[0]
    (root / "manifest.json").write_text("[]")
    assert "cannot be read" in gf.source_problems(root)[0]


def test_the_commands(root, monkeypatch, capsys):
    def run(*args):
        monkeypatch.setattr(sys, "argv", ["gold_fields", *map(str, args)])
        gf.main()
        return capsys.readouterr().out

    gold = root / "doc" / "gold.json"
    assert run("check", "--root", root).startswith("ok: 1 gold")
    assert json.loads(run("coverage", "--root", root))["doc"]["iocs.role"]["annotated"] == 1
    assert json.loads(run("compare", gold, gold))["iocs.role"]["agreement"] == 1.0
    assert json.loads(run("coverage", "--root", root))["doc"]["organisations"] is None
    assert json.loads(run("compare", gold, gold))["recommendations"] is None
    gold.write_text(json.dumps(GOLD | LISTS), encoding="utf-8")
    assert json.loads(run("coverage", "--root", root))["doc"]["organisations"] == 2
    assert json.loads(run("compare", gold, gold))["recommendations"]["f1"] == 1.0
    gold.write_text(json.dumps({"iocs": [{"role": "bad"}]}), encoding="utf-8")
    for args in (("check", "--root", root), ("compare", gold, gold), ("check", "--root", root / "none")):
        with pytest.raises(SystemExit) as stop:
            run(*args)
        assert isinstance(stop.value.code, str)
