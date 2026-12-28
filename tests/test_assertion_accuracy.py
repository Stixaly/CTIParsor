"""The status of the shipped relationships against the annotated one (#954)."""
import json

import pytest

from evaluation import assertion_accuracy as aa

GROUP = "intrusion-set--11111111-1111-4111-8111-111111111111"
TOOLS = {name: f"malware--{n * 8}-1111-4111-8111-111111111111" for name, n in (("Moonjar", "2"), ("Tinfrost", "3"))}


def _edge(target, epoch="current", quote="", **over):
    status = {"polarity": "affirmed", "modality": "certain", "epoch": epoch, "source": "report"} | over
    return {"type": "relationship", "id": f"relationship--{target}-{epoch}", "relationship_type": "uses",
            "source_ref": GROUP, "target_ref": TOOLS.get(target, target), "x_evidence_text": quote,
            **{f"x_assertion_{k}": v for k, v in status.items() if v}}


def _bundle(*edges):
    return {"type": "bundle", "objects": [
        {"type": "intrusion-set", "id": GROUP, "name": "Glass Heron"},
        *({"type": "malware", "id": i, "name": n} for n, i in TOOLS.items()), *edges]}


def _gold(**epochs):
    """The gold names the group by its other name: the two sides must still meet."""
    return {"entities": [{"type": "threat_actor", "value": "GH-7", "aliases": ["Glass Heron"]}],
            "relations": [{"source": "GH-7", "type": "uses", "target": t,
                           "status": {"polarity": "affirmed", "modality": "certain", "epoch": e, "source": "report"}}
                          for t, e in epochs.items()]}


def _compare(gold, *edges):
    return aa.compare(gold, aa.claims(_bundle(*edges)))


def test_a_past_tense_read_as_a_past_claim_is_wrong_and_the_default_would_be_right():
    pairs, seen = _compare(_gold(Moonjar="current", Tinfrost="past"),
                           _edge("Moonjar", "past", "The group used Moonjar."),
                           _edge("Tinfrost", "past", "In 2019, the group used Tinfrost."))
    assert aa.summary(pairs["epoch"], "current") == {
        "compared": 2, "right": 1, "default_alone": 1, "marked": 2, "marked_right": 1, "to_mark": 1}
    assert (seen["past_with_cue"], seen["past_with_cue_right"]) == (1, 1)
    assert (seen["past_without_cue"], seen["past_without_cue_right"]) == (1, 0)


def test_only_a_shipped_triple_with_a_status_is_compared():
    gold = _gold(Moonjar="current", Tinfrost="current")
    pairs, seen = _compare(gold, _edge("Moonjar", polarity=None, modality=None, epoch=None, source=None))
    assert (seen["annotated"], seen["matched"], seen["without_status"]) == (2, 0, 1)
    assert not pairs["epoch"]
    del gold["relations"][0]["status"]
    assert _compare(gold)[1]["annotated"] == 1


def test_two_edges_of_one_triple_are_right_when_one_is():
    pairs, seen = _compare(_gold(Moonjar="past"), _edge("Moonjar", "current"), _edge("Moonjar", "past", "In 2019."))
    assert pairs["epoch"] == {("past", "past"): 1}
    assert seen["past_with_cue"] == 0            # the triple also ships as current: it is not a claim of the past


def test_the_sentence_stays_with_its_relationship_when_another_one_is_left_out():
    lost = _edge("malware--99999999-1111-4111-8111-111111111111", quote="lost")
    plumbing = {**_edge("Moonjar", quote="plumbing"), "relationship_type": "based-on"}
    rows = aa.claims(_bundle(lost, plumbing, _edge("Moonjar", quote="kept")))
    assert [r["quote"] for r in rows] == ["kept"]


@pytest.mark.parametrize("sentence, cue", [
    ("The wiper was deployed by the group.", False), ("Previously used to deploy wipers.", True),
    ("Deployed in February 2018.", True), ("Port 20180 was open.", False),
    ("Through CVE-2022-41040.", False)])
def test_a_tense_is_no_time_cue(sentence, cue):
    assert bool(aa.TIME_CUE.search(sentence)) is cue


def test_the_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(aa, "RUNS", tmp_path)
    (tmp_path / "run" / "bundles").mkdir(parents=True)
    (tmp_path / "gold" / "r1").mkdir(parents=True)
    (tmp_path / "gold" / "r1" / "gold.json").write_text(json.dumps(_gold(Moonjar="current")))
    for name in ("r1", "not-annotated"):
        (tmp_path / "run" / "bundles" / f"{name}.json").write_text(json.dumps(_bundle(_edge("Moonjar", "past", "x"))))
    assert aa.main(["run", "--gold", str(tmp_path / "gold")]) == 0
    out = capsys.readouterr().out
    assert "run: 1 reports, 1 of 1 annotated" in out
    assert "epoch: right 0/1, default alone 1/1; marked 1, right 0, to mark 0" in out
    assert "past with a time cue: right 0/0; without: 0/1" in out
    (tmp_path / "gold" / "r1" / "gold.json").write_text(json.dumps({"relations": [{"source": "a"}]}))
    with pytest.raises(SystemExit, match="no annotated relation"):       # the plain gold, not the annotated one
        aa.main(["run", "--gold", str(tmp_path / "gold")])
    with pytest.raises(SystemExit, match="no exported bundle"):
        aa.main(["absent", "--gold", str(tmp_path / "gold")])
