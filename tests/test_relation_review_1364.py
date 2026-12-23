"""The comparison of review rules for relationships (#1364): what a rule avoids, loses and costs."""
from __future__ import annotations

import pytest

from evaluation import relation_review_1364 as rr


def _rel(name: str, *, right: bool = False, document: str = "a", **fields) -> rr.Relation:
    values: dict = {"verb": "uses", "ends": "malware → tool", "mode": "stated", "confidence": 90.0,
                    "evidence": True, "held_by": frozenset()}
    return rr.Relation(document=document, triple=(name, "uses", "x"), right=right, **{**values, **fields})


def _wanted(*names: str, document: str = "a") -> set[tuple]:
    return {(document, (name, "uses", "x")) for name in names}


def test_a_rule_counts_the_false_avoided_the_right_lost_and_the_cards():
    relations = [_rel("r1", right=True), _rel("r2", right=True, confidence=40.0),
                 _rel("w1", confidence=40.0), _rel("w2")]
    out = rr.compare(relations, _wanted("r1", "r2", "missed"), rr.RULES["score below 50"], ["a", "b"])
    assert (out["false_avoided"], out["right_lost"], out["to_review"]) == (1, 1, 2)
    assert out["to_review_per_report"] == {"mean": 1.0, "min": 0, "max": 2}     # report b has none to read
    assert (out["after"]["tp"], out["after"]["fp"], out["after"]["fn"]) == (1, 1, 2)


def test_a_triple_another_relationship_still_ships_is_neither_lost_nor_avoided():
    relations = [_rel("r1", right=True), _rel("r1", right=True, confidence=10.0)]
    out = rr.compare(relations, _wanted("r1"), rr.RULES["score below 50"], ["a"])
    assert (out["right_lost"], out["to_review"], out["after"]["tp"]) == (0, 1, 1)


def test_the_same_triple_of_two_reports_counts_twice():
    relations = [_rel("w1"), _rel("w1", document="b")]
    assert rr.score(rr.keys(relations), set())["fp"] == 2


@pytest.mark.parametrize("rule", rr.RULES.values(), ids=rr.RULES)
def test_no_rule_holds_a_relationship_the_policy_pinned(rule):
    pinned = _rel("w1", mode=rr.PINNED, confidence=None, evidence=False)
    assert rr.compare([pinned], set(), rule, ["a"])["to_review"] == 0


def test_a_relationship_without_a_score_is_apart_from_the_low_scores():
    unscored = _rel("w1", confidence=None)
    held = {name for name, rule in rr.RULES.items() if rule(unscored)}
    assert "no score" in held
    assert not {name for name in held if name.startswith("score below")}
    assert rr.analyse([unscored], set(), ["a"])["bundle"]["by_confidence"][0]["value"] == "none"


def test_the_rules_are_measured_on_what_the_steps_leave():
    relations = [_rel("w1", held_by=frozenset({"1153"}), confidence=40.0),
                 _rel("w2", held_by=frozenset({"1144"}), confidence=40.0),
                 _rel("w3", confidence=40.0), _rel("p1", mode=rr.PINNED, held_by=frozenset({"1153"}))]
    out = rr.analyse(relations, set(), ["a"])
    assert [out["steps"][s]["to_review"] for s in ("1153", "1144", "both")] == [1, 1, 2]
    assert out["after_steps"]["score"]["fp"] == 2                   # w3, and the pin that no step holds
    assert out["rules"]["score below 50"]["to_review"] == 1


def test_a_breakdown_counts_a_triple_once_per_group():
    relations = [_rel("r1", right=True), _rel("r1", right=True), _rel("w1", verb="targets")]
    assert rr.breakdown(relations, lambda r: r.verb) == [
        {"value": "targets", "n": 1, "right": 0, "precision": 0.0},
        {"value": "uses", "n": 1, "right": 1, "precision": 1.0}]


def test_an_empty_run_gives_zeros():
    out = rr.analyse([], set(), [])
    assert out["bundle"]["score"]["f1"] == 0.0
    assert out["rules"]["every relationship"]["to_review_per_report"]["mean"] == 0.0
