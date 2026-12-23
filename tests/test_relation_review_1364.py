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


# ── The review decision and the exported score are two things (ADR-0154) ──────────

_SCORES = {"r0": 0.31, "r1": 0.95, "r2": 0.31}


def _built_job(db, decisions_of: dict[str, tuple]) -> dict[str, int]:
    """Two rebuilds of a job whose three `uses` rows have `_SCORES` and the (accepted, origin) given: the exported
    confidence of each row that ships, the same both times."""
    import json

    from api.worker import _save_entities, re_run_final_stages
    from pipeline.stage3_llm import LLMEnrichmentResult

    text = "APT99 uses FooRat, BarLoader and BazTool."
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
                     "VALUES ('j1364','r.txt','for_review',?,?,?)", (text, db.now_iso(), db.now_iso()))
        conn.commit()
    _save_entities("j1364", [], LLMEnrichmentResult(
        threat_actors=["APT99"], malware_families=["FooRat", "BarLoader", "BazTool"]), report_text=text)
    with db.get_conn() as conn:
        for (rid, conf), target in zip(_SCORES.items(), ("FooRat", "BarLoader", "BazTool"), strict=True):
            accepted, origin = decisions_of[rid]
            conn.execute("INSERT INTO relationships (id,job_id,source_value,relationship_type,target_value,confidence,"
                         "accepted,evidence_text,evidence_label,decision_origin) VALUES (?,?,?,?,?,?,?,?,'reported',?)",
                         (rid, "j1364", "APT99", "uses", target, conf, accepted, text, origin))
        conn.commit()

    def shipped() -> dict[str, int]:
        objects = json.loads(re_run_final_stages("j1364", quick=True))["objects"]
        names = {o["id"]: o.get("name") for o in objects}
        return {names[o["target_ref"]]: o["confidence"] for o in objects if o["type"] == "relationship"}
    first = shipped()
    assert shipped() == first
    return first


def test_a_low_score_is_not_a_reason_to_hold_a_relationship(temp_db):
    assert _built_job(temp_db, dict.fromkeys(_SCORES, (1, "default"))) == {"FooRat": 31, "BarLoader": 95, "BazTool": 31}


def test_an_analyst_s_decision_wins_over_the_score_and_does_not_change_it(temp_db):
    shipped = _built_job(temp_db, {"r0": (1, "human"), "r1": (0, "human"), "r2": (1, "default")})
    assert shipped == {"FooRat": 31, "BazTool": 31}             # 0.95 refused, 0.31 accepted, no score rewritten
