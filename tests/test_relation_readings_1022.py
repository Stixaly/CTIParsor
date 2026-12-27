"""Two blind readings of the relationships the gold calls false (#1022): agreement, precision, confusion."""
from __future__ import annotations

import pytest

from evaluation import relation_readings_1022 as rd


def _r(n: int, first: str, second: str | None = None, *, in_gold: bool = False, causes=("co_mention", "co_mention"),
       arbitration=None, document: str = "a", automatic: str | None = "co_mention") -> dict:
    verdicts = (first, second or first)
    readers = [{"verdict": v, "cause": c if v == "wrong" else None} for v, c in zip(verdicts, causes, strict=True)]
    return {"id": f"R{n}", "document": document, "triple": [str(n), "uses", "x"], "in_gold": in_gold,
            "automatic": None if in_gold else automatic, "kind": "victim", "readers": readers,
            "arbitration": arbitration}


def _data(*relations: dict, total: int = 0) -> dict:
    return {"run": "r", "in_gold_total": total, "relations": list(relations)}


def test_a_disagreement_needs_an_arbitration_and_takes_its_verdict():
    split = _r(1, "right", "wrong")
    with pytest.raises(SystemExit, match="nobody arbitrated"):
        rd.analyse(_data(split))
    settled = {**split, "arbitration": {"verdict": "right", "cause": None}}
    assert rd.analyse(_data(settled))["not_in_gold"] == {"right": 1}


def test_two_undecidable_are_not_an_agreement_on_a_verdict():
    with pytest.raises(SystemExit, match="nobody arbitrated"):
        rd.final(_r(1, "undecidable"))


def test_the_same_verdict_for_two_causes_stays_wrong_and_names_no_cause():
    r = _r(1, "wrong", causes=("co_mention", "wrong_predicate"))
    assert rd.final(r) == {"verdict": "wrong", "cause": "readers differ"}
    assert rd.analyse(_data(r))["class_confirmed"] == {"n": 0, "same": 0}


def test_the_kappa_on_a_case_worked_by_hand():
    pairs = [("right", "right")] * 4 + [("wrong", "wrong")] * 4 + [("right", "wrong"), ("wrong", "right")]
    assert rd.agreement(pairs) == {"n": 10, "raw": 0.8, "kappa": 0.6}        # chance 0.5
    assert rd.agreement([("right", "right")] * 3)["kappa"] is None
    assert rd.agreement([])["raw"] is None


def test_the_sample_of_the_gold_stands_for_all_of_it():
    relations = [_r(1, "right"), _r(2, "wrong"), _r(3, "right", in_gold=True), _r(4, "wrong", in_gold=True)]
    # 1 right of the 2 read, and half of the 8 of the gold: 5 of 10
    assert rd.analyse(_data(*relations, total=8))["precision_read"] == 0.5


def test_a_filter_shows_the_right_ones_it_would_lose():
    out = rd.analyse(_data(_r(1, "right"), _r(2, "wrong"), _r(3, "wrong", automatic="wrong_direction")))
    assert out["filters"]["co_mention"] == {"removed": 2, "wrong_avoided": 1, "right_lost": 1}
    assert out["class_confirmed"] == {"n": 2, "same": 1}
    assert {"automatic": "wrong_direction", "read": "co_mention", "n": 1} in out["confusion"]


@pytest.mark.parametrize("bad", [
    _data(_r(1, "maybe")), _data(_r(1, "right"), _r(1, "right")), _data(_r(1, "right", in_gold=True), total=0)])
def test_a_file_that_cannot_be_counted_is_refused(bad):
    with pytest.raises(SystemExit):
        rd.analyse(bad)
