"""Two readings of every relationship of a run (#1022): agreement, precision, confusion."""
from __future__ import annotations

import json

import pytest

from evaluation import relation_readings_1022 as rd


def _r(n: int, first: str, second: str | None = None, *, in_gold: bool = False, causes=("co_mention", "co_mention"),
       arbitration=None, document: str = "a", automatic: str | None = "co_mention") -> dict:
    verdicts = (first, second or first)
    readers = [{"verdict": v, "cause": c if v == "wrong" else None} for v, c in zip(verdicts, causes, strict=True)]
    return {"id": f"R{n}", "document": document, "triple": [str(n), "uses", "x"], "in_gold": in_gold,
            "automatic": None if in_gold else automatic, "kind": "victim", "readers": readers,
            "arbitration": arbitration}


def _data(*relations: dict) -> dict:
    return {"run": "r", "relations": list(relations)}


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


def test_the_precision_counts_what_the_gold_holds_and_what_it_lacks():
    out = rd.analyse(_data(_r(1, "right"), _r(2, "wrong"), _r(3, "wrong"), _r(4, "right", in_gold=True)))
    assert (out["precision_read"], out["not_in_gold"], out["in_gold"]) == (0.5, {"right": 1, "wrong": 2}, {"right": 1})


def test_the_interval_draws_events_and_not_reports():
    one_event = [_r(1, "right", document="greyvibe-a"), _r(2, "wrong", document="greyvibe-b")]
    assert rd.interval(one_event, rd.precision) == [0.5, 0.5]
    two_events = [_r(1, "right", document="a"), _r(2, "wrong", document="b")]
    assert rd.interval(two_events, rd.precision) == [0.0, 1.0]


@pytest.mark.parametrize(("a", "b"), [("greyvibe-x", "greyvibe-y"), ("certfr-2026-cti-009-scan", "danfoss-1"),
                                      ("cert-ua", "industroyer2-eset-2022")])
def test_the_reports_of_one_event_are_one_family(a, b):
    assert rd.family_of(a) == rd.family_of(b) != rd.family_of("apt44-x") == "apt44-x"


def test_the_attacks_of_poland_and_of_france_are_two_events():
    assert rd.family_of("cert-polska-energy-2025") != rd.family_of("certfr-2026-cti-009")
    assert rd.family_of("certfr-2026-cti-011") == "certfr-2026-cti-011"


def test_a_filter_shows_the_right_ones_it_would_lose():
    out = rd.analyse(_data(_r(1, "right"), _r(2, "wrong"), _r(3, "wrong", automatic="wrong_direction")))
    assert out["filters"]["co_mention"] == {"removed": 2, "wrong_avoided": 1, "right_lost": 1}
    assert out["class_confirmed"] == {"n": 2, "same": 1}
    assert {"automatic": "wrong_direction", "read": "co_mention", "n": 1} in out["confusion"]


@pytest.mark.parametrize("bad", [
    _data(_r(1, "maybe")), _data(_r(1, "right"), _r(1, "right"))])
def test_a_file_that_cannot_be_counted_is_refused(bad):
    with pytest.raises(SystemExit):
        rd.analyse(bad)


def test_the_command_writes_the_result(tmp_path):
    (tmp_path / "in.json").write_text(json.dumps(_data(_r(1, "right"), _r(2, "wrong"))), encoding="utf-8")
    assert rd.main([str(tmp_path / "in.json"), "--json", str(tmp_path / "out.json")]) == 0
    assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))["precision_read"] == 0.5
