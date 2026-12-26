"""ttp_exact_errors.classify_run: the two sides of the "same first 180 characters"
ratio count the same thing, (gold id, wrong prediction) pairs (#1634)."""
from types import SimpleNamespace

import pytest

from evaluation import annoctr
from evaluation import ttp_exact_errors as tee


@pytest.mark.parametrize(("gold", "predicted", "pairs"), [
    # Two missed golds, one wrong sibling: the numerator was 4 for a denominator of 3.
    (["T1059.001", "T1059.003"], ["T1059.005"], 2),
    # The prediction that is right is no confusion, though it is a sibling of the missed one.
    (["T1059.001", "T1059.003"], ["T1059.003"], 0),
    (["T1059.001"], ["T1059"], 1),
])
def test_the_ratio_counts_pairs_on_both_sides(monkeypatch, gold, predicted, pairs):
    from pipeline import mitre_db

    doc = annoctr.AnnoctrDoc("d1", "dev", "v", "", "text", frozenset({"cyber"}))
    doc.techniques = [annoctr.Mention(label=g, surface="s", kind="explicit") for g in gold]
    monkeypatch.setattr(annoctr, "load", lambda **_: [doc])
    monkeypatch.setattr(tee, "_load_run", lambda name: ({}, {"d1": {"ttp_ids": predicted}}))
    # No ATT&CK data in a clean checkout: the ids are used as they are.
    catalogue = SimpleNamespace(summary=dict)
    monkeypatch.setattr(tee, "_canon_fn", lambda *_: (str.upper, catalogue))
    monkeypatch.setattr(mitre_db, "get_techniques", lambda: [
        {"id": i, "description": "Same text."} for i in {*gold, *predicted}])

    ratio = tee.classify_run("r1", "dev")["indiscernable_180"]
    assert (ratio["n_pairs"], ratio["n_wrong_sub_pairs"]) == (pairs, pairs)
