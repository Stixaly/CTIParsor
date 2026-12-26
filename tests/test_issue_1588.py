"""Issue #1588 — several answers for one candidate in the 3b type verification.

The scan of the answer wrote every item over the one before it, so a second,
contradictory answer for the same number decided the type alone. Now the answers
for a candidate are read together: two different types hold the candidate for
review (never dropped), identical answers count once, and for one type the first
citation the code can verify decides.
"""
import json

import pytest

from pipeline import decisions
from pipeline.stage3b_validate import verify_entity_types
from tests.test_stage3b_type_citation import QUOTE, TEXT, _cands


def _answers(*items):
    def llm_fn(system: str, user: str) -> str:
        return json.dumps(list(items))
    return llm_fn


def test_two_different_types_for_one_number_hold_the_candidate():
    llm_fn = _answers(
        {"n": 1, "type": "threat_actor", "quote": QUOTE["APT29"]},
        {"n": 1, "type": "malware", "quote": QUOTE["APT29"]},
    )
    ver = verify_entity_types(TEXT, _cands("APT29"), llm_fn, enabled=True)
    assert not ver.kept and ver.retyped == 0
    assert [(h.name, h.reason) for h in ver.held] == [("APT29", "type verification answers conflict")]
    assert "type verification answers conflict" in decisions.TYPE_HELD_REASONS


def test_identical_answers_for_one_number_count_once():
    item = {"n": 1, "type": "threat_actor", "quote": QUOTE["APT29"]}
    ver = verify_entity_types(TEXT, _cands("APT29"), _answers(item, dict(item)), enabled=True)
    assert not ver.held
    assert [(c.name, c.entity_type) for c in ver.kept] == [("APT29", "threat_actor")]


@pytest.mark.parametrize("first, second", [
    ({"name": "APT29"}, {"name": "APT29"}),
    ({"name": "APT29"}, {"n": 1}),
    ({"n": 1}, {"name": "apt29"}),
])
def test_a_contradiction_counts_whichever_way_the_entity_is_named(first, second):
    llm_fn = _answers(
        {**first, "type": "malware", "quote": QUOTE["APT29"]},
        {**second, "type": "threat_actor", "quote": QUOTE["APT29"]},
    )
    ver = verify_entity_types(TEXT, _cands("APT29"), llm_fn, enabled=True)
    assert not ver.kept
    assert [h.reason for h in ver.held] == ["type verification answers conflict"]


@pytest.mark.parametrize("verifiable_first", [True, False])
def test_one_type_keeps_the_first_citation_the_code_can_verify(verifiable_first):
    items = [
        {"n": 1, "type": "threat_actor", "quote": QUOTE["APT29"]},
        {"n": 1, "type": "threat_actor", "quote": "APT29 is described by another report entirely."},
    ]
    llm_fn = _answers(*(items if verifiable_first else items[::-1]))
    ver = verify_entity_types(TEXT, _cands("APT29"), llm_fn, enabled=True)
    assert not ver.held
    assert [(c.name, c.entity_type) for c in ver.kept] == [("APT29", "threat_actor")]
