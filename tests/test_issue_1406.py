"""A passage that states a relationship and one that denies it are not merged (#1406, ADR-0156)."""
from __future__ import annotations

import json
from itertools import permutations

import pytest

from models.schemas import AssertionStatus, RawEntity
from pipeline import llm_stats
from pipeline.decisions import OPPOSITE_ASSERTION_REASON
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, RelationshipReview, _merge_results
from pipeline.temporal import TemporalAssertion
from tests.test_held_for_review import _job

STATED = "Orion used Nacre in 2022."
DENIED = "In 2025, researchers established that Orion had not used Nacre that year, on any of the hosts they examined."
TEXT = f"{STATED}\n\n{DENIED}"


def _rel(quote: str | None, *, denied: bool = False, year: str | None = None, cls=RelationshipExtracted, **kw):
    times = [TemporalAssertion(role="within", time_text=year, value=year, status="verified")] if year else []
    return cls(source_value="Orion", relationship_type="uses", target_value="Nacre", evidence_text=quote, times=times,
               assertion=AssertionStatus(polarity="denied" if denied else "affirmed"), **kw)


def _merge(*rels) -> LLMEnrichmentResult:
    """One chunk per relationship."""
    entities: list[RawEntity] = []
    return _merge_results([
        LLMEnrichmentResult(threat_actors=["Orion"], malware_families=["Nacre"],
                            **{"rel_review" if isinstance(r, RelationshipReview) else "relationships": [r]})
        for r in rels], gazetteer_entities=entities)


def _claims(rels) -> list[tuple]:
    return [(r.assertion.polarity.value, r.evidence_text, [t.value for t in r.times]) for r in rels]


@pytest.mark.parametrize("quotes", [(STATED, DENIED), (STATED + " It did so on many hosts." * 9, "Not Orion.")])
def test_the_statement_ships_with_its_own_date_whatever_the_order_and_the_length(quotes):
    stated, denied = _rel(quotes[0], year="2022"), _rel(quotes[1], denied=True, year="2025")
    for order in permutations((stated, denied)):
        merged = _merge(*order)
        assert _claims(merged.relationships) == [("affirmed", quotes[0], ["2022"])]
        assert _claims(merged.rel_review) == [("denied", quotes[1], ["2025"])]
        assert merged.rel_review[0].reason == OPPOSITE_ASSERTION_REASON


def test_two_passages_that_agree_are_still_one_relationship_with_both_dates():
    for denied in (False, True):
        merged = _merge(_rel("a quote", denied=denied, year="2022"),
                        _rel("a longer quote", denied=denied, year="2025"))
        [(_, quote, years)] = _claims(merged.relationships)
        assert (quote, years) == ("a longer quote", ["2022", "2025"]) and merged.rel_review == []


def test_a_contradiction_without_a_date_and_seen_twice_is_held_once():
    before = llm_stats.snapshot().get("rel_opposite_assertion_held", 0)
    merged = _merge(_rel(DENIED, denied=True), _rel(STATED), _rel(DENIED, denied=True), _rel(STATED))
    assert _claims(merged.relationships) == [("affirmed", STATED, [])]
    assert _claims(merged.rel_review) == [("denied", DENIED, [])]
    assert llm_stats.snapshot()["rel_opposite_assertion_held"] == before + 1


def test_a_held_claim_leaves_only_for_a_verified_one_of_the_same_kind():
    held = _rel(DENIED, denied=True, cls=RelationshipReview, reason="verification call failed")
    assert [r.reason for r in _merge(held, _rel(STATED)).rel_review] == ["verification call failed"]
    assert _merge(held, _rel(DENIED, denied=True)).rel_review == []


def test_the_analyst_sees_the_denial_and_the_rebuilt_bundle_carries_the_statement_alone(temp_db, temp_db_client):
    from api import worker
    job = _job(temp_db)
    worker._save_entities(job, [], _merge(_rel(DENIED, denied=True, year="2025"), _rel(STATED, year="2022")), TEXT)

    rows = temp_db_client.get(f"/api/jobs/{job}/relationships").json()
    [denial] = [r for r in rows if r["held_reason"]]
    assert (denial["held_reason"], denial["accepted"]) == (OPPOSITE_ASSERTION_REASON, None)
    assert denial["evidence_text"] == DENIED and denial["assertion"]["polarity"] == "denied"

    [sro] = [o for o in json.loads(worker.re_run_final_stages(job, quick=True))["objects"]
             if o["type"] == "relationship" and o["relationship_type"] == "uses"]
    assert (sro["x_assertion_polarity"], sro["x_evidence_text"]) == ("affirmed", STATED)
    assert "2022" in json.dumps(sro["x_temporal_assertions"]) and "2025" not in json.dumps(sro["x_temporal_assertions"])
