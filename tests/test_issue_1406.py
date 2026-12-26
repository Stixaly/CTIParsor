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


# ── Stage 4 and the alias merge: two names of one threat ─────────────────────

def _bundle(rels, actors):
    from pipeline.bundle_ledger import MappingLedger
    from pipeline.stage4_stix_mapping import build_stix_bundle
    ledger = MappingLedger()
    bundle = build_stix_bundle([], LLMEnrichmentResult(threat_actors=list(actors), malware_families=["Nacre"],
                                                       relationships=rels), "r", ledger=ledger)
    edges = [json.loads(o.serialize()) for o in bundle.objects if o["type"] == "relationship"]
    return [e for e in edges if e["relationship_type"] == "uses"], ledger.to_dict()


def _named(rel, actor):
    return rel.model_copy(update={"source_value": actor})


def test_stage_4_keeps_the_statement_when_another_name_carries_the_denial():
    stated = _named(_rel(STATED, year="2022"), "APT29")
    denied = _named(_rel(DENIED, denied=True, year="2025"), "Cozy Bear")
    bundles = []
    for order in permutations((stated, denied, stated)):
        [sro], ledger = _bundle(list(order), actors=("APT29", "Cozy Bear"))
        assert (sro["x_assertion_polarity"], sro["x_evidence_text"]) == ("affirmed", STATED)
        assert "2025" not in json.dumps(sro["x_temporal_assertions"])
        [left_out] = [r for r in ledger["relationships"] if r["outcome"] == "dropped"]
        assert (left_out["reason"], left_out["source_value"]) == ("opposite_polarity", "Cozy Bear")
        bundles.append(sro["x_temporal_assertions"])
    assert all(b == bundles[0] for b in bundles)


def test_stage_4_still_ships_a_denial_alone_with_the_dates_of_its_copies():
    copies = [_named(_rel("One.", denied=True, year="2022"), "APT29"),
              _named(_rel("Two.", denied=True, year="2025"), "Cozy Bear")]
    [sro], ledger = _bundle(copies, actors=("APT29", "Cozy Bear"))
    assert sro["x_assertion_polarity"] == "denied"
    assert all(year in json.dumps(sro["x_temporal_assertions"]) for year in ("2022", "2025"))
    assert [r["outcome"] for r in ledger["relationships"]] == ["emitted", "merged"]


@pytest.mark.parametrize("denial_first", [True, False])
def test_the_alias_merge_leaves_the_denial_out(denial_first):
    import stix2

    from pipeline.stage4b_graph_completion import CompletionStats, _rewrite_refs
    kept, absorbed = (stix2.ThreatActor(name=n) for n in ("Orion", "Orion Team"))
    nacre = stix2.Malware(name="Nacre", is_family=True)

    def edge(source, polarity, year):
        return stix2.Relationship(source, "uses", nacre, allow_custom=True, x_assertion_polarity=polarity,
                                  x_temporal_assertions=[{"role": "within", "time_text": year, "value": year,
                                                          "status": "verified"}])

    stated, denial = edge(kept, "affirmed", "2022"), edge(absorbed, "denied", "2025")
    objects = [kept, nacre, *((denial, stated) if denial_first else (stated, denial))]
    stats = CompletionStats()
    _rewrite_refs(objects, {absorbed.id: kept.id}, stats)
    [left] = [o for o in objects if o["type"] == "relationship"]
    assert left["id"] == stated["id"] and "2025" not in left.serialize()
    assert stats.removed_relationships == [{"id": denial["id"], "reason": "opposite_polarity"}]


def test_the_ledger_says_why_the_alias_merge_left_a_denial_out():
    from pipeline.bundle_ledger import MappingLedger
    ledger = MappingLedger()
    ledger.relationship(_rel(DENIED, denied=True), "emitted", stix_id="relationship--1")
    ledger.apply_alias_merge({}, [{"id": "relationship--1", "reason": "opposite_polarity"}], {})
    [row] = ledger.to_dict()["relationships"]
    assert (row["outcome"], row["reason"]) == ("dropped", "opposite_polarity") and "stix_id" not in row


def test_a_denial_left_out_is_not_counted_as_shipped():
    from pipeline.generic_relations import GenericReview
    from pipeline.stage4_stix_mapping import build_stix_bundle
    review = GenericReview(decided=frozenset({0, 1}))
    rels = [_rel(DENIED, denied=True), _rel(STATED)]
    build_stix_bundle([], LLMEnrichmentResult(threat_actors=["Orion"], malware_families=["Nacre"], relationships=rels),
                      "r", generic_review=review)
    assert review.shipped == {1}


def test_a_denial_adds_nothing_to_the_relationship_of_a_supplied_bundle():
    """(ADR-0090) The analyst's bundle states it, or an extracted edge that the match moved does."""
    import stix2

    from pipeline import baseline_stix as bs
    actor, nacre = stix2.ThreatActor(name="Orion"), stix2.Malware(name="Nacre", is_family=True)
    base = stix2.Relationship(actor, "uses", nacre)
    denial = stix2.Relationship(actor, "uses", nacre, start_time="2025-01-01T00:00:00Z", description=DENIED,
                                x_assertion_polarity="denied", allow_custom=True)
    stated = stix2.Relationship(actor, "uses", nacre, x_assertion_polarity="affirmed", allow_custom=True)
    for given, new, left in (([base], [denial], base), ([], [denial, stated], stated)):
        index, _, bundle = bs.intake(stix2.Bundle(objects=[actor, nacre, *given]).serialize().encode(), validate=False)
        assert index is not None
        objects = list(new)
        build = bs.BaselineBuild(index=index, objects={o["id"]: o for o in bundle["objects"]})
        result = bs.merge_baseline(objects, build)
        [edge] = [o for o in objects if o["type"] == "relationship"]
        assert edge["id"] == left["id"] and "2025" not in edge.serialize() and result.upserted == {}
        assert {"id": denial["id"], "reason": "opposite_polarity"} in result.removed_relationships
