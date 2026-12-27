"""A passage that states a relationship and one that denies it are not merged (#1406, ADR-0156)."""
from __future__ import annotations

import json
from itertools import permutations

import pytest

from models.schemas import AssertionStatus, RawEntity
from pipeline import llm_stats
from pipeline.decisions import OPPOSITE_ASSERTION_REASON, WEAKER_ASSERTION_REASON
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


# ── The same relationship, with more or less certainty (rule 7) ──────────────

DOUBTFUL = "Orion may use Nacre in 2025, according to an analysis that covers only two of the hosts they examined."


def _with(quote, year=None, **status):
    rel = _rel(quote, year=year)
    return rel.model_copy(update={"assertion": AssertionStatus(**status)})


@pytest.mark.parametrize("weak", [{"modality": "hypothetical", "modality_word": "may"},
                                  {"source": "named_third_party", "source_name": "Northwind"}])
def test_the_surest_claim_ships_alone_with_its_own_dates(weak):
    sure, doubtful = _rel(STATED, year="2022"), _with(DOUBTFUL, "2025", **weak)
    for order in permutations((sure, doubtful, _rel(DENIED, denied=True))):
        merged = _merge(*order)
        assert _claims(merged.relationships) == [("affirmed", STATED, ["2022"])]
        held = {r.reason: r for r in merged.rel_review}
        assert set(held) == {WEAKER_ASSERTION_REASON, OPPOSITE_ASSERTION_REASON}
        assert held[WEAKER_ASSERTION_REASON].model_dump(exclude={"reason"}) == doubtful.model_dump()
        # The merge of the chunks, then of the document pass: nothing is lost on the second one.
        again = _merge_results([merged, _merge(_rel(STATED, year="2022"))])
        assert {r.reason for r in again.rel_review} == set(held)


def test_the_certainty_counts_before_the_source_and_a_doubtful_claim_alone_ships():
    third = _with("Northwind says so.", source="named_third_party", source_name="Northwind")
    probable = _with("It likely does.", modality="probable", modality_word="likely")
    merged = _merge(probable, third)
    assert [r.evidence_text for r in merged.relationships] == ["Northwind says so."]
    assert [r.evidence_text for r in merged.rel_review] == ["It likely does."]
    alone = _merge(probable)
    assert (len(alone.relationships), alone.rel_review) == (1, [])


def test_an_undecided_claim_waits_only_while_nothing_as_sure_is_verified():
    undecided = _rel(STATED, cls=RelationshipReview, reason="verification call failed")
    doubtful = _with(DOUBTFUL, modality="hypothetical", modality_word="may")
    assert [r.reason for r in _merge(undecided, doubtful).rel_review] == ["verification call failed"]
    assert _merge(undecided, _rel(STATED)).rel_review == []


def test_stage_4_and_the_alias_merge_keep_the_surest_claim():
    from pipeline.stage4b_graph_completion import CompletionStats, _rewrite_refs
    sure = _named(_rel(STATED, year="2022"), "APT29")
    doubtful = _named(_with(DOUBTFUL, "2025", modality="hypothetical", modality_word="may"), "Cozy Bear")
    for order in permutations((sure, doubtful)):
        [sro], ledger = _bundle(list(order), actors=("APT29", "Cozy Bear"))
        assert (sro["x_assertion_modality"], sro["x_evidence_text"]) == ("certain", STATED)
        assert "2025" not in json.dumps(sro["x_temporal_assertions"])
        assert [r["reason"] for r in ledger["relationships"] if r["outcome"] == "dropped"] == ["weaker_assertion"]

    def edge(i, source, **status):
        return {"type": "relationship", "id": f"relationship--{i}", "source_ref": source, "target_ref": "malware--1",
                "relationship_type": "uses", **status}

    for order in permutations((edge(1, "a", x_assertion_modality="probable", x_assertion_source="report"),
                               edge(2, "b", x_assertion_modality="certain", x_assertion_source="report"))):
        objects, stats = list(order), CompletionStats()
        _rewrite_refs(objects, {"a": "b"}, stats)
        assert [o["id"] for o in objects] == ["relationship--2"]
        assert stats.removed_relationships == [{"id": "relationship--1", "reason": "weaker_assertion"}]


def test_a_doubtful_claim_still_joins_an_edge_that_carries_no_status():
    from pipeline.stage4b_graph_completion import CompletionStats, _rewrite_refs
    edges = [{"type": "relationship", "id": f"relationship--{i}", "source_ref": "a", "target_ref": "b",
              "relationship_type": "uses", **status}
             for i, status in enumerate(({}, {"x_assertion_modality": "probable"}))]
    stats = CompletionStats()
    _rewrite_refs(edges, {}, stats)
    assert [r["reason"] for r in stats.removed_relationships] == ["duplicate_after_alias_merge"]


def test_the_doubtful_claim_and_its_proof_survive_the_database(temp_db, temp_db_client):
    from api import worker
    job = _job(temp_db)
    doubtful = _with(DOUBTFUL, "2025", modality="hypothetical", modality_word="may")
    worker._save_entities(job, [], _merge(doubtful, _rel(STATED, year="2022")), f"{STATED}\n\n{DOUBTFUL}")
    [held] = [r for r in temp_db_client.get(f"/api/jobs/{job}/relationships").json() if r["held_reason"]]
    assert (held["held_reason"], held["evidence_text"]) == (WEAKER_ASSERTION_REASON, DOUBTFUL)
    assert held["assertion"]["modality"] == "hypothetical" and "2025" in json.dumps(held["times"])
    temp_db_client.patch(f"/api/jobs/{job}/relationships/{held['id']}", json={"accepted": True})
    [sro] = [o for o in json.loads(worker.re_run_final_stages(job, quick=True))["objects"]
             if o["type"] == "relationship" and o["relationship_type"] == "uses"]
    assert (sro["x_assertion_modality"], sro["x_evidence_text"]) == ("certain", STATED)
    assert "2025" not in json.dumps(sro["x_temporal_assertions"])


def test_of_two_denials_the_surest_ships_and_a_held_claim_keeps_its_coreference_chain():
    from pipeline.coref import CorefNote
    before = llm_stats.snapshot().get("rel_weaker_assertion_held", 0)
    note = CorefNote(surface="it", start=27, end=29, resolves_to="Orion")
    sure = _rel(DENIED, denied=True)
    doubtful = _with("Orion probably did not use it.", polarity="denied", modality="probable", modality_word="probably")
    undecided = RelationshipReview(**doubtful.model_dump(), reason="verification call failed").model_copy(
        update={"coref_chain": [note]})
    merged = _merge(doubtful, undecided, sure)
    assert [r.evidence_text for r in merged.relationships] == [DENIED]
    [held] = merged.rel_review
    assert (held.reason, held.coref_chain) == (WEAKER_ASSERTION_REASON, [note])
    assert llm_stats.snapshot()["rel_weaker_assertion_held"] == before + 1


@pytest.mark.parametrize("weak", [{"modality": "hypothetical", "modality_word": "may"}, {"polarity": "denied"}])
def test_an_edge_built_from_the_lists_takes_the_dates_of_the_surest_row_only(weak):
    from pipeline.stage4_stix_mapping import build_stix_bundle

    def aims(rel):
        return rel.model_copy(update={"relationship_type": "targets", "target_value": "Energy"})

    rows = aims(_rel(STATED, year="2022")), aims(_with(DOUBTFUL, "2025", **weak))
    for order in permutations(rows):
        bundle = build_stix_bundle([], LLMEnrichmentResult(threat_actors=["Orion"], targeted_sectors=["Energy"],
                                                           relationships=list(order)), "r")
        [sro] = [o for o in json.loads(bundle.serialize())["objects"] if o.get("relationship_type") == "targets"]
        assert sro["x_evidence_text"] == STATED and "2025" not in json.dumps(sro["x_temporal_assertions"])
