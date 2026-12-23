"""Stage 3i: the associations of a run with their evidence, the added ones and the held ones (#1144)."""
from __future__ import annotations

import pytest

from models.schemas import EntityType, RawEntity
from pipeline.ioc_attribution import UNSUPPORTED, attribute, threat_spellings
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult, RelationshipExtracted, RelationshipReview

MD5, MD5_B = "0c245b2700e9417c0e1cbfd0f8d1aa70", "9ec8468dd4a81b0b35c499b31e67375e"


def _md5(*values: str) -> list[RawEntity]:
    return [RawEntity(value=v, entity_type=EntityType.MD5, source="regex") for v in values]


def _llm(*links: tuple[str, str], **more) -> LLMEnrichmentResult:
    more.setdefault("malware_families", ["FooRat", "BarLoader"])
    return LLMEnrichmentResult(
        ioc_associations=[IoCAssociation(ioc_value=v, malware_name=m) for v, m in links], **more)


def _links(out) -> list[tuple[str, str | None]]:
    return [(a.ioc_value, a.malware_name) for a in out.associations]


def _held(out) -> list[tuple[str, str, str, str]]:
    return [(h.source_value, h.relationship_type, h.target_value, h.reason) for h in out.held]


def test_an_association_nothing_links_is_held_with_its_reason():
    out = attribute(f"FooRat was seen in May.\n\nHashes\n{MD5}\n", _md5(MD5), _llm((MD5, "FooRat")))
    assert out.associations == [] and _held(out) == [(MD5, "indicates", "FooRat", UNSUPPORTED)]
    assert out.counts["held"] == 1


def test_a_supported_association_ships_once():
    out = attribute(f"The server dropped FooRat, whose hash is {MD5}, in May 2020 after the first login.\n",
                    _md5(MD5), _llm((MD5, "FooRat"), (MD5.upper(), "foorat")))
    assert _links(out) == [(MD5, "FooRat")] and out.held == [] and out.counts["sentence"] == 1


def test_a_row_adds_what_the_model_left_out_without_a_model_answer():
    out = attribute(f"{MD5} FooRat\n", [*_md5(MD5), RawEntity(value="FooRat", entity_type=EntityType.MALWARE,
                                                              source="gazetteer")], LLMEnrichmentResult())
    assert _links(out) == [(MD5, "FooRat")] and out.counts["added"] == 1


def test_the_row_replaces_the_link_the_model_got_wrong():
    out = attribute(f"{MD5} FooRat\n", _md5(MD5), _llm((MD5, "BarLoader")))
    assert _links(out) == [(MD5, "FooRat")]
    assert [h[2] for h in _held(out)] == ["BarLoader"]


def test_the_quote_of_a_relationship_supports_the_association():
    rel = RelationshipExtracted(source_value=MD5, relationship_type="indicates", target_value="FooRat",
                                evidence_text="This file is the RAT that opened the door to the network.")
    text = "FooRat came first.\n\nThis file is the RAT that opened the door to the network.\n\nHashes\n" + MD5 + "\n"
    out = attribute(text, _md5(MD5), _llm((MD5, "FooRat"), relationships=[rel]))
    assert _links(out) == [(MD5, "FooRat")] and out.held == []
    # The same words, absent from the report, are the model's own.
    out = attribute(f"FooRat came first.\n\nHashes\n{MD5}\n", _md5(MD5), _llm((MD5, "FooRat"), relationships=[rel]))
    assert _links(out) == [] and len(out.held) == 1


def test_a_link_the_model_read_as_denied_is_held_and_not_added_back():
    rel = RelationshipExtracted(source_value=MD5, relationship_type="indicates", target_value="FooRat",
                                assertion={"polarity": "denied"})
    out = attribute(f"{MD5} FooRat\n", _md5(MD5), _llm((MD5, "FooRat"), relationships=[rel]))
    assert out.associations == [] and len(out.held) == 1 and out.counts["abstained_denied"] == 1


@pytest.mark.parametrize("entity, written", [("evil.example", "evil[.]example"), ("evil[.]example", "evil.example"),
                                             ("http://evil.example/a", "hxxp://evil[.]example/a")])
def test_a_value_the_model_writes_otherwise_follows_the_same_rule(entity, written):
    kind = EntityType.URL if "/" in entity else EntityType.DOMAIN
    entities = [RawEntity(value=entity, entity_type=kind, source="regex")]
    out = attribute(f"FooRat came first.\n\nHosts\n{entity}\n", entities, _llm((written, "FooRat")))
    assert out.associations == [] and len(out.held) == 1
    out = attribute(f"{entity} FooRat\n", entities, _llm((written, "FooRat")))
    assert [a.evidence_basis for a in out.associations] == ["row"] and out.held == []


def test_two_paths_that_differ_by_case_are_two_values():
    upper, lower = "http://evil.example/A", "http://evil.example/a"
    entities = [RawEntity(value=v, entity_type=EntityType.URL, source="regex") for v in (upper, lower)]
    out = attribute(f"{upper} FooRat\n{lower} BarLoader\n", entities, _llm())
    assert _links(out) == [(upper, "FooRat"), (lower, "BarLoader")]


def test_a_blank_name_is_left_out():
    out = attribute(f"{MD5} FooRat\n", _md5(MD5), _llm((MD5, "   ")))
    assert _links(out) == [(MD5, "FooRat")] and out.held == []


def test_a_link_already_held_is_not_held_twice():
    held = RelationshipReview(source_value=MD5, relationship_type="indicates", target_value="FooRat", reason="x")
    out = attribute(f"FooRat came first.\n\n{MD5}\n", _md5(MD5), _llm((MD5, "FooRat"), rel_review=[held]))
    assert out.associations == [] and out.held == []


def test_what_stage_4_cannot_build_is_left_to_it():
    """A value the report does not hold as an observable, or a legitimate one: Stage 4 records why it is dropped."""
    dns = RawEntity(value="8.8.8.8", entity_type=EntityType.IPV4, source="regex")
    out = attribute("FooRat asks 8.8.8.8 first.\n", [dns], _llm(("8.8.8.8", "FooRat"), (MD5, "FooRat")))
    assert _links(out) == [("8.8.8.8", "FooRat"), (MD5, "FooRat")] and out.held == []


def test_two_names_of_one_threat_are_one_threat_on_a_row():
    out = attribute(f"{MD5} APT34 (OilRig)\n", _md5(MD5), _llm(threat_actors=["OilRig", "APT34"]))
    assert _links(out) == [(MD5, "OilRig")]
    assert list(threat_spellings([("OilRig", "threat-actor"), ("APT34", "threat-actor")])) == ["OilRig"]


def test_an_ambiguous_row_is_reported_with_its_line():
    out = attribute(f"Hashes\n\n{MD5} FooRat BarLoader\n{MD5_B}\n", _md5(MD5, MD5_B), _llm())
    assert out.associations == []
    assert out.abstentions == [{"value": MD5, "reason": "several_threats", "threats": ["FooRat", "BarLoader"],
                                "line": 3}]
    assert out.counts["abstained_no_threat"] == 1


def test_the_order_of_the_rows_changes_no_answer():
    rows = [f"{MD5} FooRat", f"{MD5_B} BarLoader"]
    one, two = (attribute("\n".join(r) + "\n", _md5(MD5, MD5_B), _llm()) for r in (rows, rows[::-1]))
    assert sorted(_links(one)) == sorted(_links(two)) == [(MD5, "FooRat"), (MD5_B, "BarLoader")]
