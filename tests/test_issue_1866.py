# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Stage 3i `threat_spellings` keeps threats of different STIX types separate (#1866)."""
from __future__ import annotations

from models.schemas import EntityType, RawEntity
from pipeline.ioc_attribution import attribute, threat_spellings
from pipeline.stage3_llm import LLMEnrichmentResult

MD5 = "0c245b2700e9417c0e1cbfd0f8d1aa70"
MD5_B = "9ec8468dd4a81b0b35c499b31e67375e"


def _md5(*values: str) -> list[RawEntity]:
    return [RawEntity(value=v, entity_type=EntityType.MD5, source="regex") for v in values]


def test_different_stix_types_sharing_a_surface_form_stay_separate_and_order_independent():
    first = threat_spellings([("Uroburos", "malware"), ("Turla", "threat-actor")])
    second = threat_spellings([("Turla", "threat-actor"), ("Uroburos", "malware")])

    assert first == second
    assert set(first) == {"Uroburos", "Turla"}
    assert "s0022" in first["Uroburos"]
    assert "snake" in first["Uroburos"]
    assert "g0010" not in first["Uroburos"]
    assert "turla" not in first["Uroburos"]
    assert "g0010" in first["Turla"]
    assert "snake" in first["Turla"]
    assert "s0022" not in first["Turla"]
    assert "uroburos" not in first["Turla"]


def test_homonym_same_display_name_across_types_drops_type_specific_aliases():
    first = threat_spellings([("Snake", "malware"), ("Snake", "threat-actor")])
    second = threat_spellings([("Snake", "threat-actor"), ("Snake", "malware")])
    with_alias = threat_spellings([("Snake", "malware"), ("Snake", "threat-actor"), ("Uroburos", "malware")])

    assert first == second == with_alias == {"Snake": []}


def test_homonym_same_display_name_keeps_only_shared_aliases():
    first = threat_spellings([("Carbanak", "malware"), ("Carbanak", "threat-actor")])
    second = threat_spellings([("Carbanak", "threat-actor"), ("Carbanak", "malware")])

    assert first == second == {"Carbanak": ["anunak"]}


def test_same_type_aliases_still_merge_into_one_entry():
    sandworm = threat_spellings([("Sandworm Team", "threat-actor"), ("APT44", "threat-actor")])
    assert list(sandworm) == ["Sandworm Team"]
    assert "apt44" in sandworm["Sandworm Team"]
    assert "g0034" in sandworm["Sandworm Team"]

    oilrig = threat_spellings([("OilRig", "threat-actor"), ("APT34", "threat-actor")])
    assert list(oilrig) == ["OilRig"]
    assert "apt34" in oilrig["OilRig"]
    assert "g0049" in oilrig["OilRig"]


def test_stix_type_case_and_whitespace_are_normalized():
    result = threat_spellings([("Uroburos", " MALWARE "), ("S0022", "malware")])
    assert list(result) == ["Uroburos"]
    assert result["Uroburos"] == ["s0022", "snake"]


def test_blank_and_whitespace_names_are_skipped():
    result = threat_spellings([("", "malware"), ("   ", "threat-actor"), ("\t\n", "campaign"),
                               ("Uroburos", "malware")])
    assert list(result) == ["Uroburos"]


def test_attribute_does_not_misattribute_ambiguous_snake_across_types():
    out = attribute(
        f"{MD5} Snake\n",
        _md5(MD5),
        LLMEnrichmentResult(malware_families=["Uroburos"], threat_actors=["Turla"]),
    )
    assert out.associations == []
    assert len(out.abstentions) == 1
    assert out.abstentions[0]["reason"] == "several_threats"
    assert set(out.abstentions[0]["threats"]) == {"Uroburos", "Turla"}

    unambiguous = attribute(
        f"{MD5} Uroburos\n{MD5_B} Turla\n",
        _md5(MD5, MD5_B),
        LLMEnrichmentResult(malware_families=["Uroburos"], threat_actors=["Turla"]),
    )
    assert sorted((a.ioc_value, a.malware_name) for a in unambiguous.associations) == [
        (MD5, "Uroburos"),
        (MD5_B, "Turla"),
    ]


def test_attribute_snake_abstention_is_independent_of_threat_source_order():
    from_llm = attribute(
        f"{MD5} Snake\n",
        _md5(MD5),
        LLMEnrichmentResult(malware_families=["Uroburos"], threat_actors=["Turla"]),
    )
    from_entity = attribute(
        f"{MD5} Snake\n",
        [*_md5(MD5), RawEntity(value="Uroburos", entity_type=EntityType.MALWARE, source="gazetteer")],
        LLMEnrichmentResult(threat_actors=["Turla"]),
    )
    assert from_llm.associations == from_entity.associations == []
    assert from_llm.abstentions[0]["reason"] == from_entity.abstentions[0]["reason"] == "several_threats"
    assert set(from_llm.abstentions[0]["threats"]) == set(from_entity.abstentions[0]["threats"]) == {
        "Uroburos",
        "Turla",
    }
