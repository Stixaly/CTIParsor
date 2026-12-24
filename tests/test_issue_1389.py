"""French negation and alias formulations (issue #1389).

Verifies:
- French denial rules in ``pipeline.entity_negation`` alongside English rules,
  with straight ``'`` and typographic ``’`` apostrophes, elisions, line breaks,
  bounded/inability/partial-negation guards, and qualified target/agent guards.
- French alias extraction and context-aware typing in ``pipeline.stage2g_alias_list``
  without modifying source text, breaking English ``_masked()`` semantics, or
  auto-merging from report text (ADR-0132).
- French comparison/distinction conflict signals (``"inspiré de"``,
  ``"distinct de"``, etc.) surfaced with exact unmodified offsets for #1384.
- RE2 / ``re`` parity for the new French patterns.
- Deterministic Stage 4 bundle-level effect (no LLM): denied-only French mention
  held, usage-specific mention kept, and software alias typed as ``malware``.
"""
from __future__ import annotations

import json
import re

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import regex_safety
from pipeline import stage2g_alias_list as s2g
from pipeline.entity_negation import denied_presence, hold_denied_names
from pipeline.object_mentions import entity_mentions
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle

# ── French negation: denied mentions ─────────────────────────────────────────

@pytest.mark.parametrize(("name", "text"), [
    ("Brume", "Nous n'avons pas observé Brume."),
    ("Brume", "Nous n’avons pas observé Brume."),
    ("Brume", "Nous n'avons jamais identifié Brume lors de l'incident."),
    ("Brume", "Nous n'avons pas non plus observé Brume."),
    ("Brume", "L'analyse n'a pas relevé Brume."),
    ("Brume", "L’enquête n’a jamais constaté Brume."),
    ("Brume", "Les chercheurs n'ont pas trouvé Brume."),
    ("Brume", "Les analystes n’ont pas détecté Brume."),
    ("Orage", "Nous ne disposons d'aucune preuve d'Orage."),
    ("Orage", "Nous ne possédons d’aucune trace d’Orage."),
    ("Brume", "Les attaquants n'ont pas utilisé Brume."),
    ("Brume", "L'acteur n’a jamais déployé Brume."),
    ("Orage", "Aucune preuve d'Orage."),
    ("Orage", "Aucune preuve d’Orage."),
    ("Brume", "Sans aucune trace de l'outil Brume."),
    ("Brume", "Pas de signe du logiciel Brume."),
    ("Éclair", "Nous n'avons pas observé Éclair."),
    ("Orage", "Nous n'avons pas observé l'utilisation d'Orage."),
    ("Orage", "Aucune preuve qu'Orage ait été déployé."),
    ("Orage", "Aucune preuve qu’Orage soit présent."),
    ("Brume", "Nous n'avons trouvé aucune preuve que Brume a été utilisé."),
    ("Brume", "Brume n'a pas été observé lors de l'incident."),
    ("Brume", "Brume n'a pas été observé pendant l'incident."),
    ("Brume", "Brume n’a jamais été déployé."),
    ("Brume", "Brume et Orage n'ont pas été utilisés."),
    ("Orage", "Brume et Orage n'ont pas été utilisés."),
    ("Orage", "Nous n'avons pas observé Brume ni Orage."),
    ("Orage", "Nous n'avons pas observé Brume ou Orage."),
    ("Brume", "Nous n'avons pas observé\nBrume."),
    ("Brume", "Nous n'avons pas observé\r\nBrume."),
    ("Brume", "Brume lui-même n'a pas été observé."),
    ("Brume", "Nous n'avons pas observé Brume, mais Orage a été déployé."),
    ("Brume", "Nous n'avons pas observé Brume dans le réseau."),
    ("Brume", "Nous n'avons pas observé Brume sur les serveurs."),
])
def test_french_denied_presence_detects_denial(name: str, text: str) -> None:
    mention = denied_presence(name, entity_mentions(text, name))
    assert mention is not None, f"expected denial for {name!r} in {text!r}"
    assert name in mention.sentence


# ── French negation: non-denied mentions (guards) ────────────────────────────

@pytest.mark.parametrize(("name", "text"), [
    ("Brume", "Brume n'a pas été utilisé contre Azur."),
    ("Brume", "Brume n'a pas été détecté par l'antivirus."),
    ("Brume", "Brume n’a pas été utilisé pour exfiltrer les données."),
    ("Brume", "Brume n'a pas été déployé sur la passerelle."),
    ("Brume", "Brume n'a pas été utilisé avec Orage."),
    ("Brume", "Brume n'a pas été exécuté afin de persister."),
    ("Brume", "Brume n'a pas été exécuté afin d’effacer les journaux."),
    ("Brume", "Brume n'a pas été observé en tant que chargeur."),
    ("Brume", "Brume n'a pas été observé depuis 2024."),
    ("Brume", "Brume n'avait pas été vu avant cette campagne."),
    ("Brume", "Brume n'a pas été observé auparavant."),
    ("Brume", "Brume n'a pas été observé jusqu'à mars."),
    ("Brume", "Nous n'avons pas observé Brume hors de France."),
    ("Brume", "Nous n'avons pas observé Brume en dehors de ce secteur."),
    ("Brume", "Nous n'avons plus observé Brume."),
    ("Brume", "Brume n'est plus présent sur le poste."),
    ("Brume", "L'acteur n'a pas seulement utilisé Brume."),
    ("Brume", "L'acteur n'a pas uniquement déployé Brume."),
    ("Brume", "En raison de lacunes de journalisation, nous n'avons pas pu observer Brume."),
    ("Brume", "Brume n'a pas pu être observé."),
    ("Brume", "Nous n'avons pas observé Brume pendant la première phase."),
    ("Brume", "Aucune preuve que Brume soit lié à Orage."),
    ("Brume", "Aucune preuve que Brume soit relié à Orage."),
    ("Brume", "Nous n'avons pas observé de mouvement latéral dans l'intrusion Brume."),
    ("Orage", "Nous n'avons pas observé Brume, mais Orage a été déployé."),
    ("Brume", "Nous n'avons pas observé Brume. Plus tard, Brume a été déployé."),
    ("Orage", "Aucune preuve de Brume et Orage a continué ses activités."),
    ("Brume", "Nous n'avons pas observé Brume utiliser Azur."),
    ("Brume", "Aucune preuve que Brume ait été utilisé contre Azur."),
    ("Brume", "Nous n'avons pas observé de variante de Brume."),
    ("Brume", "Nous n'avons pas trouvé d'échantillon de Brume."),
    ("Brume", "Nous n'avons pas observé Brume encore."),
])
def test_french_non_denied_presence_stays_undenied(name: str, text: str) -> None:
    assert denied_presence(name, entity_mentions(text, name)) is None, (
        f"unexpected denial for {name!r} in {text!r}"
    )


def test_french_later_affirmative_mention_preserves_entity() -> None:
    text = (
        "Nous n'avons pas observé Brume lors de la détection initiale. "
        "Cependant, Brume a ensuite chiffré les serveurs."
    )
    llm = LLMEnrichmentResult(malware_families=["Brume"])
    entities = [
        RawEntity(
            value="Brume",
            entity_type=EntityType.MALWARE,
            confidence=0.9,
            source="llm",
            mentions=entity_mentions(text, "Brume"),
        )
    ]
    hold_denied_names(entities, llm, text, "denied presence")
    assert [e.value for e in entities] == ["Brume"]
    assert llm.malware_families == ["Brume"]
    assert llm.entity_review == []


def test_english_negation_controls_unchanged() -> None:
    assert denied_presence("Mimikatz", entity_mentions(
        "We did not observe Mimikatz on any host.", "Mimikatz"
    )) is not None
    assert denied_presence("Mimikatz", entity_mentions(
        "Mimikatz was not used to dump LSASS.", "Mimikatz"
    )) is None
    assert denied_presence("Emotet", entity_mentions(
        "Emotet was not observed since 2021.", "Emotet"
    )) is None


# ── French aliases and context-aware typing ──────────────────────────────────

def test_french_software_alias_emitted_as_malware() -> None:
    text = "Le logiciel Orage, également connu sous le nom de Pluie, a été analysé."
    results = s2g.extract_alias_list_entities(text)
    by_name = {r.value: r for r in results}
    assert set(by_name) == {"Orage", "Pluie"}
    for entity in by_name.values():
        assert entity.entity_type == EntityType.MALWARE
        assert entity.confidence == 0.55
        assert entity.source == "alias_list"


def test_french_tool_alias_emitted_as_tool() -> None:
    text = "L'outil Brume, aussi appelé Vent, sert à la reconnaissance."
    results = s2g.extract_alias_list_entities(text)
    by_name = {r.value: r for r in results}
    assert set(by_name) == {"Brume", "Vent"}
    assert all(e.entity_type == EntityType.TOOL for e in by_name.values())


def test_french_tool_alias_with_typographic_apostrophe() -> None:
    text = "L’outil Brume (appelé aussi Vent) est déployé par l’acteur."
    results = s2g.extract_alias_list_entities(text)
    by_name = {r.value: r for r in results}
    assert set(by_name) == {"Brume", "Vent"}
    assert all(e.entity_type == EntityType.TOOL for e in by_name.values())


def test_french_group_alias_emitted_as_threat_actor() -> None:
    text = "Le groupe Tempête, anciennement Foudre, vise le secteur énergétique."
    results = s2g.extract_alias_list_entities(text)
    by_name = {r.value: r for r in results}
    assert set(by_name) == {"Tempête", "Foudre"}
    assert all(e.entity_type == EntityType.THREAT_ACTOR for e in by_name.values())


@pytest.mark.parametrize(("text", "expected", "expected_type"), [
    (
        "Le rançongiciel Orage (également connu sous le nom d'Éclair) chiffre les fichiers.",
        {"Orage", "Éclair"},
        EntityType.MALWARE,
    ),
    (
        "La porte dérobée Brume, également connue sous le nom de Pluie et Grêle.",
        {"Brume", "Pluie", "Grêle"},
        EntityType.MALWARE,
    ),
    (
        "Le maliciel Orage (anciennement appelé Vent) persiste via le registre.",
        {"Orage", "Vent"},
        EntityType.MALWARE,
    ),
    (
        "Le logiciel\xa0Orage, aussi\xa0connu\xa0sous\xa0le\xa0nom\xa0de\xa0Pluie.",
        {"Orage", "Pluie"},
        EntityType.MALWARE,
    ),
    (
        "Le groupe Tempête\r\n(anciennement connu sous le nom de Foudre) agit en Europe.",
        {"Tempête", "Foudre"},
        EntityType.THREAT_ACTOR,
    ),
    (
        "Le cheval de Troie Orage, connu sous le nom d’Éclair.",
        {"Orage", "Éclair"},
        EntityType.MALWARE,
    ),
])
def test_french_alias_variants_and_unicode(
    text: str,
    expected: set[str],
    expected_type: EntityType,
) -> None:
    results = s2g.extract_alias_list_entities(text)
    assert {r.value for r in results} == expected
    assert all(r.entity_type == expected_type for r in results)
    assert all(r.confidence == 0.55 for r in results)


def test_french_alias_does_not_leak_cue_across_line_break() -> None:
    text = "Nous avons analysé le logiciel.\nTempête, anciennement Foudre."
    results = s2g.extract_alias_list_entities(text)
    assert {r.value: r.entity_type for r in results} == {
        "Tempête": EntityType.THREAT_ACTOR,
        "Foudre": EntityType.THREAT_ACTOR,
    }


def test_english_masked_non_ascii_safety_preserved() -> None:
    assert s2g.extract_alias_list_entities("Static Tundra (áka Berserk Bear) was seen.") == []
    assert s2g.extract_alias_list_entities("Static Tundra, also known ás Berserk Bear.") == []
    assert {
        e.value for e in s2g.extract_alias_list_entities(
            "Static Tundra (aka Berserk Bear, Ánd Ghost Blizzard)"
        )
    } == {"Static Tundra", "Berserk Bear", "Ánd Ghost Blizzard"}


# ── Comparison vs alias conflict signals (ADR-0132, #1384) ───────────────────

def test_french_inspired_by_is_not_an_alias_but_a_conflict_signal() -> None:
    text = "Le logiciel Orage, inspiré de Pluie, cible des serveurs Linux."
    assert s2g.extract_alias_list_entities(text) == []

    signals = s2g.extract_alias_comparison_signals(text)
    assert len(signals) == 1
    sig = signals[0]
    assert sig.anchor == "Orage"
    assert sig.related_name == "Pluie"
    assert sig.relation_kind == "comparison_not_alias"
    assert sig.entity_type == EntityType.MALWARE
    assert text[sig.start:sig.end] == "Orage, inspiré de Pluie"
    assert sig.to_dict()["relation_kind"] == "comparison_not_alias"
    assert sig.to_dict()["entity_type"] == "malware"


@pytest.mark.parametrize(("text", "anchor", "related", "kind"), [
    ("Le logiciel Orage (inspiré de Pluie)", "Orage", "Pluie", "comparison_not_alias"),
    ("Le logiciel Orage, basé sur Pluie.", "Orage", "Pluie", "comparison_not_alias"),
    ("Le logiciel Orage, dérivé d’Éclair.", "Orage", "Éclair", "comparison_not_alias"),
    ("Le logiciel Orage est similaire à Pluie.", "Orage", "Pluie", "comparison_not_alias"),
    ("Le groupe Tempête, distinct de Foudre.", "Tempête", "Foudre", "distinct_not_alias"),
    ("L'outil Brume est différent de Vent.", "Brume", "Vent", "distinct_not_alias"),
])
def test_french_comparison_and_distinction_signals_have_exact_offsets(
    text: str,
    anchor: str,
    related: str,
    kind: str,
) -> None:
    assert s2g.extract_alias_list_entities(text) == []
    signals = s2g.extract_alias_comparison_signals(text)
    assert len(signals) == 1
    sig = signals[0]
    assert sig.anchor == anchor
    assert sig.related_name == related
    assert sig.relation_kind == kind
    sliced = text[sig.start:sig.end]
    assert anchor in sliced and related in sliced


def test_mixed_fr_en_report_preserves_offsets_and_rules() -> None:
    text = (
        "Static Tundra (aka Berserk Bear) operated in Europe.\r\n"
        "Nous n'avons pas observé Brume lors de l'incident.\r\n"
        "Le logiciel Orage, également connu sous le nom de Pluie, a été analysé.\r\n"
        "Le logiciel Orage, inspiré d’Éclair, partage des routines réseau.\r\n"
    )
    original = text
    entities = s2g.extract_alias_list_entities(text)
    by_name = {e.value: e.entity_type for e in entities}
    assert by_name == {
        "Static Tundra": EntityType.THREAT_ACTOR,
        "Berserk Bear": EntityType.THREAT_ACTOR,
        "Orage": EntityType.MALWARE,
        "Pluie": EntityType.MALWARE,
    }
    signals = s2g.extract_alias_comparison_signals(text)
    assert len(signals) == 1
    assert text[signals[0].start:signals[0].end] == "Orage, inspiré d’Éclair"
    assert denied_presence("Brume", entity_mentions(text, "Brume")) is not None
    assert text == original


# ── RE2 vs stdlib re parity ──────────────────────────────────────────────────

def test_new_french_patterns_match_identically_in_re2_and_stdlib() -> None:
    re2 = pytest.importorskip("re2")
    assert regex_safety._RE2_AVAILABLE
    samples = [
        "Le logiciel Orage, egalement connu sous le nom de Pluie.",
        "L'outil Brume (appele aussi Vent) est actif.",
        "Le logiciel Orage, inspire d'Eclair.",
        "Le groupe Tempete, distinct de Foudre.",
    ]
    for pattern in (
        s2g._FR_PAREN_PATTERN,
        s2g._FR_INLINE_PATTERN,
        s2g._FR_COMPARE_PAREN_PATTERN,
        s2g._FR_COMPARE_INLINE_PATTERN,
        s2g._LEADING_DESCRIPTOR_RE,
        s2g._MALWARE_CUE_RE,
        s2g._TOOL_CUE_RE,
    ):
        assert type(pattern).__module__ == "re2"
        std = re.compile(pattern.pattern, re.ASCII)
        for sample in samples:
            assert [m.span() for m in pattern.finditer(sample)] == [
                m.span() for m in std.finditer(sample)
            ]
    assert re2 is not None


# ── Deterministic Stage 4 bundle-level effect (no LLM) ───────────────────────

def test_stage4_bundle_holds_denied_keeps_qualified_and_types_malware_alias() -> None:
    text = (
        "Nous n'avons pas observé Brume lors de l'incident. "
        "Azur n'a pas été utilisé contre Ciel. "
        "Le logiciel Orage, également connu sous le nom de Pluie, a été analysé."
    )
    alias_entities = s2g.extract_alias_list_entities(text)
    entities = [
        RawEntity(
            value="Brume",
            entity_type=EntityType.MALWARE,
            confidence=0.9,
            source="gazetteer",
            mentions=entity_mentions(text, "Brume"),
        ),
        RawEntity(
            value="Azur",
            entity_type=EntityType.MALWARE,
            confidence=0.9,
            source="gazetteer",
            mentions=entity_mentions(text, "Azur"),
        ),
        *alias_entities,
    ]
    llm = LLMEnrichmentResult(malware_families=["Brume", "Azur", "Orage", "Pluie"])
    hold_denied_names(entities, llm, text, "denied presence")

    assert [h.name for h in llm.entity_review] == ["Brume"]
    assert all(e.value != "Brume" for e in entities)
    assert any(e.value == "Azur" for e in entities)

    bundle = build_stix_bundle(
        raw_entities=entities,
        llm_result=llm,
        report_name="French eval test",
        report_text=text,
    )
    objects = json.loads(bundle.serialize())["objects"]
    types_by_name = {
        obj["name"]: obj["type"]
        for obj in objects
        if "name" in obj and obj.get("type") in {"malware", "tool", "threat-actor"}
    }
    assert "Brume" not in types_by_name
    assert types_by_name["Azur"] == "malware"
    assert types_by_name["Orage"] == "malware"
    assert types_by_name["Pluie"] == "malware"
