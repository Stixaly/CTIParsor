"""Alias publication through Stage 4 and validation through Stage 5 (#975)."""
from __future__ import annotations

import json
from pathlib import Path
from statistics import median
from time import perf_counter

import pytest
import stix2

from pipeline import baseline_stix, stix_ids
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle
from pipeline.stage5_validation import VALIDATED, validate_bundle


def _build(text="", *, actors=(), malware=(), tools=(), relations=(), **kwargs):
    ledger = MappingLedger()
    bundle = build_stix_bundle(
        [], LLMEnrichmentResult(threat_actors=list(actors), malware_families=list(malware),
                                tools=list(tools), relationships=list(relations)),
        "Object aliases", report_text=text, ledger=ledger, graph_completion=False, **kwargs,
    )
    return bundle, {(obj.type, obj.get("name")): obj for obj in bundle.objects}, ledger.to_dict()


def test_cozy_bear_preserves_stix_identity_and_relationship_lookup():
    rel = RelationshipExtracted(source_value="NOBELIUM", relationship_type="uses",
                                target_value="Test Loader", confidence=0.9)
    _, objects, ledger = _build("Cozy Bear used Test Loader.", actors=["Cozy Bear"],
                                malware=["Test Loader"], relations=[rel])
    actor = objects["threat-actor", "APT29"]
    assert actor.id == stix_ids.named_object_id("threat-actor", "APT29")
    assert actor.aliases == ["Cozy Bear"]
    assert objects["relationship", None].source_ref == actor.id
    assert ledger["object_aliases"] == [
        {"stix_id": actor.id, "value": "Cozy Bear", "source": "attack_text",
         "sentence": "Cozy Bear used Test Loader.", "outcome": "emitted"},
    ]


@pytest.mark.parametrize("text,source", [
    ("APT34 (aka OilRig) appeared in the telemetry.", "attack_text"),
    ("", "attack_row"),
])
def test_apt34_and_oilrig_are_one_object(text, source):
    _, objects, ledger = _build(text, actors=["APT34", "OilRig"])
    (actor,) = [obj for (kind, _), obj in objects.items() if kind == "threat-actor"]
    assert set([actor.name, *actor.aliases]) == {"APT34", "OilRig"}
    assert ledger["object_aliases"][0]["source"] == source


def test_snake_does_not_cross_actor_and_malware():
    _, objects, ledger = _build("The report names Snake, Turla and Uroburos.",
                                actors=["Snake"], malware=["Snake"], withheld_entity_names={})
    assert "aliases" not in objects["threat-actor", "Turla"]
    assert "aliases" not in objects["malware", "Uroburos"]
    assert {(e["stix_id"].split("--")[0], e["reason"]) for e in ledger["object_aliases"]} == {
        ("threat-actor", "ambiguous_attack_name"), ("malware", "ambiguous_attack_name"),
    }


def _shared_gazetteer_forms():
    data = Path(__file__).resolve().parents[1] / "pipeline/data/gazetteer.json"
    ids = {}
    for row in json.loads(data.read_text(encoding="utf-8")):
        for value in (row["name"], row["canonical"]):
            ids.setdefault(value.lower(), set()).add(row["mitre_id"])
    return sorted(name for name, identities in ids.items() if len(identities) > 1)


@pytest.mark.parametrize("form", _shared_gazetteer_forms())
def test_every_ambiguous_gazetteer_form_is_refused(form):
    _, objects, ledger = _build(f"Cinder Network (aka {form.title()}).",
                                actors=["Cinder Network"], withheld_entity_names={})
    assert "aliases" not in objects["threat-actor", "Cinder Network"]
    assert ledger["object_aliases"][0]["reason"] == "ambiguous_attack_name"


def test_explicit_aliases_are_local_to_exact_object_and_ignore_unlike():
    text = ("Cinder Network (aka Hélios Fox, Orchid Vale, Microsoft, ＡＰＴ２９, G0016, "
            "RAT, Yo, Bidi\u202eName, Ghost Wire). "
            "Cinder Network, also known as Amber Cloud, was observed. "
            "Cinder Network, also known as Silver Fir. Cloud Hook appeared. "
            "Unlike Cinder Network, also known as Velvet Door, another group was active. "
            "Frost Circuit (aka Ghost Wire). Cinder Network (aka HÉLIOS FOX). "
            "Hélios Fox (aka Velvet Door).")
    _, objects, ledger = _build(text, actors=["Cinder Network", "Frost Circuit"],
                                tools=["Orchid Vale"], withheld_entity_names={})
    assert objects["threat-actor", "Cinder Network"].aliases == ["Amber Cloud", "Hélios Fox", "Silver Fir"]
    assert "aliases" not in objects["threat-actor", "Frost Circuit"]
    assert {e["value"]: e["reason"] for e in ledger["object_aliases"] if e["outcome"] == "refused"} == {
        "Orchid Vale": "other_object_name", "Microsoft": "generic_or_short",
        "ＡＰＴ２９": "other_object_name", "G0016": "attack_identifier", "RAT": "generic_or_short",
        "Yo": "generic_or_short", "Bidi\u202eName": "invisible_characters",
        "Ghost Wire": "other_object_name",
    }


def test_attack_text_uses_whole_names_and_preserves_case_across_wrapping():
    _, objects, ledger = _build("cozy\u00a0\nBEAR was named. CoZy bEaR returned. "
                                "Nobeliuming, éNobelium, Blue Kitsunex and Iron Ritual.exe are not names.",
                                actors=["APT29"], withheld_entity_names={})
    assert objects["threat-actor", "APT29"].aliases == ["cozy BEAR"]
    assert ledger["object_aliases"][0]["sentence"] == "cozy BEAR was named."


def test_rejected_held_and_unavailable_review_snapshot():
    text = "APT29 (aka Midnight Blizzard, Cozy Bear, Violet Foundry, Moss Factory)."
    _, objects, ledger = _build(text, actors=["APT29"], withheld_entity_names={
        "midnight blizzard": "rejected_by_analyst",
        "COZY BEAR": "held_for_review",
        "Violet Foundry": "rejected_by_analyst",
        "Moss Factory": "held_for_review",
    })
    assert "aliases" not in objects["threat-actor", "APT29"]
    decisions = {(e["value"], e["reason"]) for e in ledger["object_aliases"]}
    assert decisions == {("Midnight Blizzard", "rejected_by_analyst"), ("Cozy Bear", "held_for_review"),
                         ("Violet Foundry", "rejected_by_analyst"), ("Moss Factory", "held_for_review")}
    _, objects, ledger = _build(text, actors=["APT29"])
    assert "aliases" not in objects["threat-actor", "APT29"]
    assert {e["reason"] for e in ledger["object_aliases"]} == {"entity_review_unavailable"}


@pytest.mark.parametrize("row, canonical, alias", [
    ("Cozy Bear", "APT29", "Cozy Bear"),                                # Enterprise
    ("Ghost Push", "Gooligan", "Ghost Push"),                           # Mobile
    ("PIPEDREAM", "INCONTROLLER", "PIPEDREAM"),                         # ICS
])
def test_attack_domains(row, canonical, alias):
    actors = [row] if canonical == "APT29" else []
    malware = [row] if not actors else []
    _, objects, _ = _build(f"{row} was detected.", actors=actors, malware=malware)
    obj = objects["threat-actor" if actors else "malware", canonical]
    assert obj.aliases == [alias]


def test_stage5_validates_tool_alias_and_never_emits_empty_alias_list():
    bundle, objects, _ = _build("Cinder Tool (aka Hélios).", tools=["Cinder Tool", "Frost Tool"],
                                withheld_entity_names={})
    assert objects["tool", "Cinder Tool"].aliases == ["Hélios"]
    assert "aliases" not in objects["tool", "Frost Tool"]
    verdict = validate_bundle(bundle.serialize())
    assert verdict.status == VALIDATED, verdict.errors


def test_baseline_keeps_its_aliases_after_generated_aliases_are_added():
    keeper = stix2.Malware(name="Baseline Family", is_family=True, aliases=["Existing Name"])
    original = json.loads(stix2.Bundle(keeper).serialize())
    index, _, _ = baseline_stix.intake(json.dumps(original).encode(), validate=False)
    assert index
    build = baseline_stix.BaselineBuild(index=index, objects={keeper.id: original["objects"][0]})
    _, objects, ledger = _build("Baseline Family (aka Spare Name). Cinder Network (aka Hélios Fox).",
                                actors=["Cinder Network"], malware=["Baseline Family"],
                                baseline=build, withheld_entity_names={})
    assert objects["malware", "Baseline Family"].serialize() == keeper.serialize()
    assert objects["threat-actor", "Cinder Network"].aliases == ["Hélios Fox"]
    assert {row["value"] for row in ledger["object_aliases"]} == {"Hélios Fox"}


@pytest.mark.parametrize("count", [17, 1000])
def test_alias_cap_reports_every_overflow(count):
    text = " ".join(f"Cinder Network (aka Alias{n:04})." for n in range(count))
    text = "Cinder Network, also known as " + "X" * count * 5 + ". " + text
    _, objects, ledger = _build(text, actors=["Cinder Network"], withheld_entity_names={})
    assert len(objects["threat-actor", "Cinder Network"].aliases) == 16
    assert sum(entry.get("reason") == "alias_limit" for entry in ledger["object_aliases"]) == count - 16
    (oversize,) = [entry for entry in ledger["object_aliases"] if entry.get("reason") == "alias_too_long"]
    assert oversize["value"] == "X" * 64 + "…"


def test_hostile_text_has_bounded_growth():
    from pipeline.object_aliases import collect_object_aliases

    actor = stix2.ThreatActor(name="APT29")
    hostile = "APT29 (aka Microsoft, APT28, NOBELIUM, Bidi\u202eName). " * 20_000
    # Isolate the new pass: Stage 4/5 integration is tested separately above.
    times = []
    for length in (10_000, 100_000, 1_000_000):
        samples = []
        for _ in range(3):
            ledger = MappingLedger()
            started = perf_counter()
            aliases = collect_object_aliases([actor], {actor.id: {"APT29"}}, hostile[:length],
                                             ledger, skip_ids=(), withheld_entities={})
            samples.append(perf_counter() - started)
            assert aliases == {actor.id: ["NOBELIUM"]}
            assert {e.get("reason") for e in ledger.object_aliases} >= {
                "generic_or_short", "other_object_name", "invisible_characters",
            }
        times.append(median(samples))
    assert times[1] < 30 * times[0] and times[2] < 30 * times[1], times
