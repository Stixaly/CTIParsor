"""Object aliases through Stage 4 and validation through Stage 5 (#975, lot 1).

Each guard of pipeline/object_aliases.py has one test, driven by report text
through build_stix_bundle. The source "aka" construction is not read at all.
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from statistics import median
from time import perf_counter

import pytest
import stix2

from pipeline import baseline_stix, object_aliases, stix_ids
from pipeline.aliases import attack_ids_for_surface, mitre_id_for
from pipeline.bundle_ledger import MappingLedger
from pipeline.gazetteer_policy import decisions
from pipeline.stage3_llm import EntityTypeReview, LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle
from pipeline.stage5_validation import VALIDATED, validate_bundle

GAZETTEER = Path(__file__).resolve().parents[1] / "pipeline/data/gazetteer.json"


def _gazetteer() -> list[dict]:
    return json.loads(GAZETTEER.read_text(encoding="utf-8"))


def _build(text="", *, actors=(), malware=(), tools=(), relations=(), review=(), baseline=None,
           withheld=None, **kwargs):
    """Stage 4 on `text`. `withheld` is passed only when given: None is the default."""
    ledger = MappingLedger()
    if withheld is not None:
        kwargs["withheld_entity_names"] = withheld
    bundle = build_stix_bundle(
        [], LLMEnrichmentResult(threat_actors=list(actors), malware_families=list(malware),
                                tools=list(tools), relationships=list(relations),
                                entity_review=list(review)),
        "Object aliases", report_text=text, ledger=ledger, graph_completion=False,
        baseline=baseline, **kwargs,
    )
    objects = {(obj.type, obj.get("name")): obj for obj in bundle.objects}
    return bundle, objects, ledger.to_dict()


def _rows(ledger: dict) -> list[dict]:
    return ledger.get("object_aliases", [])


def _aliases(objects, kind, name) -> list[str]:
    return list(objects[kind, name].get("aliases", []))


# ── E1: the row is the alias, the identity does not change ─────────────────────

def test_row_spelling_becomes_alias_and_keeps_identity():
    rel = RelationshipExtracted(source_value="NOBELIUM", relationship_type="uses",
                                target_value="Test Loader", confidence=0.9)
    _, objects, ledger = _build("Cozy Bear used Test Loader.", actors=["Cozy Bear"],
                                malware=["Test Loader"], relations=[rel])
    actor = objects["threat-actor", "APT29"]
    assert actor.id == stix_ids.named_object_id("threat-actor", "APT29")
    assert actor.aliases == ["Cozy Bear"]
    assert objects["relationship", None].source_ref == actor.id
    assert _rows(ledger) == [{
        "stix_id": actor.id, "value": "Cozy Bear", "source": "attack_text",
        "sentence": "Cozy Bear used Test Loader.", "outcome": "emitted",
    }]


# ── E1, usual case: the row is the canonical APT29, the report says "Cozy Bear" ─

def test_report_spelling_of_canonical_row_is_not_checked_without_snapshot():
    _, objects, ledger = _build("Cozy Bear used Test Loader.", actors=["APT29"],
                                malware=["Test Loader"])
    assert "aliases" not in objects["threat-actor", "APT29"]
    assert [(e["value"], e["reason"]) for e in _rows(ledger)] == [("Cozy Bear", "not_checked")]


def test_report_spelling_of_canonical_row_is_published_with_empty_snapshot():
    _, objects, ledger = _build("Cozy Bear used Test Loader.", actors=["APT29"],
                                malware=["Test Loader"], withheld={})
    assert objects["threat-actor", "APT29"].aliases == ["Cozy Bear"]
    assert _rows(ledger)[0]["sentence"] == "Cozy Bear used Test Loader."
    assert _rows(ledger)[0]["outcome"] == "emitted"


# ── E2: two rows of one identity are one object ────────────────────────────────

@pytest.mark.parametrize("text,source", [
    ("APT34 (aka OilRig) appeared in the telemetry.", "attack_text"),
    ("", "attack_row"),
])
def test_apt34_and_oilrig_are_one_object(text, source):
    _, objects, ledger = _build(text, actors=["APT34", "OilRig"])
    (actor,) = [obj for (kind, _), obj in objects.items() if kind == "threat-actor"]
    assert set([actor.name, *actor.aliases]) == {"APT34", "OilRig"}
    assert _rows(ledger)[0]["source"] == source


# ── E3: an ambiguous form is never an alias ────────────────────────────────────

def test_snake_does_not_cross_actor_and_malware():
    # "Snake" is a generic word of the policy lists: refused as such, for both objects.
    _, objects, ledger = _build("The report names Snake, Turla and Uroburos.",
                                actors=["Snake"], malware=["Snake"], withheld={})
    assert "aliases" not in objects["threat-actor", "Turla"]
    assert "aliases" not in objects["malware", "Uroburos"]
    assert {(e["stix_id"].split("--")[0], e["reason"]) for e in _rows(ledger)} == {
        ("threat-actor", "generic_or_short"), ("malware", "generic_or_short"),
    }


def _ambiguous_forms() -> list[str]:
    by_form: dict[str, set[str]] = defaultdict(set)
    for row in _gazetteer():
        for value in (row["name"], row["canonical"]):
            by_form[value.lower()].add(row["mitre_id"])
    return sorted(form for form, ids in by_form.items() if len(ids) > 1)


@pytest.mark.parametrize("form", _ambiguous_forms())
def test_every_ambiguous_gazetteer_form_is_refused_for_each_object(form):
    owners: dict[str, dict] = {}
    for row in _gazetteer():
        if form in (row["name"].lower(), row["canonical"].lower()):
            owners.setdefault(row["mitre_id"], row)
    assert len(owners) > 1
    lists = {"threat_actor": "actors", "malware": "malware", "tool": "tools"}
    kwargs: dict[str, list[str]] = defaultdict(list)
    for row in owners.values():
        kwargs[lists[row["entity_type"]]].append(row["canonical"])
    # Both objects are in the bundle; the form is written in a sentence of its own.
    _, objects, ledger = _build(f"The report uses {form.title()}.", withheld={}, **kwargs)
    assert all(a.lower() != form for obj in objects.values() for a in obj.get("aliases", []))
    entries = [e for e in _rows(ledger) if e["value"].lower() == form]
    assert all(e["outcome"] == "refused" for e in entries)
    # An object gets an ATT&CK identity only when a type settles its name: then the form,
    # written as a name of another identity, is refused there. When no object has one
    # (two malware share both names), nothing is attested and no entry is written.
    resolving = [row for row in owners.values()
                 if row["canonical"].lower() != form
                 and mitre_id_for(row["canonical"], _STIX_TYPE[row["entity_type"]])]
    if resolving:
        generic = (len(form) < 3 or form in object_aliases._GENERIC
                   or decisions().get(form) == "CONTEXT")
        assert entries
        assert {e["reason"] for e in entries} == (
            {"generic_or_short"} if generic else {"ambiguous_attack_name"})


# ── Gazetteer policy: CONTEXT never, CASE only with an initial capital ─────────

def _policy_row(decision: str) -> dict:
    by_name: dict[str, list[dict]] = defaultdict(list)
    for row in _gazetteer():
        by_name[row["name"].lower()].append(row)
    for form, value in sorted(decisions().items()):
        rows = by_name.get(form, [])
        if (value == decision and rows and len({r["mitre_id"] for r in rows}) == 1
                and rows[0]["entity_type"] in ("threat_actor", "malware", "tool")
                and rows[0]["canonical"].lower() != form):
            return rows[0]
    raise AssertionError(f"no {decision} form with a distinct canonical name")


def test_context_form_is_never_an_alias():
    row = _policy_row("CONTEXT")
    _, objects, ledger = _build(f"{row['name'].title()} was observed in March.",
                                **_kind(row), withheld={})
    assert "aliases" not in _object(objects, row)
    assert {e["reason"] for e in _rows(ledger) if e["value"].lower() == row["name"].lower()} == {"generic_or_short"}


def test_case_form_needs_an_initial_capital():
    row = _policy_row("CASE")
    name = row["name"]
    _, objects, ledger = _build(f"the {name.lower()} was quiet. {name.title()} was active.",
                                **_kind(row), withheld={})
    assert _object(objects, row).aliases == [name.title()]
    assert _rows(ledger)[0]["sentence"] == f"{name.title()} was active."


_LIST = {"threat_actor": ("actors", "threat-actor"), "malware": ("malware", "malware"),
         "tool": ("tools", "tool")}
_STIX_TYPE = {entity: stix for entity, (_, stix) in _LIST.items()}


def _kind(row: dict) -> dict:
    """The keyword of _build that carries the row's object."""
    return {_LIST[row["entity_type"]][0]: [row["canonical"]]}


def _object(objects, row: dict):
    return objects[_LIST[row["entity_type"]][1], row["canonical"]]


# ── E5: whole words, case kept, wrapped lines ─────────────────────────────────

def test_attack_text_is_whole_words_and_keeps_the_report_spelling():
    _, objects, ledger = _build("cozy \nBEAR was named. CoZy bEaR returned. "
                                "Bearing and Nobeliuming are not names.",
                                actors=["APT29"], withheld={})
    assert objects["threat-actor", "APT29"].aliases == ["cozy BEAR"]
    assert _rows(ledger)[0]["sentence"] == "cozy BEAR was named."
    assert len(_rows(ledger)) == 1


# ── E5/point 3: a look-alike spelling is not published ─────────────────────────

def _lookalike_case():
    decided = decisions()
    for row in sorted(_gazetteer(), key=lambda r: r["name"]):
        name, canon = row["name"], row["canonical"]
        if (row["entity_type"] == "threat_actor" and name.isascii() and name.isalpha()
                and "k" in name.lower() and len(name) >= 6 and canon.lower() != name.lower()
                and decided.get(name.lower()) is None and len(attack_ids_for_surface(name)) == 1):
            return canon, name
    raise AssertionError("no ATT&CK actor spelling with 'k' in the gazetteer")


def test_lookalike_kelvin_sign_is_not_published():
    canon, name = _lookalike_case()
    i = name.lower().index("k")
    text = name[:i] + "K" + name[i + 1:] + " was active."
    _, objects, ledger = _build(text, actors=[canon], withheld={})
    assert "aliases" not in objects["threat-actor", canon]
    assert [(e["value"], e["reason"]) for e in _rows(ledger)] == [(text[:len(name)], "not_nfkc")]


def test_a_plain_occurrence_after_a_lookalike_counts():
    canon, name = _lookalike_case()
    i = name.lower().index("k")
    lookalike = name[:i] + "K" + name[i + 1:]
    _, objects, ledger = _build(f"{lookalike} was active. {name} returned.", actors=[canon], withheld={})
    assert objects["threat-actor", canon].aliases == [name]
    assert _rows(ledger)[0]["sentence"] == f"{name} returned."


# ── Point 4: a spelling inside a URL, a part of another name ──────────────────

def test_spelling_inside_a_url_is_refused():
    _, objects, ledger = _build("The payload came from https://Cozy Bear/x.", actors=["APT29"], withheld={})
    assert "aliases" not in objects["threat-actor", "APT29"]
    assert [e["reason"] for e in _rows(ledger)] == ["in_url"]


def test_a_later_valid_occurrence_counts_after_a_url_occurrence():
    _, objects, ledger = _build("The payload came from https://Cozy Bear/x. Cozy Bear was named later.",
                                actors=["APT29"], withheld={})
    assert objects["threat-actor", "APT29"].aliases == ["Cozy Bear"]
    assert _rows(ledger)[0]["sentence"] == "Cozy Bear was named later."


@pytest.mark.parametrize("text", ["Cozy Bear/APT29 was active.", "APT29 (Cozy Bear) was active."])
def test_slash_and_parenthesis_still_attest(text):
    _, objects, _ = _build(text, actors=["APT29"], withheld={})
    assert objects["threat-actor", "APT29"].aliases == ["Cozy Bear"]


def test_longer_name_of_another_object_does_not_attest_alone():
    _, objects, ledger = _build("Cozy Bear Loader was used.", actors=["APT29"],
                                malware=["Cozy Bear Loader"], withheld={})
    assert "aliases" not in objects["threat-actor", "APT29"]
    assert [e["reason"] for e in _rows(ledger)] == ["part_of_other_name"]


def test_free_occurrence_attests_beside_a_longer_name_of_another_object():
    _, objects, ledger = _build("Cozy Bear Loader was used. Cozy Bear was named.",
                                actors=["APT29"], malware=["Cozy Bear Loader"], withheld={})
    assert objects["threat-actor", "APT29"].aliases == ["Cozy Bear"]
    assert _rows(ledger)[0]["sentence"] == "Cozy Bear was named."


# ── Refused identifiers, generic words, rejected and held names ───────────────

def test_attack_identifier_in_text_is_refused():
    _, objects, ledger = _build("APT34 (G0049) was active.", actors=["APT34"], withheld={})
    assert objects["threat-actor", "OilRig"].aliases == ["APT34"]
    assert {e["value"]: e["reason"] for e in _rows(ledger) if e["outcome"] == "refused"} == {
        "G0049": "attack_identifier"}


def test_rejected_and_held_names_are_never_aliases():
    text = "APT29 was seen with Midnight Blizzard and Cozy Bear."
    _, objects, ledger = _build(text, actors=["APT29"], withheld={
        "midnight blizzard": "rejected_by_analyst", "COZY BEAR": "held_for_review",
    })
    assert "aliases" not in objects["threat-actor", "APT29"]
    assert {(e["value"], e["reason"]) for e in _rows(ledger)} == {
        ("Midnight Blizzard", "rejected_by_analyst"), ("Cozy Bear", "held_for_review"),
    }


def test_held_row_kept_by_stage4_is_refused_even_without_snapshot():
    review = [EntityTypeReview(name="Cozy Bear", entity_type="threat_actor", verified_type=None)]
    _, objects, ledger = _build("APT29 was seen with Cozy Bear.", actors=["APT29"], review=review)
    assert "aliases" not in objects["threat-actor", "APT29"]
    assert [(e["value"], e["reason"]) for e in _rows(ledger)] == [("Cozy Bear", "held_for_review")]


def test_report_cannot_impose_an_alias_with_aka():
    _, objects, ledger = _build("APT29 (aka Mandiant) was active.", actors=["APT29"], withheld={})
    assert "aliases" not in objects["threat-actor", "APT29"]
    assert _rows(ledger) == []


# ── Other objects of the bundle, the baseline included ────────────────────────

def test_baseline_object_alias_refuses_the_same_spelling():
    # Software, not an actor: an actor alias of the same family would merge into the
    # baseline object (named keys), which is a different and existing behaviour.
    other = stix2.Malware(name="Cozy Bear Kit", is_family=True, aliases=["Cozy Bear"])
    original = json.loads(stix2.Bundle(other).serialize())
    index, _, _ = baseline_stix.intake(json.dumps(original).encode(), validate=False)
    build = baseline_stix.BaselineBuild(index=index, objects={other.id: original["objects"][0]})
    _, objects, ledger = _build("Cozy Bear was named.", actors=["APT29"], baseline=build, withheld={})
    assert "aliases" not in objects["threat-actor", "APT29"]
    assert [e["reason"] for e in _rows(ledger)] == ["other_object_name"]


def test_baseline_keeps_its_aliases_and_generated_objects_gain_theirs():
    keeper = stix2.Malware(name="Baseline Family", is_family=True, aliases=["Existing Name"])
    original = json.loads(stix2.Bundle(keeper).serialize())
    index, _, _ = baseline_stix.intake(json.dumps(original).encode(), validate=False)
    assert index
    build = baseline_stix.BaselineBuild(index=index, objects={keeper.id: original["objects"][0]})
    _, objects, ledger = _build("Baseline Family was used. Cozy Bear was named.",
                                actors=["APT29"], malware=["Baseline Family"],
                                baseline=build, withheld={})
    assert objects["malware", "Baseline Family"].serialize() == keeper.serialize()
    assert objects["threat-actor", "APT29"].aliases == ["Cozy Bear"]
    assert {row["stix_id"] for row in _rows(ledger)} == {objects["threat-actor", "APT29"].id}


# ── The cap, the three domains, Stage 5 ───────────────────────────────────────

def test_alias_cap_refuses_the_overflow(monkeypatch):
    monkeypatch.setattr(object_aliases, "MAX_OBJECT_ALIASES", 1)
    _, objects, ledger = _build("APT34 and Cobalt Gypsy were seen.", actors=["APT34"], withheld={})
    assert objects["threat-actor", "OilRig"].aliases == ["APT34"]
    refused = {e["value"]: e["reason"] for e in _rows(ledger) if e["outcome"] == "refused"}
    assert refused == {"Cobalt Gypsy": "alias_limit"}


@pytest.mark.parametrize("row, canonical", [
    ("Cozy Bear", "APT29"),                                  # Enterprise
    ("Ghost Push", "Gooligan"),                              # Mobile
    ("PIPEDREAM", "INCONTROLLER"),                           # ICS
])
def test_attack_domains(row, canonical):
    actors = [row] if canonical == "APT29" else []
    malware = [] if actors else [row]
    _, objects, _ = _build(f"{row} was detected.", actors=actors, malware=malware, withheld={})
    obj = objects["threat-actor" if actors else "malware", canonical]
    assert obj.aliases == [row]


def test_stage5_validates_aliases_and_never_emits_an_empty_list():
    bundle, objects, _ = _build("Cozy Bear was named. Mimikatz ran.", actors=["APT29"],
                                tools=["Mimikatz"], withheld={})
    assert objects["threat-actor", "APT29"].aliases == ["Cozy Bear"]
    assert "aliases" not in objects["tool", "Mimikatz"]
    verdict = validate_bundle(bundle.serialize())
    assert verdict.status == VALIDATED, verdict.errors


def test_row_with_a_control_character_is_refused_as_invisible():
    # "Cozy Bear\x85" is an ATT&CK spelling once stripped of its trailing control.
    _, objects, ledger = _build("APT29 was active.", actors=["APT29", "Cozy Bear\x85"], withheld={})
    assert "aliases" not in objects["threat-actor", "APT29"]
    assert [e["reason"] for e in _rows(ledger)] == ["invisible_characters"]


# ── Growth: linear in the report, bounded per object ──────────────────────────

def test_hostile_text_has_bounded_growth():
    actor = stix2.ThreatActor(name="APT29")
    hostile = "APT29 (NOBELIUM, Cozy Bear, Bidi‮Name) Cozy Bear/NOBELIUM. " * 20_000
    times = []
    for length in (10_000, 100_000, 1_000_000):
        samples = []
        for _ in range(3):
            ledger = MappingLedger()
            started = perf_counter()
            aliases = object_aliases.collect_object_aliases(
                [actor], {actor.id: {"APT29"}}, hostile[:length], ledger,
                skip_ids=(), withheld_entities={})
            samples.append(perf_counter() - started)
            assert aliases == {actor.id: ["Cozy Bear", "NOBELIUM"]}
            assert len(ledger.object_aliases) == 2
        times.append(median(samples))
    assert times[1] < 30 * times[0] and times[2] < 30 * times[1], times
