"""Object aliases through Stage 4 and validation through Stage 5 (#975, lot 1).

Each guard of pipeline/object_aliases.py has one test. Most drive report text
through build_stix_bundle; the others call collect_object_aliases directly: the
growth and blocker-scan probes, a row with inner spaces, a spelling covered by two
objects, case variants of one row, and an object that already has aliases. The
source "aka" construction is not read at all.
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
from pipeline.aliases import alias_surface_forms, attack_ids_for_surface, mitre_id_for
from pipeline.bundle_ledger import MappingLedger
from pipeline.gazetteer_policy import decisions
from pipeline.stage3_llm import EntityTypeReview, LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle
from pipeline.stage4b_graph_completion import complete_graph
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
    actor = objects["intrusion-set", "APT29"]
    # ADR-0141: APT29 is a gazetteer group (G0016) — the object is an
    # intrusion-set under its own deterministic id, and the relationship
    # points at it.
    assert actor.id == stix_ids.named_object_id("intrusion-set", "APT29")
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
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert [(e["value"], e["reason"]) for e in _rows(ledger)] == [("Cozy Bear", "not_checked")]


def test_report_spelling_of_canonical_row_is_published_with_empty_snapshot():
    _, objects, ledger = _build("Cozy Bear used Test Loader.", actors=["APT29"],
                                malware=["Test Loader"], withheld={})
    assert objects["intrusion-set", "APT29"].aliases == ["Cozy Bear"]
    assert _rows(ledger)[0]["sentence"] == "Cozy Bear used Test Loader."
    assert _rows(ledger)[0]["outcome"] == "emitted"


# ── E2: two rows of one identity are one object ────────────────────────────────

@pytest.mark.parametrize("text,source", [
    ("APT34 (aka OilRig) appeared in the telemetry.", "attack_text"),
    ("", "attack_row"),
])
def test_apt34_and_oilrig_are_one_object(text, source):
    _, objects, ledger = _build(text, actors=["APT34", "OilRig"])
    (actor,) = [obj for (kind, _), obj in objects.items() if kind == "intrusion-set"]
    assert set([actor.name, *actor.aliases]) == {"APT34", "OilRig"}
    assert _rows(ledger)[0]["source"] == source


# ── E3: an ambiguous form is never an alias ────────────────────────────────────

def test_snake_does_not_cross_actor_and_malware():
    # "Snake" is a generic word of the policy lists: refused as such, for both objects.
    _, objects, ledger = _build("The report names Snake, Turla and Uroburos.",
                                actors=["Snake"], malware=["Snake"], withheld={})
    assert "aliases" not in objects["intrusion-set", "Turla"]
    assert "aliases" not in objects["malware", "Uroburos"]
    # ADR-0141: the "Snake" actor row resolves to Turla (G0010), an intrusion-set.
    assert {(e["stix_id"].split("--")[0], e["reason"]) for e in _rows(ledger)} == {
        ("intrusion-set", "generic_or_short"), ("malware", "generic_or_short"),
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


# ADR-0141: every gazetteer threat_actor entry carries a group id (G…), so a
# gazetteer actor ships as an intrusion-set.
_LIST = {"threat_actor": ("actors", "intrusion-set"), "malware": ("malware", "malware"),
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
    assert objects["intrusion-set", "APT29"].aliases == ["cozy BEAR"]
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
    assert "aliases" not in objects["intrusion-set", canon]
    assert [(e["value"], e["reason"]) for e in _rows(ledger)] == [(text[:len(name)], "not_nfkc")]


def test_a_plain_occurrence_after_a_lookalike_counts():
    canon, name = _lookalike_case()
    i = name.lower().index("k")
    lookalike = name[:i] + "K" + name[i + 1:]
    _, objects, ledger = _build(f"{lookalike} was active. {name} returned.", actors=[canon], withheld={})
    assert objects["intrusion-set", canon].aliases == [name]
    assert _rows(ledger)[0]["sentence"] == f"{name} returned."


# ── Point 4: a spelling inside a URL, a part of another name ──────────────────

def test_spelling_inside_a_url_is_refused():
    _, objects, ledger = _build("The payload came from https://Cozy Bear/x.", actors=["APT29"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert [e["reason"] for e in _rows(ledger)] == ["in_url"]


def test_a_later_valid_occurrence_counts_after_a_url_occurrence():
    _, objects, ledger = _build("The payload came from https://Cozy Bear/x. Cozy Bear was named later.",
                                actors=["APT29"], withheld={})
    assert objects["intrusion-set", "APT29"].aliases == ["Cozy Bear"]
    assert _rows(ledger)[0]["sentence"] == "Cozy Bear was named later."


@pytest.mark.parametrize("text", ["Cozy Bear/APT29 was active.", "APT29 (Cozy Bear) was active."])
def test_slash_and_parenthesis_still_attest(text):
    _, objects, _ = _build(text, actors=["APT29"], withheld={})
    assert objects["intrusion-set", "APT29"].aliases == ["Cozy Bear"]


def test_longer_name_of_another_object_does_not_attest_alone():
    _, objects, ledger = _build("Cozy Bear Loader was used.", actors=["APT29"],
                                malware=["Cozy Bear Loader"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert [e["reason"] for e in _rows(ledger)] == ["part_of_other_name"]


def test_free_occurrence_attests_beside_a_longer_name_of_another_object():
    _, objects, ledger = _build("Cozy Bear Loader was used. Cozy Bear was named.",
                                actors=["APT29"], malware=["Cozy Bear Loader"], withheld={})
    assert objects["intrusion-set", "APT29"].aliases == ["Cozy Bear"]
    assert _rows(ledger)[0]["sentence"] == "Cozy Bear was named."


# ── Refused identifiers, generic words, rejected and held names ───────────────

def test_attack_identifier_in_text_is_refused():
    _, objects, ledger = _build("APT34 (G0049) was active.", actors=["APT34"], withheld={})
    assert objects["intrusion-set", "OilRig"].aliases == ["APT34"]
    assert {e["value"]: e["reason"] for e in _rows(ledger) if e["outcome"] == "refused"} == {
        "G0049": "attack_identifier"}


def test_rejected_and_held_names_are_never_aliases():
    text = "APT29 was seen with Midnight Blizzard and Cozy Bear."
    _, objects, ledger = _build(text, actors=["APT29"], withheld={
        "midnight blizzard": "rejected_by_analyst", "COZY BEAR": "held_for_review",
    })
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert {(e["value"], e["reason"]) for e in _rows(ledger)} == {
        ("Midnight Blizzard", "rejected_by_analyst"), ("Cozy Bear", "held_for_review"),
    }


def test_held_row_kept_by_stage4_is_refused_even_without_snapshot():
    review = [EntityTypeReview(name="Cozy Bear", entity_type="threat_actor", verified_type=None)]
    _, objects, ledger = _build("APT29 was seen with Cozy Bear.", actors=["APT29"], review=review)
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert [(e["value"], e["reason"]) for e in _rows(ledger)] == [("Cozy Bear", "held_for_review")]


def test_report_cannot_impose_an_alias_with_aka():
    _, objects, ledger = _build("APT29 (aka Mandiant) was active.", actors=["APT29"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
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
    assert "aliases" not in objects["intrusion-set", "APT29"]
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
    assert objects["intrusion-set", "APT29"].aliases == ["Cozy Bear"]
    assert {row["stix_id"] for row in _rows(ledger)} == {objects["intrusion-set", "APT29"].id}


# ── The cap, the three domains, Stage 5 ───────────────────────────────────────

def test_alias_cap_refuses_the_overflow(monkeypatch):
    monkeypatch.setattr(object_aliases, "MAX_OBJECT_ALIASES", 1)
    _, objects, ledger = _build("APT34 and Cobalt Gypsy were seen.", actors=["APT34"], withheld={})
    assert objects["intrusion-set", "OilRig"].aliases == ["APT34"]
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
    obj = objects["intrusion-set" if actors else "malware", canonical]
    assert obj.aliases == [row]


def test_stage5_validates_aliases_and_never_emits_an_empty_list():
    bundle, objects, _ = _build("Cozy Bear was named. Mimikatz ran.", actors=["APT29"],
                                tools=["Mimikatz"], withheld={})
    assert objects["intrusion-set", "APT29"].aliases == ["Cozy Bear"]
    assert "aliases" not in objects["tool", "Mimikatz"]
    verdict = validate_bundle(bundle.serialize())
    assert verdict.status == VALIDATED, verdict.errors


def test_row_with_a_control_character_is_refused_as_invisible():
    # "Cozy Bear\x85" is an ATT&CK spelling once stripped of its trailing control.
    _, objects, ledger = _build("APT29 was active.", actors=["APT29", "Cozy Bear\x85"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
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


# ── Review round 2 (#975): regressions, then one test for each guard without one ──

def _blocker_run(n: int) -> float:
    """One sentence with n names of another object ("Turla Ransomware") and 4n bare "Turla"."""
    turla = stix2.ThreatActor(name="Turla", id="threat-actor--00000000-0000-4000-8000-000000000010")
    ransomware = stix2.Malware(name="Turla Ransomware", is_family=True,
                               id="malware--00000000-0000-4000-8000-000000000011")
    text = "Turla Ransomware " * n + "Turla " * (4 * n)
    started = perf_counter()
    object_aliases.collect_object_aliases([turla, ransomware], {turla.id: {"Turla"}}, text, MappingLedger(),
                                          skip_ids=(), withheld_entities={})
    return perf_counter() - started


def test_blocker_scan_is_linear_in_the_occurrences():
    small = min(_blocker_run(500) for _ in range(2))
    large = min(_blocker_run(2000) for _ in range(2))
    # 4x the text: linear is about 4x; the quadratic scan measured about 13x at HEAD.
    assert large < 8 * small, (small, large)


def test_ledger_sentence_is_a_window_around_the_spelling():
    text = "word " * 20_000 + "Cozy Bear was named " + "word " * 20_000 + "end"
    _, _, ledger = _build(text, actors=["APT29"], withheld={})
    (entry,) = _rows(ledger)
    assert entry["value"] == "Cozy Bear" and entry["outcome"] == "emitted"
    assert entry["sentence"].startswith("...") and entry["sentence"].endswith("...")
    assert "Cozy Bear was named" in entry["sentence"]
    assert len(entry["sentence"]) <= 2 * object_aliases.SENTENCE_CAP + len("Cozy Bear") + 6


def test_every_ledger_sentence_stays_within_the_window():
    # Many spellings in one sentence: a size bound per entry, not a bound on the whole ledger
    # (a short report with 27 entries cannot be 5 times smaller than its entries' windows).
    names = ["APT29", "APT28", "APT1", "APT3", "APT32", "APT33", "APT34", "APT37", "APT38", "APT41",
             "Lazarus Group", "Turla", "Sandworm Team", "OceanLotus", "Kimsuky", "MuddyWater",
             "Gamaredon Group", "FIN7", "FIN8", "Carbanak", "Winnti Group", "Equation Group",
             "Dragonfly", "Machete", "Ke3chang", "Naikon", "Tick", "BlackTech", "Transparent Tribe",
             "Patchwork"]
    spellings = []
    for name in names:
        for form in sorted(alias_surface_forms(name, "threat-actor")):
            if form != name.lower() and form.isascii() and len(form) > 4 and attack_ids_for_surface(form):
                spellings.append(form)
                break
    text = " ".join(f"{s} was seen with infrastructure {i}," for i, s in enumerate(spellings)) + " end"
    _, _, ledger = _build(text, actors=names, withheld={})
    entries = [e for e in _rows(ledger) if e["source"] == "attack_text"]
    assert len(entries) >= 10, entries[:2]
    for entry in entries:
        assert entry["value"] in entry["sentence"], entry
        assert len(entry["sentence"]) <= 2 * object_aliases.SENTENCE_CAP + len(entry["value"]) + 6, entry


def test_row_name_is_published_as_it_ships():
    _, objects, ledger = _build("APT29 was active.", actors=["APT29", " Cozy Bear "], withheld={})
    assert _aliases(objects, "intrusion-set", "APT29") == ["Cozy Bear"]
    assert [(e["value"], e["source"]) for e in _rows(ledger)] == [("Cozy Bear", "attack_row")]


def test_row_name_equal_to_the_object_name_is_not_an_alias():
    _, objects, ledger = _build("APT29 was active.", actors=["APT29", " APT29 "], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert _rows(ledger) == []


def test_row_inner_runs_of_spaces_are_collapsed_in_the_published_name():
    # Stage 4 cannot attach " Cozy   Bear " to APT29 (its lookup strips and lowercases only), so
    # this is reached by a caller that passes the row names itself.
    actor = stix2.ThreatActor(name="APT29", id="threat-actor--00000000-0000-4000-8000-000000000020")
    result = object_aliases.collect_object_aliases(
        [actor], {actor.id: {" Cozy   Bear "}}, "APT29 was active.", MappingLedger(),
        skip_ids=(), withheld_entities={})
    assert result == {actor.id: ["Cozy Bear"]}


def test_other_object_name_up_to_punctuation_refuses_the_alias():
    # "Cozy-Bear" is another actor of the bundle. "Cozy Bear" is the same string once punctuation,
    # hyphens and spaces are dropped, the key Stage 4b merges names on.
    _, objects, ledger = _build("APT29 and Cozy Bear were seen; Cozy-Bear too.",
                                actors=["APT29", "Cozy-Bear"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert [(e["value"], e["reason"]) for e in _rows(ledger)] == [("Cozy Bear", "other_object_name")]


def test_wider_key_is_case_and_compatibility_insensitive_and_empty_names_do_not_match():
    assert object_aliases._wide("Ｃｏｚｙ-Ｂｅａｒ") == object_aliases._wide("Cozy Bear")
    assert object_aliases._wide("—") == object_aliases._wide("—")
    assert object_aliases._wide("—") != object_aliases._wide("…")


def test_new_alias_does_not_merge_two_objects_in_stage_4b():
    # Stage 4b alias completion is off by default; with it on, the new aliases must not merge objects.
    bundle, _, _ = _build("APT29 and Cozy-Bear were seen.", actors=["APT29", "Cozy Bear", "Cozy-Bear"],
                          withheld={})
    objects = [o for o in bundle.objects if o.type != "marking-definition"]
    complete_graph(objects, policy={"completion": {"alias": True}},
                   report_text="APT29 and Cozy-Bear were seen.")
    # ADR-0141: APT29 ships as an intrusion-set (G0016); "Cozy-Bear" is no
    # gazetteer group and stays a threat-actor — one actor family, two objects.
    actors = [o for o in objects if o.get("type") in ("threat-actor", "intrusion-set")]
    assert len(actors) == 2, [(a.get("type"), a.get("name"), a.get("aliases")) for a in actors]


def test_legitimate_aliases_of_apt29_still_ship_and_survive_stage_4b():
    bundle, objects, _ = _build("Midnight Blizzard, Cozy Bear and NOBELIUM were seen.", actors=["APT29"],
                                withheld={})
    assert _aliases(objects, "intrusion-set", "APT29") == ["Cozy Bear", "Midnight Blizzard", "NOBELIUM"]
    shipped = [o for o in bundle.objects if o.type != "marking-definition"]
    complete_graph(shipped, policy={"completion": {"alias": True}},
                   report_text="Midnight Blizzard, Cozy Bear and NOBELIUM were seen.")
    actors = [o for o in shipped if o.get("type") == "intrusion-set"]
    assert len(actors) == 1 and actors[0].name == "APT29"


def test_aliases_are_listed_alphabetically():
    # Generated objects start without aliases, and the forms are visited in sorted order.
    _, objects, _ = _build("Midnight Blizzard, Cozy Bear and NOBELIUM were seen.", actors=["APT29"],
                           withheld={})
    assert _aliases(objects, "intrusion-set", "APT29") == sorted(_aliases(objects, "intrusion-set", "APT29"))


# One test per guard of pipeline/object_aliases.py that had none. Each is removed in a copy
# by the mutation run (scratchpad) and must then fail.

def test_row_name_with_a_look_alike_letter_is_refused_as_not_nfkc():
    canon, name = _lookalike_case()
    i = name.lower().index("k")
    row = name[:i] + "K" + name[i + 1:]     # KELVIN SIGN in the row
    _, objects, ledger = _build("The actor was active.", actors=[row], withheld={})
    assert "aliases" not in objects["intrusion-set", canon]
    assert [(e["value"], e["reason"]) for e in _rows(ledger)] == [(row, "not_nfkc")]


def test_spelling_covered_by_the_object_and_another_name_is_part_of_that_name():
    # "Cozy Bear Loader" is a longer name of APT29 itself and of a malware: the spelling in it is
    # part of another object's name, whichever of the two holds it.
    actor = stix2.ThreatActor(name="APT29", aliases=["Cozy Bear Loader"],
                              id="threat-actor--00000000-0000-4000-8000-000000000030")
    loader = stix2.Malware(name="Cozy Bear Loader", is_family=True,
                           id="malware--00000000-0000-4000-8000-000000000031")
    ledger = MappingLedger()
    result = object_aliases.collect_object_aliases(
        [actor, loader], {actor.id: {"APT29"}}, "Cozy Bear Loader was used.", ledger,
        skip_ids=(), withheld_entities={})
    assert result == {}
    assert [e["reason"] for e in ledger.object_aliases] == ["part_of_other_name"]


def test_name_next_to_a_zero_width_space_is_not_a_whole_word():
    _, objects, ledger = _build("Cozy Bear​ was named.", actors=["APT29"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert _rows(ledger) == []


def test_name_joined_by_a_hyphen_is_not_a_whole_word():
    _, objects, ledger = _build("Cozy Bear-Loader was used.", actors=["APT29"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert _rows(ledger) == []


def test_name_followed_by_a_file_extension_dot_is_not_a_whole_word():
    _, objects, ledger = _build("The dropper Cozy Bear.exe ran.", actors=["APT29"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert _rows(ledger) == []
    _, objects, _ = _build("The actor was Cozy Bear. It ran.", actors=["APT29"], withheld={})
    assert _aliases(objects, "intrusion-set", "APT29") == ["Cozy Bear"]


def test_control_separator_u001c_does_not_join_two_words():
    _, objects, ledger = _build("Cozy\x1cBear was named.", actors=["APT29"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert _rows(ledger) == []


def test_rejected_baseline_names_are_withheld_without_a_snapshot():
    other = stix2.Malware(name="Midnight Blizzard", is_family=True)
    original = json.loads(stix2.Bundle(other).serialize())
    index, _, _ = baseline_stix.intake(json.dumps(original).encode(), validate=False)
    build = baseline_stix.BaselineBuild(index=index, objects={other.id: original["objects"][0]},
                                        excluded=frozenset({other.id}))
    _, objects, ledger = _build("APT29 was seen with Midnight Blizzard.", actors=["APT29"],
                                baseline=build, withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert [(e["value"], e["reason"]) for e in _rows(ledger)] == [("Midnight Blizzard", "rejected_by_analyst")]


def test_longer_name_span_begins_and_ends_on_word_boundaries():
    # "Cozy Bear Loaders" does not contain the whole name "Cozy Bear Loader": the Cozy Bear is free.
    _, objects, ledger = _build("Cozy Bear Loaders was used.", actors=["APT29"],
                                malware=["Cozy Bear Loader"], withheld={})
    assert _aliases(objects, "intrusion-set", "APT29") == ["Cozy Bear"]
    assert _rows(ledger)[0]["sentence"] == "Cozy Bear Loaders was used."


def test_spelling_inside_a_longer_word_is_not_a_whole_word():
    _, objects, ledger = _build("XCozy Bear was seen.", actors=["APT29"], withheld={})
    assert "aliases" not in objects["intrusion-set", "APT29"]
    assert _rows(ledger) == []


# ── Finalize path: re_run_final_stages after rejections, holds and decisions (api/worker.py) ──

def test_finalize_publishes_no_rejected_or_held_spelling_and_is_stable(temp_db, monkeypatch):
    import api.worker as worker
    from api.paths import uploads_dir

    uploads_dir().mkdir(parents=True, exist_ok=True)
    ts = temp_db.now_iso()
    text = "APT29 (aka Mandiant) used Cozy Bear, Midnight Blizzard and NOBELIUM. Cozy Bear was seen again."
    with temp_db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, pipeline_mode, report_text, created_at, "
                     "updated_at) VALUES (?,?,?,?,?,?,?)", ("j1", "r.txt", "reviewing", "full", text, ts, ts))
        # e2: an edit with surrounding spaces (Stage 4 attaches only such a row to APT29; inner runs
        # make a separate object, a pre-existing behaviour of its name lookup, see the report).
        rows = [("e1", "APT29", 1, None), ("e2", "  Cozy Bear  ", 1, None),
                ("e3", "Midnight Blizzard", 0, None), ("e4", "NOBELIUM", None, "held for review")]
        for rid, value, accepted, held in rows:
            conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, held_reason, source) "
                         "VALUES (?,?,?,?,?,?,?)", (rid, "j1", value, "threat_actor", accepted, held, "llm"))
        conn.commit()

    built = []
    real = worker.build_bundle

    def spy(*args, **kwargs):
        bundle = real(*args, **kwargs)
        built.append(bundle)
        return bundle

    monkeypatch.setattr(worker, "build_bundle", spy)

    def actors_after_two_rebuilds():
        start = len(built)
        worker.re_run_final_stages("j1", quick=True)
        worker.re_run_final_stages("j1", quick=True)
        assert len(built) == start + 2, "the finalize path did not build a bundle"
        first, second = (
            [(o["name"], list(o.get("aliases", []))) for o in b.objects if o["type"] == "intrusion-set"]
            for b in built[start:])
        assert first == second                               # the same from one rebuild to the next
        return first

    # Rejected (Midnight Blizzard) and held (NOBELIUM): neither is an alias, though the report writes both.
    assert actors_after_two_rebuilds() == [("APT29", ["Cozy Bear"])]
    # The analyst accepts the held row: it ships, and its spelling is an alias.
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE entities SET accepted=1, held_reason=NULL WHERE id='e4'")
        conn.commit()
    assert actors_after_two_rebuilds() == [("APT29", ["Cozy Bear", "NOBELIUM"])]
    # The analyst merges NOBELIUM into APT29: the absorbed row is deleted, so no row withholds the
    # spelling any more, and the report writes it: it is published (the worker passes the names).
    with temp_db.get_conn() as conn:
        conn.execute("DELETE FROM entities WHERE id='e4'")
        conn.commit()
    assert actors_after_two_rebuilds() == [("APT29", ["Cozy Bear", "NOBELIUM"])]
    assert all("Midnight Blizzard" not in a and "Mandiant" not in a
               for _, aliases in actors_after_two_rebuilds() for a in aliases)


# ── Verification of e1d6ea2e: case variants of one row, and the order of preset aliases ──

@pytest.mark.parametrize("rows", [["BRIAR", "briar"], ["briar", "BRIAR"]])
def test_case_variant_rows_keep_the_capitalised_spelling(rows):
    # "briar" is a CASE form: refused unless capitalised. Whatever the order of the rows, the
    # capitalised spelling is the one proposed.
    mal = stix2.Malware(name="Mandrake", is_family=True, id=MALWARE_ID)
    result = object_aliases.collect_object_aliases(
        [mal], {MALWARE_ID: rows}, "Mandrake was active.", MappingLedger(),
        skip_ids=(), withheld_entities={})
    assert result == {MALWARE_ID: ["BRIAR"]}


@pytest.mark.parametrize("rows", [["BRIAR", "briar"], ["briar", "BRIAR"]])
def test_case_variant_rows_keep_the_capitalised_spelling_through_stage_4(rows):
    bundle = build_stix_bundle(
        [], LLMEnrichmentResult(malware_families=rows), "Case variants",
        report_text="Mandrake was active.", ledger=MappingLedger(), graph_completion=False,
        withheld_entity_names={})
    (mandrake,) = [o for o in bundle.objects if o.get("type") == "malware" and o.get("name") == "Mandrake"]
    assert mandrake.get("aliases") == ["BRIAR"]


def test_preset_aliases_are_listed_in_sorted_order():
    # An object that already carries aliases gets its new ones in the same sorted list.
    actor = stix2.ThreatActor(name="APT29", id=ID, aliases=["Zebra"])
    result = object_aliases.collect_object_aliases(
        [actor], {ID: {"APT29"}}, "Cozy Bear and NOBELIUM were named.", MappingLedger(),
        skip_ids=(), withheld_entities={})
    assert result == {ID: ["Cozy Bear", "NOBELIUM", "Zebra"]}


MALWARE_ID = "malware--00000000-0000-4000-8000-0000000000bb"
ID = "threat-actor--00000000-0000-4000-8000-0000000000aa"
