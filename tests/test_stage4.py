import pytest
import stix2

from models.schemas import EntityType, RawEntity
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult, RelationshipExtracted, TTPExtracted
from pipeline.stage4_stix_mapping import (
    _entity_to_sdo,
    _NameIndex,
    _technique_identity,
    build_stix_bundle,
    verify_ioc_coverage,
)


def _make_minimal_llm_result() -> LLMEnrichmentResult:
    return LLMEnrichmentResult(
        threat_actors=["APT29"],
        malware_families=["WellMess"],
        tools=["Cobalt Strike"],
        ttps=[TTPExtracted(technique_name="Spearphishing Attachment", mitre_id="T1566.001")],
        relationships=[
            RelationshipExtracted(
                source_value="APT29",
                relationship_type="uses",
                target_value="WellMess",
                confidence=0.9,
            )
        ],
        targeted_sectors=["government"],
        targeted_countries=["France"],
        campaign_name=None,
    )


def test_alias_actors_merge_into_one_sdo():
    """Two aliases of the same MITRE group (APT34 / OilRig, G0049) must collapse
    into a single ThreatActor SDO — the Option B pipeline merge."""
    llm = LLMEnrichmentResult(threat_actors=["APT34", "OilRig"])
    bundle = build_stix_bundle([], llm, "alias_merge")
    # ADR-0142: OilRig/APT34 is an ATT&CK group (G0049) → one intrusion-set.
    actors = [o for o in bundle.objects if getattr(o, "type", "") == "intrusion-set"]
    assert len(actors) == 1, f"expected 1 merged actor, got {[a.name for a in actors]}"
    assert actors[0].name == "OilRig"   # canonical name wins


def test_relationship_resolves_via_alias():
    """A relationship that names the actor by an alias (APT34) resolves to the
    canonical node (OilRig), producing a real edge — not a dropped one."""
    llm = LLMEnrichmentResult(
        threat_actors=["OilRig"],
        malware_families=["WellMess"],
        relationships=[
            RelationshipExtracted(
                source_value="APT34",              # alias, not the emitted canonical
                relationship_type="uses",
                target_value="WellMess",
                confidence=0.9,
            )
        ],
    )
    bundle = build_stix_bundle([], llm, "alias_rel")
    actors = [o for o in bundle.objects if getattr(o, "type", "") == "intrusion-set"]
    rels = [o for o in bundle.objects if getattr(o, "type", "") == "relationship"]
    assert len(actors) == 1
    assert any(r.source_ref == actors[0].id for r in rels), "alias edge should resolve"


def _dated_llm(*times):
    from pipeline.temporal import TemporalAssertion
    return LLMEnrichmentResult(
        threat_actors=["APT29"],
        malware_families=["WellMess"],
        relationships=[RelationshipExtracted(
            source_value="APT29", relationship_type="uses", target_value="WellMess",
            confidence=0.9,
            evidence_text="APT29 used WellMess between November 2022 and March 2023.",
            times=[TemporalAssertion(**t) for t in times],
        )],
    )


def _only_rel(bundle):
    return next(o for o in bundle.objects if getattr(o, "type", "") == "relationship")


def test_confidence_is_rounded_not_truncated():
    # 0.57 * 100 is 56.99999999999999 in floats: int() would ship 56.
    from pipeline.stage4_stix_mapping import _add_relationship

    llm = LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["WellMess"],
        relationships=[RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                             target_value="WellMess", confidence=0.57)],
    )
    assert _only_rel(build_stix_bundle([], llm, "r")).confidence == 57

    actor, malware = stix2.ThreatActor(name="APT29"), stix2.Malware(name="WellMess", is_family=True)
    assert _add_relationship([], actor, "uses", malware, confidence=0.57).confidence == 57


def test_month_precision_dates_ship_as_assertions_not_native_bounds():
    """ADR-0063 §7, `faithful` (the default): a verified month is carried in
    x_temporal_assertions and never padded into start_time / stop_time."""
    bundle = build_stix_bundle([], _dated_llm(
        {"role": "start", "time_text": "between November 2022", "value": "2022-11",
         "precision": "month", "status": "verified"},
        {"role": "end", "time_text": "March 2023", "value": "2023-03",
         "precision": "month", "status": "verified"},
    ), "temporal")
    rel = _only_rel(bundle)
    assert "start_time" not in rel and "stop_time" not in rel
    assert [(a["role"], a["value"], a["precision"]) for a in rel.x_temporal_assertions] == [
        ("start", "2022-11", "month"), ("end", "2023-03", "month")]
    assert rel.x_evidence_text == "APT29 used WellMess between November 2022 and March 2023."
    # The quote is also the first thing the description shows, with the reason (ADR-0093).
    assert "> APT29 used WellMess between November 2022 and March 2023." in rel.description
    assert "**Why:**" in rel.description


def test_a_verified_instant_fills_the_native_bound():
    from datetime import datetime, timezone
    bundle = build_stix_bundle([], _dated_llm(
        {"role": "start", "time_text": "2022-11-04T10:00:00Z", "value": "2022-11-04T10:00:00+00:00",
         "precision": "instant", "status": "verified"},
    ), "temporal")
    rel = _only_rel(bundle)
    assert rel.start_time == datetime(2022, 11, 4, 10, tzinfo=timezone.utc)
    assert rel.x_temporal_assertions[0]["native"] == "start_time"


def test_day_mode_projects_a_verified_day_and_says_so():
    from datetime import datetime, timezone
    llm = _dated_llm(
        {"role": "start", "time_text": "on 4 November 2022", "value": "2022-11-04",
         "precision": "day", "status": "verified"},
        {"role": "end", "time_text": "on 1 March 2023", "value": "2023-03-01",
         "precision": "day", "status": "verified"},
    )
    faithful = _only_rel(build_stix_bundle([], llm, "temporal"))
    assert "start_time" not in faithful and "stop_time" not in faithful
    day = _only_rel(build_stix_bundle([], llm, "temporal",
                                      relationship_policy={"temporal_export": {"mode": "day"}}))
    assert day.start_time == datetime(2022, 11, 4, tzinfo=timezone.utc)
    assert day.stop_time == datetime(2023, 3, 1, 23, 59, 59, 999000, tzinfo=timezone.utc)
    assert {a.get("projection") for a in day.x_temporal_assertions} == {"day"}


def test_windows_and_unverified_dates_never_fill_native_bounds():
    llm = _dated_llm(
        {"role": "within", "time_text": "in 2021", "value": "2021", "precision": "year",
         "status": "verified"},
        {"role": "start", "time_text": "03/04/2023", "precision": "day", "status": "ambiguous",
         "alternatives": ["2023-04-03", "2023-03-04"]},
    )
    rel = _only_rel(build_stix_bundle([], llm, "temporal",
                                      relationship_policy={"temporal_export": {"mode": "day"}}))
    assert "start_time" not in rel and "stop_time" not in rel
    assert len(rel.x_temporal_assertions) == 2


def test_a_duplicate_row_adds_its_dates_to_the_edge_and_the_ledger_says_why():
    """ADR-0063 §6 — the second copy of a triple joins the first: both
    dates ship, the edge is emitted once, and each ledger row carries the
    decision for its own date."""
    from pipeline.bundle_ledger import MappingLedger
    from pipeline.temporal import TemporalAssertion
    rel_a = RelationshipExtracted(
        source_value="APT29", relationship_type="uses", target_value="WellMess",
        times=[TemporalAssertion(role="within", time_text="in 2021", value="2021",
                                 precision="year", status="verified")])
    rel_b = rel_a.model_copy(update={"times": [TemporalAssertion(
        role="within", time_text="in 2024", value="2024", precision="year", status="verified")]})
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["WellMess"],
                              relationships=[rel_a, rel_b])
    ledger = MappingLedger()
    bundle = build_stix_bundle([], llm, "temporal", ledger=ledger)
    rels = [o for o in bundle.objects if getattr(o, "type", "") == "relationship"]
    assert len(rels) == 1
    assert sorted(a["value"] for a in rels[0].x_temporal_assertions) == ["2021", "2024"]
    rows = [e for e in ledger.relationships if e["source_value"] == "APT29"]
    assert [e["outcome"] for e in rows] == ["emitted", "merged"]
    for row, year in zip(rows, ("2021", "2024"), strict=True):
        assert [(c["value"], c["outcome"], c["reason"]) for c in row["times"]] == [
            (year, "withheld", "window_role")]
        # A withheld date rewrites nothing: `changes` is what the Graph page
        # paints as a rewritten row.
        assert row["changes"] == []


def test_report_carries_the_source_publication_date_not_a_print_timestamp():
    from pipeline.temporal import Anchor
    llm = _dated_llm()
    report = next(o for o in build_stix_bundle(
        [], llm, "temporal",
        document_anchor=Anchor(value="2024-06-15", source="publication_meta",
                               detail="article:published_time")).objects
        if getattr(o, "type", "") == "report")
    assert report.x_source_published == {"value": "2024-06-15", "source": "publication_meta",
                                          "detail": "article:published_time"}
    printed = next(o for o in build_stix_bundle(
        [], llm, "temporal",
        document_anchor=Anchor(value="2026-09-01", source="file_metadata")).objects
        if getattr(o, "type", "") == "report")
    assert "x_source_published" not in printed


def test_relationship_without_dates_has_no_start_stop_time():
    """No regression: a relationship with no extracted dates must not gain
    start_time/stop_time (and must not error trying to set them to None)."""
    bundle = build_stix_bundle([], _make_minimal_llm_result(), "no_dates")
    rel = next(o for o in bundle.objects if getattr(o, "type", "") == "relationship")
    assert "start_time" not in rel
    assert "stop_time" not in rel


def test_spurious_observable_to_ttp_edge_dropped():
    """An observable (domain) → attack-pattern edge is a type error the LLM
    sometimes emits; Stage 4 must drop it, not emit it as related-to."""
    entities = [RawEntity(value="evil.example.com", entity_type=EntityType.DOMAIN)]
    llm = LLMEnrichmentResult(
        ttps=[TTPExtracted(technique_name="Application Layer Protocol", mitre_id="T1071.001")],
        relationships=[
            RelationshipExtracted(
                source_value="evil.example.com",
                relationship_type="communicates-with",
                target_value="Application Layer Protocol",
                confidence=0.8,
            )
        ],
    )
    bundle = build_stix_bundle(entities, llm, "spurious")
    rels = [o for o in bundle.objects if getattr(o, "type", "") == "relationship"]
    ap = next(o for o in bundle.objects if getattr(o, "type", "") == "attack-pattern")
    dom = next(o for o in bundle.objects if getattr(o, "type", "") == "domain-name")
    assert not any(
        {r.source_ref, r.target_ref} == {ap.id, dom.id} for r in rels
    ), "observable↔attack-pattern edge should be dropped"


def test_valid_actor_uses_ttp_edge_kept():
    """The type guard must NOT drop a legitimate actor uses attack-pattern edge."""
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"],
        ttps=[TTPExtracted(technique_name="Application Layer Protocol", mitre_id="T1071.001")],
        relationships=[
            RelationshipExtracted(
                source_value="APT29",
                relationship_type="uses",
                target_value="Application Layer Protocol",
                confidence=0.9,
            )
        ],
    )
    bundle = build_stix_bundle([], llm, "valid")
    rels = [o for o in bundle.objects if getattr(o, "type", "") == "relationship"]
    assert any(getattr(r, "relationship_type", "") == "uses" for r in rels), \
        "actor→TTP 'uses' edge must survive"


def test_bundle_is_stix_bundle():
    entities = [RawEntity(value="185.220.101.45", entity_type=EntityType.IPV4)]
    bundle = build_stix_bundle(entities, _make_minimal_llm_result(), "test_report")
    assert isinstance(bundle, stix2.Bundle)


def test_bundle_contains_intrusion_set():
    # ADR-0142: APT29 is an ATT&CK group (G0016) → intrusion-set, not threat-actor.
    bundle = build_stix_bundle([], _make_minimal_llm_result(), "test_report")
    types = [obj.get("type") for obj in bundle.objects]
    assert "intrusion-set" in types


def test_bundle_contains_malware():
    bundle = build_stix_bundle([], _make_minimal_llm_result(), "test_report")
    types = [obj.get("type") for obj in bundle.objects]
    assert "malware" in types


def test_bundle_contains_relationship():
    bundle = build_stix_bundle([], _make_minimal_llm_result(), "test_report")
    types = [obj.get("type") for obj in bundle.objects]
    assert "relationship" in types


def test_bundle_contains_attack_pattern():
    bundle = build_stix_bundle([], _make_minimal_llm_result(), "test_report")
    types = [obj.get("type") for obj in bundle.objects]
    assert "attack-pattern" in types


def test_ipv4_becomes_sco():
    entities = [RawEntity(value="1.2.3.4", entity_type=EntityType.IPV4)]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "test")
    types = [obj.get("type") for obj in bundle.objects]
    assert "ipv4-addr" in types


def test_duplicate_input_entities_yield_one_sco():
    """Passing the same IoC twice (e.g. the CLI flattening overlapping chunks)
    must not put two identical-id SCO objects into the bundle."""
    entities = [
        RawEntity(value="1.2.3.4", entity_type=EntityType.IPV4),
        RawEntity(value="1.2.3.4", entity_type=EntityType.IPV4),
    ]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "dup")
    ids = [o.id for o in bundle.objects if hasattr(o, "id")]
    assert len(ids) == len(set(ids)), "duplicate object ids in bundle"
    assert sum(1 for o in bundle.objects if o.get("type") == "ipv4-addr") == 1


def test_asn_becomes_autonomous_system_sco():
    """An 'AS15169' ASN entity must map to an autonomous-system SCO with the
    correct integer number (removeprefix, not lstrip char-set strip)."""
    entities = [RawEntity(value="AS15169", entity_type=EntityType.ASN)]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "test")
    asn = next((o for o in bundle.objects if o.get("type") == "autonomous-system"), None)
    assert asn is not None
    assert asn.number == 15169


def test_discovered_observable_gets_indicator_and_link():
    """A bare IoC must yield SCO + Indicator + based-on relationship."""
    entities = [RawEntity(value="185.225.74.19", entity_type=EntityType.IPV4)]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "test")
    types = [obj.get("type") for obj in bundle.objects]
    assert "ipv4-addr" in types
    assert "indicator" in types
    based_on = [
        o for o in bundle.objects
        if o.get("type") == "relationship" and o.relationship_type == "based-on"
    ]
    assert len(based_on) == 1


def test_no_duplicate_location_identity_sdos():
    """
    Regression: a country/sector that appears BOTH as a pipeline LOCATION/IDENTITY
    RawEntity AND in the LLM's targeted_countries/targeted_sectors used to produce
    two SDOs with an identical deterministic id (and a duplicated Report.object_refs
    entry), which fails STIX validation.
    """
    from collections import Counter

    raw_entities = [
        RawEntity(value="Russia", entity_type=EntityType.LOCATION),
        RawEntity(value="Finance", entity_type=EntityType.IDENTITY),
    ]
    llm = LLMEnrichmentResult(
        targeted_countries=["Russia"],
        targeted_sectors=["Finance"],
    )
    bundle = build_stix_bundle(raw_entities, llm, "dup_test")

    ids = [o.id for o in bundle.objects if hasattr(o, "id")]
    assert len(ids) == len(set(ids)), "bundle contains duplicate object ids"

    locations = [o for o in bundle.objects if o.get("type") == "location"]
    assert len(locations) == 1

    report = next((o for o in bundle.objects if o.get("type") == "report"), None)
    assert report is not None
    ref_counts = Counter(report.object_refs)
    assert all(c == 1 for c in ref_counts.values()), "duplicate entries in object_refs"


# ── Location entities whose name isn't a known country ─────────────────────────
# STIX 2.1 requires a Location to carry 'region', 'country', or 'latitude'+
# 'longitude'. A name-only Location always fails that constraint, so a raw
# LOCATION entity (city, region, ...) not in the hardcoded country table must
# be skipped rather than produce a Location object that can never construct.

def test_entity_to_sdo_skips_unmapped_location_name():
    """A LOCATION entity whose value isn't a known country (e.g. a city or
    region name) must return None instead of attempting a doomed Location()
    construction that always raises and gets silently swallowed."""
    entity = RawEntity(value="Kyiv", entity_type=EntityType.LOCATION)
    assert _entity_to_sdo(entity) is None


def test_entity_to_sdo_builds_location_for_known_country():
    entity = RawEntity(value="Ukraine", entity_type=EntityType.LOCATION)
    sdo = _entity_to_sdo(entity)
    assert sdo is not None
    assert sdo.type == "location"
    assert sdo.country == "UA"


def test_bundle_skips_unmapped_location_without_error():
    """A report mentioning a city (not in the country table) must not crash
    bundle generation, and must not produce a broken Location SDO."""
    raw_entities = [RawEntity(value="Kyiv", entity_type=EntityType.LOCATION)]
    llm = LLMEnrichmentResult(threat_actors=["APT29"])
    bundle = build_stix_bundle(raw_entities, llm, "unmapped_location")
    locations = [o for o in bundle.objects if o.get("type") == "location"]
    assert locations == []


# ── Relationship policy — enforce mode ──────────────────────────────────────────

_PIN_POLICY = {
    "version": 1,
    "global": "enforce",
    "rules": [{"src": "threat-actor", "verb": "uses", "tgt": "malware",
               "mode": "pin", "enabled": True}],
}


def _rel_verbs(bundle):
    return [o.relationship_type for o in bundle.objects if o.get("type") == "relationship"]


def test_enforce_pin_overrides_inferred_verb():
    llm = LLMEnrichmentResult(
        threat_actors=["Novel Gang"], malware_families=["WINELOADER"],
        relationships=[RelationshipExtracted(
            source_value="Novel Gang", relationship_type="related-to",
            target_value="WINELOADER", confidence=0.9)],
    )
    verbs = _rel_verbs(build_stix_bundle([], llm, "r", relationship_policy=_PIN_POLICY))
    assert verbs.count("uses") == 1
    assert "related-to" not in verbs


def test_enforce_pin_creates_missing_edge():
    """Pin rule materialises the edge even when no stage inferred it."""
    llm = LLMEnrichmentResult(threat_actors=["Novel Gang"],
                              malware_families=["WINELOADER", "ROOTSAW"])
    bundle = build_stix_bundle([], llm, "r", relationship_policy=_PIN_POLICY)
    # 1 actor × 2 malware → 2 forced "uses" edges
    assert _rel_verbs(bundle).count("uses") == 2


def test_enforce_pin_does_not_duplicate_existing_edge():
    llm = LLMEnrichmentResult(
        threat_actors=["Novel Gang"], malware_families=["WINELOADER"],
        relationships=[RelationshipExtracted(
            source_value="Novel Gang", relationship_type="controls",
            target_value="WINELOADER", confidence=0.8)],
    )
    bundle = build_stix_bundle([], llm, "r", relationship_policy=_PIN_POLICY)
    assert _rel_verbs(bundle) == ["uses"]


def test_auto_mode_does_not_create_edges():
    auto_rule = {**_PIN_POLICY, "rules": [{**_PIN_POLICY["rules"][0], "mode": "auto"}]}
    global_auto = {**_PIN_POLICY, "global": "auto"}
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["WINELOADER"])
    assert _rel_verbs(build_stix_bundle([], llm, "r", relationship_policy=auto_rule)) == []
    assert _rel_verbs(build_stix_bundle([], llm, "r", relationship_policy=global_auto)) == []


# ── STIX 2.1 suggested-relationship compliance ─────────────────────────────────

def _find_rel(bundle, src_type, tgt_type):
    objs = {o.id: o for o in bundle.objects}
    for o in bundle.objects:
        if o.get("type") != "relationship":
            continue
        s = objs.get(o.source_ref)
        t = objs.get(o.target_ref)
        if s is not None and t is not None and s.get("type") == src_type and t.get("type") == tgt_type:
            return o
    return None


def test_non_suggested_verb_downgraded_to_related_to():
    # malware --targets--> intrusion-set is permitted but NOT suggested → related-to
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["WINELOADER"],
        relationships=[RelationshipExtracted(
            source_value="WINELOADER", relationship_type="targets",
            target_value="APT29", confidence=0.9)],
    )
    bundle = build_stix_bundle([], llm, "r")
    rel = _find_rel(bundle, "malware", "intrusion-set")
    assert rel is not None and rel.relationship_type == "related-to"


def test_suggested_verb_preserved():
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["WINELOADER"],
        relationships=[RelationshipExtracted(
            source_value="APT29", relationship_type="uses",
            target_value="WINELOADER", confidence=0.9)],
    )
    bundle = build_stix_bundle([], llm, "r")
    rel = _find_rel(bundle, "intrusion-set", "malware")
    assert rel is not None and rel.relationship_type == "uses"


def test_indicator_based_on_its_observable():
    # ADR-0061: indicator --based-on--> the SCO itself.  No ObservedData: it
    # asserted a sighting at build time that nobody made.
    entities = [RawEntity(value="185.220.101.45", entity_type=EntityType.IPV4)]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r")
    types = [o.get("type") for o in bundle.objects]
    assert "observed-data" not in types
    rel = _find_rel(bundle, "indicator", "ipv4-addr")
    assert rel is not None and rel.relationship_type == "based-on"
    sco = next(o for o in bundle.objects if o.get("type") == "ipv4-addr")
    assert rel.target_ref == sco.id
    assert rel.x_evidence_label == "observed"


def test_indicator_based_on_survives_a_pinned_rule_for_the_pair():
    # A policy rule for indicator>domain-name must not rewrite the Indicator's
    # derivation edge: based-on is structural, not a claim to override.
    pol = {"version": 1, "global": "enforce",
           "rules": [{"src": "indicator", "verb": "related-to", "tgt": "domain-name",
                      "mode": "pin", "enabled": True}]}
    entities = [RawEntity(value="evil.example", entity_type=EntityType.DOMAIN)]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r", relationship_policy=pol)
    verbs = {r.relationship_type for r in bundle.objects
             if r.get("type") == "relationship"
             and r.target_ref.startswith("domain-name--")}
    assert "based-on" in verbs


def test_forced_edge_for_non_suggested_pair_is_downgraded():
    # Pin a non-suggested pair (tool uses malware is not in the spec table);
    # the forced edge must be emitted as related-to, never the bogus verb.
    pol = {"version": 1, "global": "enforce",
           "rules": [{"src": "tool", "verb": "uses", "tgt": "malware",
                      "mode": "pin", "enabled": True}]}
    llm = LLMEnrichmentResult(tools=["Cobalt Strike"], malware_families=["WINELOADER"])
    bundle = build_stix_bundle([], llm, "r", relationship_policy=pol)
    rel = _find_rel(bundle, "tool", "malware")
    assert rel is not None and rel.relationship_type == "related-to"


# ── A name that denotes objects of several types ───────────────────────────────
# "Carbanak" is a threat actor and a malware, "Mimikatz" a malware and a tool,
# "PowerShell" a tool and a technique.  Each end of a row resolves to the type
# its verb expects; when that does not settle it, the row is dropped as
# ambiguous rather than hung on whichever list was written last.

def _of_type(bundle, stix_type):
    return [o for o in bundle.objects if o.get("type") == stix_type]


def _sros(bundle):
    return [(r.source_ref, r.relationship_type, r.target_ref) for r in _of_type(bundle, "relationship")]


def test_name_index_tiers_and_precedence():
    first = stix2.Malware(name="First", is_family=True)
    second = stix2.Malware(name="Second", is_family=True)
    tool = stix2.Tool(name="Tool")
    index = _NameIndex()

    index.add("x", first, alias=True)
    assert index.candidates("x") == {"malware": first}
    index.add("x", tool)                                  # a direct name outranks an alias form
    assert index.candidates("x") == {"tool": tool}
    assert index.of_type("x", "tool") is tool
    assert index.of_type("x", "malware") is first             # no direct malware: the alias tier answers

    index.add("y", first)
    index.add("y", second)                                # the last direct write wins within a type
    assert index.of_type("y", "malware") is second

    index.add("z", first, alias=True)
    index.add("z", second, alias=True)                    # the first alias form to claim a key keeps it
    assert index.of_type("z", "malware") is first

    assert index.of_type("nope", "malware") is None and index.candidates("nope") == {}
    index.candidates("y").clear()                         # a copy: the index is not touched
    assert index.of_type("y", "malware") is second


def test_a_name_in_two_lists_keeps_both_objects_and_an_unsettled_row_is_dropped():
    llm = LLMEnrichmentResult(
        threat_actors=["Carbanak"], malware_families=["Carbanak"],
        ttps=[TTPExtracted(technique_name="Phishing", mitre_id="T1566")],
        relationships=[RelationshipExtracted(
            source_value="Carbanak", relationship_type="uses", target_value="Phishing")],
        targeted_countries=["France"],
    )
    led = MappingLedger()
    bundle = build_stix_bundle([], llm, "r", ledger=led, graph_completion=False)
    [actor] = _of_type(bundle, "intrusion-set")      # Carbanak is G0008
    [malware] = _of_type(bundle, "malware")
    [phishing] = _of_type(bundle, "attack-pattern")
    [france] = _of_type(bundle, "location")

    # the targeted-country edge comes from the actor, none from the malware
    assert _sros(bundle) == [(actor.id, "targets", france.id)]
    # "uses" fits an actor and a malware alike: the row cannot say which it means
    [row] = led.relationships
    assert row["outcome"] == "dropped" and row["reason"] == "ambiguous_name"
    assert row["source_candidates"] == sorted([actor.id, malware.id])
    assert row["target_candidates"] == [phishing.id]


def test_a_malware_and_a_tool_of_one_name_the_verb_picks_the_malware():
    llm = LLMEnrichmentResult(
        malware_families=["Mimikatz"], tools=["Mimikatz"],
        ttps=[TTPExtracted(technique_name="OS Credential Dumping", mitre_id="T1003")],
        relationships=[RelationshipExtracted(
            source_value="Mimikatz", relationship_type="uses", target_value="OS Credential Dumping")],
    )
    led = MappingLedger()
    bundle = build_stix_bundle([], llm, "r", ledger=led, graph_completion=False)
    [malware] = _of_type(bundle, "malware")
    [technique] = _of_type(bundle, "attack-pattern")

    # `tool uses attack-pattern` is not a STIX pair: it is the malware's edge, as written
    assert _sros(bundle) == [(malware.id, "uses", technique.id)]
    [row] = led.relationships
    assert row["outcome"] == "emitted" and row["final_type"] == "uses"


def test_a_verb_no_candidate_pair_fits_is_dropped_as_ambiguous():
    llm = LLMEnrichmentResult(
        malware_families=["Mimikatz"], tools=["Mimikatz"],
        ttps=[TTPExtracted(technique_name="OS Credential Dumping", mitre_id="T1003")],
        relationships=[RelationshipExtracted(
            source_value="Mimikatz", relationship_type="exploits", target_value="OS Credential Dumping")],
    )
    led = MappingLedger()
    bundle = build_stix_bundle([], llm, "r", ledger=led, graph_completion=False)

    assert _sros(bundle) == []
    [row] = led.relationships
    assert row["outcome"] == "dropped" and row["reason"] == "ambiguous_name"
    assert len(row["source_candidates"]) == 2


def test_the_target_end_is_resolved_by_the_verb_too():
    llm = LLMEnrichmentResult(
        threat_actors=["Sandworm"], malware_families=["Industroyer2"], campaign_name="Industroyer2",
        relationships=[
            RelationshipExtracted(source_value="Sandworm", relationship_type="uses",
                                  target_value="Industroyer2"),
            RelationshipExtracted(source_value="Industroyer2", relationship_type="attributed-to",
                                  target_value="Sandworm"),
        ],
    )
    led = MappingLedger()
    bundle = build_stix_bundle([], llm, "r", ledger=led, graph_completion=False)
    [actor] = _of_type(bundle, "threat-actor")
    [malware] = _of_type(bundle, "malware")
    [campaign] = _of_type(bundle, "campaign")

    assert _sros(bundle) == [(actor.id, "uses", malware.id), (campaign.id, "attributed-to", actor.id)]
    assert [r["outcome"] for r in led.relationships] == ["emitted", "emitted"]


def test_a_raw_entity_of_a_name_two_lists_share_is_merged_into_its_own_type():
    entities = [RawEntity(value="Carbanak", entity_type=EntityType.THREAT_ACTOR)]
    llm = LLMEnrichmentResult(threat_actors=["Carbanak"], malware_families=["Carbanak"])
    led = MappingLedger()
    build_stix_bundle(entities, llm, "r", ledger=led, graph_completion=False)

    [row] = [e for e in led.entities
             if e["entity_type"] == EntityType.THREAT_ACTOR.value and e["outcome"] != "emitted"]
    assert row["outcome"] == "merged" and row["stix_type"] == "intrusion-set"   # ADR-0142: Carbanak is G0008


def test_a_raw_technique_is_not_merged_into_a_tool_of_the_same_name():
    entities = [RawEntity(value="PowerShell", entity_type=EntityType.TECHNIQUE, mitre_id="T1059.001")]
    llm = LLMEnrichmentResult(tools=["PowerShell"])
    bundle = build_stix_bundle(entities, llm, "r", graph_completion=False)

    assert [o.name for o in _of_type(bundle, "tool")] == ["PowerShell"]
    assert [o.name for o in _of_type(bundle, "attack-pattern")] == ["PowerShell"]


# ── A technique no LLM listed: OpenCTI's standard id (ADR-0066) ───────────────
# pycti's AttackPattern.generate_id("PowerShell", "T1059.001"), as
# tests/test_stix_ids.py records it.
PYCTI_T1059_001 = "attack-pattern--b4d20430-6a7e-59fd-b2e4-8d3f6be56a6a"


def _raw_attack_patterns(*entities, ledger=None):
    bundle = build_stix_bundle(list(entities), LLMEnrichmentResult(), "offline",
                               ledger=ledger, graph_completion=False)
    return _of_type(bundle, "attack-pattern")


def test_a_raw_technique_has_the_same_standard_id_on_every_export():
    entity = RawEntity(value="T1059.001", entity_type=EntityType.TTP, mitre_id="T1059.001")
    [first] = _raw_attack_patterns(entity)
    [second] = _raw_attack_patterns(entity)

    assert first.id == second.id == PYCTI_T1059_001


def test_a_bare_attack_id_is_named_after_its_technique_and_the_ledger_says_so():
    from pipeline import attack_data

    led = MappingLedger()
    [ap] = _raw_attack_patterns(
        RawEntity(value="T1059.001", entity_type=EntityType.TTP, mitre_id="T1059.001"), ledger=led)

    assert ap.name == "PowerShell"
    assert [(r.source_name, r.external_id) for r in ap.external_references] == [("mitre-attack", "T1059.001")]
    [row] = [e for e in led.entities if e["value"] == "T1059.001"]
    assert row["outcome"] == "emitted" and row["stix_id"] == ap.id
    assert row["reason"] == "attack_id_named" and row["stix_name"] == "PowerShell"
    assert row["attack_release"] == attack_data.current().version


def test_a_bare_attack_id_without_a_mitre_id_is_its_own_id():
    [ap] = _raw_attack_patterns(RawEntity(value="t1059.001", entity_type=EntityType.TECHNIQUE))

    assert (ap.id, ap.name) == (PYCTI_T1059_001, "PowerShell")
    assert ap.external_references[0].external_id == "T1059.001"


def test_a_named_technique_keeps_its_name_and_the_ledger_records_no_rename():
    led = MappingLedger()
    [ap] = _raw_attack_patterns(
        RawEntity(value="Powershell scripts", entity_type=EntityType.TECHNIQUE, mitre_id="T1059.001"),
        ledger=led)

    assert (ap.id, ap.name) == (PYCTI_T1059_001, "Powershell scripts")
    assert "reason" not in led.entities[0]


def test_a_capec_pattern_keeps_its_own_name_and_is_identified_by_it():
    from pipeline import stix_ids

    named, bare = _raw_attack_patterns(
        RawEntity(value="Leveraging Race Conditions", entity_type=EntityType.TECHNIQUE, mitre_id="CAPEC-26"),
        RawEntity(value="CAPEC-66", entity_type=EntityType.TECHNIQUE, mitre_id="CAPEC-66"))

    assert named.name == "Leveraging Race Conditions" and bare.name == "CAPEC-66"
    assert named.id == stix_ids.attack_pattern_id("Leveraging Race Conditions")
    assert [r.source_name for r in named.external_references] == ["capec"]


def test_a_tactic_and_an_unknown_id_keep_their_value_as_name():
    from pipeline import stix_ids

    tactic, unknown = _raw_attack_patterns(
        RawEntity(value="TA0002", entity_type=EntityType.TTP, mitre_id="TA0002"),
        RawEntity(value="T9999", entity_type=EntityType.TTP, mitre_id="T9999"))

    assert (tactic.name, tactic.id) == ("TA0002", stix_ids.attack_pattern_id("TA0002", "TA0002"))
    assert tactic.external_references[0].url == "https://attack.mitre.org/tactics/TA0002/"
    assert (unknown.name, unknown.id) == ("T9999", stix_ids.attack_pattern_id("T9999", "T9999"))


def test_two_values_of_one_standard_id_ship_one_object():
    led = MappingLedger()
    aps = _raw_attack_patterns(RawEntity(value="Custom Loader", entity_type=EntityType.TECHNIQUE),
                               RawEntity(value="Custom Loader ", entity_type=EntityType.TECHNIQUE),
                               ledger=led)

    assert [ap.name for ap in aps] == ["Custom Loader"]
    assert [(e["outcome"], e.get("reason")) for e in led.entities] == [("emitted", None), ("merged", "same_value")]


def test_a_bare_attack_id_merges_into_its_technique_already_here_by_name():
    # A Stage 3 entry with no ATT&CK id: the bare id must not ship a second PowerShell.
    led = MappingLedger()
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"], ttps=[TTPExtracted(technique_name="PowerShell")],
        relationships=[RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                             target_value="T1059.001", confidence=0.9)])
    bundle = build_stix_bundle([RawEntity(value="T1059.001", entity_type=EntityType.TTP, mitre_id="T1059.001")],
                               llm, "r", ledger=led, graph_completion=False)
    [ap] = _of_type(bundle, "attack-pattern")
    [actor] = _of_type(bundle, "intrusion-set")         # ADR-0142: APT29 is G0016

    assert ap.name == "PowerShell"
    assert (actor.id, "uses", ap.id) in _sros(bundle)
    [row] = [e for e in led.entities if e["value"] == "T1059.001"]
    assert (row["outcome"], row["reason"], row["stix_id"]) == ("merged", "same_technique", ap.id)


def test_a_relationship_resolves_a_renamed_technique_by_its_name_and_its_id():
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["WellMess"],
        relationships=[
            RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                  target_value="PowerShell", confidence=0.9),
            RelationshipExtracted(source_value="WellMess", relationship_type="uses",
                                  target_value="T1059.001", confidence=0.9),
        ])
    bundle = build_stix_bundle([RawEntity(value="T1059.001", entity_type=EntityType.TTP, mitre_id="T1059.001")],
                               llm, "r", graph_completion=False)
    [ap] = _of_type(bundle, "attack-pattern")
    [actor] = _of_type(bundle, "intrusion-set")          # ADR-0142: APT29 is G0016
    [malware] = _of_type(bundle, "malware")

    assert {(actor.id, "uses", ap.id), (malware.id, "uses", ap.id)} <= set(_sros(bundle))


def test_a_value_with_a_lone_surrogate_is_no_bare_id():
    # re2 raises on a lone surrogate: the value must not reach it.
    assert _technique_identity("T1059.001\ud800", None) == ("T1059.001\ud800", None, False)


def test_an_ioc_association_indicates_the_malware_not_the_tool_of_the_same_name():
    # The tool list is written after the malware list: the tool used to take the name.
    ip = "185.220.101.45"
    entities = [RawEntity(value=ip, entity_type=EntityType.IPV4)]
    llm = LLMEnrichmentResult(
        malware_families=["Mimikatz"], tools=["Mimikatz"],
        ioc_associations=[IoCAssociation(ioc_value=ip, malware_name="Mimikatz")],
    )
    bundle = build_stix_bundle(entities, llm, "r", graph_completion=False)
    [malware] = _of_type(bundle, "malware")
    [indicator] = _of_type(bundle, "indicator")

    assert (indicator.id, "indicates", malware.id) in _sros(bundle)
    assert [t for _, v, t in _sros(bundle) if v == "indicates"] == [malware.id]


def test_an_ioc_association_to_a_name_several_objects_could_indicate_is_dropped():
    ip = "185.220.101.45"
    entities = [RawEntity(value=ip, entity_type=EntityType.IPV4)]
    llm = LLMEnrichmentResult(
        tools=["PowerShell"],
        ttps=[TTPExtracted(technique_name="PowerShell", mitre_id="T1059.001")],
        ioc_associations=[IoCAssociation(ioc_value=ip, malware_name="PowerShell")],
    )
    led = MappingLedger()
    bundle = build_stix_bundle(entities, llm, "r", ledger=led, graph_completion=False)

    [row] = [e for e in led.entities if e["entity_type"] == "indicator" and e["outcome"] == "dropped"]
    assert row["reason"] == "ambiguous_name"
    assert row["candidates"] == sorted(o.id for o in bundle.objects
                                       if o.get("type") in ("tool", "attack-pattern"))
    assert not [r for r in _sros(bundle) if r[1] == "indicates"]


def test_an_ioc_association_takes_the_one_candidate_an_indicator_can_indicate():
    # An Identity cannot be indicated, the tool of the same name can.
    ip = "185.220.101.45"
    entities = [RawEntity(value=ip, entity_type=EntityType.IPV4),
                RawEntity(value="Cobalt Strike", entity_type=EntityType.IDENTITY)]
    llm = LLMEnrichmentResult(
        tools=["Cobalt Strike"],
        ioc_associations=[IoCAssociation(ioc_value=ip, malware_name="Cobalt Strike")],
    )
    bundle = build_stix_bundle(entities, llm, "r", graph_completion=False)
    [tool] = _of_type(bundle, "tool")
    [indicator] = _of_type(bundle, "indicator")

    assert [r for r in _sros(bundle) if r[1] == "indicates"] == [(indicator.id, "indicates", tool.id)]


def test_an_ioc_association_whose_ioc_is_not_an_observable_has_no_pattern():
    # The value names a CVE of the bundle, not an observable: the same reason as before.
    entities = [RawEntity(value="CVE-2021-44228", entity_type=EntityType.CVE)]
    llm = LLMEnrichmentResult(
        malware_families=["Emotet"],
        ioc_associations=[IoCAssociation(ioc_value="CVE-2021-44228", malware_name="Emotet"),
                          IoCAssociation(ioc_value="203.0.113.99", malware_name="Emotet")],
    )
    led = MappingLedger()
    build_stix_bundle(entities, llm, "r", ledger=led, graph_completion=False)

    reasons = {e["value"]: e["reason"] for e in led.entities if e["entity_type"] == "indicator"}
    assert reasons == {"CVE-2021-44228": "no_pattern", "203.0.113.99": "ioc_not_in_bundle"}


def test_a_name_paired_with_itself_leaves_the_other_reading():
    llm = LLMEnrichmentResult(
        threat_actors=["Carbanak"], malware_families=["Carbanak"], tools=["PowerShell"],
        ttps=[TTPExtracted(technique_name="PowerShell", mitre_id="T1059.001")],
        relationships=[
            RelationshipExtracted(source_value="Carbanak", relationship_type="uses", target_value="Carbanak"),
            RelationshipExtracted(source_value="T1059.001", relationship_type="related-to",
                                  target_value="PowerShell"),
        ],
    )
    led = MappingLedger()
    bundle = build_stix_bundle([], llm, "r", ledger=led, graph_completion=False)
    [actor] = _of_type(bundle, "intrusion-set")          # ADR-0142: Carbanak is G0008
    [malware] = _of_type(bundle, "malware")
    [tool] = _of_type(bundle, "tool")
    [technique] = _of_type(bundle, "attack-pattern")

    # actor→actor and malware→malware are self-loops: the one other pair the verb fits is the reading
    assert _sros(bundle) == [(actor.id, "uses", malware.id), (technique.id, "related-to", tool.id)]
    assert [r["outcome"] for r in led.relationships] == ["emitted", "emitted"]


def test_related_to_and_an_unknown_verb_fit_every_pair():
    llm = LLMEnrichmentResult(
        malware_families=["Mimikatz", "Emotet"], tools=["Mimikatz"],
        relationships=[
            RelationshipExtracted(source_value="Mimikatz", relationship_type="related-to", target_value="Emotet"),
            RelationshipExtracted(source_value="Mimikatz", relationship_type="deploys", target_value="Emotet"),
        ],
    )
    led = MappingLedger()
    bundle = build_stix_bundle([], llm, "r", ledger=led, graph_completion=False)

    assert _sros(bundle) == []
    assert [(r["outcome"], r["reason"]) for r in led.relationships] == [("dropped", "ambiguous_name")] * 2


def test_an_observable_end_is_judged_as_the_loop_routes_it():
    # PowerShell is a tool and a technique.  "PowerShell indicates <ip>": only the
    # technique fits, turned round and routed through the IP's Indicator, as the loop
    # does it.  "<ip> indicates PowerShell": its Indicator can indicate either.
    ip = "45.77.65.211"
    llm = LLMEnrichmentResult(
        tools=["PowerShell"],
        ttps=[TTPExtracted(technique_name="PowerShell", mitre_id="T1059.001")],
        relationships=[
            RelationshipExtracted(source_value="PowerShell", relationship_type="indicates", target_value=ip),
            RelationshipExtracted(source_value=ip, relationship_type="indicates", target_value="PowerShell"),
        ],
    )
    led = MappingLedger()
    bundle = build_stix_bundle([RawEntity(value=ip, entity_type=EntityType.IPV4)], llm, "r", ledger=led,
                               graph_completion=False)
    [technique] = _of_type(bundle, "attack-pattern")
    [indicator] = _of_type(bundle, "indicator")

    assert (indicator.id, "indicates", technique.id) in _sros(bundle)
    turned, ambiguous = led.relationships
    assert turned["outcome"] == "emitted" and turned["final_type"] == "indicates"
    assert {c["kind"] for c in turned["changes"]} == {"direction", "reroute"}
    assert ambiguous["outcome"] == "dropped" and ambiguous["reason"] == "ambiguous_name"


def test_a_direct_name_outranks_another_objects_alias_form():
    # "Snake" is one of Turla's alias forms (ADR-0021) and the name of a listed malware:
    # the row means the malware, as it did when the direct name overwrote the alias.
    llm = LLMEnrichmentResult(
        threat_actors=["Turla"], malware_families=["Snake"],
        ttps=[TTPExtracted(technique_name="Phishing", mitre_id="T1566")],
        relationships=[RelationshipExtracted(source_value="Snake", relationship_type="uses",
                                             target_value="Phishing")],
    )
    led = MappingLedger()
    bundle = build_stix_bundle([], llm, "r", ledger=led, graph_completion=False)
    [malware] = _of_type(bundle, "malware")
    [technique] = _of_type(bundle, "attack-pattern")

    assert _sros(bundle) == [(malware.id, "uses", technique.id)]


# ── IoC coverage verification ──────────────────────────────────────────────────

def test_ioc_coverage_all_observables_covered():
    entities = [
        RawEntity(value="185.225.74.19", entity_type=EntityType.IPV4),
        RawEntity(value="evil.com", entity_type=EntityType.DOMAIN),
        RawEntity(value="44d88612fea8a8f36de82e1278abb02f", entity_type=EntityType.MD5),
        RawEntity(value="AS15169", entity_type=EntityType.ASN),
    ]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r")
    cov = verify_ioc_coverage(entities, bundle)
    assert cov["total_iocs"] == 4
    assert cov["with_sco"] == 4
    assert cov["with_indicator"] == 4
    assert cov["ok"] is True
    assert cov["missing_indicator"] == []


def test_ioc_coverage_network_traffic_gets_an_indicator():
    # ADR-0041/ADR-0069: a network-traffic needs a pattern, or ADR-0041's
    # "route through the Indicator, or drop" rule deletes every relationship
    # it is in.
    entities = [
        RawEntity(value="185.220.101.45", entity_type=EntityType.IPV4),
        RawEntity(value="tcp/4444 to 203.0.113.9", entity_type=EntityType.NETWORK_TRAFFIC),
    ]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r")
    cov = verify_ioc_coverage(entities, bundle)
    assert cov["total_iocs"] == 2
    assert cov["with_sco"] == 2           # both get an SCO
    assert cov["with_indicator"] == 2     # both get an Indicator
    assert cov["ok"] is True
    assert cov["missing_indicator"] == []


def test_ioc_coverage_ignores_non_observable_entities():
    # CVE is regex-extracted but becomes a Vulnerability SDO, not an observable.
    entities = [
        RawEntity(value="CVE-2026-21412", entity_type=EntityType.CVE),
        RawEntity(value="1.2.3.4", entity_type=EntityType.IPV4),
    ]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r")
    cov = verify_ioc_coverage(entities, bundle)
    assert cov["total_iocs"] == 1         # only the IPv4 counts as an observable IoC
    assert cov["ok"] is True


def test_ioc_coverage_deduplicates():
    entities = [
        RawEntity(value="1.2.3.4", entity_type=EntityType.IPV4),
        RawEntity(value="1.2.3.4", entity_type=EntityType.IPV4),
    ]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r")
    cov = verify_ioc_coverage(entities, bundle)
    assert cov["total_iocs"] == 1


def test_ioc_coverage_skips_a_url_that_is_not_a_uri():
    # Left out on purpose (_entity_to_sco): not an IoC the bundle can carry, not a gap.
    entities = [RawEntity(value="https://[REDACTED]/x.exe", entity_type=EntityType.URL)]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "r")
    cov = verify_ioc_coverage(entities, bundle)
    assert cov["ok"] is True and cov["total_iocs"] == 0
    assert cov["skipped"] == [{"value": "https://[REDACTED]/x.exe", "type": "url", "reason": "not_a_uri"}]


def test_cve_becomes_vulnerability():
    entities = [RawEntity(value="CVE-2021-40444", entity_type=EntityType.CVE)]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "test")
    types = [obj.get("type") for obj in bundle.objects]
    assert "vulnerability" in types


def test_report_object_present():
    bundle = build_stix_bundle([], _make_minimal_llm_result(), "my_report")
    reports = [obj for obj in bundle.objects if obj.get("type") == "report"]
    assert len(reports) == 1
    assert reports[0]["name"] == "my_report"


# ── External reference routing ─────────────────────────────────────────────────
# stix2validator enforces that external_id values matching CAPEC-N+ format
# MUST use source_name="capec".  Routing them to "mitre-attack" marks the
# bundle Invalid with error {104}. The tests below lock in the correct routing
# for all three ID families: CAPEC, ATT&CK tactic (TA), ATT&CK technique (T).

class TestExternalReferenceRouting:
    def _attack_patterns(self, mitre_id: str) -> list:
        """Build a bundle for a single TTP and return its attack-pattern objects."""
        llm = LLMEnrichmentResult(
            ttps=[TTPExtracted(technique_name="Test Technique", mitre_id=mitre_id)]
        )
        bundle = build_stix_bundle([], llm, "test_routing")
        return [obj for obj in bundle.objects if obj.get("type") == "attack-pattern"]

    def _ext_ref(self, mitre_id: str) -> dict:
        patterns = self._attack_patterns(mitre_id)
        assert len(patterns) == 1, f"Expected 1 attack-pattern, got {len(patterns)}"
        refs = patterns[0].get("external_references", [])
        assert len(refs) == 1, f"Expected 1 external_reference, got {len(refs)}"
        return refs[0]

    def test_blank_mitre_id_gets_no_external_reference(self):
        patterns = self._attack_patterns("  ")
        assert len(patterns) == 1 and not patterns[0].get("external_references")

    def test_capec_id_uses_capec_source_name(self):
        """CAPEC IDs must use source_name='capec', not 'mitre-attack'."""
        ref = self._ext_ref("CAPEC-98")
        assert ref["source_name"] == "capec"

    def test_capec_id_has_correct_url(self):
        """CAPEC URL must point to capec.mitre.org, not attack.mitre.org."""
        ref = self._ext_ref("CAPEC-630")
        assert ref["url"] == "https://capec.mitre.org/data/definitions/630.html"

    def test_capec_id_preserves_external_id(self):
        ref = self._ext_ref("CAPEC-233")
        assert ref["external_id"] == "CAPEC-233"

    def test_tactic_id_uses_mitre_attack_source(self):
        ref = self._ext_ref("TA0001")
        assert ref["source_name"] == "mitre-attack"
        assert "tactics" in ref["url"]

    def test_tactic_id_url_format(self):
        ref = self._ext_ref("TA0001")
        assert ref["url"] == "https://attack.mitre.org/tactics/TA0001/"

    def test_technique_id_uses_mitre_attack_source(self):
        ref = self._ext_ref("T1566.001")
        assert ref["source_name"] == "mitre-attack"

    def test_technique_id_url_format(self):
        ref = self._ext_ref("T1566.001")
        assert ref["url"] == "https://attack.mitre.org/techniques/T1566/001/"

    def test_technique_id_no_subtechnique(self):
        ref = self._ext_ref("T1059")
        assert ref["url"] == "https://attack.mitre.org/techniques/T1059/"

    def test_capec_id_case_insensitive(self):
        """Lowercase 'capec-98' should route the same as 'CAPEC-98'."""
        ref = self._ext_ref("capec-98")
        assert ref["source_name"] == "capec"

    def test_no_mitre_id_produces_no_external_refs(self):
        """A TTP without a MITRE ID should produce an attack-pattern with no external_references."""
        llm = LLMEnrichmentResult(
            ttps=[TTPExtracted(technique_name="Custom Loader")]
        )
        bundle = build_stix_bundle([], llm, "test_no_id")
        patterns = [obj for obj in bundle.objects if obj.get("type") == "attack-pattern"]
        assert len(patterns) == 1
        # external_references absent or empty
        refs = patterns[0].get("external_references") or []
        assert refs == []


# ── ADR-0041: observables route through their Indicator ───────────────────────

def test_observable_to_malware_relationship_routes_through_indicator():
    """ADR-0041: a relationship from an observable SCO to an SDO must be
    re-anchored on the SCO's Indicator rather than the raw SCO itself — when
    STIX lists no such verb for the direct pair (ADR-0062): no table lists
    `domain-name hosts malware`."""
    entities = [RawEntity(value="evil.example.org", entity_type=EntityType.DOMAIN)]
    llm = LLMEnrichmentResult(
        malware_families=["WellMess"],
        relationships=[
            RelationshipExtracted(
                source_value="evil.example.org",
                relationship_type="hosts",
                target_value="WellMess",
                confidence=0.8,
            )
        ],
    )
    bundle = build_stix_bundle(entities, llm, "route_test")

    domain = next(o for o in bundle.objects if o.get("type") == "domain-name")
    malware = next(o for o in bundle.objects if o.get("type") == "malware")
    relationships = [o for o in bundle.objects if o.get("type") == "relationship"]
    indicators = {o.id for o in bundle.objects if o.get("type") == "indicator"}

    assert relationships, "expected at least one relationship in the bundle"
    for rel in relationships:
        # The Indicator's own derivation edge targets the SCO by design
        # (ADR-0061); every other edge must stay off the raw observable.
        if rel.relationship_type == "based-on" and rel.source_ref in indicators:
            continue
        assert rel.source_ref != domain.id
        assert rel.target_ref != domain.id

    assert any(
        rel.source_ref in indicators and rel.target_ref == malware.id
        for rel in relationships
    )


@pytest.mark.parametrize("src, src_stix, verb, tgt, tgt_type, tgt_stix", [
    ("WellMess", "malware", "communicates-with", "evil.example.org", EntityType.DOMAIN, "domain-name"),
    ("WellMess", "malware", "communicates-with", "1.2.3.4", EntityType.IPV4, "ipv4-addr"),
    ("WellMess", "malware", "drops", "payload.dll", EntityType.FILE, "file"),
    ("WellMess", "malware", "downloads", "a" * 64, EntityType.SHA256, "file"),
    ("C2 cluster", "infrastructure", "consists-of", "1.2.3.4", EntityType.IPV4, "ipv4-addr"),
    ("C2 cluster", "infrastructure", "communicates-with", "evil.example.org", EntityType.DOMAIN,
     "domain-name"),
])
def test_listed_observable_relationship_stays_on_the_observable(
        src, src_stix, verb, tgt, tgt_type, tgt_stix):
    """ADR-0062: STIX 2.1 defines these relationships on the observable itself.
    Routed through the Indicator they became `<x> related-to indicator` (no table
    lists `malware communicates-with indicator`); they ship as extracted."""
    entities = [RawEntity(value=tgt, entity_type=tgt_type)]
    if src_stix == "infrastructure":
        entities.append(RawEntity(value=src, entity_type=EntityType.INFRASTRUCTURE))
    llm = LLMEnrichmentResult(
        malware_families=[src] if src_stix == "malware" else [],
        relationships=[RelationshipExtracted(source_value=src, relationship_type=verb,
                                             target_value=tgt, confidence=0.8)],
    )
    bundle = build_stix_bundle(entities, llm, "listed_pair")

    objs = {o.id: o for o in bundle.objects}
    from_src = [o for o in bundle.objects
                if o.get("type") == "relationship" and objs[o.source_ref].get("type") == src_stix]
    assert [(r.relationship_type, objs[r.target_ref].get("type")) for r in from_src] == [
        (verb, tgt_stix)]


def test_related_to_an_observable_still_routes_through_indicator():
    """ADR-0062: `related-to` is valid between any two objects, so it names
    nothing about the pair — the claim goes through the Indicator, as before."""
    entities = [RawEntity(value="evil.example.org", entity_type=EntityType.DOMAIN)]
    llm = LLMEnrichmentResult(
        malware_families=["WellMess"],
        relationships=[RelationshipExtracted(source_value="WellMess", relationship_type="related-to",
                                             target_value="evil.example.org", confidence=0.8)],
    )
    bundle = build_stix_bundle(entities, llm, "related_to")
    rel = _find_rel(bundle, "malware", "indicator")
    assert rel is not None and rel.relationship_type == "related-to"
    assert _find_rel(bundle, "malware", "domain-name") is None


def test_listed_verb_is_judged_in_its_direction():
    """ADR-0062 keeps the spec's direction: `domain-name communicates-with
    malware` is not listed (only malware → domain-name is), so it is routed and
    downgraded exactly as ADR-0041 did.  Flipping it would be a new claim."""
    entities = [RawEntity(value="evil.example.org", entity_type=EntityType.DOMAIN)]
    llm = LLMEnrichmentResult(
        malware_families=["WellMess"],
        relationships=[RelationshipExtracted(source_value="evil.example.org",
                                             relationship_type="communicates-with",
                                             target_value="WellMess", confidence=0.8)],
    )
    bundle = build_stix_bundle(entities, llm, "reversed")
    rel = _find_rel(bundle, "indicator", "malware")
    assert rel is not None and rel.relationship_type == "related-to"
    assert _find_rel(bundle, "domain-name", "malware") is None


def test_pinned_verb_for_the_direct_pair_decides_the_routing():
    """ADR-0062: the verb judged is the one the direct edge would carry.  A
    policy that pins malware>domain-name to communicates-with turns the row's
    `uses` into a listed verb, so the edge stays on the domain."""
    pol = {"version": 1, "global": "enforce",
           "rules": [{"src": "malware", "verb": "communicates-with", "tgt": "domain-name",
                      "mode": "pin", "enabled": True}],
           "pin_evidence": {"mode": "cartesian"}}
    entities = [RawEntity(value="evil.example.org", entity_type=EntityType.DOMAIN)]
    llm = LLMEnrichmentResult(
        malware_families=["WellMess"],
        relationships=[RelationshipExtracted(source_value="WellMess", relationship_type="uses",
                                             target_value="evil.example.org", confidence=0.8)],
    )
    bundle = build_stix_bundle(entities, llm, "pinned_direct", relationship_policy=pol)
    rels = [o for o in bundle.objects if o.get("type") == "relationship"
            and o.target_ref.startswith("domain-name--") and o.source_ref.startswith("malware--")]
    # one edge: the row, re-verbed by the pin; the pin engine finds its key taken
    assert [r.relationship_type for r in rels] == ["communicates-with"]
    assert _find_rel(bundle, "malware", "indicator") is None


def test_observable_to_observable_relationship_left_alone():
    """ADR-0041 scope boundary: when both endpoints are observable SCOs the
    edge is left as a direct SCO-to-SCO relationship (no redirect)."""
    entities = [
        RawEntity(value="evil.example.org", entity_type=EntityType.DOMAIN),
        RawEntity(value="1.2.3.4", entity_type=EntityType.IPV4),
    ]
    llm = LLMEnrichmentResult(
        relationships=[
            RelationshipExtracted(
                source_value="evil.example.org",
                relationship_type="resolves-to",
                target_value="1.2.3.4",
                confidence=0.9,
            )
        ]
    )
    bundle = build_stix_bundle(entities, llm, "both_observable")

    domain = next(o for o in bundle.objects if o.get("type") == "domain-name")
    ip = next(o for o in bundle.objects if o.get("type") == "ipv4-addr")
    relationships = [o for o in bundle.objects if o.get("type") == "relationship"]

    assert any(
        rel.source_ref == domain.id and rel.target_ref == ip.id
        for rel in relationships
    )


def test_network_traffic_is_a_network_traffic_to_its_destination():
    """ADR-0069: it used to ship as Software(name=...), which kept the words
    and lost the type, the destination and the port."""
    entities = [
        RawEntity(value="beacon to 10.0.0.1:443", entity_type=EntityType.NETWORK_TRAFFIC)
    ]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "nt_test")

    nt = next(o for o in bundle.objects if o.get("type") == "network-traffic")
    ip = next(o for o in bundle.objects if o.get("type") == "ipv4-addr")
    assert nt.dst_ref == ip.id and ip.value == "10.0.0.1"
    assert nt.dst_port == 443 and nt.protocols == ["ipv4"]
    assert not any(o.get("type") == "software" for o in bundle.objects)
    ind = next(o for o in bundle.objects if o.get("type") == "indicator")
    assert ind.pattern == "[network-traffic:dst_ref.value = '10.0.0.1' AND network-traffic:dst_port = 443]"


def test_network_traffic_with_no_destination_is_left_out_and_says_why():
    from pipeline.bundle_ledger import MappingLedger

    led = MappingLedger()
    entities = [RawEntity(value="tcp/445", entity_type=EntityType.NETWORK_TRAFFIC)]
    bundle = build_stix_bundle(entities, LLMEnrichmentResult(), "nt_test", ledger=led)

    assert not any(o.get("type") in ("network-traffic", "software") for o in bundle.objects)
    (entry,) = [e for e in led.entities if e["value"] == "tcp/445"]
    assert entry["outcome"] == "dropped" and entry["reason"] == "no_traffic_endpoint"


# ── A url whose value is not a URI is left out, and the ledger says why ──────
# The url schema declares `"format": "uri"` and Stage 5 checks it: one redacted
# URL in a report made the whole bundle invalid at finalize.

_NOT_URIS = [
    "https://[REDACTED]/socktz_v8.exe",        # a redaction in the host
    "http://[actor-controlled-ip]/payload",    # a placeholder, bracketed
    "http://evil[.]com/a.php",                 # a defang Stage 1 did not undo
    "https://evil.com/a b.exe",                # a space
    "https://evil.com/%zz",                    # a broken percent-escape
]


@pytest.mark.parametrize("value", _NOT_URIS)
def test_url_that_is_not_a_uri_gets_no_sco_and_no_indicator(value):
    from pipeline.bundle_ledger import MappingLedger
    from pipeline.stage3_llm import IoCAssociation
    from pipeline.stage5_validation import UNVERIFIED, VALIDATED, validate_bundle

    led = MappingLedger()
    entities = [RawEntity(value=value, entity_type=EntityType.URL),
                RawEntity(value="https://evil.com/ok.exe", entity_type=EntityType.URL)]
    llm = LLMEnrichmentResult(
        malware_families=["SockTZ"],
        ioc_associations=[IoCAssociation(ioc_value=value, malware_name="SockTZ"),
                          IoCAssociation(ioc_value="https://evil.com/ok.exe", malware_name="SockTZ")])
    bundle = build_stix_bundle(entities, llm, "url_test", ledger=led)

    urls = [o.value for o in bundle.objects if o.get("type") == "url"]
    patterns = [o.pattern for o in bundle.objects if o.get("type") == "indicator"]
    assert urls == ["https://evil.com/ok.exe"]
    assert patterns == ["[url:value = 'https://evil.com/ok.exe']"]
    (entry,) = [e for e in led.entities if e["value"] == value and e["entity_type"] == "url"]
    assert entry["outcome"] == "dropped" and entry["reason"] == "not_a_uri"

    result = validate_bundle(bundle.serialize(), quiet=True)
    if result.status == UNVERIFIED:
        pytest.skip("the STIX JSON schemas are not installed")
    assert result.status == VALIDATED, result.errors


@pytest.mark.parametrize("value", ["http://[2001:db8::1]:8080/x", "https://evil.com/path?a=b#frag",
                                   "https://evil.com/a%20b.exe", "ftp://evil.com/drop"])
def test_url_that_is_a_uri_still_ships(value):
    bundle = build_stix_bundle([RawEntity(value=value, entity_type=EntityType.URL)],
                               LLMEnrichmentResult(), "url_test")
    assert [o.value for o in bundle.objects if o.get("type") == "url"] == [value]


def test_defanged_url_in_the_text_is_refanged_before_it_reaches_stage4():
    # Stage 1 undoes hxxp:// and [.] before its URL regex runs, so a defanged
    # URL ships; only what refang leaves behind is dropped.
    from pipeline.stage2_extraction import _extract_network_iocs, refang

    text = refang("Payload at hxxps://evil[.]com/socktz_v8.exe and https://[REDACTED]/socktz_v8.exe")
    urls = [e for e in _extract_network_iocs(text) if e.entity_type == EntityType.URL]
    bundle = build_stix_bundle(urls, LLMEnrichmentResult(), "url_test")
    assert [o.value for o in bundle.objects if o.get("type") == "url"] == ["https://evil.com/socktz_v8.exe"]


# ── ADR-0042: embedded detection rules become Indicator SDOs ──────────────────

def test_embedded_yara_rule_becomes_indicator_and_links_to_malware():
    report_text = """Some prose before.

rule Detects_LOCKBIT_Variant
{
  meta:
    author = "x"
  strings:
    $s1 = "foo"
  condition:
    $s1
}

More prose after.
"""
    bundle = build_stix_bundle([], LLMEnrichmentResult(malware_families=["LOCKBIT"]), "r", report_text=report_text)
    indicators = [o for o in bundle.objects if o.get("type") == "indicator" and o.get("pattern_type") == "yara"]
    assert len(indicators) == 1
    indicator = indicators[0]
    assert indicator.name == "Yara rule: Detects_LOCKBIT_Variant"
    malware = next(o for o in bundle.objects if o.get("type") == "malware" and o.get("name") == "LOCKBIT")
    rels = [
        o for o in bundle.objects
        if o.get("type") == "relationship"
        and o.get("source_ref") == indicator.id
        and o.get("target_ref") == malware.id
    ]
    assert len(rels) == 1


def test_embedded_yara_private_rule_is_not_extracted():
    report_text = """Some prose.

private rule Helper_1 { condition: true }

More prose."""
    bundle = build_stix_bundle([], LLMEnrichmentResult(), "r", report_text=report_text)
    assert not any(o.get("type") == "indicator" and o.get("pattern_type") == "yara" for o in bundle.objects)


_SURICATA_LINE = (
    'alert tcp $HOME_NET any -> $EXTERNAL_NET 443 '
    '(msg:"ET TROJAN Sandworm C2 Checkin"; sid:2030001; rev:1;)'
)


def test_embedded_suricata_rule_becomes_indicator():
    report_text = f"Some prose.\n\n{_SURICATA_LINE}\n\nMore prose."
    bundle = build_stix_bundle([], LLMEnrichmentResult(), "r", report_text=report_text)
    indicators = [o for o in bundle.objects if o.get("type") == "indicator" and o.get("pattern_type") == "suricata"]
    assert len(indicators) == 1
    indicator = indicators[0]
    assert indicator.name == "Suricata rule: ET TROJAN Sandworm C2 Checkin"
    assert indicator.pattern == _SURICATA_LINE


def test_embedded_rule_is_typed_snort_via_context_word():
    report_text = f"The following Snort rule detects this:\n\n{_SURICATA_LINE}"
    bundle = build_stix_bundle([], LLMEnrichmentResult(), "r", report_text=report_text)
    indicators = [o for o in bundle.objects if o.get("type") == "indicator" and o.get("pattern_type") == "snort"]
    assert len(indicators) == 1


def test_embedded_net_rule_ignores_non_rule_lines():
    report_text = "Some prose.\n\nalert everyone: the deploy failed\n\nMore prose."
    bundle = build_stix_bundle([], LLMEnrichmentResult(), "r", report_text=report_text)
    assert not any(
        o.get("type") == "indicator" and o.get("pattern_type") in ("suricata", "snort")
        for o in bundle.objects
    )


def test_embedded_sigma_rule_becomes_indicator():
    report_text = """Some prose.

title: Suspicious PowerShell Download
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: DownloadString
    condition: selection
level: high

More prose after."""
    bundle = build_stix_bundle([], LLMEnrichmentResult(), "r", report_text=report_text)
    indicators = [o for o in bundle.objects if o.get("type") == "indicator" and o.get("pattern_type") == "sigma"]
    assert len(indicators) == 1
    indicator = indicators[0]
    assert indicator.name == "Sigma rule: Suspicious PowerShell Download"
    assert indicator.pattern == (
        "title: Suspicious PowerShell Download\n"
        "logsource:\n"
        "    category: process_creation\n"
        "    product: windows\n"
        "detection:\n"
        "    selection:\n"
        "        CommandLine|contains: DownloadString\n"
        "    condition: selection\n"
        "level: high"
    )


def test_embedded_sigma_rule_without_detection_key_is_not_extracted():
    report_text = """Some prose.

title: Not Actually A Sigma Rule
description: just a title and a description, no detection logic

More prose after."""
    bundle = build_stix_bundle([], LLMEnrichmentResult(), "r", report_text=report_text)
    assert not any(o.get("type") == "indicator" and o.get("pattern_type") == "sigma" for o in bundle.objects)


def test_embedded_rule_indicator_ids_are_stable_across_rebuilds():
    report_text = """Some prose before.

rule Detects_LOCKBIT_Variant
{
  meta:
    author = "x"
  strings:
    $s1 = "foo"
  condition:
    $s1
}

More prose after.
"""
    bundle1 = build_stix_bundle([], LLMEnrichmentResult(malware_families=["LOCKBIT"]), "r", report_text=report_text)
    bundle2 = build_stix_bundle([], LLMEnrichmentResult(malware_families=["LOCKBIT"]), "r", report_text=report_text)
    ind1 = next(o for o in bundle1.objects if o.get("type") == "indicator" and o.get("pattern_type") == "yara")
    ind2 = next(o for o in bundle2.objects if o.get("type") == "indicator" and o.get("pattern_type") == "yara")
    assert ind1.id == ind2.id


# ── ADR-0067: a quoted YARA rule ships only if it compiles ────────────────────

def _yara_indicators(bundle):
    return [o for o in bundle.objects if o.get("type") == "indicator" and o.get("pattern_type") == "yara"]


def test_a_rule_the_layout_wrapped_ships_repaired_and_the_ledger_says_so():
    from pipeline.bundle_ledger import MappingLedger
    from tests.test_yara_check import WRAPPED_RULE

    led = MappingLedger()
    bundle = build_stix_bundle([], LLMEnrichmentResult(malware_families=["INDUSTROYER"]), "r",
                               report_text=f"Appendix: YARA Rules\n\n{WRAPPED_RULE}\n\nMore prose.", ledger=led)
    (indicator,) = _yara_indicators(bundle)
    assert "containing bytecode associated" in indicator.pattern
    assert led.objects[indicator.id]["rejoined_lines"] == 1
    assert any(o.get("type") == "relationship" and o.get("source_ref") == indicator.id
               for o in bundle.objects)


def test_a_rule_that_does_not_compile_is_left_out_with_every_edge_to_it(monkeypatch):
    from pipeline.bundle_ledger import MappingLedger
    from pipeline.detection import yara_check

    monkeypatch.setattr(yara_check, "compile_status", lambda source: ("does_not_compile", "line 4: syntax error"))
    report_text = """Prose.

rule Detects_LOCKBIT_Variant
{
  strings:
    $s1 = "foo"
  condition:
    $s1
}
"""
    led = MappingLedger()
    bundle = build_stix_bundle([], LLMEnrichmentResult(malware_families=["LOCKBIT"]), "r",
                               report_text=report_text, ledger=led)
    assert _yara_indicators(bundle) == []
    ids = {o.id for o in bundle.objects}
    for o in bundle.objects:
        if o.get("type") == "relationship":
            assert o.source_ref in ids and o.target_ref in ids
    (removed,) = led.removed
    assert removed["reason"] == "rule_does_not_compile"
    assert removed["name"] == "Yara rule: Detects_LOCKBIT_Variant"
    assert removed["error"] == "line 4: syntax error"


# ── ADR-0043: source document embedded as Artifact.payload_bin ────────────────

def test_source_bytes_produce_a_self_contained_artifact():
    """STIX 2.1 requires exactly one of payload_bin/url on an Artifact — a
    hash alone (the pre-ADR-0043 behaviour) can never produce a valid object."""
    import base64
    import hashlib

    data = b"%PDF-1.4 fake pdf bytes for testing"
    real_hash = hashlib.sha256(data).hexdigest()
    bundle = build_stix_bundle(
        [], LLMEnrichmentResult(), "r",
        original_filename="report.pdf", source_hash=real_hash, source_bytes=data,
    )
    artifact = next(o for o in bundle.objects if o.get("type") == "artifact")
    assert artifact.mime_type == "application/pdf"
    assert base64.b64decode(artifact.payload_bin) == data
    assert artifact.hashes["SHA-256"] == real_hash
    report = next(o for o in bundle.objects if o.get("type") == "report")
    assert artifact.id in report.object_refs


def test_no_artifact_without_source_bytes():
    """A hash with no bytes behind it must not attempt (and silently fail) to
    build an Artifact — this was the bug ADR-0043 fixes: source_hash alone
    used to raise MutuallyExclusivePropertiesError, swallowed by a bare
    except Exception, so the artifact silently never existed."""
    import hashlib

    real_hash = hashlib.sha256(b"anything").hexdigest()
    bundle = build_stix_bundle(
        [], LLMEnrichmentResult(), "r",
        original_filename="report.pdf", source_hash=real_hash, source_bytes=None,
    )
    assert not any(o.get("type") == "artifact" for o in bundle.objects)


def _typed(bundle, *types):
    return sorted((o.type, getattr(o, "name", None) or o.value) for o in bundle.objects if o.type in types)


def test_a_file_and_a_mutex_of_one_name_are_two_observables_with_their_indicators():
    # #289: keyed by value alone, the mutex became a duplicate of the file.
    # (Not a Windows system name: a bare `svchost.exe` file is legitimate, ADR-0095.)
    bundle = build_stix_bundle([RawEntity(value="updater.exe", entity_type=EntityType.FILE),
                                RawEntity(value="updater.exe", entity_type=EntityType.MUTEX)],
                               LLMEnrichmentResult(), "typed")
    assert _typed(bundle, "file", "mutex") == [("file", "updater.exe"), ("mutex", "updater.exe")]
    patterns = sorted(o.pattern for o in bundle.objects if o.type == "indicator")
    assert patterns == ["[file:name = 'updater.exe']", "[mutex:name = 'updater.exe']"]


def test_urls_whose_paths_differ_in_case_are_two_observables():
    # #289: the path of a URL is case-sensitive; its scheme and host are not.
    bundle = build_stix_bundle([RawEntity(value=v, entity_type=EntityType.URL) for v in
                                ("https://example.org/A", "https://example.org/a", "https://EXAMPLE.org/a")],
                               LLMEnrichmentResult(), "urls")
    assert _typed(bundle, "url") == [("url", "https://example.org/A"), ("url", "https://example.org/a")]
