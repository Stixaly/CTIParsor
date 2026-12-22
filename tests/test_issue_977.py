"""Issue #977 — intrusion-set vs threat-actor (ADR-0141), infrastructure SDOs with
typed relations, several campaigns per report, and the count of relations
downgraded to `related-to` (#963).

Red first: every test here fails on main ~41b567cc and passes with the feature.
"""
from __future__ import annotations

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import stage2e_gliner, stix_ids, stix_rel_spec
from pipeline.bundle_ledger import MappingLedger
from pipeline.named_entities import with_named_entities
from pipeline.stage3_llm import (
    CampaignExtracted,
    IoCAssociation,
    LLMEnrichmentResult,
    RelationshipExtracted,
    _merge_results,
    _parse_llm_response,
)
from pipeline.stage4_stix_mapping import actor_stix_type, build_stix_bundle


def _objs(bundle, stix_type):
    return [o for o in bundle.objects if getattr(o, "type", "") == stix_type]


def _rels(bundle):
    return [o for o in bundle.objects if getattr(o, "type", "") == "relationship"]


def _report(bundle):
    return next(o for o in bundle.objects if getattr(o, "type", "") == "report")


# ── ADR-0141: which STIX type a group gets ────────────────────────────────────

@pytest.mark.parametrize("name, expected", [
    ("Cozy Bear", "intrusion-set"),      # G0016 via the gazetteer
    ("APT29", "intrusion-set"),
    ("FIN7", "intrusion-set"),
    ("OilRig", "intrusion-set"),          # G0049
    ("Novel Gang XYZ", "threat-actor"),   # unknown to ATT&CK: stays threat-actor
])
def test_actor_stix_type_decided_by_the_gazetteer(name, expected):
    assert actor_stix_type(name) == expected


def test_actor_stix_type_honours_an_explicit_mitre_id():
    assert actor_stix_type("Unknown But Id'd", "G0100") == "intrusion-set"
    assert actor_stix_type("Unknown But Id'd", "S0154") == "threat-actor"  # software id
    assert actor_stix_type("Unknown But Id'd", None) == "threat-actor"


def test_gazetteer_group_ships_as_intrusion_set():
    """Cozy Bear (G0016) is a tracked ATT&CK group: one intrusion-set, no
    threat-actor, and the id is the intrusion-set standard id (ADR-0066)."""
    llm = LLMEnrichmentResult(
        threat_actors=["Cozy Bear"],
        malware_families=["SUNBURST"],
        relationships=[RelationshipExtracted(source_value="Cozy Bear", relationship_type="uses",
                                             target_value="SUNBURST", confidence=0.9)],
    )
    bundle = build_stix_bundle([], llm, "apt")
    sets = _objs(bundle, "intrusion-set")
    actors = _objs(bundle, "threat-actor")
    assert not actors
    assert len(sets) == 1 and sets[0].name == "APT29"          # canonical name
    assert sets[0].id == stix_ids.named_object_id("intrusion-set", "APT29")
    # The uses edge resolves onto the intrusion-set (intrusion-set uses malware).
    uses = [r for r in _rels(bundle) if r.relationship_type == "uses"]
    assert len(uses) == 1 and uses[0].source_ref == sets[0].id


def test_unknown_group_stays_a_threat_actor():
    llm = LLMEnrichmentResult(threat_actors=["Novel Gang XYZ"])
    bundle = build_stix_bundle([], llm, "unknown")
    assert [o.name for o in _objs(bundle, "threat-actor")] == ["Novel Gang XYZ"]
    assert not _objs(bundle, "intrusion-set")


def test_raw_gazetteer_actor_merges_into_the_intrusion_set():
    """A raw THREAT_ACTOR row carrying a G… id is the same object as the LLM
    list's intrusion-set: merged in the ledger, not dropped as not_in_llm_lists."""
    ledger = MappingLedger()
    llm = LLMEnrichmentResult(threat_actors=["APT29"])
    raw = [RawEntity(value="APT29", entity_type=EntityType.THREAT_ACTOR,
                     mitre_id="G0016", source="gazetteer")]
    bundle = build_stix_bundle(raw, llm, "gaz", ledger=ledger)
    sets = _objs(bundle, "intrusion-set")
    assert len(sets) == 1
    rows = [e for e in ledger.entities if e["value"] == "APT29"]
    assert all(e["outcome"] != "dropped" for e in rows), rows
    assert any(e["outcome"] == "merged" for e in rows)


# ── Infrastructure: produced, with consists-of / beacons-to / exfiltrates-to ────

def _infra_llm():
    return LLMEnrichmentResult(
        malware_families=["BadRAT"],
        relationships=[
            RelationshipExtracted(source_value="BadRAT", relationship_type="beacons-to",
                                 target_value="Frost C2", confidence=0.9),
            RelationshipExtracted(source_value="BadRAT", relationship_type="exfiltrates-to",
                                 target_value="Frost C2", confidence=0.9),
            RelationshipExtracted(source_value="Frost C2", relationship_type="consists-of",
                                 target_value="203.0.113.10", confidence=0.9),
        ],
    )


def test_infrastructure_sdo_and_typed_edges():
    entities = [
        RawEntity(value="Frost C2", entity_type=EntityType.INFRASTRUCTURE, source="gliner"),
        RawEntity(value="203.0.113.10", entity_type=EntityType.IPV4),
    ]
    bundle = build_stix_bundle(entities, _infra_llm(), "infra")
    infras = _objs(bundle, "infrastructure")
    assert [o.name for o in infras] == ["Frost C2"]
    assert infras[0].id == stix_ids.named_object_id("infrastructure", "Frost C2")
    malware = _objs(bundle, "malware")[0]
    ip = _objs(bundle, "ipv4-addr")[0]
    by_type = {r.relationship_type: r for r in _rels(bundle)}
    assert by_type["beacons-to"].source_ref == malware.id
    assert by_type["beacons-to"].target_ref == infras[0].id
    assert by_type["exfiltrates-to"].target_ref == infras[0].id
    assert by_type["consists-of"].source_ref == infras[0].id
    assert by_type["consists-of"].target_ref == ip.id
    # None of them degraded to related-to.
    assert not any(r.relationship_type == "related-to" for r in _rels(bundle))


def test_beacons_to_a_bare_observable_keeps_a_typed_edge():
    """No infrastructure object: `beacons-to`/`exfiltrates-to` towards an observable
    is not a suggested pair, but `communicates-with` is (malware → SCO), so the
    edge ships as communicates-with on the observable — not related-to (#977)."""
    entities = [RawEntity(value="203.0.113.10", entity_type=EntityType.IPV4)]
    llm = LLMEnrichmentResult(
        malware_families=["BadRAT"],
        relationships=[
            RelationshipExtracted(source_value="BadRAT", relationship_type="beacons-to",
                                 target_value="203.0.113.10", confidence=0.9),
            RelationshipExtracted(source_value="BadRAT", relationship_type="exfiltrates-to",
                                 target_value="203.0.113.10", confidence=0.9),
        ],
    )
    bundle = build_stix_bundle(entities, llm, "beacon")
    rels = _rels(bundle)
    assert rels and all(r.relationship_type == "communicates-with" for r in rels), \
        [(r.relationship_type, r.source_ref, r.target_ref) for r in rels]
    ip = _objs(bundle, "ipv4-addr")[0]
    malware = _objs(bundle, "malware")[0]
    assert {(r.source_ref, r.target_ref) for r in rels} == {(malware.id, ip.id)}


def test_fallback_verb_table():
    assert stix_rel_spec.fallback_verb("malware", "beacons-to", "ipv4-addr") == "communicates-with"
    assert stix_rel_spec.fallback_verb("malware", "exfiltrates-to", "domain-name") == "communicates-with"
    # Already suggested for the pair: no fallback.
    assert stix_rel_spec.fallback_verb("malware", "beacons-to", "infrastructure") is None
    # No suggested fallback for the pair: None (the row degrades to related-to).
    assert stix_rel_spec.fallback_verb("intrusion-set", "beacons-to", "ipv4-addr") is None
    assert stix_rel_spec.fallback_verb("malware", "uses", "ipv4-addr") is None


def test_gliner_default_asks_for_infrastructure():
    """ADR-0098's default now includes the attack-infrastructure label, so a
    report naming a C2/staging/botnet gets an infrastructure SDO by default."""
    assert "infrastructure" in stage2e_gliner._DEFAULT_ENTITY_TYPES
    assert "attack infrastructure" in stage2e_gliner._labels_for(
        stage2e_gliner._DEFAULT_ENTITY_TYPES)


# ── #963: relations downgraded to related-to are counted per type pair ────────

def test_related_to_downgrades_are_counted_on_the_report():
    entities = [RawEntity(value="45.148.10.42", entity_type=EntityType.IPV4)]
    llm = LLMEnrichmentResult(
        malware_families=["BadRAT"],
        ioc_associations=[IoCAssociation(ioc_value="45.148.10.42", malware_name="BadRAT")],
        relationships=[
            # malware targets <SCO> is not a suggested pair: the row routes through
            # the observable's Indicator and degrades to related-to (ADR-0062).
            RelationshipExtracted(source_value="BadRAT", relationship_type="targets",
                                 target_value="45.148.10.42", confidence=0.9),
        ],
    )
    bundle = build_stix_bundle(entities, llm, "downgrade")
    rels = _rels(bundle)
    down = [r for r in rels if r.relationship_type == "related-to"]
    assert len(down) == 1
    stats = _report(bundle).x_synthesis_stats
    downs = stats["related_to_downgrades"]
    key = "malware>indicator"
    assert key in downs and downs[key]["total"] == 1
    assert downs[key]["verbs"] == {"targets": 1}


def test_no_downgrade_no_count():
    llm = LLMEnrichmentResult(
        malware_families=["BadRAT"],
        relationships=[RelationshipExtracted(source_value="BadRAT", relationship_type="uses",
                                             target_value="BadRAT2", confidence=0.9)],
        tools=["BadRAT2"],
    )
    bundle = build_stix_bundle([], llm, "clean")
    assert _report(bundle).x_synthesis_stats["related_to_downgrades"] == {}


# ── Several campaigns per report ──────────────────────────────────────────────

def test_two_campaigns_ship_as_two_sdos():
    llm = LLMEnrichmentResult(
        threat_actors=["Novel Gang XYZ"],
        campaign_name="Op Frost",
        campaigns=[
            CampaignExtracted(name="Op Frost", naming_phrase="Operation Frost began in March 2024."),
            CampaignExtracted(name="Op Ice", naming_phrase="Operation Ice ran in 2025."),
        ],
        relationships=[
            RelationshipExtracted(source_value="Op Ice", relationship_type="attributed-to",
                                 target_value="Novel Gang XYZ", confidence=0.9),
        ],
    )
    bundle = build_stix_bundle([], llm, "two-camps")
    camps = _objs(bundle, "campaign")
    assert {c.name for c in camps} == {"Op Frost", "Op Ice"}
    assert {c.id for c in camps} == {stix_ids.named_object_id("campaign", n)
                                      for n in ("Op Frost", "Op Ice")}
    actor = _objs(bundle, "threat-actor")[0]
    edge = next(r for r in _rels(bundle) if r.relationship_type == "attributed-to")
    assert edge.source_ref == next(c.id for c in camps if c.name == "Op Ice")
    assert edge.target_ref == actor.id


def test_merge_results_groups_campaigns_by_normalised_name_not_by_vote():
    r1 = LLMEnrichmentResult(campaigns=[CampaignExtracted(name="Op Frost",
                                                          naming_phrase="frost sentence")])
    r2 = LLMEnrichmentResult(campaigns=[CampaignExtracted(name="op frost",  # same, other case
                                                          naming_phrase="other sentence"),
                                       CampaignExtracted(name="Op Ice")])
    r3 = LLMEnrichmentResult(campaigns=[CampaignExtracted(name="OP FROST")])
    merged = _merge_results([r1, r2, r3])
    assert [c.name for c in merged.campaigns] == ["Op Frost", "Op Ice"]  # one per name
    # The first-seen spelling and the first non-empty naming phrase win.
    assert merged.campaigns[0].naming_phrase == "frost sentence"
    # The single legacy slot keeps the most frequent normalised name.
    assert merged.campaign_name == "Op Frost"


def test_parse_llm_response_reads_the_campaigns_list():
    raw = ('{"threat_actors": [], "campaigns": ['
           '{"name": "Op Frost", "naming_phrase": "Operation Frost began in 2024."},'
           '{"name": "Op Ice"}]}')
    result = _parse_llm_response(raw)
    assert result is not None
    assert [c.name for c in result.campaigns] == ["Op Frost", "Op Ice"]
    assert result.campaigns[0].naming_phrase == "Operation Frost began in 2024."
    assert result.campaigns[1].naming_phrase is None
    # The legacy single-name field stays in sync with the list's first entry.
    assert result.campaign_name == "Op Frost"


def test_parse_llm_response_legacy_campaign_name_fills_the_list():
    result = _parse_llm_response('{"campaign_name": "SolarWinds"}')
    assert result is not None
    assert result.campaign_name == "SolarWinds"
    assert [c.name for c in result.campaigns] == ["SolarWinds"]


def test_campaigns_join_the_adr_0092_rank_comparison():
    """A name that is both a malware and a campaign keeps the malware; the
    campaign (list entry and legacy slot) is outranked, as campaign_name was."""
    llm = LLMEnrichmentResult(
        malware_families=["Industroyer2"],
        campaign_name="Industroyer2",
        campaigns=[CampaignExtracted(name="Industroyer2")],
    )
    named = with_named_entities(llm, [])
    assert named.llm_result.campaign_name is None
    assert named.llm_result.campaigns == []
    assert named.outranked and named.outranked[0].entity_type == EntityType.CAMPAIGN.value


# ── bugrev-977 (revue adversariale) : deny sur la liste `campaigns`, policy familial ──

def test_a_denied_campaign_of_the_campaigns_list_ships_nothing(monkeypatch):
    """ADR-0052 on the new list: a deny row on a secondary campaign removes it
    on every path — including the no-scope pipeline path, where the upstream
    `without_denied_listed` (which does not read `campaigns`) is the only filter."""
    from pipeline import overrides
    monkeypatch.setattr(overrides, "denied_keys",
                        lambda: frozenset({("op frost", "campaign")}))
    llm = LLMEnrichmentResult(
        threat_actors=["Novel Gang XYZ"],
        campaign_name="Op Ice",
        campaigns=[CampaignExtracted(name="Op Frost"), CampaignExtracted(name="Op Ice")],
    )
    ledger = MappingLedger()
    bundle = build_stix_bundle([], llm, "deny", ledger=ledger)
    assert {c.name for c in _objs(bundle, "campaign")} == {"Op Ice"}
    dropped = [e for e in ledger.entities
               if e["value"] == "Op Frost" and e["outcome"] == "dropped"]
    assert dropped and dropped[0].get("reason") == "denied"


def test_a_pin_rule_written_for_threat_actor_also_pins_the_intrusion_set():
    """ADR-0141: threat-actor and intrusion-set are one actor family; a stored
    rule src=threat-actor (every group was a threat-actor before #977) must still
    pin edges for a group now shipped as an intrusion-set."""
    policy = {"version": 1, "global": "enforce",
              "rules": [{"src": "threat-actor", "verb": "uses", "tgt": "malware",
                         "mode": "pin", "enabled": True}]}
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["SUNBURST"])
    bundle = build_stix_bundle([], llm, "pin-family", relationship_policy=policy)
    [iset] = _objs(bundle, "intrusion-set")
    [mal] = _objs(bundle, "malware")
    sros = {(r.source_ref, r.relationship_type, r.target_ref) for r in _rels(bundle)}
    assert (iset.id, "uses", mal.id) in sros


def test_a_pin_rule_written_for_threat_actor_overrides_the_verb_of_an_intrusion_set_row():
    policy = {"version": 1, "global": "enforce",
              "rules": [{"src": "threat-actor", "verb": "uses", "tgt": "malware",
                         "mode": "pin", "enabled": True}]}
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["SUNBURST"],
        relationships=[RelationshipExtracted(source_value="APT29", relationship_type="related-to",
                                             target_value="SUNBURST", confidence=0.9)],
    )
    bundle = build_stix_bundle([], llm, "pin-verb", relationship_policy=policy)
    [iset] = _objs(bundle, "intrusion-set")
    [mal] = _objs(bundle, "malware")
    sros = {(r.source_ref, r.relationship_type, r.target_ref) for r in _rels(bundle)}
    assert (iset.id, "uses", mal.id) in sros
