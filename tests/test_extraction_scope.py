"""pipeline/extraction_scope.py — an analyst chooses the STIX types a report extracts (ADR-0117).

Offline, like test_orchestrator.py: SKIP_HEAVY_MODELS keeps the models out and the
LLM is the `mock_llm` fixture.  `apply_scope` is also tested alone on hand-built
inputs, where each case of its rules is one small example.
"""
import json
from pathlib import Path

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import baseline_stix, funnel
from pipeline import orchestrator as orch
from pipeline.aliases import alias_surface_forms
from pipeline.baseline_stix import MATCHED, NEW, Reconciliation
from pipeline.extraction_scope import (
    PRESETS,
    REASON,
    SCO_TYPES_OFFERED,
    SDO_TYPES_OFFERED,
    apply_scope,
    offered_types,
    parse_types,
    skipped_stages,
    stix_type_of,
)
from pipeline.orchestrator import Document, Hooks, RunOptions, run_document
from pipeline.stage3_llm import (
    IoCAssociation,
    LLMEnrichmentResult,
    RelationshipExtracted,
    TTPExtracted,
)


@pytest.fixture(autouse=True)
def _no_heavy_models(monkeypatch):
    """Same as test_orchestrator.py: the models are not what these tests are about."""
    for module in ("pipeline.stage2c_ttp_semantic", "pipeline.stage2d_cyner", "pipeline.stage2e_gliner"):
        monkeypatch.setattr(f"{module}._SKIP_HEAVY", True)


def _opts(**kw) -> RunOptions:
    """Fixed options: nothing read from the developer's .env."""
    kw.setdefault("disabled", frozenset({"2f"}))   # the CVE cache needs a database
    kw.setdefault("verify_relationships", False)
    kw.setdefault("verify_ttps", False)
    return RunOptions(consensus=False, document_relations=False, llm_parallelism=1, **kw)


ALL_TYPES = frozenset({*SDO_TYPES_OFFERED, *SCO_TYPES_OFFERED})
# What a scope never removes (ADR-0117 point 8).
KEPT_ALWAYS = {"report", "marking-definition", "artifact", "relationship"}


def _run(text, types=None, options=None, hooks=None, **document):
    return run_document(Document(text=text, original_filename="r.txt", extraction_types=types, **document),
                        options or _opts(), hooks)


def _objects(result) -> list:
    return list(result.bundle.objects)


def _types_in(result) -> set[str]:
    return {o["type"] for o in _objects(result)}


def _ids_of(result, types) -> set[str]:
    return {o["id"] for o in _objects(result) if o["type"] in types}


def _author_id(result) -> str:
    return next(o for o in _objects(result) if o["type"] == "report")["created_by_ref"]


def _e(value, etype, source="gazetteer"):
    return RawEntity(value=value, entity_type=etype, source=source)


# ── Types, presets, parse_types ──────────────────────────────────────────────

def test_the_types_offered_and_the_presets_have_the_sizes_the_adr_names():
    assert (len(SDO_TYPES_OFFERED), len(SCO_TYPES_OFFERED)) == (11, 9)   # intrusion-set is offered (ADR-0142)
    assert len(offered_types()) == 20                    # GLiNER cannot run here: no infrastructure
    assert PRESETS["everything"] is None
    assert [len(PRESETS[n]) for n in ("iocs", "technical", "threat-profile")] == [10, 14, 9]
    assert all(PRESETS[n] <= ALL_TYPES for n in ("iocs", "technical", "threat-profile"))


def test_infrastructure_is_offered_only_where_gliner_is_asked_for_it_and_can_run(monkeypatch):
    from pipeline import stage2e_gliner as g

    monkeypatch.setattr(g, "_GLINER_LABELS", ["attack infrastructure"])
    monkeypatch.setattr(g, "gliner_available", lambda: True)
    assert offered_types()[-1] == "infrastructure" and len(offered_types()) == 21
    monkeypatch.setattr(g, "gliner_available", lambda: False)
    assert "infrastructure" not in offered_types()
    monkeypatch.setattr(g, "gliner_available", lambda: True)
    monkeypatch.setattr(g, "_GLINER_LABELS", ["targeted sector"])
    assert "infrastructure" not in offered_types()


def test_parse_types_names_what_it_refuses():
    assert parse_types(None) is None
    assert parse_types(["malware", "tool", "malware"]) == frozenset({"malware", "tool"})
    assert parse_types(["infrastructure"]) == frozenset({"infrastructure"})   # whether it is offered is the API's check
    with pytest.raises(ValueError, match="at least one"):
        parse_types([])
    with pytest.raises(ValueError, match="nonsense, x509-certificate"):
        parse_types(["malware", "nonsense", "x509-certificate"])


def test_a_document_with_a_bad_scope_stops_the_run_before_any_stage(sample_cti_text):
    with pytest.raises(ValueError, match="nonsense"):
        _run(sample_cti_text, frozenset({"nonsense"}))


def test_stix_type_of_reads_entity_to_stix_and_maps_a_schemeless_url_to_a_domain():
    assert stix_type_of(EntityType.SHA256, "ab") == "file"
    assert stix_type_of("threat_actor", "x") == "threat-actor"
    assert stix_type_of(EntityType.URL, "https://evil.com/a") == "url"
    assert stix_type_of(EntityType.URL, "evil-c2.com/gate.php") == "domain-name"
    assert stix_type_of("no_such_type", "x") is None


def test_skipped_stages_follow_the_adr_table():
    assert skipped_stages(None, ttp_select_with_model=True) == frozenset()
    assert skipped_stages(ALL_TYPES, ttp_select_with_model=True) == frozenset()
    without_ttps = ALL_TYPES - {"attack-pattern"}
    assert skipped_stages(without_ttps, ttp_select_with_model=False) == {"3f"}
    assert skipped_stages(without_ttps, ttp_select_with_model=True) == {"3f", "2c"}
    assert skipped_stages(PRESETS["iocs"], ttp_select_with_model=False) == {
        "2b", "2c", "2d", "2e", "2g", "3", "3d", "3e", "3f", "3doc", "4c"}
    assert skipped_stages(frozenset({"vulnerability", "file"}), ttp_select_with_model=False) \
        == skipped_stages(PRESETS["iocs"], ttp_select_with_model=False)
    assert skipped_stages(frozenset({"vulnerability", "malware"}), ttp_select_with_model=False) == {"3f"}


# ── A run without a scope is the run of before ───────────────────────────────

def test_without_a_scope_the_stages_and_the_bundle_are_those_of_a_full_run(mock_llm, sample_cti_text):
    plain = run_document(Document(text=sample_cti_text, original_filename="r.txt"), _opts())
    none = _run(sample_cti_text, None)

    assert [(o.stage, o.status, o.reason) for o in none.stages] == [(o.stage, o.status, o.reason) for o in plain.stages]
    assert not any(o.reason == REASON for o in none.stages)
    assert "extraction_scope" not in str(none.stage_report())
    assert none.scope_removed == {} and none.scope_relationships_removed == 0
    non_rel = {t for t in _types_in(plain) if t not in ("relationship", "report")}   # their ids are random
    assert _ids_of(none, non_rel) == _ids_of(plain, non_rel)


def test_a_scope_of_every_offered_type_changes_nothing_but_the_report(mock_llm, sample_cti_text):
    full = _run(sample_cti_text, None)
    scoped = _run(sample_cti_text, ALL_TYPES)

    non_rel = {t for t in _types_in(full) if t not in ("relationship", "report")}
    assert _ids_of(scoped, non_rel) == _ids_of(full, non_rel)
    assert {o.stage: o.status for o in scoped.stages} == {o.stage: o.status for o in full.stages}
    assert scoped.outcome("4").as_dict()["extraction_scope"]["removed"] == {}


# ── Each preset: no left-out type in the bundle, the others as in a full run ──

@pytest.mark.parametrize("preset", ["iocs", "technical", "threat-profile"])
def test_a_preset_leaves_no_object_of_a_left_out_type_and_keeps_the_others(mock_llm, sample_cti_text, preset):
    types = PRESETS[preset]
    full = _run(sample_cti_text, None)
    scoped = _run(sample_cti_text, types)

    author = _author_id(scoped)
    stray = [o for o in _objects(scoped)
             if o["type"] not in KEPT_ALWAYS and o["type"] not in types and o["id"] != author]
    assert stray == []

    # The ids are deterministic: what stays is what a full run holds of these types.
    kept_in_full = {o["id"] for o in _objects(full) if o["type"] in types and o["id"] != _author_id(full)}
    kept_in_scoped = {o["id"] for o in _objects(scoped) if o["type"] in types and o["id"] != author}
    assert kept_in_scoped == kept_in_full
    assert kept_in_scoped                                # the sample text holds something of each preset

    # No edge dangles, and the report refers only to what ships.
    ids = {o["id"] for o in _objects(scoped)}
    for o in _objects(scoped):
        if o["type"] == "relationship":
            assert o["source_ref"] in ids and o["target_ref"] in ids
    report = next(o for o in _objects(scoped) if o["type"] == "report")
    assert set(report["object_refs"]) <= ids


_RICH = (
    "APT29 deployed SUNBURST and the tool Mimikatz against government networks in France. "
    "SUNBURST exploits CVE-2021-44228 and communicates with update.example-c2.com over HTTPS. "
    "APT29 used T1566.001 spearphishing. SUNBURST resolves 185.220.101.45 and drops "
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855. "
    "The campaign is tracked as Operation Plugh and targets the energy sector in France."
)


def _rich_answer() -> str:
    def rel(src, verb, tgt):
        return {"source_value": src, "relationship_type": verb, "target_value": tgt, "confidence": 0.9,
                "evidence_text": _RICH.split(". ")[0], "evidence_label": "reported"}
    return json.dumps({
        "threat_actors": ["APT29"], "malware_families": ["SUNBURST"], "tools": ["Mimikatz"],
        "ttps": [{"technique_name": "Spearphishing Attachment", "mitre_id": "T1566.001", "description": "x"}],
        "relationships": [
            rel("APT29", "uses", "SUNBURST"), rel("APT29", "uses", "Mimikatz"),
            rel("SUNBURST", "exploits", "CVE-2021-44228"),
            rel("SUNBURST", "communicates-with", "update.example-c2.com"),
            rel("APT29", "uses", "Spearphishing Attachment")],
        "ioc_associations": [{"ioc_value": "185.220.101.45", "malware_name": "SUNBURST"}],
        "targeted_sectors": ["energy"], "targeted_countries": ["France"],
        "campaign_name": "Operation Plugh", "course_of_action": []})


def _triples(result, types) -> set[tuple[str, str, str]]:
    """The edges between two objects of `types`, without those Stage 4b infers (they need
    the object in the middle, ADR-0117 Consequences)."""
    kind = {o["id"]: o["type"] for o in _objects(result)}
    origin = {i: o.get("origin") for i, o in result.ledger["objects"].items()}
    return {(o["source_ref"], o["relationship_type"], o["target_ref"]) for o in _objects(result)
            if o["type"] == "relationship" and {kind[o["source_ref"]], kind[o["target_ref"]]} <= types
            and origin.get(o["id"]) != "completion_transitive"}


@pytest.mark.parametrize("types", [
    PRESETS["technical"], PRESETS["threat-profile"],
    *(ALL_TYPES - {t} for t in ("threat-actor", "malware", "tool", "location", "identity", "campaign",
                                "vulnerability", "domain-name", "ipv4-addr")),
], ids=lambda t: "-".join(sorted(ALL_TYPES - t))[:40])
def test_the_relationships_between_the_types_that_stay_are_those_of_a_full_run(mock_llm, types):
    mock_llm.return_value = _rich_answer()
    full, scoped = _run(_RICH, None), _run(_RICH, types)

    assert len(_triples(full, ALL_TYPES)) >= 8           # the report holds something to lose
    # An Indicator needs its observable: one of a left-out observable type goes with it.
    compared = types if set(SCO_TYPES_OFFERED) <= types else types - {"indicator"}
    assert _triples(full, compared)
    assert _triples(scoped, compared) == _triples(full, compared)


def test_iocs_only_sends_nothing_to_the_extraction_model(mock_llm, sample_cti_text):
    result = _run(sample_cti_text, PRESETS["iocs"])

    mock_llm.assert_not_called()
    for sid in ("2b", "2c", "2d", "2e", "2g", "3", "3d", "3f", "3e", "3doc", "4c"):
        outcome = result.outcome(sid)
        assert (outcome.status, outcome.reason) == ("skipped", REASON), sid
    assert result.ran("2") and result.outcome("2").counts["entities"] > 0
    assert result.ran("4")
    assert result.llm_result.threat_actors == [] and result.llm_result.malware_families == []


def test_a_scope_skip_of_stage_3_does_not_probe_the_provider(monkeypatch, sample_cti_text):
    from pipeline import stage3_llm

    def must_not_ask():
        raise AssertionError("the provider must not be probed")

    monkeypatch.setattr(stage3_llm, "_provider_ready", must_not_ask)
    result = _run(sample_cti_text, PRESETS["iocs"])
    assert result.outcome("3").reason == REASON


def test_a_required_stage_the_scope_skips_stops_the_run(mock_llm, sample_cti_text):
    with pytest.raises(orch.StageRequired, match=REASON):
        _run(sample_cti_text, PRESETS["iocs"], _opts(required=frozenset({"3"})))


def test_a_disabled_stage_keeps_its_own_reason_under_a_scope(mock_llm, sample_cti_text):
    result = _run(sample_cti_text, PRESETS["iocs"], _opts(disabled=frozenset({"2f", "3", "2b"})))
    assert result.outcome("3").reason == "disabled" and result.outcome("2b").reason == "disabled"
    assert result.outcome("3d").reason == "Stage 3 did not run"     # as without a scope
    assert result.outcome("2d").reason == REASON


def test_without_attack_pattern_the_selection_call_is_not_made(mock_llm, sample_cti_text):
    options = _opts(verify_ttps=True)
    types = ALL_TYPES - {"attack-pattern"}
    result = _run(sample_cti_text, types, options)

    assert result.outcome("3f").reason == REASON and result.outcome("3f").status == "skipped"
    assert result.outcome("2c").reason == REASON
    assert result.ran("3")
    assert mock_llm.call_count == result.outcome("3").counts["llm_calls"]   # no selection call
    assert "attack-pattern" not in _types_in(result)
    assert result.llm_result.ttps == [] and result.llm_result.ttp_review == []

    full = _run(sample_cti_text, None, options)
    assert full.outcome("3f").reason != REASON


# ── Indicators ───────────────────────────────────────────────────────────────

_YARA = """Some prose before.

rule Detects_ZORBAK_Variant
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


def test_without_indicator_no_indicator_is_built_and_the_ledger_says_why(mock_llm, sample_cti_text):
    text = sample_cti_text + "\n\n" + _YARA
    full = _run(text, None)
    scoped = _run(text, ALL_TYPES - {"indicator"})

    assert "indicator" in _types_in(full) and any(
        o.get("pattern_type") == "yara" for o in _objects(full) if o["type"] == "indicator")
    assert "indicator" not in _types_in(scoped)
    assert scoped.ioc_coverage["ok"] is True and scoped.ioc_coverage["with_indicator"] == 0
    assert scoped.ioc_coverage["missing_indicator"] == []
    assert [(e["value"], e["pattern_type"]) for e in scoped.ledger["entities"]
            if e.get("reason") == "out_of_scope"] == [("Detects_ZORBAK_Variant", "yara")]
    scos = [o for o in scoped.ledger["objects"].values() if o.get("no_indicator")]
    assert scos and all(o["no_indicator"] == "out_of_scope" for o in scos)
    # The observables ship, and so do the names the indicators pointed at.
    assert {"ipv4-addr", "domain-name", "malware"} <= _types_in(scoped)
    # The IoC association is gone with its Indicator; it did not dangle.
    ids = {o["id"] for o in _objects(scoped)}
    assert all(o["source_ref"] in ids and o["target_ref"] in ids
               for o in _objects(scoped) if o["type"] == "relationship")


def test_the_coverage_of_a_full_run_still_asks_for_indicators(mock_llm, sample_cti_text):
    from pipeline.stage4_stix_mapping import verify_ioc_coverage

    scoped = _run(sample_cti_text, ALL_TYPES - {"indicator"})
    assert verify_ioc_coverage(scoped.entities, scoped.bundle, report_text=scoped.text)["ok"] is False
    assert verify_ioc_coverage(scoped.entities, scoped.bundle, report_text=scoped.text,
                               indicators=False)["ok"] is True


# ── apply_scope alone ────────────────────────────────────────────────────────

def _llm(**kw) -> LLMEnrichmentResult:
    return LLMEnrichmentResult(**kw)


def _rel(src, verb, tgt) -> RelationshipExtracted:
    return RelationshipExtracted(source_value=src, relationship_type=verb, target_value=tgt)


def test_a_name_whose_winner_is_out_of_scope_does_not_come_back_under_its_loser():
    # Gazetteer types Zorbak as an actor, the LLM as a malware: the actor wins (ADR-0092).
    entities = [_e("Zorbak", EntityType.THREAT_ACTOR, "gazetteer")]
    llm = _llm(malware_families=["Zorbak"], threat_actors=["Zorbak"])

    gone = apply_scope(frozenset({"malware", "ipv4-addr"}), entities, [], llm)
    assert gone.entities == [] and gone.llm_result.malware_families == [] and gone.llm_result.threat_actors == []
    assert gone.removed == {"threat-actor": 1, "malware": 1}

    # Winner in scope: both stay for Stage 4, which drops and records the loser itself.
    kept = apply_scope(frozenset({"threat-actor"}), entities, [], llm)
    assert kept.llm_result.threat_actors == ["Zorbak"] and kept.llm_result.malware_families == []
    both = apply_scope(frozenset({"threat-actor", "malware"}), entities, [], llm)
    assert both.llm_result.malware_families == ["Zorbak"] and both.removed == {}


def test_an_infrastructure_named_like_a_malware_follows_it_out_of_the_scope():
    # GLiNER calls the malware an infrastructure too: the name is the malware's (#977, ADR-0092).
    entities = [_e("Zorbak", EntityType.INFRASTRUCTURE, "gliner"), _e("C2 server", EntityType.INFRASTRUCTURE, "gliner")]
    llm = _llm(malware_families=["Zorbak"])
    gone = apply_scope(frozenset({"infrastructure"}), entities, [], llm)
    assert [e.value for e in gone.entities] == ["C2 server"] and gone.llm_result.malware_families == []
    kept = apply_scope(frozenset({"malware"}), entities, [], llm)
    assert kept.entities == [] and kept.llm_result.malware_families == ["Zorbak"]


def test_leaving_out_the_losing_type_of_a_name_does_not_take_the_winners_relationships():
    # PsExec is the gazetteer's tool; the LLM also lists it as a malware, which never ships.
    entities = [_e("PsExec", EntityType.TOOL), _e("Zorbak", EntityType.THREAT_ACTOR)]
    llm = _llm(malware_families=["PsExec"], relationships=[_rel("Zorbak", "uses", "PsExec")])
    out = apply_scope(frozenset({"threat-actor", "tool"}), entities, [], llm)

    assert len(out.llm_result.relationships) == 1 and out.llm_result.malware_families == []
    assert out.removed == {"malware": 1}


def test_a_tie_between_two_types_keeps_the_one_that_is_in_scope():
    entities = [_e("Zorbak", EntityType.THREAT_ACTOR, "gazetteer"), _e("Zorbak", EntityType.MALWARE, "gazetteer")]
    out = apply_scope(frozenset({"malware"}), entities, [], _llm())

    assert [(e.value, e.entity_type) for e in out.entities] == [("Zorbak", EntityType.MALWARE)]
    assert out.removed == {"threat-actor": 1}


def test_a_name_resolved_away_by_stage_2_follows_its_winner():
    away = [_e("Zorbak", EntityType.TOOL, "gazetteer")]
    entities = [_e("Zorbak", EntityType.MALWARE, "gazetteer")]
    assert apply_scope(frozenset({"malware", "tool"}), entities, away, _llm()).resolved_away == away
    assert apply_scope(frozenset({"tool"}), entities, away, _llm()).resolved_away == []     # the winner left
    assert apply_scope(frozenset({"malware"}), entities, away, _llm()).resolved_away == []  # its own type left


def test_a_relationship_goes_with_an_end_that_left_and_an_end_nothing_names_is_not_the_scopes_business():
    entities = [_e("Zorbak", EntityType.MALWARE), _e("Plugh", EntityType.TOOL)]
    llm = _llm(malware_families=["Zorbak"], tools=["Plugh"], relationships=[
        _rel("Zorbak", "uses", "Plugh"),          # an end left
        _rel("Nobody", "uses", "Zorbak"),         # an end nothing names: Stage 4 decides
        _rel("Nobody", "uses", "Plugh"),          # the end that is named left
    ])
    out = apply_scope(frozenset({"malware"}), entities, [], llm)

    assert [(r.source_value, r.target_value) for r in out.llm_result.relationships] == [("Nobody", "Zorbak")]
    assert out.relationships_removed == 2


def test_a_name_read_as_a_domain_and_as_an_identity_does_not_rewire_to_the_domain():
    entities = [_e("Booking.com", EntityType.DOMAIN, "ioc"), _e("Zorbak", EntityType.THREAT_ACTOR)]
    llm = _llm(threat_actors=["Zorbak"], targeted_sectors=["Booking.com"], relationships=[
        _rel("Zorbak", "targets", "Booking.com"),
        _rel("Zorbak", "related-to", "Booking.com"),
    ])
    out = apply_scope(frozenset({"threat-actor", "domain-name"}), entities, [], llm)

    assert out.llm_result.targeted_sectors == []
    # `targets` ships as written only to the identity, which left; `related-to` ships to both.
    assert [r.relationship_type for r in out.llm_result.relationships] == []
    assert out.removed == {"identity": 1}

    kept = apply_scope(frozenset({"threat-actor", "domain-name", "identity"}), entities, [], llm)
    assert len(kept.llm_result.relationships) == 2


def test_a_relationship_that_ships_only_to_the_staying_reading_stays():
    # "communicates-with" a domain ships as written to the domain, not to an identity.
    entities = [_e("Booking.com", EntityType.DOMAIN, "ioc"), _e("Zorbak", EntityType.MALWARE)]
    llm = _llm(malware_families=["Zorbak"], targeted_sectors=["Booking.com"],
               relationships=[_rel("Zorbak", "communicates-with", "Booking.com")])
    out = apply_scope(frozenset({"malware", "domain-name"}), entities, [], llm)
    assert len(out.llm_result.relationships) == 1


def test_an_end_named_by_an_alias_follows_the_object_the_alias_belongs_to():
    llm = _llm(threat_actors=["APT29"], malware_families=["Zorbak"], relationships=[
        _rel("Cozy Bear", "uses", "Zorbak"),
    ])
    entities = [_e("Zorbak", EntityType.MALWARE)]
    assert "cozy bear" in alias_surface_forms("APT29", "threat-actor")

    gone = apply_scope(frozenset({"malware"}), entities, [], llm)
    assert gone.llm_result.relationships == []             # the alias reads the actor, which left
    # ADR-0142: APT29 is a G… group, its STIX type is intrusion-set.
    kept = apply_scope(frozenset({"malware", "intrusion-set"}), entities, [], llm)
    assert len(kept.llm_result.relationships) == 1


def test_an_ioc_association_stays_while_both_the_ioc_and_the_malware_stay():
    entities = [_e("185.220.101.45", EntityType.IPV4, "ioc"), _e("Zorbak", EntityType.MALWARE)]
    llm = _llm(malware_families=["Zorbak"], ioc_associations=[
        IoCAssociation(ioc_value="185.220.101.45", malware_name="Zorbak")])

    kept = apply_scope(frozenset({"ipv4-addr", "malware"}), entities, [], llm)
    assert len(kept.llm_result.ioc_associations) == 1
    out = apply_scope(frozenset({"ipv4-addr", "indicator"}), entities, [], llm)
    assert out.llm_result.ioc_associations == []
    assert [e.value for e in out.entities] == ["185.220.101.45"]


def test_the_ioc_of_a_removed_association_keeps_its_indicator(mock_llm, mock_llm_response, sample_cti_text):
    result = _run(sample_cti_text, frozenset({"ipv4-addr", "domain-name", "file", "indicator", "threat-actor"}))

    assert "malware" not in _types_in(result)
    assert result.llm_result.ioc_associations == []
    indicators = [o for o in _objects(result) if o["type"] == "indicator"]
    assert any("185.220.101.45" in o["pattern"] for o in indicators)
    assert not any(o["type"] == "relationship" and o["relationship_type"] == "indicates"
                   for o in _objects(result))


def test_sectors_countries_and_mitigations_leave_with_their_types():
    llm = _llm(targeted_sectors=["government"], targeted_countries=["United States"], campaign_name="Op X",
               course_of_action=["Patch it."], ttps=[TTPExtracted(technique_name="PowerShell", mitre_id="T1059.001")])
    out = apply_scope(frozenset({"malware"}), [], [], llm)
    r = out.llm_result
    assert (r.targeted_sectors, r.targeted_countries, r.campaign_name, r.course_of_action, r.ttps) == (
        [], [], None, [], [])
    assert out.removed == {"identity": 1, "location": 1, "campaign": 1, "course-of-action": 1, "attack-pattern": 1}

    keep = apply_scope(frozenset({"identity", "location", "campaign", "course-of-action", "attack-pattern"}),
                       [], [], llm)
    assert keep.llm_result == llm and keep.removed == {}


def test_a_technique_is_named_by_its_attack_id_as_well():
    llm = _llm(ttps=[TTPExtracted(technique_name="Spearphishing Attachment", mitre_id="T1566.001")],
               malware_families=["Zorbak"], relationships=[_rel("Zorbak", "uses", "T1566.001")])
    entities = [_e("Zorbak", EntityType.MALWARE)]
    assert apply_scope(frozenset({"malware"}), entities, [], llm).llm_result.relationships == []
    assert len(apply_scope(frozenset({"malware", "attack-pattern"}), entities, [], llm).llm_result.relationships) == 1


def test_apply_scope_never_changes_what_it_is_given():
    entities = [_e("Zorbak", EntityType.THREAT_ACTOR), _e("185.220.101.45", EntityType.IPV4, "ioc")]
    away = [_e("Zorbak", EntityType.MALWARE)]
    llm = _llm(threat_actors=["Zorbak"], malware_families=["Plugh"], targeted_sectors=["government"],
               relationships=[_rel("Zorbak", "uses", "Plugh")])
    before = ([e.model_dump() for e in entities], [e.model_dump() for e in away], llm.model_dump())

    out = apply_scope(frozenset({"ipv4-addr"}), entities, away, llm)

    assert ([e.model_dump() for e in entities], [e.model_dump() for e in away], llm.model_dump()) == before
    assert out.llm_result is not llm and out.entities is not entities


# ── Enrich mode: the scope applies to what the report adds ───────────────────

def _index():
    raw = (Path(__file__).parent / "fixtures" / "baselines" / "opencti_report.json").read_bytes()
    index, _, _ = baseline_stix.intake(raw, validate=False)
    assert index is not None
    return index


def test_what_the_baseline_holds_stays_even_when_its_type_left_and_so_does_the_relation_to_it():
    rec = Reconciliation(
        entity_status={baseline_stix._row_key("malware", "Zorbak"): (MATCHED, "malware--1"),
                       baseline_stix._row_key("tool", "Plugh"): (NEW, None)},
        relation_status={baseline_stix._rel_key("Hatter", "uses", "Zorbak"): (MATCHED, "relationship--1")},
    )
    entities = [_e("Zorbak", EntityType.MALWARE), _e("Plugh", EntityType.TOOL), _e("Hatter", EntityType.THREAT_ACTOR)]
    llm = _llm(malware_families=["Zorbak"], tools=["Plugh"], threat_actors=["Hatter"], relationships=[
        _rel("Hatter", "uses", "Zorbak"), _rel("Hatter", "uses", "Plugh")])

    out = apply_scope(frozenset({"threat-actor"}), entities, [], llm, reconciliation=rec)

    assert out.llm_result.malware_families == ["Zorbak"] and out.llm_result.tools == []
    assert [e.value for e in out.entities] == ["Zorbak", "Hatter"]
    assert [(r.source_value, r.target_value) for r in out.llm_result.relationships] == [("Hatter", "Zorbak")]
    assert out.removed == {"tool": 1} and out.relationships_removed == 1


def test_a_baseline_entry_is_a_reading_that_stays():
    index = _index()
    names = {e.value: e.stix_type for e in index.entries}
    assert names["WellMess"] == "malware"
    llm = _llm(threat_actors=["Hatter"], relationships=[_rel("Hatter", "uses", "WellMess")])
    entities = [_e("Hatter", EntityType.THREAT_ACTOR)]
    out = apply_scope(frozenset({"threat-actor"}), entities, [], llm, baseline_index=index)
    assert len(out.llm_result.relationships) == 1       # WellMess is the analyst's: it ships


def test_in_a_run_a_matched_entity_of_a_left_out_type_ships_with_its_relation(mock_llm, sample_cti_text, monkeypatch):
    rec = Reconciliation(
        entity_status={baseline_stix._row_key("malware", "SUNBURST"): (MATCHED, "malware--1")},
        relation_status={baseline_stix._rel_key("APT29", "uses", "SUNBURST"): (MATCHED, "relationship--1")},
    )
    monkeypatch.setattr("pipeline.baseline_stix.reconcile", lambda *args: rec)
    result = _run(sample_cti_text, frozenset({"intrusion-set"}), baseline=_index())   # ADR-0142

    assert [e.value for e in result.entities if e.entity_type == EntityType.MALWARE] == ["SUNBURST"]
    names = {o["name"] for o in _objects(result) if o["type"] == "malware"}
    assert "SUNBURST" in names
    assert any(o["type"] == "relationship" and o["relationship_type"] == "uses" for o in _objects(result))
    assert "indicator" not in _types_in(result) and "ipv4-addr" not in _types_in(result)


# ── Hooks, the stage report and the funnel ───────────────────────────────────

class _Capture(Hooks):
    def __init__(self):
        self.ready = None

    def extraction_ready(self, entities, llm_result, text):
        self.ready = (entities, llm_result)


def test_extraction_ready_receives_the_filtered_data(mock_llm, sample_cti_text):
    hooks = _Capture()
    result = _run(sample_cti_text, frozenset({"intrusion-set", "ipv4-addr"}), hooks=hooks)  # ADR-0142

    entities, llm_result = hooks.ready
    assert llm_result.malware_families == []
    assert {e.entity_type for e in entities} == {EntityType.IPV4, EntityType.THREAT_ACTOR}
    assert entities is result.entities and llm_result is result.llm_result


def test_the_stage_report_counts_what_was_removed_without_a_value(mock_llm, sample_cti_text):
    result = _run(sample_cti_text, PRESETS["technical"])

    entry = result.outcome("4").as_dict()["extraction_scope"]
    assert entry["types"] == sorted(PRESETS["technical"])
    assert entry["removed"] == result.scope_removed
    assert entry["relationships_removed"] == result.scope_relationships_removed
    assert entry["removed"].get("intrusion-set", 0) >= 1   # ADR-0142: APT29 is a G… group
    assert "APT29" not in str(entry)


def test_the_funnel_reads_the_removals_of_the_scope():
    stages = [{"stage": "4", "status": "ran", "reason": "", "seconds": 0.1, "objects": 3,
               "extraction_scope": {"types": ["malware"], "removed": {"threat-actor": 2, "identity": 1},
                                    "relationships_removed": 4}}]
    row = funnel.stage_volumes(stages)[0]
    assert row["removed"] == {"out_of_scope:identity": 1, "out_of_scope:relationship": 4,
                              "out_of_scope:threat-actor": 2}
    assert funnel.stage_volumes([{"stage": "4", "status": "ran", "objects": 3}])[0]["removed"] == {}


def test_the_funnel_of_a_real_run_names_the_types_left_out(mock_llm, sample_cti_text):
    result = _run(sample_cti_text, PRESETS["technical"])
    row = next(r for r in funnel.stage_volumes(result.stage_report(), result.ledger) if r["stage"] == "4")
    assert row["removed"].get("out_of_scope:intrusion-set", 0) >= 1   # ADR-0142


# ── The live preview ─────────────────────────────────────────────────────────

def test_the_partial_graph_under_a_scope_draws_only_its_types_and_the_links_between_them():
    res = _llm(threat_actors=["Hatter"], malware_families=["Zorbak"], tools=["Plugh"],
               ttps=[TTPExtracted(technique_name="PowerShell")],
               relationships=[_rel("Hatter", "uses", "Zorbak"), _rel("Zorbak", "uses", "Plugh"),
                              _rel("Zorbak", "communicates-with", "evil.example")])

    everything = orch._partial_graph(res)
    assert {n["type"] for n in everything["nodes"]} >= {"unknown", "threat_actor", "ttp"}
    assert len(everything["links"]) == 3

    scoped = orch._partial_graph(res, frozenset({"malware", "tool"}))
    assert sorted(n["id"] for n in scoped["nodes"]) == ["Plugh", "Zorbak"]
    assert scoped["links"] == [{"source": "Zorbak", "target": "Plugh", "type": "uses"}]
