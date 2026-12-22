"""The mapping ledger (ADR-0061): Stage 4 says what it did with each row.

The review graph draws the job store's rows; the bundle is built from them and
then differs.  Each test here pins one of those differences to the ledger entry
that reports it, so the graph can never again show an edge the bundle dropped,
or a verb the bundle rewrote, without saying so.
"""
import json

from models.schemas import EntityType, RawEntity
from pipeline import stix_ids
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle


def _build(entities=(), llm=None, **kw):
    ledger = MappingLedger()
    bundle = build_stix_bundle(list(entities), llm or LLMEnrichmentResult(), "r",
                               ledger=ledger, **kw)
    return bundle, ledger.to_dict()


def _rel(src, verb, tgt, **kw):
    return RelationshipExtracted(source_value=src, relationship_type=verb,
                                 target_value=tgt, confidence=0.9, **kw)


def _entry(ledger, src, verb, tgt):
    matches = [e for e in ledger["relationships"]
               if (e["source_value"], e["relationship_type"], e["target_value"]) == (src, verb, tgt)]
    assert len(matches) == 1, matches
    return matches[0]


def _by_id(bundle):
    return {o.id: o for o in bundle.objects}


# ── relationships: emitted, rewritten ────────────────────────────────────────

def test_emitted_relationship_points_at_the_sro_that_ships():
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["WINELOADER"],
                              relationships=[_rel("APT29", "uses", "WINELOADER")])
    bundle, led = _build(llm=llm)
    e = _entry(led, "APT29", "uses", "WINELOADER")
    assert e["outcome"] == "emitted"
    assert e["changes"] == []
    sro = _by_id(bundle)[e["stix_id"]]
    assert sro.relationship_type == "uses" and e["final_type"] == "uses"
    assert led["objects"][sro.id]["origin"] == "extracted"


def test_verb_not_suggested_for_the_pair_is_reported_as_a_change():
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["WINELOADER"],
                              relationships=[_rel("WINELOADER", "uses", "APT29")])
    bundle, led = _build(llm=llm)
    e = _entry(led, "WINELOADER", "uses", "APT29")
    assert e["outcome"] == "emitted"
    assert e["final_type"] == "related-to"
    assert e["changes"] == [{"kind": "verb", "from": "uses", "to": "related-to",
                             "reason": "not_suggested"}]


def test_unknown_verb_and_policy_pin_are_reported():
    pol = {"version": 1, "global": "enforce",
           "rules": [{"src": "threat-actor", "verb": "uses", "tgt": "malware",
                      "mode": "pin", "enabled": True}]}
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["WINELOADER"],
                              relationships=[_rel("APT29", "wields", "WINELOADER")])
    _, led = _build(llm=llm, relationship_policy=pol)
    e = _entry(led, "APT29", "wields", "WINELOADER")
    assert [c["reason"] for c in e["changes"]] == ["unknown_verb", "policy_pin"]
    assert e["final_type"] == "uses"


def test_observable_endpoint_is_rerouted_through_its_indicator():
    # No table lists `domain-name indicates malware`; `indicator indicates
    # malware` is the spec's own edge, so the row keeps its verb once routed.
    llm = LLMEnrichmentResult(malware_families=["WINELOADER"],
                              relationships=[_rel("evil.example", "indicates", "WINELOADER")])
    ents = [RawEntity(value="evil.example", entity_type=EntityType.DOMAIN)]
    bundle, led = _build(ents, llm)
    e = _entry(led, "evil.example", "indicates", "WINELOADER")
    assert [c["kind"] for c in e["changes"]] == ["reroute"]
    reroute = e["changes"][0]
    assert reroute["end"] == "source"
    objs = _by_id(bundle)
    assert objs[reroute["from"]].type == "domain-name"
    assert objs[reroute["to"]].type == "indicator"
    assert objs[e["stix_id"]].source_ref == reroute["to"]
    assert e["final_type"] == "indicates"


def test_listed_observable_pair_ships_as_extracted():
    # ADR-0062: the row the seeded Industroyer2 report showed rewritten twice
    # (reroute, then communicates-with -> related-to) now ships untouched.
    llm = LLMEnrichmentResult(malware_families=["WINELOADER"],
                              relationships=[_rel("WINELOADER", "communicates-with", "evil.example")])
    ents = [RawEntity(value="evil.example", entity_type=EntityType.DOMAIN)]
    bundle, led = _build(ents, llm)
    e = _entry(led, "WINELOADER", "communicates-with", "evil.example")
    assert e["outcome"] == "emitted" and e["changes"] == []
    assert e["final_type"] == "communicates-with"
    objs = _by_id(bundle)
    assert objs[e["target_ref"]].type == "domain-name"
    assert objs[e["stix_id"]].target_ref == e["target_ref"]


def test_unlisted_verb_is_rerouted_then_downgraded():
    # What ADR-0041 still does, and the ledger must keep saying: `uses` is
    # listed neither for malware -> domain-name nor for malware -> indicator.
    llm = LLMEnrichmentResult(malware_families=["WINELOADER"],
                              relationships=[_rel("WINELOADER", "uses", "evil.example")])
    ents = [RawEntity(value="evil.example", entity_type=EntityType.DOMAIN)]
    _, led = _build(ents, llm)
    e = _entry(led, "WINELOADER", "uses", "evil.example")
    assert [(c["kind"], c.get("reason")) for c in e["changes"]] == [
        ("reroute", None), ("verb", "not_suggested")]
    assert e["final_type"] == "related-to"


def test_pinned_verb_keeps_the_observable_and_is_reported():
    pol = {"version": 1, "global": "enforce",
           "rules": [{"src": "malware", "verb": "communicates-with", "tgt": "domain-name",
                      "mode": "pin", "enabled": True}]}
    llm = LLMEnrichmentResult(malware_families=["WINELOADER"],
                              relationships=[_rel("WINELOADER", "uses", "evil.example")])
    ents = [RawEntity(value="evil.example", entity_type=EntityType.DOMAIN)]
    bundle, led = _build(ents, llm, relationship_policy=pol)
    e = _entry(led, "WINELOADER", "uses", "evil.example")
    assert e["changes"] == [{"kind": "verb", "from": "uses", "to": "communicates-with",
                             "reason": "policy_pin"}]
    assert _by_id(bundle)[e["target_ref"]].type == "domain-name"


def test_routed_row_takes_the_policy_of_the_pair_it_lands_on():
    # `domain-name hosts malware` is listed nowhere: routed, the row meets the
    # indicator>malware rule, not a domain-name>malware one.
    pol = {"version": 1, "global": "enforce",
           "rules": [{"src": "indicator", "verb": "indicates", "tgt": "malware",
                      "mode": "pin", "enabled": True}]}
    llm = LLMEnrichmentResult(malware_families=["WINELOADER"],
                              relationships=[_rel("evil.example", "hosts", "WINELOADER")])
    ents = [RawEntity(value="evil.example", entity_type=EntityType.DOMAIN)]
    _, led = _build(ents, llm, relationship_policy=pol)
    e = _entry(led, "evil.example", "hosts", "WINELOADER")
    assert [(c["kind"], c.get("reason")) for c in e["changes"]] == [
        ("reroute", None), ("verb", "policy_pin")]
    assert e["final_type"] == "indicates"


# ── relationships: merged, dropped ───────────────────────────────────────────

def test_duplicate_row_is_merged_into_the_first_edge():
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["WINELOADER"],
                              relationships=[_rel("APT29", "uses", "WINELOADER"),
                                             _rel("apt29", "uses", "wineloader")])
    _, led = _build(llm=llm)
    first = _entry(led, "APT29", "uses", "WINELOADER")
    second = _entry(led, "apt29", "uses", "wineloader")
    assert second["outcome"] == "merged"
    assert second["merged_with"] == first["stix_id"]


def test_a_dated_duplicate_adds_its_date_to_the_first_edge_and_the_ledger_says_so():
    """ADR-0063 §6 — the first SRO stays; the duplicate's date joins it, and
    the duplicate's ledger row records what became of that date."""
    from pipeline.temporal import TemporalAssertion
    since = TemporalAssertion(role="start", time_text="since January 2023", value="2023-01",
                              precision="month", status="verified")
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["WINELOADER"],
                              relationships=[_rel("APT29", "uses", "WINELOADER"),
                                             _rel("APT29", "uses", "wineloader", times=[since])])
    bundle, led = _build(llm=llm)
    first = _entry(led, "APT29", "uses", "WINELOADER")
    dated = _entry(led, "APT29", "uses", "wineloader")
    assert first["outcome"] == "emitted"
    assert dated["outcome"] == "merged" and dated["merged_with"] == first["stix_id"]
    sro = _by_id(bundle)[first["stix_id"]]
    assert [a["value"] for a in sro.x_temporal_assertions] == ["2023-01"]
    assert "start_time" not in sro
    assert dated["changes"] == []
    assert dated["times"] == [{
        "kind": "time", "id": since.id, "role": "start", "value": "2023-01",
        "precision": "month", "status": "verified", "outcome": "withheld",
        "reason": "precision_below_policy"}]
    assert led["objects"][first["stix_id"]]["origin"] == "extracted"


def test_an_llm_date_on_an_edge_stage4_generated_is_kept():
    """The `indicates` edge Stage 4 builds from an IoC association, and an LLM
    row repeating it (routed through the hash's Indicator, ADR-0041) with a
    date: the row merges into the generated edge, and its date lands there
    instead of being dropped with the duplicate."""
    from pipeline.temporal import TemporalAssertion
    sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    llm = LLMEnrichmentResult(
        malware_families=["WINELOADER"],
        ioc_associations=[IoCAssociation(ioc_value=sha, malware_name="WINELOADER")],
        relationships=[_rel(sha, "indicates", "WINELOADER", times=[TemporalAssertion(
            role="observed", time_text="in 2022", value="2022", precision="year",
            status="verified")])])
    bundle, led = _build([RawEntity(value=sha, entity_type=EntityType.SHA256)], llm=llm)
    row = _entry(led, sha, "indicates", "WINELOADER")
    assert row["outcome"] == "merged"
    sro = _by_id(bundle)[row["stix_id"]]
    assert [a["value"] for a in sro.get("x_temporal_assertions", [])] == ["2022"]
    assert [c["reason"] for c in row["times"]] == ["window_role"]


def test_unresolved_endpoint_is_dropped_with_its_side():
    llm = LLMEnrichmentResult(threat_actors=["APT29"],
                              relationships=[_rel("APT29", "uses", "NoSuchMalware")])
    _, led = _build(llm=llm)
    e = _entry(led, "APT29", "uses", "NoSuchMalware")
    assert e["outcome"] == "dropped" and e["reason"] == "unresolved_target"
    assert "stix_id" not in e


def test_self_loop_is_dropped_and_names_the_object():
    llm = LLMEnrichmentResult(threat_actors=["APT29"],
                              relationships=[_rel("APT29", "related-to", "apt29")])
    bundle, led = _build(llm=llm)
    e = _entry(led, "APT29", "related-to", "apt29")
    assert e["outcome"] == "dropped" and e["reason"] == "self_loop"
    # ADR-0142: APT29 is a gazetteer group (G0016), so the object is an intrusion-set.
    assert _by_id(bundle)[e["stix_ref"]].type == "intrusion-set"
    assert e["stix_ref"] == stix_ids.named_object_id("intrusion-set", "APT29")


def test_observable_to_attack_pattern_is_dropped():
    from pipeline.stage3_llm import TTPExtracted
    llm = LLMEnrichmentResult(
        ttps=[TTPExtracted(technique_name="Application Layer Protocol", mitre_id="T1071")],
        relationships=[_rel("9.9.9.9", "communicates-with", "T1071")],
    )
    ents = [RawEntity(value="9.9.9.9", entity_type=EntityType.IPV4)]
    _, led = _build(ents, llm)
    e = _entry(led, "9.9.9.9", "communicates-with", "T1071")
    assert e["outcome"] == "dropped" and e["reason"] == "observable_to_attack_pattern"


def _ioc_ttp(rel):
    from pipeline.stage3_llm import TTPExtracted
    llm = LLMEnrichmentResult(
        ttps=[TTPExtracted(technique_name="Group Policy Modification", mitre_id="T1484.001")],
        relationships=[rel],
    )
    ents = [RawEntity(value="evil.example.com", entity_type=EntityType.DOMAIN)]
    return _build(ents, llm)


def test_observable_indicates_attack_pattern_ships_through_its_indicator():
    # ADR-0065: an analyst's "IoC indicates technique" used to be dropped like
    # the LLM's type errors.  STIX lists `indicator indicates attack-pattern`.
    bundle, led = _ioc_ttp(_rel("evil.example.com", "indicates", "Group Policy Modification"))
    e = _entry(led, "evil.example.com", "indicates", "Group Policy Modification")
    assert e["outcome"] == "emitted" and e["final_type"] == "indicates"
    sro = _by_id(bundle)[e["stix_id"]]
    assert _by_id(bundle)[sro.source_ref].type == "indicator"
    assert _by_id(bundle)[sro.target_ref].type == "attack-pattern"
    assert [c["kind"] for c in e["changes"]] == ["reroute"]


def test_attack_pattern_indicates_observable_is_turned_around():
    bundle, led = _ioc_ttp(_rel("Group Policy Modification", "indicates", "evil.example.com"))
    e = _entry(led, "Group Policy Modification", "indicates", "evil.example.com")
    assert e["outcome"] == "emitted"
    sro = _by_id(bundle)[e["stix_id"]]
    assert _by_id(bundle)[sro.source_ref].type == "indicator"
    assert _by_id(bundle)[sro.target_ref].type == "attack-pattern"
    assert [c["kind"] for c in e["changes"]] == ["direction", "reroute"]


def test_observable_to_attack_pattern_other_verbs_stay_dropped():
    _, led = _ioc_ttp(_rel("evil.example.com", "related-to", "Group Policy Modification"))
    e = _entry(led, "evil.example.com", "related-to", "Group Policy Modification")
    assert e["outcome"] == "dropped" and e["reason"] == "observable_to_attack_pattern"


# ── entities ─────────────────────────────────────────────────────────────────

def _entities(led, value, etype):
    return [e for e in led["entities"] if e["value"] == value and e["entity_type"] == etype]


def test_entity_outcomes():
    ents = [
        RawEntity(value="9.9.9.9", entity_type=EntityType.IPV4),
        RawEntity(value="9.9.9.9", entity_type=EntityType.IPV4),
        RawEntity(value="ASnothing", entity_type=EntityType.ASN),
        RawEntity(value="Atlantis", entity_type=EntityType.LOCATION),
        RawEntity(value="France", entity_type=EntityType.LOCATION),
    ]
    llm = LLMEnrichmentResult(malware_families=["WINELOADER", "wineloader"],
                              targeted_countries=["Narnia"])
    bundle, led = _build(ents, llm)
    ip = _entities(led, "9.9.9.9", "ipv4")
    assert [e["outcome"] for e in ip] == ["emitted", "merged"]
    assert ip[0]["stix_id"] == ip[1]["stix_id"] and ip[0]["stix_type"] == "ipv4-addr"
    assert _entities(led, "ASnothing", "asn")[0]["reason"] == "not_representable"
    assert _entities(led, "Atlantis", "location")[0]["reason"] == "no_iso_country"
    assert _entities(led, "France", "location")[0]["outcome"] == "emitted"
    wl = _entities(led, "wineloader", "malware")[0]
    assert wl["outcome"] == "merged" and wl["reason"] == "same_value"
    narnia = _entities(led, "Narnia", "location")[0]
    assert narnia["outcome"] == "dropped" and narnia["input"] == "targeted_country"


def test_named_raw_entity_the_llm_did_not_list_is_reported_dropped():
    # A pipeline run passes NER/gazetteer names as raw entities; the bundle maps
    # named objects from the LLM lists only, so one the LLM did not echo is not
    # in the first bundle.  It must say so rather than vanish.
    ents = [RawEntity(value="Cobalt Strike", entity_type=EntityType.TOOL, source="gazetteer"),
            RawEntity(value="WINELOADER", entity_type=EntityType.MALWARE, source="gazetteer")]
    bundle, led = _build(ents, LLMEnrichmentResult(malware_families=["WINELOADER"]))
    cs = _entities(led, "Cobalt Strike", "tool")[0]
    assert cs["outcome"] == "dropped" and cs["reason"] == "not_in_llm_lists"
    wl = [e for e in _entities(led, "WINELOADER", "malware") if e["outcome"] == "merged"]
    assert wl and wl[0]["stix_id"] in _by_id(bundle)


# ── why generated objects and edges exist ────────────────────────────────────

def test_generated_objects_and_edges_carry_their_origin():
    ents = [RawEntity(value="evil.example", entity_type=EntityType.DOMAIN)]
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["WINELOADER"],
        targeted_countries=["France"],
        ioc_associations=[IoCAssociation(ioc_value="evil.example", malware_name="WINELOADER")],
    )
    bundle, led = _build(ents, llm)
    origin = {o.id: led["objects"].get(o.id, {}).get("origin") for o in bundle.objects}
    by_type: dict[str, set] = {}
    for o in bundle.objects:
        key = o.type if o.type != "relationship" else f"rel:{o.relationship_type}"
        by_type.setdefault(key, set()).add(origin[o.id])
    assert by_type["indicator"] == {"ioc_indicator"}
    assert by_type["rel:based-on"] == {"ioc_based_on"}
    assert by_type["rel:indicates"] == {"ioc_association"}
    assert by_type["rel:targets"] == {"targeted_location"}
    assert by_type["location"] == {"targeted_country"}
    assert by_type["report"] == {"report"}
    # every SRO in the bundle is classified
    assert all(origin[o.id] for o in bundle.objects if o.type == "relationship")


def test_pin_and_completion_edges_are_classified_from_their_provenance():
    from pipeline.stage3_llm import TTPExtracted
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["WINELOADER"], tools=["Mimikatz"],
        ttps=[TTPExtracted(technique_name="PowerShell", mitre_id="T1059.001")],
        relationships=[_rel("APT29", "uses", "WINELOADER"),
                       _rel("WINELOADER", "uses", "PowerShell")],
    )

    def build(completion):
        pol = {"version": 1, "global": "enforce", "completion": completion,
               "rules": [{"src": "threat-actor", "verb": "uses", "tgt": "tool",
                          "mode": "pin", "enabled": True}]}
        return _build(llm=llm, relationship_policy=pol)

    def origins(completion):
        bundle, led = build(completion)
        return {led["objects"][o.id]["origin"] for o in bundle.objects if o.type == "relationship"}

    # ATT&CK curates "APT29 uses PowerShell" (G0016 > T1059.001).  With the
    # policy on, the reference step adds it, which leaves the transitive step
    # nothing new to compose.  Off (the default since #666/ADR-0106) the edge
    # is withheld to the ledger as a candidate and the transitive step
    # composes instead.
    with_reference = origins({"reference": True})
    assert {"policy_pin", "completion_reference", "extracted"} <= with_reference
    off_bundle, off_led = build({})
    off = {off_led["objects"][o.id]["origin"] for o in off_bundle.objects if o.type == "relationship"}
    assert {"policy_pin", "extracted", "completion_transitive"} <= off
    assert "completion_reference" not in off
    withheld = off_led.get("withheld", [])
    assert any(w["rule"] == "attack-reference:G0016>T1059.001" and w["reason"] == "reference_policy_off"
               for w in withheld)
    assert "completion_transitive" in origins({"reference": False})


def test_alias_merge_in_stage_4b_is_carried_into_the_ledger():
    pol = {"version": 1, "global": "auto", "rules": [],
           "completion": {"alias": True, "reference": False, "transitive": False}}
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"],
        malware_families=["WINE-LOADER", "WINELOADER"],
        relationships=[_rel("WINE-LOADER", "variant-of", "WINELOADER"),
                       _rel("APT29", "uses", "WINE-LOADER"),
                       _rel("APT29", "uses", "WINELOADER")],
    )
    bundle, led = _build(llm=llm, relationship_policy=pol)
    ids = set(_by_id(bundle))
    removed = {r["stix_id"]: r for r in led["removed"]}
    assert any(r["kind"] == "object" and r["reason"] == "alias_merge" for r in removed.values())
    loop = _entry(led, "WINE-LOADER", "variant-of", "WINELOADER")
    assert loop["outcome"] == "dropped" and loop["reason"] == "self_loop_after_alias_merge"
    a = _entry(led, "APT29", "uses", "WINE-LOADER")
    b = _entry(led, "APT29", "uses", "WINELOADER")
    assert {a["outcome"], b["outcome"]} == {"emitted", "merged"}
    assert a["stix_id"] == b["stix_id"] and a["stix_id"] in ids
    for name in ("WINE-LOADER", "WINELOADER"):
        e = _entities(led, name, "malware")[0]
        assert e["stix_id"] in ids, e


def test_ledger_does_not_change_the_bundle():
    ents = [RawEntity(value="evil.example", entity_type=EntityType.DOMAIN)]
    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["WINELOADER"],
                              relationships=[_rel("APT29", "uses", "WINELOADER")])

    def shape(b):
        return sorted(
            (o.type, o.get("relationship_type", ""), o.get("source_ref", ""), o.get("target_ref", ""))
            for o in b.objects if o.type not in ("report", "identity", "marking-definition")
        )

    with_ledger = build_stix_bundle(ents, llm, "r", ledger=MappingLedger())
    without = build_stix_bundle(ents, llm, "r")
    assert shape(with_ledger) == shape(without)


# ── stored with the bundle, served by the API ────────────────────────────────

def test_finalize_stores_the_ledger_and_the_api_serves_it(temp_db, temp_db_client):
    from api import worker

    job_id = "job-ledger"
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?)",
            (job_id, "report.txt", "reviewing", "APT29 used WellMess.",
             temp_db.now_iso(), temp_db.now_iso()),
        )
        conn.commit()

    assert temp_db_client.get(f"/api/jobs/{job_id}/bundle/ledger").status_code == 404

    llm = LLMEnrichmentResult(threat_actors=["APT29"], malware_families=["WellMess"],
                              relationships=[_rel("APT29", "uses", "WellMess"),
                                             _rel("APT29", "uses", "Ghost")])
    worker._save_entities(job_id, [], llm)
    assert worker.re_run_final_stages(job_id, quick=True)

    resp = temp_db_client.get(f"/api/jobs/{job_id}/bundle/ledger")
    assert resp.status_code == 200
    led = resp.json()
    assert led["version"] == 1
    outcomes = {(e["target_value"], e["outcome"]) for e in led["relationships"]}
    assert outcomes == {("WellMess", "emitted"), ("Ghost", "dropped")}
    bundle = temp_db_client.get(f"/api/jobs/{job_id}/bundle").json()
    shipped = {o["id"] for o in bundle["objects"]}
    assert all(e["stix_id"] in shipped for e in led["relationships"] if e["outcome"] == "emitted")
    json.dumps(led)   # plain JSON all the way down


def test_a_baseline_object_keeps_the_annotations_of_the_object_it_stands_for():
    from types import SimpleNamespace

    led = MappingLedger()
    obj = SimpleNamespace(id="domain-name--3c1c1f7c-6ff4-5c4a-9e8b-0d2a5a4a8f10")
    led.object(obj, "entity")
    led.annotate(obj.id, no_indicator="benign", benign="vendor")
    led.baseline_object(obj, status="matched")
    assert led.objects[obj.id] == {"origin": "baseline", "status": "matched",
                                   "no_indicator": "benign", "benign": "vendor"}


def test_a_refused_edge_follows_the_baseline_object_that_replaced_its_end():
    """ADR-0013, amendment 2026-10-26: `refused` names the objects Stage 4b saw;
    after the baseline merge (ADR-0090) it names the ones that ship."""
    from types import SimpleNamespace

    led = MappingLedger()
    led.refused_inferences([{"source_ref": "intrusion-set--a", "relationship_type": "uses",
                             "target_ref": "malware--c", "rule": "transitive:uses+uses",
                             "reason": "rejected_by_analyst", "inferred_from": None}])
    led.apply_baseline_merge(SimpleNamespace(
        remap={"intrusion-set--a": "intrusion-set--baseline"}, removed_relationships=[],
        remapped_relationships={}, dropped={}))
    assert led.to_dict()["refused"] == [{"source_ref": "intrusion-set--baseline", "relationship_type": "uses",
                                         "target_ref": "malware--c", "rule": "transitive:uses+uses",
                                         "origin": "completion_transitive",
                                         "reason": "rejected_by_analyst"}]


def test_a_withheld_reference_edge_follows_the_baseline_object_that_replaced_its_end():
    """#666/ADR-0106: `withheld` names the objects Stage 4b saw; after the baseline
    merge (ADR-0090) it names the ones that ship, so the ghost edge Review draws
    still hangs from a node the bundle holds."""
    from types import SimpleNamespace

    led = MappingLedger()
    led.withheld_reference_edges([{"source_ref": "threat-actor--a", "relationship_type": "uses",
                                   "target_ref": "tool--m", "rule": "attack-reference:G0016>S0002",
                                   "reason": "reference_policy_off"}])
    led.apply_baseline_merge(SimpleNamespace(
        remap={"threat-actor--a": "threat-actor--baseline"}, removed_relationships=[],
        remapped_relationships={}, dropped={}))
    assert led.to_dict()["withheld"] == [{"source_ref": "threat-actor--baseline",
                                          "relationship_type": "uses", "target_ref": "tool--m",
                                          "rule": "attack-reference:G0016>S0002",
                                          "origin": "completion_reference",
                                          "reason": "reference_policy_off"}]


def test_a_withheld_reference_edge_follows_the_alias_merge():
    """Same after Stage 4b's alias merge: the absorbed endpoint is followed onto
    the canonical node, and two entries the merge makes one keep the first."""
    led = MappingLedger()
    led.withheld_reference_edges([
        {"source_ref": "threat-actor--dup", "relationship_type": "uses",
         "target_ref": "tool--m", "rule": "attack-reference:G0016>S0002",
         "reason": "reference_policy_off"},
        {"source_ref": "threat-actor--canon", "relationship_type": "uses",
         "target_ref": "tool--m", "rule": "attack-reference:G0016>S0002",
         "reason": "reference_policy_off"},
    ])
    led.apply_alias_merge({"threat-actor--dup": "threat-actor--canon"}, [], {})
    assert led.to_dict()["withheld"] == [{"source_ref": "threat-actor--canon",
                                          "relationship_type": "uses", "target_ref": "tool--m",
                                          "rule": "attack-reference:G0016>S0002",
                                          "origin": "completion_reference",
                                          "reason": "reference_policy_off"}]


def test_an_edge_stage4_did_not_build_is_listed_once_and_follows_the_alias_merge():
    """The targets product and pinned rules refuse before Stage 4b merges
    aliases: the entry follows the absorbed actor onto the one it became, and
    two entries the merge makes one keep the first."""
    led = MappingLedger()
    for target in ("France", "france"):
        led.refused_edge("threat-actor--dup", "targets", "location--fr", origin="targeted_location",
                         reason="held_for_review", actor="APT29", target=target)
    led.refused_edge("malware--m", "uses", "attack-pattern--p", origin="policy_pin",
                     reason="rejected_by_analyst", rule="malware uses attack-pattern")
    led.refused_edge("threat-actor--canon", "targets", "location--fr", origin="targeted_location",
                     reason="rejected_by_analyst", actor="Cozy Bear", target="France")
    led.apply_alias_merge({"threat-actor--dup": "threat-actor--canon"}, [], {})

    assert led.to_dict()["refused"] == [
        {"source_ref": "threat-actor--canon", "relationship_type": "targets", "target_ref": "location--fr",
         "origin": "targeted_location", "reason": "held_for_review", "actor": "APT29", "target": "France"},
        {"source_ref": "malware--m", "relationship_type": "uses", "target_ref": "attack-pattern--p",
         "origin": "policy_pin", "reason": "rejected_by_analyst", "rule": "malware uses attack-pattern"},
    ]
