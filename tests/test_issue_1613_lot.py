"""One object per technique, address families kept apart, coverage whatever the host's case (#1674, #1684, #1685)."""
import json

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import bundle_export, stix_rel_spec
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, TTPExtracted
from pipeline.stage4_stix_mapping import _entity_to_sco, build_stix_bundle, verify_ioc_coverage


def _bundle(entities=(), **llm):
    return build_stix_bundle(list(entities), LLMEnrichmentResult(**llm), "report", graph_completion=False)


def _objects(bundle, stix_type):
    return [o for o in json.loads(bundle.serialize())["objects"] if o["type"] == stix_type]


@pytest.mark.parametrize("reverse", [False, True])
def test_a_technique_named_with_and_without_its_id_is_one_object(reverse):
    ttps = [TTPExtracted(technique_name="Phishing", mitre_id="T1566"), TTPExtracted(technique_name="phishing ")]
    bundle = _bundle(ttps=ttps[::-1] if reverse else ttps, malware_families=["WellMess"],
                     relationships=[RelationshipExtracted(source_value="WellMess", relationship_type="uses",
                                                          target_value="phishing ", confidence=0.9,
                                                          evidence_text="WellMess uses phishing.")])
    [pattern] = _objects(bundle, "attack-pattern")
    assert pattern["external_references"][0]["external_id"] == "T1566"
    assert pattern["id"] in {r["target_ref"] for r in _objects(bundle, "relationship")}


def test_the_quote_of_the_merged_mention_is_kept():
    quote = "The group sent phishing emails to staff."
    bundle = _bundle(ttps=[TTPExtracted(technique_name="Phishing"),
                           TTPExtracted(technique_name="Phishing", mitre_id="T1566", evidence_text=quote)])
    [pattern] = _objects(bundle, "attack-pattern")
    assert quote.rstrip(".") in pattern["description"].replace("\\", "")


def test_a_name_given_with_two_ids_adopts_neither():
    # A mention without an id cannot say which one it is.
    bundle = _bundle(ttps=[TTPExtracted(technique_name="Custom step", mitre_id="T1053"),
                           TTPExtracted(technique_name="Custom step", mitre_id="T1059"),
                           TTPExtracted(technique_name="Custom step")])
    assert len(_objects(bundle, "attack-pattern")) == 3


@pytest.mark.parametrize(("kind", "value", "kept"), [
    (EntityType.IPV4, "203.0.113.9", True), (EntityType.IPV4, "203.0.113.0/24", True),
    (EntityType.IPV4, "2001:db8::1", False), (EntityType.IPV4, "2001:db8::/32", False),
    (EntityType.IPV6, "2001:db8::1", True), (EntityType.IPV6, "2001:db8::/32", True),
    (EntityType.IPV6, "::ffff:203.0.113.9", True), (EntityType.IPV6, "2001:DB8::1", True),
    (EntityType.IPV6, "203.0.113.9", False), (EntityType.IPV6, "not an address", False),
])
def test_an_address_of_the_other_family_is_no_observable(kind, value, kept):
    sco = _entity_to_sco(RawEntity(value=value, entity_type=kind))
    assert (sco is not None) is kept


@pytest.mark.parametrize("domain", ["Evil-host.com", "evil-host.com"])
def test_traffic_to_a_host_written_in_another_case_is_covered(domain):
    entities = [RawEntity(value=domain, entity_type=EntityType.DOMAIN),
                RawEntity(value="tcp evil-host.com:443", entity_type=EntityType.NETWORK_TRAFFIC)]
    bundle = _bundle(entities)
    assert len(_objects(bundle, "network-traffic")) == 1
    assert verify_ioc_coverage(entities, bundle)["missing_sco"] == []


def test_traffic_absent_from_the_bundle_is_still_missing():
    traffic = RawEntity(value="tcp evil-host.com:443", entity_type=EntityType.NETWORK_TRAFFIC)
    bundle = _bundle([RawEntity(value="Evil-host.com", entity_type=EntityType.DOMAIN)])
    assert [m["value"] for m in verify_ioc_coverage([traffic], bundle)["missing_sco"]] == [traffic.value]


def test_the_export_stamps_the_sdo_types_of_the_specification():
    assert bundle_export.SDO_TYPES is stix_rel_spec.SDO_TYPES   # one list (#1643)
