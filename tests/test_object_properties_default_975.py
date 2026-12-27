"""#975: a property of a STIX object is off by default until its precision is measured and published (ADR-0139)."""
import json

import pytest

from models.schemas import GOVERNED_PROPERTIES, EntityType, RawEntity
from pipeline import object_properties as op
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle

REPORT = ("Nightbell is a ransomware written in Rust. The attackers used c2-relay.test as a command and control "
          "server for Nightbell.")


@pytest.fixture(autouse=True)
def no_setting(monkeypatch):
    monkeypatch.delenv("OBJECT_PROPERTIES", raising=False)
    for prop in GOVERNED_PROPERTIES:
        monkeypatch.delenv(f"OBJECT_PROPERTY_{prop.upper()}", raising=False)


def objects():
    bundle = build_stix_bundle([RawEntity(value="c2-relay.test", entity_type=EntityType.DOMAIN)],
                               LLMEnrichmentResult(malware_families=["Nightbell"]), "job", report_text=REPORT,
                               graph_completion=False)
    return {o["type"]: o for o in (json.loads(x.serialize()) for x in bundle.objects)}


def test_only_a_published_measure_turns_a_property_on():
    assert set(op.MEASURED_PRECISION) <= set(GOVERNED_PROPERTIES)
    for prop in GOVERNED_PROPERTIES:
        assert op.property_enabled(prop) is (op.MEASURED_PRECISION.get(prop, 0) >= op.PRECISION_MIN)


@pytest.mark.parametrize("precision, on", [(0.79, False), (0.80, True)])
def test_the_threshold_decides(monkeypatch, precision, on):
    monkeypatch.setitem(op.MEASURED_PRECISION, "malware_types", precision)
    assert op.property_enabled("malware_types") is on
    monkeypatch.setenv("OBJECT_PROPERTY_MALWARE_TYPES", "false" if on else "true")
    assert op.property_enabled("malware_types") is not on, "the setting wins over the measure"


def test_a_bundle_carries_no_unmeasured_property(monkeypatch):
    monkeypatch.setattr(op, "MEASURED_PRECISION", {})
    found = objects()
    assert found["malware"]["is_family"] is True, "STIX 2.1 requires it"
    assert "indicator" in found
    for obj in found.values():
        assert not set(obj) & (set(GOVERNED_PROPERTIES) - {"is_family"}), obj["type"]
        assert op.CITATIONS_PROPERTY not in obj


def test_the_setting_writes_one_property_with_its_citation(monkeypatch):
    monkeypatch.setattr(op, "MEASURED_PRECISION", {})
    monkeypatch.setenv("OBJECT_PROPERTY_MALWARE_TYPES", "true")
    malware = objects()["malware"]
    assert malware["malware_types"] == ["ransomware"]
    assert set(malware[op.CITATIONS_PROPERTY]) == {"malware_types"}
    assert "implementation_languages" not in malware


def test_the_record_of_a_run_names_the_properties_it_writes(monkeypatch):
    from api.run_config import captured_env

    monkeypatch.setattr(op, "MEASURED_PRECISION", {})
    monkeypatch.setenv("OBJECT_PROPERTY_MALWARE_TYPES", "true")
    monkeypatch.setenv("OBJECT_PROPERTY_ROLES", "false")
    env = captured_env()
    assert [k for k in env if k.startswith("OBJECT_PROPERTY_")] == ["OBJECT_PROPERTY_MALWARE_TYPES"]
