"""A technique shipped without a tactic says why, in the ledger and in the consistency check (#976)."""
import json

import pytest

from models.schemas import EntityType, RawEntity
from pipeline import mitre_db
from pipeline.bundle_ledger import MappingLedger
from pipeline.bundle_lint import lint_bundle
from pipeline.stage3_llm import LLMEnrichmentResult, TTPExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle

RELEASE = {
    "T1105": {"id": "T1105", "name": "Ingress Tool Transfer", "domain": "enterprise-attack",
              "tactics": ["command-and-control"]},
    "T1999": {"id": "T1999", "name": "No Tactic", "domain": "enterprise-attack", "tactics": []},
}


@pytest.fixture(autouse=True)
def _release(monkeypatch):
    monkeypatch.setattr(mitre_db, "lookup_by_id", lambda mid: RELEASE.get(mid.upper()))


@pytest.mark.parametrize(("mitre_id", "reason"), [
    ("T1105", None), (" t1105 ", None), ("T8888", "not_in_release"), ("T1999", "release_without_tactic"),
    (None, "no_attack_id"), ("", "no_attack_id"), ("TA0011", "tactic"), ("CAPEC-98", "not_attack"),
])
def test_the_reason_a_technique_has_no_tactic(mitre_id, reason):
    assert mitre_db.no_tactic_reason(mitre_id) == reason


def _built(rows, ttps):
    ledger = MappingLedger()
    bundle = json.loads(build_stix_bundle(rows, LLMEnrichmentResult(ttps=ttps), "r", ledger=ledger).serialize())
    return {o["name"]: o for o in bundle["objects"] if o["type"] == "attack-pattern"}, bundle, ledger.to_dict()


@pytest.mark.parametrize("analyst", [True, False])
def test_the_ledger_and_the_consistency_check_name_each_technique_without_a_tactic(analyst):
    names = {"Ingress Tool Transfer": "T1105", "From a later release": "T8888", "A named habit": None}
    rows = [RawEntity(value=n, entity_type=EntityType.TTP, mitre_id=i, source="manual", confidence=1.0)
            for n, i in names.items()] if analyst else []
    ttps = [] if analyst else [TTPExtracted(technique_name=n, mitre_id=i) for n, i in names.items()]
    patterns, bundle, ledger = _built(rows, ttps)

    assert patterns["Ingress Tool Transfer"]["kill_chain_phases"]
    recorded = {n: ledger["objects"][o["id"]].get("no_tactic") for n, o in patterns.items()}
    assert recorded == {"Ingress Tool Transfer": None, "From a later release": "not_in_release",
                        "A named habit": "no_attack_id"}
    findings = {f["object_ids"][0]: f for f in lint_bundle(bundle, ledger)["findings"] if f["rule"] == "L09"}
    assert set(findings) == {patterns[n]["id"] for n in ("From a later release", "A named habit")}
    assert "does not hold its id" in findings[patterns["From a later release"]["id"]]["message"]
    assert {f["severity"] for f in findings.values()} == {"info"}


@pytest.mark.parametrize("ledger", [None, {}, {"objects": []}, {"objects": {"attack-pattern--1": {"no_tactic": 3}}}])
def test_the_check_runs_without_a_readable_ledger(ledger):
    bundle = {"objects": [{"type": "attack-pattern", "id": "attack-pattern--1", "name": "X"}]}
    [finding] = [f for f in lint_bundle(bundle, ledger)["findings"] if f["rule"] == "L09"]
    assert finding["message"] == "Technique without a tactic: the mapping ledger gives no reason."


def test_an_index_that_was_not_read_is_not_a_release_without_the_technique(monkeypatch):
    monkeypatch.setattr(mitre_db, "_load", lambda: {"techniques": [], "tactics": []})
    assert mitre_db.no_tactic_reason("T8888") == "no_index"


def test_a_technique_received_in_the_baseline_is_not_listed():
    bundle = {"objects": [{"type": "attack-pattern", "id": "attack-pattern--1", "name": "X"}]}
    ledger = {"objects": {"attack-pattern--1": {"origin": "baseline"}}}
    assert not [f for f in lint_bundle(bundle, ledger)["findings"] if f["rule"] == "L09"]
