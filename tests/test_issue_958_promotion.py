"""#958 — from the observable to the Indicator: what the ledger keeps for each stratum of the audit, and the
measure read on archived bundles (evaluation/ioc_promotion_958.py)."""
import json

import pytest

from evaluation import ioc_promotion_958 as promotion
from models.schemas import EntityType, RawEntity
from tests.test_ioc_role_issue_958 import _build

D, IP, MAIL = EntityType.DOMAIN, EntityType.IPV4, EntityType.EMAIL


@pytest.mark.parametrize("stratum, text, value, etype, role", [
    ("victim", "The victim's mail server mail.contoso.test was breached.", "mail.contoso.test", D, "victim"),
    ("reference", "For more details, see the analysis published at blog.cti.test.", "blog.cti.test", D, "reference"),
    ("legitimate abused", "The implant checks its connectivity with ip.lookup.test first.", "ip.lookup.test", D,
     "legitimate_abused"),
    ("neutralized", "The domain old.panel.test was sinkholed in May.", "old.panel.test", D, "neutralized"),
    ("undetermined", "Targeted entities resolved odd.name.test.", "odd.name.test", D, "undetermined"),
    # Strata that no role covers: the default is an Indicator.
    ("malicious", "The malware beacons to evil.panel.test every hour.", "evil.panel.test", D, None),
    ("compromised host", "The compromised website bakery.site.test hosted the archive.", "bakery.site.test", D, None),
    ("example", "A request to sample.host.test is written this way.", "sample.host.test", D, None),
    ("contact", "Contact the authors at press@cti.test.", "press@cti.test", MAIL, None),
    ("research observatory", "Our scanner at 185.220.101.9 probed the hosts.", "185.220.101.9", IP, None),
])
def test_an_observable_without_an_indicator_keeps_its_role_reason_and_passage(stratum, text, value, etype, role):
    bundle, ledger = _build([RawEntity(value=value, entity_type=etype)], report_text=text + "\n")
    assert any(o.get("value") == value for o in bundle.objects), stratum      # the observable always ships
    indicators = [o for o in bundle.objects if o["type"] == "indicator" and value in o["pattern"]]
    info = next(ledger["objects"][e["stix_id"]] for e in ledger["entities"] if e["value"] == value)
    if role is None:
        assert indicators and "no_indicator" not in info
    else:
        assert not indicators
        assert info["no_indicator"] == f"role:{role}" and info["role_reason"]
        assert value in info["role_sentence"]


GOLD = {
    "layers": ["iocs", "entities", "relations"],
    "iocs": [{"type": "domain", "value": "c2.test"}, {"type": "ipv4", "value": "10.0.0.7"},
             {"type": "cve", "value": "CVE-2099-0001"}, {"type": "domain", "value": "lost.test"}],
    "observables": [{"type": "domain", "value": "Resolver.test"}, {"type": "file", "value": "cmd.exe"},
                    {"type": "domain", "value": "seen.test"}],
    "entities": [{"type": "malware", "value": "BlackLoader", "aliases": ["BLoader"]}],
    "relations": [{"source": "c2.test", "type": "indicates", "target": "BlackLoader"},
                  {"source": "BlackLoader", "type": "communicates-with", "target": "lost.test"},
                  # An enrichment is not in the report: no link is expected from it.
                  {"source": "10.0.0.7", "type": "related-to", "target": "BlackLoader", "assertion": "enrichment"}],
}
PROJECTION = {
    "iocs": [{"type": "domain", "value": "c2.test"}, {"type": "ipv4", "value": "10.0.0.7"},
             {"type": "cve", "value": "CVE-2099-0001"}, {"type": "domain", "value": "resolver.test"},
             {"type": "domain", "value": "seen.test"}],
    "indicated": [{"type": "domain", "value": "c2.test"}, {"type": "domain", "value": "resolver.test"}],
    "relations": [{"source": ["c2.test"], "type": "indicates", "target": ["BLoader"]},
                  {"source": ["10.0.0.7"], "type": "related-to", "target": ["BlackLoader"]},
                  {"source": ["BlackLoader"], "type": "uses", "target": ["Unknown"]}],
}
LEDGER = {"entities": [{"entity_type": "ipv4", "value": "10.0.0.7", "stix_id": "ipv4-addr--1"}],
          "objects": {"ipv4-addr--1": {"no_indicator": "benign", "benign": "non_routable_address"}}}


def test_every_count_has_its_denominator():
    counts, reasons = promotion.measure(GOLD, PROJECTION, LEDGER)
    assert counts == {
        "expected": 4, "with_indicator": 1, "without_indicator": 2, "missing": 1,
        "benign": 3, "benign_in_bundle": 2, "benign_promoted": 1,
        "links_proposed": 2, "links_right": 1, "linkable": 2, "orphans": 1}
    assert reasons == {"benign": 1, "vulnerability": 1}
    assert counts["with_indicator"] + counts["without_indicator"] + counts["missing"] == counts["expected"]


def test_a_run_without_a_ledger_is_not_read_as_a_run_that_gives_no_reason():
    assert promotion.measure(GOLD, PROJECTION, None)[1]["no ledger"] == 1
    assert promotion.measure(GOLD, PROJECTION, {})[1]["no reason in the ledger"] == 1


def test_an_ioc_named_like_an_object_is_not_linked_to_itself():
    gold = {**GOLD, "iocs": [{"type": "file", "value": "blackloader"}], "relations": []}
    projection = {**PROJECTION, "relations": [{"source": ["BlackLoader"], "type": "uses", "target": ["Unknown"]},
                                              {"source": ["Unknown"], "type": "uses", "target": ["blackloader"]},
                                              {"source": ["blackloader"], "type": "uses", "target": ["BLoader"]}]}
    assert promotion.measure(gold, projection, None)[0]["links_proposed"] == 0


def _run(tmp_path, monkeypatch, *with_bundle):
    monkeypatch.setattr(promotion, "RUNS", tmp_path / "runs")
    monkeypatch.setattr(promotion, "INHOUSE", tmp_path / "gold")
    for doc in ("d1", "d2"):
        (tmp_path / "gold" / doc).mkdir(parents=True)
        (tmp_path / "gold" / doc / "gold.json").write_text(json.dumps({**GOLD, "status": "gold"}), encoding="utf-8")
        (tmp_path / "gold" / doc / "source.txt").write_text("report", encoding="utf-8")
    (tmp_path / "runs/r1/bundles").mkdir(parents=True)
    for doc in with_bundle:
        (tmp_path / f"runs/r1/bundles/{doc}.json").write_text('{"type": "bundle", "objects": []}', encoding="utf-8")


def test_a_report_without_a_bundle_is_named_and_not_counted(tmp_path, monkeypatch, capsys):
    _run(tmp_path, monkeypatch, "d1")
    assert promotion.main(["r1"]) == 0
    out = capsys.readouterr().out
    assert "| Expected IoCs missing from the bundle | 4 / 4 |" in out     # d1 alone
    assert "No bundle for 1 report(s)" in out


def test_a_draft_gold_is_not_scored(tmp_path, monkeypatch):
    _run(tmp_path, monkeypatch, "d1", "d2")
    (tmp_path / "gold/d2/gold.json").write_text(json.dumps({**GOLD, "status": "pre-annotation"}), encoding="utf-8")
    assert promotion.measure_run("r1")["reports"] == ["d1"]


def test_an_unreadable_bundle_is_an_error_not_a_lost_report(tmp_path, monkeypatch):
    _run(tmp_path, monkeypatch, "d1")
    (tmp_path / "runs/r1/bundles/d1.json").write_text('{"type": "bundle"}', encoding="utf-8")
    with pytest.raises(SystemExit, match="d1: bundle has no objects list"):
        promotion.measure_run("r1")


def test_a_run_without_any_bundle_is_an_error_not_a_table_of_zeros(tmp_path, monkeypatch):
    _run(tmp_path, monkeypatch)
    with pytest.raises(SystemExit, match="no archived bundle"):
        promotion.main(["r1"])
