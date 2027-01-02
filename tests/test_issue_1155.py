"""The Stage 4 replay harness (#1155, lot 0): capture, replay and diff on one small case.

The harness is a script, so each step runs in a subprocess, as a person would run it.
"""
import json
import subprocess
import sys
from pathlib import Path

import stix2

from models.schemas import EntityType, RawEntity
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import _BundleBuild
from pipeline.stage4b_graph_completion import REJECTED_BY_ANALYST, RefusedRelationship

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "stage4_replay.py"

# One real call to build_stix_bundle: an empty report with one actor and one country.
CALL = '''
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle

build_stix_bundle([], LLMEnrichmentResult(threat_actors=["APT29"], targeted_countries=["France"]),
                  "report", report_text="APT29 targeted France.", ledger=MappingLedger())
'''


def _harness(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True)


def _replay(inputs: Path, out: Path, hashseed: int = 0) -> None:
    done = _harness("replay", "--inputs", str(inputs), "--out", str(out), "--hashseed", str(hashseed))
    assert done.returncode == 0, done.stderr[-2000:]


def _only_case(directory: Path) -> Path:
    """The one case file of a replay directory: its name comes from the test id when captured under pytest."""
    (case,) = [p for p in directory.glob("*.json") if p.name != "timings.json"]
    return case


def _captured(tmp_path: Path) -> Path:
    """Capture the one call above into tmp_path/inputs and return that directory."""
    script = tmp_path / "call.py"
    script.write_text(CALL, encoding="utf-8")
    inputs = tmp_path / "inputs"
    done = _harness("capture", "--out", str(inputs), "script", str(script))
    assert done.returncode == 0, done.stderr[-2000:]
    assert len(list(inputs.glob("*.pkl"))) == 1
    return inputs


def test_replay_is_identical_across_runs_and_hash_seeds(tmp_path):
    inputs = _captured(tmp_path)
    first, second = tmp_path / "first", tmp_path / "second"
    _replay(inputs, first, hashseed=0)
    _replay(inputs, second, hashseed=5)
    case = json.loads(_only_case(first).read_text(encoding="utf-8"))
    assert case["error"] is None and case["bundle"]["objects"]
    assert case["ledger"] is not None
    assert (first / "timings.json").is_file()
    done = _harness("diff", str(first), str(second))
    assert done.returncode == 0, done.stdout
    assert "identical: 1 cases" in done.stdout


def test_a_changed_value_is_reported_with_its_path(tmp_path):
    inputs = _captured(tmp_path)
    first, changed = tmp_path / "first", tmp_path / "changed"
    _replay(inputs, first)
    _replay(inputs, changed)
    path = _only_case(changed)
    case = json.loads(path.read_text(encoding="utf-8"))
    case["bundle"]["objects"][0]["name"] = "Someone else"
    path.write_text(json.dumps(case, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    done = _harness("diff", str(first), str(changed))
    assert done.returncode == 1
    assert f"DIFF {path.name}" in done.stdout
    assert "$.bundle.objects[0].name" in done.stdout


def test_empty_directories_and_different_case_lists_are_refused(tmp_path):
    inputs = _captured(tmp_path)
    first = tmp_path / "first"
    _replay(inputs, first)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _harness("diff", str(first), str(empty)).returncode == 2
    extra = tmp_path / "extra"
    extra.mkdir()
    (extra / "00002_script.json").write_text("{}\n", encoding="utf-8")
    done = _harness("diff", str(first), str(extra))
    assert done.returncode == 2
    assert "the case lists differ" in done.stdout


# ── build_stix_bundle, split into phases (#1155, lot 1) ──────────────────────────
# Each test runs the phases before the one it checks, to give it the state it reads, then
# calls that phase and checks what it produced.  The two groups of helper definitions that
# only define functions are not phases and have no test of their own.

#: The phases that have a method, in the order of _BundleBuild.run().
PHASES = [
    "_index_scos", "_decide_roles", "_entity_sdos", "_named_sdos", "_ttp_and_campaign_sdos",
    "_location_identity_coa_sdos", "_indicator_sdos", "_association_indicators",
    "_ioc_and_rule_indicators", "_relationship_landings", "_sros", "_sro_dates_and_pins",
    "_baseline_and_report_sdo", "_markings_and_provenance", "_properties_and_bundle",
]

# No word that gives the IP a role of its own (#958): "targeted" would make it an undetermined target.
REPORT = "APT29 ran its operations from 185.220.101.7 against France and the energy sector."


def _build(**changes) -> _BundleBuild:
    """The _BundleBuild of a small report: one IP, and the LLM's actor, country, sector and mitigation."""
    options = dict(
        report_text=REPORT, original_filename="", source_hash=None, source_bytes=None, cve_metadata=None,
        relationship_policy=None, tlp_level=None, pap_level=None, long_distance_infer=None,
        graph_completion=True, ledger=MappingLedger(), document_anchor=None, baseline=None,
        refused_relationships=None, indicators=True, withheld_entity_names=None, chosen_mentions=None,
        property_infer=None, generic_review=None, report_source=None,
    )
    llm = LLMEnrichmentResult(threat_actors=["APT29"], targeted_countries=["France"],
                              targeted_sectors=["energy"], course_of_action=["Patch systems"])
    raw = [RawEntity(value="185.220.101.7", entity_type=EntityType.IPV4)]
    options.update(changes)
    return _BundleBuild(options.pop("raw", raw), options.pop("llm", llm), "report", **options)


def _run_before(build: _BundleBuild, phase: str) -> None:
    for name in PHASES[: PHASES.index(phase)]:
        getattr(build, name)()


def _of_type(build: _BundleBuild, stix_type: str) -> list:
    return [o for o in build.stix_objects if o.type == stix_type]


def test_index_scos_ships_the_ip_and_indexes_it_by_value():
    build = _build()
    build._index_scos()
    (ip,) = _of_type(build, "ipv4-addr")
    assert ip.value == "185.220.101.7"
    assert build.value_to_sco["185.220.101.7"] is ip
    assert build._pol_index == {}


def test_decide_roles_keeps_no_context_without_a_report_text():
    build = _build(report_text="")
    _run_before(build, "_decide_roles")
    build._decide_roles()
    assert build._role_ctx is None
    assert build._role_by_sco == {}


def test_entity_sdos_makes_one_object_for_the_actor_entity():
    build = _build(raw=[RawEntity(value="APT29", entity_type=EntityType.INTRUSION_SET)],
                   llm=LLMEnrichmentResult())
    _run_before(build, "_entity_sdos")
    build._entity_sdos()
    (actor,) = _of_type(build, "intrusion-set")
    assert actor.name == "APT29"
    assert build.name_to_stix.of_type("apt29", "intrusion-set") is actor


def test_named_sdos_does_not_add_the_llm_actor_twice():
    build = _build()
    _run_before(build, "_named_sdos")
    build._named_sdos()
    actors = _of_type(build, "intrusion-set") + _of_type(build, "threat-actor")
    assert [a.name for a in actors] == ["APT29"]


def test_ttp_and_campaign_sdos_creates_the_campaign_the_llm_named():
    build = _build(llm=LLMEnrichmentResult(threat_actors=["APT29"], campaign_name="Operation Sample"))
    _run_before(build, "_ttp_and_campaign_sdos")
    build._ttp_and_campaign_sdos()
    (campaign,) = _of_type(build, "campaign")
    assert campaign.name == "Operation Sample"


def test_location_identity_coa_sdos_targets_the_country_sector_and_mitigation():
    build = _build()
    _run_before(build, "_location_identity_coa_sdos")
    build._location_identity_coa_sdos()
    assert [o.country for o in _of_type(build, "location")] == ["FR"]
    assert [o.name for o in _of_type(build, "identity")] == ["energy"]
    assert [o.name for o in _of_type(build, "course-of-action")] == ["Patch systems"]


def test_indicator_sdos_records_the_ioc_text_of_the_report():
    build = _build()
    _run_before(build, "_indicator_sdos")
    build._indicator_sdos()
    assert build.ioc_value_by_key == {"185.220.101.7": "185.220.101.7"}


def test_association_indicators_indicates_the_malware_with_the_ioc():
    build = _build(
        llm=LLMEnrichmentResult(malware_families=["Emotet"],
                                ioc_associations=[IoCAssociation(ioc_value="185.220.101.7", malware_name="Emotet")]))
    _run_before(build, "_association_indicators")
    build._association_indicators()
    (indicator,) = _of_type(build, "indicator")
    assert "185.220.101.7" in indicator.pattern
    assert "indicates" in [r.relationship_type for r in _of_type(build, "relationship")]


def test_ioc_and_rule_indicators_gives_the_unlinked_ip_its_indicator():
    build = _build()
    _run_before(build, "_ioc_and_rule_indicators")
    build._ioc_and_rule_indicators()
    (indicator,) = _of_type(build, "indicator")
    assert indicator.pattern == "[ipv4-addr:value = '185.220.101.7']"


def test_relationship_landings_forbids_the_triple_an_analyst_rejected():
    build = _build(refused_relationships=[
        RefusedRelationship("APT29", "targets", "France", REJECTED_BY_ANALYST)])
    _run_before(build, "_relationship_landings")
    build._relationship_landings()
    assert list(build._forbidden.values()) == [REJECTED_BY_ANALYST]
    assert build._single_actor is True


def test_sros_relates_the_actor_to_the_country_it_targets():
    build = _build(llm=LLMEnrichmentResult(
        threat_actors=["APT29"], targeted_countries=["France"],
        relationships=[RelationshipExtracted(source_value="APT29", relationship_type="targets",
                                             target_value="France")]))
    _run_before(build, "_sros")
    build._sros()
    (actor,) = _of_type(build, "intrusion-set") + _of_type(build, "threat-actor")
    (country,) = _of_type(build, "location")
    targets = [r for r in _of_type(build, "relationship") if r.relationship_type == "targets"]
    assert [(r.source_ref, r.target_ref) for r in targets] == [(actor.id, country.id)]


def test_sro_dates_and_pins_leaves_the_edges_without_a_policy():
    build = _build()
    _run_before(build, "_sro_dates_and_pins")
    before = list(build.stix_objects)
    build._sro_dates_and_pins()
    assert build.stix_objects == before
    assert build._pin_stats.refused == []


def test_baseline_and_report_sdo_wraps_the_objects_of_the_report():
    build = _build()
    _run_before(build, "_baseline_and_report_sdo")
    build._baseline_and_report_sdo()
    (report,) = _of_type(build, "report")
    assert report.name == "report"
    ip = _of_type(build, "ipv4-addr")[0]
    assert ip.id in report.object_refs


def test_markings_and_provenance_sets_the_author_and_the_marking():
    build = _build()
    _run_before(build, "_markings_and_provenance")
    build._markings_and_provenance()
    assert isinstance(build.author, stix2.Identity)
    assert build.marking_defs and build.marking_refs == [m.id for m in build.marking_defs]


def test_properties_and_bundle_ships_the_author_first_and_every_object():
    build = _build()
    for name in PHASES:
        getattr(build, name)()
    bundle = build._properties_and_bundle()
    assert isinstance(bundle, stix2.Bundle)
    assert bundle.objects[0].id == build.author.id
    shipped = {o.id for o in bundle.objects}
    assert {o.id for o in build.stix_objects} <= shipped


def test_ship_logs_a_repeated_id_and_still_adds_the_object(caplog):
    build = _build()
    build._index_scos()
    (ip,) = build.stix_objects
    with caplog.at_level("WARNING"):
        build._ship(ip)
    assert "id shipped twice" in caplog.text
    assert build.stix_objects == [ip, ip]
