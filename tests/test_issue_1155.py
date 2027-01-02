"""The Stage 4 replay harness (#1155, lot 0): capture, replay and diff on one small case.

The harness is a script, so each step runs in a subprocess, as a person would run it.
"""
import gc
import json
import logging
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import stix2

from models.schemas import EntityType, RawEntity
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import _add_relationship, _BundleBuild, _warn_repeated_ids, build_stix_bundle
from pipeline.stage4b_graph_completion import REJECTED_BY_ANALYST, RefusedRelationship
from pipeline.temporal import TemporalAssertion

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
# Each test runs the phases before the one it checks, to give it the state it reads,
# then calls that phase and checks what it produced.  A phase's output is read with
# _out() or _one(), so a phase that does nothing fails on an assertion, not on an
# AttributeError.  The definitions-only regions of the class are not phases: no test.

#: The phases that have a method, in the order of _BundleBuild.run().
PHASES = [
    "_index_scos", "_decide_roles", "_entity_sdos", "_named_sdos", "_ttp_and_campaign_sdos",
    "_location_identity_coa_sdos", "_indicator_sdos", "_association_indicators",
    "_ioc_and_rule_indicators", "_relationship_landings", "_sros", "_sro_dates_and_pins",
    "_baseline_and_report_sdo", "_markings_and_provenance", "_properties_and_bundle",
]

IP = "185.220.101.7"
REPORT = f"APT29 ran its operations from {IP} against France and the energy sector."  # no role word (#958)
ROLE_REPORT = f"APT29 targeted France and the energy sector from {IP}."  # "targeted": the IP gets a role
DATE = "2019-03-05T10:00:00+00:00"


def _build_args(**changes) -> dict:
    """The arguments of build_stix_bundle for a small report, with the private name of the property hook."""
    args = dict(
        raw=[RawEntity(value=IP, entity_type=EntityType.IPV4)],
        llm=LLMEnrichmentResult(threat_actors=["APT29"], targeted_countries=["France"],
                                targeted_sectors=["energy"], course_of_action=["Patch systems"]),
        report_text=REPORT, original_filename="", source_hash=None, source_bytes=None, cve_metadata=None,
        relationship_policy=None, tlp_level=None, pap_level=None, long_distance_infer=None,
        graph_completion=True, ledger=None, document_anchor=None, baseline=None,
        refused_relationships=None, indicators=True, withheld_entity_names=None, chosen_mentions=None,
        property_infer=None, generic_review=None, report_source=None,
    )
    args.update(changes)
    return args


def _build(**changes) -> _BundleBuild:
    args = _build_args(**changes)
    raw, llm = args.pop("raw"), args.pop("llm")
    if args["ledger"] is None:
        args["ledger"] = MappingLedger()
    return _BundleBuild(raw, llm, "report", **args)


def _public(**changes):
    """build_stix_bundle() itself, with its public name for the property hook."""
    args = _build_args(**changes)
    raw, llm = args.pop("raw"), args.pop("llm")
    args["object_property_infer"] = args.pop("property_infer")
    return build_stix_bundle(raw, llm, "report", **args)


def _out(build, name):
    """A phase's output as the phase left it: None when the phase did not run."""
    return getattr(build, name, None)


def _of_type(build, stix_type: str) -> list:
    return [o for o in build.stix_objects if o.type == stix_type]


def _one(build, stix_type: str):
    found = _of_type(build, stix_type)
    assert len(found) == 1, [o.type for o in build.stix_objects]
    return found[0]


def _rels(build, verb: str | None = None) -> list:
    return [o for o in build.stix_objects
            if o.type == "relationship" and (verb is None or o.relationship_type == verb)]


def _run_before(build, phase: str) -> None:
    for name in PHASES[: PHASES.index(phase)]:
        getattr(build, name)()


def test_index_scos_ships_the_ip_and_indexes_it_by_value():
    build = _build()
    build._index_scos()
    sco = _one(build, "ipv4-addr")
    assert sco.value == IP
    assert (_out(build, "value_to_sco") or {}).get(IP) is sco
    assert build.led.objects[sco.id]["origin"] == "entity"


def test_decide_roles_indexes_the_report_for_a_value_with_a_role_sentence():
    build = _build(report_text=ROLE_REPORT)
    _run_before(build, "_decide_roles")
    build._decide_roles()
    ctx = _out(build, "_role_ctx")
    assert ctx is not None
    assert ctx.mention_positions(IP)
    assert (_out(build, "_entity_by_value") or {}).get(IP) is build.raw_entities[0]
    # the role the sentence gives ("targeted" is an undetermined role, #958)
    decision = build._role_of(_one(build, "ipv4-addr"), IP)
    assert decision is not None and decision.role == "undetermined"


def test_entity_sdos_makes_one_object_for_the_actor_entity():
    build = _build(raw=[RawEntity(value="APT29", entity_type=EntityType.INTRUSION_SET)], llm=LLMEnrichmentResult())
    _run_before(build, "_entity_sdos")
    build._entity_sdos()
    actor = _one(build, "intrusion-set")
    assert actor.name == "APT29"
    assert build.led.objects[actor.id]["origin"] == "entity"
    assert build.name_to_stix.of_type("apt29", "intrusion-set") is actor


def test_named_sdos_keeps_the_llm_actor_and_the_alias_entity_as_two_objects():
    # Merging an alias ("Cozy Bear" is APT29) is Stage 4b's work: this phase keeps each name's object.
    build = _build(raw=[RawEntity(value="Cozy Bear", entity_type=EntityType.INTRUSION_SET)],
                   llm=LLMEnrichmentResult(threat_actors=["APT29"]))
    _run_before(build, "_named_sdos")
    build._named_sdos()
    actors = _of_type(build, "intrusion-set")
    assert sorted(a.name for a in actors) == ["APT29", "Cozy Bear"]
    assert len({a.id for a in actors}) == 2


def test_ttp_and_campaign_sdos_creates_the_campaign_the_llm_named():
    build = _build(llm=LLMEnrichmentResult(threat_actors=["APT29"], campaign_name="Operation Sample"))
    _run_before(build, "_ttp_and_campaign_sdos")
    build._ttp_and_campaign_sdos()
    assert _one(build, "campaign").name == "Operation Sample"


def test_location_identity_coa_sdos_targets_the_country_sector_and_mitigation():
    build = _build()
    _run_before(build, "_location_identity_coa_sdos")
    build._location_identity_coa_sdos()
    assert _one(build, "location").country == "FR"
    assert _one(build, "identity").name == "energy"
    assert _one(build, "course-of-action").name == "Patch systems"


def test_indicator_sdos_records_the_ip_and_builds_no_indicator_yet():
    build = _build()
    _run_before(build, "_indicator_sdos")
    build._indicator_sdos()
    assert _out(build, "ioc_value_by_key") == {IP: IP}
    assert _of_type(build, "indicator") == []


def test_association_indicators_indicates_the_malware_with_the_ioc():
    build = _build(llm=LLMEnrichmentResult(malware_families=["Emotet"],
                                           ioc_associations=[IoCAssociation(ioc_value=IP, malware_name="Emotet")]))
    _run_before(build, "_association_indicators")
    build._association_indicators()
    indicator = _one(build, "indicator")
    assert IP in indicator.pattern
    malware = _one(build, "malware")
    linked = [r for r in _rels(build, "indicates")
              if r.source_ref == indicator.id and r.target_ref == malware.id]
    assert len(linked) == 1


def test_ioc_and_rule_indicators_gives_the_unlinked_ip_its_indicator():
    build = _build()
    _run_before(build, "_ioc_and_rule_indicators")
    build._ioc_and_rule_indicators()
    indicator = _one(build, "indicator")
    assert indicator.pattern == f"[ipv4-addr:value = '{IP}']"
    based_on = _rels(build, "based-on")
    assert [r.target_ref for r in based_on] == [_one(build, "ipv4-addr").id]
    assert [r.source_ref for r in based_on] == [indicator.id]


def test_relationship_landings_forbids_the_triple_an_analyst_rejected():
    build = _build(refused_relationships=[RefusedRelationship("APT29", "targets", "France", REJECTED_BY_ANALYST)])
    _run_before(build, "_relationship_landings")
    build._relationship_landings()
    forbidden = _out(build, "_forbidden")
    assert forbidden is not None and list(forbidden.values()) == [REJECTED_BY_ANALYST]
    assert _out(build, "_single_actor") is True


def test_sros_relates_the_actor_to_the_malware_the_row_names():
    build = _build(llm=LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["WINELOADER"],
        relationships=[RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                             target_value="WINELOADER")]))
    _run_before(build, "_sros")
    assert _rels(build, "uses") == []
    build._sros()
    actor = _one(build, "intrusion-set")
    malware = _one(build, "malware")
    assert [(r.source_ref, r.target_ref) for r in _rels(build, "uses")] == [(actor.id, malware.id)]


def test_sro_dates_and_pins_dates_the_edge_and_pins_the_unreported_pair():
    dated = TemporalAssertion(role="start", time_text=DATE, value=DATE, precision="instant", status="verified")
    policy = {"version": 1, "global": "enforce",
              "rules": [{"src": "threat-actor", "verb": "uses", "tgt": "malware", "mode": "pin", "enabled": True}]}
    llm = LLMEnrichmentResult(
        threat_actors=["APT29"], malware_families=["WINELOADER", "SUNBURST"],
        relationships=[RelationshipExtracted(source_value="APT29", relationship_type="uses",
                                             target_value="WINELOADER", times=[dated])])
    build = _build(report_text=f"APT29 used WINELOADER on {DATE}.", llm=llm, relationship_policy=policy)
    _run_before(build, "_sro_dates_and_pins")
    malware = {m.name: m for m in _of_type(build, "malware")}
    assert [getattr(r, "start_time", None) for r in _rels(build, "uses")] == [None]
    build._sro_dates_and_pins()
    (edge,) = [r for r in _rels(build, "uses") if r.target_ref == malware["WINELOADER"].id]
    assert getattr(edge, "start_time", None) == datetime(2019, 3, 5, 10, tzinfo=timezone.utc)
    (pinned,) = [r for r in _rels(build, "uses") if r.target_ref == malware["SUNBURST"].id]
    assert pinned.x_policy_rule == "threat-actor uses malware"
    assert pinned.x_evidence_label == "assessed"


def test_baseline_and_report_sdo_wraps_the_objects_of_the_report():
    build = _build()
    _run_before(build, "_baseline_and_report_sdo")
    build._baseline_and_report_sdo()
    report = _one(build, "report")
    assert report.name == "report"
    assert _one(build, "ipv4-addr").id in report.object_refs


def test_markings_and_provenance_sets_the_author_and_the_marking():
    build = _build()
    _run_before(build, "_markings_and_provenance")
    build._markings_and_provenance()
    assert isinstance(_out(build, "author"), stix2.Identity)
    assert _out(build, "marking_defs")
    assert build.marking_refs == [m.id for m in build.marking_defs]


def test_properties_and_bundle_ships_the_author_first_and_every_object():
    build = _build()
    _run_before(build, "_properties_and_bundle")
    bundle = build._properties_and_bundle()
    assert isinstance(bundle, stix2.Bundle)
    assert bundle.objects[0].id == build.author.id
    assert {o.id for o in build.stix_objects} <= {o.id for o in bundle.objects}


# ── repeated ids, checked on the list that goes into the Bundle (#1155) ──────────

def _warnings(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]


def test_id_repeated_by_a_direct_append_is_logged_without_its_value(caplog):
    build = _build()
    build._index_scos()
    sco = _one(build, "ipv4-addr")
    objects = list(build.stix_objects)
    objects.append(sco)
    with caplog.at_level(logging.WARNING):
        _warn_repeated_ids(objects)
    (message,) = _warnings(caplog)
    assert sco.id in message and "ipv4-addr" in message
    assert IP not in message


def test_id_repeated_by_a_relationship_added_twice_is_logged(caplog):
    ip = stix2.IPv4Address(value=IP)
    malware = stix2.Malware(name="WINELOADER", is_family=True)
    objects = [ip, malware]
    rel = _add_relationship(objects, malware, "indicates", ip)
    objects.append(rel)  # the caller adds what _add_relationship already added
    with caplog.at_level(logging.WARNING):
        _warn_repeated_ids(objects)
    (message,) = _warnings(caplog)
    assert rel.id in message and "relationship" in message


def test_a_normal_build_logs_no_repeated_id(caplog):
    with caplog.at_level(logging.WARNING):
        bundle = _public()
    assert len({o.id for o in bundle.objects}) == len(bundle.objects)
    assert not [m for m in _warnings(caplog) if "id repeated in the bundle" in m]


def test_the_known_duplicate_actor_of_main_is_logged_and_not_fixed(caplog):
    # An entity "APT29" and the LLM's "APT29" are two objects of one id today: reported here, not merged.
    bundle = _public(raw=[RawEntity(value="APT29", entity_type=EntityType.INTRUSION_SET)])
    ids = [o.id for o in bundle.objects if o.type == "intrusion-set"]
    assert len(ids) == 2 and ids[0] == ids[1]
    with caplog.at_level(logging.WARNING):
        _public(raw=[RawEntity(value="APT29", entity_type=EntityType.INTRUSION_SET)])
    assert any(ids[0] in m and "intrusion-set" in m for m in _warnings(caplog))


# ── no build state outlives the build (#1155) ─────────────────────────────────────

def _live_builds() -> int:
    return sum(isinstance(o, _BundleBuild) for o in gc.get_objects())


def test_no_build_state_outlives_build_stix_bundle():
    gc.collect()
    gc.disable()
    try:
        before = _live_builds()
        _public()
        assert _live_builds() == before
    finally:
        gc.enable()


def test_no_build_state_outlives_a_build_that_raises(monkeypatch):
    def stop(self):
        raise RuntimeError("stopped in the SROs")

    monkeypatch.setattr(_BundleBuild, "_sros", stop)
    gc.collect()
    gc.disable()
    try:
        before = _live_builds()
        try:
            _public()
        except RuntimeError:
            pass
        assert _live_builds() == before
    finally:
        gc.enable()
