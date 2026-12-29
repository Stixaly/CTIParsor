# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the offline STIX 2.1 §2.9 portable ID profile evaluation harness (#931)."""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

from evaluation import portable_stix_id_profile_eval as mod
from pipeline import stix_ids
from scripts import eval_portable_stix_id_profile as cli

REPO_ROOT = Path(__file__).resolve().parents[1]
HARNESS_PATH = REPO_ROOT / "evaluation" / "portable_stix_id_profile_eval.py"


def test_harness_uses_only_python_stdlib():
    tree = ast.parse(HARNESS_PATH.read_text(encoding="utf-8"), filename=str(HARNESS_PATH))
    stdlib = sys.stdlib_module_names
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module.split(".", 1)[0])
    non_stdlib = imported - stdlib
    assert non_stdlib == set(), f"Unexpected non-stdlib imports: {sorted(non_stdlib)}"


def test_harness_defines_no_top_level_error_or_exception_classes():
    tree = ast.parse(HARNESS_PATH.read_text(encoding="utf-8"), filename=str(HARNESS_PATH))
    bad = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert bad == []


def test_opencti_profile_matches_real_pipeline_stix_ids_vectors():
    cases = [
        (mod.IdSpec("m", "malware", name="  WellMess "), stix_ids.named_object_id("malware", "  WellMess ")),
        (mod.IdSpec("t", "tool", name="Mimikatz"), stix_ids.named_object_id("tool", "Mimikatz")),
        (mod.IdSpec("c", "campaign", name="Operation X"), stix_ids.named_object_id("campaign", "Operation X")),
        (mod.IdSpec("is", "intrusion-set", name="APT29"), stix_ids.named_object_id("intrusion-set", "APT29")),
        (
            mod.IdSpec("in", "infrastructure", name="C2 cluster"),
            stix_ids.named_object_id("infrastructure", "C2 cluster"),
        ),
        (
            mod.IdSpec("v", "vulnerability", name="CVE-2021-44228"),
            stix_ids.named_object_id("vulnerability", "CVE-2021-44228"),
        ),
        (mod.IdSpec("ta", "threat-actor", name="Sandworm"), stix_ids.named_object_id("threat-actor", "Sandworm")),
        (
            mod.IdSpec("ap1", "attack-pattern", name="PowerShell", mitre_id="T1059.001"),
            stix_ids.attack_pattern_id("PowerShell", "T1059.001"),
        ),
        (
            mod.IdSpec("ap2", "attack-pattern", name="Group Policy Modification"),
            stix_ids.attack_pattern_id("Group Policy Modification"),
        ),
        (
            mod.IdSpec("ap3", "attack-pattern", name="Brute Force", mitre_id="CAPEC-112"),
            stix_ids.attack_pattern_id("Brute Force", "CAPEC-112"),
        ),
        (
            mod.IdSpec("ap4", "attack-pattern", name="Credential Dumping", mitre_id="   "),
            stix_ids.attack_pattern_id("Credential Dumping", "   "),
        ),
        (
            mod.IdSpec("coa1", "course-of-action", name="Disable macros"),
            stix_ids.course_of_action_id("Disable macros"),
        ),
        (
            mod.IdSpec("coa2", "course-of-action", name="Behavior Prevention", mitre_id="M1040"),
            stix_ids.course_of_action_id("Behavior Prevention", "M1040"),
        ),
        (
            mod.IdSpec("id1", "identity", name="Energy", identity_class="class"),
            stix_ids.identity_id("Energy", "class"),
        ),
        (
            mod.IdSpec("id2", "identity", name="CTIParsor", identity_class="system"),
            stix_ids.identity_id("CTIParsor", "system"),
        ),
        (mod.IdSpec("loc", "location", name="Ukraine"), stix_ids.location_id("Ukraine")),
        (
            mod.IdSpec("ind", "indicator", pattern="[domain-name:value = 'evil.example.com']"),
            stix_ids.indicator_id("[domain-name:value = 'evil.example.com']"),
        ),
        (
            mod.IdSpec("mk", "marking-definition", definition_type="PAP", definition="PAP:GREEN"),
            stix_ids.marking_id("PAP", "PAP:GREEN"),
        ),
        (
            mod.IdSpec("inc", "incident", name="  Operation Test 2026  "),
            stix_ids.incident_id("  Operation Test 2026  "),
        ),
        (
            mod.IdSpec("p1", "process", command_line="\ufeffcmd /c whoami\ufeff"),
            stix_ids.process_id("\ufeffcmd /c whoami\ufeff"),
        ),
        (
            mod.IdSpec("p2", "process", command_line="cmd /c whoami\x1c"),
            stix_ids.process_id("cmd /c whoami\x1c"),
        ),
    ]
    for spec, expected in cases:
        rec = mod.generate_object_id(spec, "opencti")
        assert rec.stix_id == expected, f"Mismatch for {spec.label}"


def test_shipped_stix_ids_inspection_matches_repository():
    insp = mod.inspect_shipped_stix_ids()
    assert insp.oasis_namespace == str(stix_ids.OASIS_NAMESPACE)
    assert insp.uses_sco_reserved_namespace is True
    assert insp.gen_hashes_stix_type is False
    assert insp.incident_departs_from_opencti is True
    assert "malware" in insp.by_name_types and "tool" in insp.by_name_types
    assert "named_object_id" in insp.public_functions
    assert "indicator_id" in insp.public_functions
    assert insp.stage4_call_site_count > 0


def test_default_evaluation_report_findings_and_metadata():
    report = mod.evaluate_portable_stix_id_profiles(seed=931)
    assert report.schema_version == mod.EVAL_SCHEMA_VERSION
    assert report.source == mod.DEFAULT_SOURCE
    assert report.real_llm_executed is False
    assert report.portable_namespace_candidate != report.sco_reserved_namespace
    assert len(report.non_goals) >= 4
    assert len(report.tradeoff_matrix) == 3

    opencti = report.profiles["opencti"]
    portable_v5 = report.profiles["portable_uuidv5"]
    portable_v4 = report.profiles["portable_uuidv4"]

    # Exact offline counts on the 37-object synthetic suite (2 SCO, 3 baseline, 32 new non-SCO).
    assert opencti.total_objects == 37
    assert opencti.sco_objects == 2
    assert opencti.non_sco_objects == 35
    assert opencti.overall_must_not_pass is False
    assert opencti.total_sco_namespace_misuse == 32
    assert opencti.total_cross_type_collisions == 3
    assert opencti.total_should_warnings == 33
    assert opencti.determinism_rate == 1.0
    assert opencti.enrichment_preservation_rate == 1.0

    assert portable_v5.overall_must_not_pass is True
    assert portable_v5.total_sco_namespace_misuse == 0
    assert portable_v5.total_cross_type_collisions == 0
    assert portable_v5.total_should_warnings == 33
    assert portable_v5.determinism_rate == 1.0
    assert portable_v5.enrichment_preservation_rate == 1.0

    assert portable_v4.overall_must_not_pass is True
    assert portable_v4.total_sco_namespace_misuse == 0
    assert portable_v4.total_cross_type_collisions == 0
    # Only the preserved baseline UUIDv5 indicator triggers {103}.
    assert portable_v4.total_should_warnings == 1
    # Only the 2 deterministic SCO process IDs + 3 preserved baseline IDs remain identical.
    assert portable_v4.determinism_identical_count == 5
    assert portable_v4.determinism_total_count == 37
    assert portable_v4.enrichment_preservation_rate == 1.0


def test_seed_reproducibility_and_variation_for_uuidv4():
    r1 = mod.evaluate_portable_stix_id_profiles(seed=101)
    r2 = mod.evaluate_portable_stix_id_profiles(seed=101)
    r3 = mod.evaluate_portable_stix_id_profiles(seed=202)

    ids_1 = [x.stix_id for x in r1.profiles["portable_uuidv4"].scenarios[0].generated_ids]
    ids_2 = [x.stix_id for x in r2.profiles["portable_uuidv4"].scenarios[0].generated_ids]
    ids_3 = [x.stix_id for x in r3.profiles["portable_uuidv4"].scenarios[0].generated_ids]
    assert ids_1 == ids_2
    assert ids_1 != ids_3


def test_verifier_detects_cross_type_collision_and_sco_namespace_without_provenance():
    malware_id = stix_ids.named_object_id("malware", "Cobalt Beacon")
    tool_id = stix_ids.named_object_id("tool", "Cobalt Beacon")
    bundle = [
        {"type": "malware", "id": malware_id, "name": "Cobalt Beacon"},
        {"type": "tool", "id": tool_id, "name": "Cobalt Beacon"},
    ]
    res = mod.verify_bundle_stix_2_9(bundle, probe_sco_namespace=True)
    assert res.must_not_pass is False
    assert res.cross_type_uuid_collision_count == 1
    assert res.sco_namespace_misuse_count == 2
    assert res.non_sco_v4_should_warning_count == 2
    methods = {f.detection_method for f in res.findings if f.rule_id == "sco_namespace_on_non_sco"}
    assert methods == {"candidate_recompute"}


def test_verifier_allows_valid_sco_uuidv5_and_catches_invalid_format_version_and_duplicates():
    process_id = stix_ids.process_id("cmd /c whoami")
    bundle = [
        {"type": "process", "id": process_id, "command_line": "cmd /c whoami"},
        {"type": "malware", "id": "malware--11111111-1111-1111-8111-111111111111", "name": "BadV1"},
        {"type": "malware", "id": "malware--22222222-2222-4222-8222-222222222222", "name": "Dup"},
        {"type": "malware", "id": "malware--22222222-2222-4222-8222-222222222222", "name": "Dup"},
        {"type": "tool", "id": "tool--AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "name": "Uppercase"},
        {"type": "campaign", "id": "not-a-stix-id", "name": "Broken"},
    ]
    res = mod.verify_bundle_stix_2_9(bundle, probe_sco_namespace=True)
    assert res.must_not_pass is False
    assert res.sco_count == 1
    assert res.sco_namespace_misuse_count == 0
    assert res.invalid_uuid_version_count == 1
    assert res.duplicate_id_count == 1
    assert res.invalid_format_count == 2


def test_verifier_detects_sco_namespace_via_provenance():
    # Arbitrary ID not derivable from candidate properties, flagged via provenance sidecar.
    opaque_id = "malware--99999999-9999-5999-8999-999999999999"
    res = mod.verify_bundle_stix_2_9(
        [{"type": "malware", "id": opaque_id, "name": "Opaque"}],
        namespace_provenance={opaque_id: mod.SCO_RESERVED_NAMESPACE},
        probe_sco_namespace=False,
    )
    assert res.must_not_pass is False
    assert res.sco_namespace_misuse_count == 1
    assert any(
        f.rule_id == "sco_namespace_on_non_sco" and f.detection_method == "provenance"
        for f in res.findings
    )


def test_portable_uuidv5_eliminates_cross_type_collision_and_keeps_adr0090_baseline():
    pair = (
        mod.IdSpec("m", "malware", name="SharedName"),
        mod.IdSpec("t", "tool", name="SharedName"),
        mod.IdSpec(
            "b",
            "malware",
            name="Imported",
            baseline_id="malware--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        ),
    )
    rec_m = mod.generate_object_id(pair[0], "portable_uuidv5")
    rec_t = mod.generate_object_id(pair[1], "portable_uuidv5")
    rec_b = mod.generate_object_id(pair[2], "portable_uuidv5")

    assert rec_m.uuid_suffix != rec_t.uuid_suffix
    assert rec_m.namespace_used == mod.PORTABLE_NAMESPACE
    assert rec_b.stix_id == "malware--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    assert rec_b.preserved_from_baseline is True


def test_cli_json_outputs_and_custom_bundle_and_invalid_input(tmp_path: Path, capsys):
    json_out = tmp_path / "report.json"
    md_out = tmp_path / "report.md"

    rc = cli.main(["--seed", "931", "--json", "--json-out", str(json_out), "--markdown-out", str(md_out)])
    assert rc == 0
    stdout_payload = json.loads(capsys.readouterr().out)
    assert stdout_payload["schema_version"] == mod.EVAL_SCHEMA_VERSION
    assert json.loads(json_out.read_text(encoding="utf-8")) == stdout_payload
    assert md_out.read_text(encoding="utf-8").startswith("# Portable STIX 2.1 §2.9 ID Profile Evaluation (#931)")

    # Custom raw STIX bundle input
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(
        json.dumps(
            {
                "type": "bundle",
                "objects": [
                    {"type": "malware", "id": stix_ids.named_object_id("malware", "Dual"), "name": "Dual"},
                    {"type": "tool", "id": stix_ids.named_object_id("tool", "Dual"), "name": "Dual"},
                ],
            }
        ),
        encoding="utf-8",
    )
    rc_bundle = cli.main(["--input", str(bundle_path), "--json"])
    assert rc_bundle == 0
    bundle_payload = json.loads(capsys.readouterr().out)
    assert bundle_payload["source"] == "custom_bundle_input"
    assert bundle_payload["arbitrary_bundle_check"]["cross_type_uuid_collision_count"] == 1
    assert bundle_payload["arbitrary_bundle_check"]["sco_namespace_misuse_count"] == 2

    # Custom scenarios input
    scenarios_path = tmp_path / "scenarios.json"
    scenarios_path.write_text(
        json.dumps(
            {
                "scenarios": [
                    {
                        "scenario_id": "custom-1",
                        "objects": [{"label": "m1", "stix_type": "malware", "name": "CustomMal"}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    rc_sc = cli.main(["--input", str(scenarios_path), "--json"])
    assert rc_sc == 0
    sc_payload = json.loads(capsys.readouterr().out)
    assert sc_payload["source"] == "custom_scenarios_input"
    assert sc_payload["profiles"]["opencti"]["total_objects"] == 1

    # Invalid JSON input -> exit code 2
    bad_path = tmp_path / "bad.json"
    bad_path.write_text("{not valid json", encoding="utf-8")
    assert cli.main(["--input", str(bad_path)]) == 2
    assert "error:" in capsys.readouterr().err

    # Invalid schema -> exit code 2
    wrong_path = tmp_path / "wrong.json"
    wrong_path.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    assert cli.main(["--input", str(wrong_path)]) == 2
    assert "error:" in capsys.readouterr().err

    # Missing file -> exit code 2
    assert cli.main(["--input", str(tmp_path / "missing.json")]) == 2
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize("bad_profile", ["unknown", "", "v5"])
def test_generate_object_id_rejects_unknown_profile(bad_profile: str):
    with pytest.raises(ValueError, match="Unknown profile"):
        mod.generate_object_id(mod.IdSpec("m", "malware", name="X"), bad_profile)
