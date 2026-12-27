# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the #1395 bare ATT&CK group/software ID resolver harness."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.attack_id_resolver_eval import (
    ABSTAIN_AMBIGUOUS_ID,
    ABSTAIN_DEPRECATED_ID,
    ABSTAIN_EMBEDDED_IN_TOKEN,
    ABSTAIN_INDEX_UNAVAILABLE,
    ABSTAIN_NO_ATTACK_CONTEXT,
    ABSTAIN_REVOKED_ID,
    ABSTAIN_UNKNOWN_ID,
    CONTEXT_NONE,
    CONTEXT_OFFICIAL_URL,
    CONTEXT_TABLE_HEADER,
    STIX_INTRUSION_SET,
    STIX_MALWARE,
    STIX_THREAT_ACTOR,
    STIX_TOOL,
    AttackIdCase,
    ExpectedOutcome,
    NamedMention,
    actor_stix_type,
    build_default_offline_catalog,
    evaluate_attack_id_resolver,
    extract_attack_id_candidates,
    load_attack_id_input,
    render_markdown_report,
    resolve_case,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "eval_attack_id_resolver.py"


def _by_id(report):
    """Index case evaluations by case_id."""
    return {ce.case_id: ce for ce in report.case_evaluations}


def test_synthetic_suite_end_to_end_metrics_and_zero_relations():
    report = evaluate_attack_id_resolver()
    assert report.real_llm_executed is False
    assert report.total_cases == 13
    assert report.metrics.bare_id_tp == 7
    assert report.metrics.bare_id_predicted == 7
    assert report.metrics.bare_id_gold == 7
    assert report.metrics.bare_id_precision == 1.0
    assert report.metrics.bare_id_recall == 1.0
    assert report.metrics.type_errors == 0
    assert report.metrics.type_checks == 8
    assert report.metrics.type_error_rate == 0.0
    assert report.metrics.hardware_fps == 0
    assert report.metrics.hardware_code_total == 2
    assert report.metrics.hardware_fp_rate == 0.0
    assert report.metrics.emitted_relations_count == 0
    assert report.metrics.contradictions_flagged == 1
    assert report.metrics.merges_performed == 2
    for ce in report.case_evaluations:
        assert ce.emitted_relations == ()
        assert ce.abstention_mismatches == ()
        for rec in ce.resolutions:
            assert rec.emitted_relations == ()
        for ent in ce.entities:
            assert ent.emitted_relations == ()


def test_bare_id_under_attack_table_header_and_non_attack_column():
    catalog = build_default_offline_catalog()
    case = AttackIdCase(
        case_id="table-mixed-cols",
        description="Only the ATT&CK ID column authorizes resolution.",
        source_text=(
            "| Part ID | ATT&CK ID | Note |\n"
            "| --- | --- | --- |\n"
            "| S0002 | G0007 | Triage note |\n"
        ),
    )
    ev = resolve_case(case, catalog)
    by_norm = {r.normalized_id: r for r in ev.resolutions}
    assert by_norm["G0007"].resolved is True
    assert by_norm["G0007"].context_kind == CONTEXT_TABLE_HEADER
    assert by_norm["G0007"].catalog_name == "APT28"
    assert by_norm["G0007"].catalog_type == STIX_INTRUSION_SET
    assert by_norm["G0007"].emitted_relations == ()
    assert by_norm["S0002"].resolved is False
    assert by_norm["S0002"].abstention_reason == ABSTAIN_NO_ATTACK_CONTEXT


def test_provenance_preserves_exact_written_form_and_offsets():
    catalog = build_default_offline_catalog()
    text = "See MITRE ATT&CK group g0007 for background."
    case = AttackIdCase(case_id="lower-id", description="Lowercase cited ID.", source_text=text)
    ev = resolve_case(case, catalog)
    assert len(ev.resolutions) == 1
    rec = ev.resolutions[0]
    assert rec.resolved is True
    assert rec.cited_id == "g0007"
    assert rec.normalized_id == "G0007"
    assert text[rec.start : rec.end] == "g0007"
    assert rec.catalog_name == "APT28"
    assert rec.catalog_type == STIX_INTRUSION_SET
    assert rec.catalog_version == catalog["G0007"].catalog_version
    assert rec.quote == text


def test_id_and_matching_name_merge_without_duplicate_entity():
    report = evaluate_attack_id_resolver()
    ev = _by_id(report)["id-02-id-name-merge"]
    assert len(ev.entities) == 1
    ent = ev.entities[0]
    assert ent.stix_type == STIX_INTRUSION_SET
    assert ent.cited_ids == ("G0007",)
    assert ent.source_mentions == ("Fancy Bear",)
    assert ent.catalog_name == "APT28"
    assert ent.contradiction_flagged is False
    assert ev.resolutions[0].merged_with_mention == "Fancy Bear"
    assert ev.merges_performed == 1
    assert ev.emitted_relations == ()


def test_name_id_contradiction_flagged_without_silent_overwrite():
    report = evaluate_attack_id_resolver()
    ev = _by_id(report)["id-03-name-id-contradiction"]
    assert ev.contradictions_flagged == 1
    rec = ev.resolutions[0]
    assert rec.resolved is True
    assert rec.cited_id == "G0007"
    assert rec.catalog_name == "APT28"
    assert rec.contradiction_flagged is True
    assert rec.merged_with_mention is None
    assert rec.contradiction_reason is not None
    assert "APT29" in rec.contradiction_reason and "APT28" in rec.contradiction_reason
    names = {e.name: e for e in ev.entities}
    assert "APT29" in names
    assert "APT28" in names
    assert names["APT29"].contradiction_flagged is True
    assert names["APT28"].contradiction_flagged is True


def test_official_url_accepted_and_spoofed_hosts_rejected():
    catalog = build_default_offline_catalog()
    case = AttackIdCase(
        case_id="url-checks",
        description="Verify exact parsed hostname enforcement.",
        source_text=(
            "MITRE ATT&CK links:\n"
            "https://attack.mitre.org/groups/G0016/\n"
            "https://attack.mitre.org/software/S0154/\n"
            "https://evil.example/attack.mitre.org/groups/G0007\n"
            "https://attack.mitre.org.evil.example/software/S0002\n"
            "https://attack.mitre.org@evil.example/groups/G0046\n"
            "https://attack.mitre.org/software/G0007/\n"
        ),
    )
    ev = resolve_case(case, catalog)
    assert len(ev.resolutions) == 6
    resolved = [r for r in ev.resolutions if r.resolved]
    rejected = [r for r in ev.resolutions if not r.resolved]
    assert {r.normalized_id for r in resolved} == {"G0016", "S0154"}
    assert all(r.context_kind == CONTEXT_OFFICIAL_URL for r in resolved)
    assert {r.catalog_type for r in resolved} == {STIX_INTRUSION_SET, STIX_MALWARE}
    assert len(rejected) == 4
    assert all(r.context_kind == CONTEXT_NONE for r in rejected)
    assert all(r.abstention_reason == ABSTAIN_NO_ATTACK_CONTEXT for r in rejected)


def test_hardware_code_and_embedded_token_abstain():
    report = evaluate_attack_id_resolver()
    hw = _by_id(report)["id-06-hardware-code-no-context"]
    assert all(not r.resolved for r in hw.resolutions)
    assert all(r.abstention_reason == ABSTAIN_NO_ATTACK_CONTEXT for r in hw.resolutions)
    assert hw.hardware_code_fps == 0
    assert hw.hardware_code_total == 2

    emb = _by_id(report)["id-07-embedded-in-token"]
    assert len(emb.resolutions) == 2
    assert all(not r.resolved for r in emb.resolutions)
    assert all(r.abstention_reason == ABSTAIN_EMBEDDED_IN_TOKEN for r in emb.resolutions)


def test_all_catalog_and_index_abstention_reasons():
    report = evaluate_attack_id_resolver()
    by_id = _by_id(report)

    assert [r.abstention_reason for r in by_id["id-08-unknown-id"].resolutions] == [ABSTAIN_UNKNOWN_ID]
    assert all(r.abstention_reason == ABSTAIN_DEPRECATED_ID for r in by_id["id-09-deprecated-id"].resolutions)
    assert all(r.abstention_reason == ABSTAIN_REVOKED_ID for r in by_id["id-10-revoked-id"].resolutions)
    assert all(r.abstention_reason == ABSTAIN_AMBIGUOUS_ID for r in by_id["id-11-ambiguous-id"].resolutions)
    assert all(r.abstention_reason == ABSTAIN_INDEX_UNAVAILABLE for r in by_id["id-13-index-unavailable"].resolutions)


def test_intrusion_set_vs_threat_actor_adr_0142():
    catalog = build_default_offline_catalog()
    assert actor_stix_type("APT28", catalog=catalog) == STIX_INTRUSION_SET
    assert actor_stix_type("Fancy Bear", catalog=catalog) == STIX_INTRUSION_SET
    assert actor_stix_type("Unknown Crew", catalog=catalog, resolved_id="G0007") == STIX_INTRUSION_SET
    assert actor_stix_type("RedCedar Collective", catalog=catalog) == STIX_THREAT_ACTOR
    assert actor_stix_type("APT28", catalog=catalog, index_available=False) == STIX_THREAT_ACTOR

    report = evaluate_attack_id_resolver()
    ev = _by_id(report)["id-12-unknown-group-threat-actor"]
    by_name = {e.name: e for e in ev.entities}
    assert by_name["FIN7"].stix_type == STIX_INTRUSION_SET
    assert by_name["FIN7"].cited_ids == ("G0046",)
    assert by_name["RedCedar Collective"].stix_type == STIX_THREAT_ACTOR
    assert by_name["RedCedar Collective"].catalog_name is None


def test_zero_denominator_renders_not_measurable(tmp_path: Path):
    payload = {
        "dataset_version": "empty-gold-v1",
        "real_llm_executed": False,
        "cases": [
            {
                "case_id": "no-gold",
                "description": "No expected IDs or codes.",
                "source_text": "Plain analyst summary with no IDs.",
                "named_mentions": [],
                "index_available": True,
                "expected": None,
            }
        ],
    }
    in_file = tmp_path / "empty.json"
    in_file.write_text(json.dumps(payload), encoding="utf-8")

    report = evaluate_attack_id_resolver(in_file)
    assert report.metrics.bare_id_precision is None
    assert report.metrics.bare_id_recall is None
    assert report.metrics.type_error_rate is None
    assert report.metrics.hardware_fp_rate is None
    md = render_markdown_report(report)
    assert "not_measurable (0/0)" in md


def test_load_input_round_trip_and_validation_errors(tmp_path: Path):
    custom = AttackIdCase(
        case_id="custom-01",
        description="Archived tool ID replay.",
        source_text="ATT&CK software S0002 observed.",
        named_mentions=(NamedMention(name="Mimikatz", entity_type=STIX_TOOL),),
        expected=ExpectedOutcome(
            expected_resolved_ids=("S0002",),
            expected_types=(("S0002", STIX_TOOL),),
        ),
    )
    payload = {
        "dataset_version": "archive-v1",
        "catalog_version": "snapshot-test-1",
        "real_llm_executed": False,
        "cases": [custom.to_dict()],
    }
    in_file = tmp_path / "input.json"
    in_file.write_text(json.dumps(payload), encoding="utf-8")

    cases, catalog, ds_ver, cat_ver, real_llm = load_attack_id_input(in_file)
    assert len(cases) == 1
    assert ds_ver == "archive-v1"
    assert cat_ver == "snapshot-test-1"
    assert real_llm is False
    assert "S0002" in catalog

    report = evaluate_attack_id_resolver(in_file)
    assert report.source == "archived_input"
    assert report.metrics.bare_id_tp == 1
    assert json.loads(json.dumps(report.to_dict()))["total_cases"] == 1

    bad_file = tmp_path / "bad.json"
    bad_file.write_text('{"cases": "not-a-list"}', encoding="utf-8")
    with pytest.raises(ValueError, match="cases must be a list"):
        load_attack_id_input(bad_file)


def test_cli_flags_and_invalid_input(tmp_path: Path):
    help_res = subprocess.run(
        [sys.executable, str(CLI_PATH), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_res.returncode == 0
    assert "--input" in help_res.stdout
    assert "--json" in help_res.stdout
    assert "--out-json" in help_res.stdout
    assert "--out-md" in help_res.stdout

    default_res = subprocess.run(
        [sys.executable, str(CLI_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert default_res.returncode == 0
    assert "# Bare ATT&CK Group and Software ID Resolver Report (#1395)" in default_res.stdout

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    json_res = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "--json",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert json_res.returncode == 0
    parsed = json.loads(json_res.stdout)
    assert parsed["real_llm_executed"] is False
    assert parsed["total_cases"] == 13
    assert parsed["metrics"]["emitted_relations_count"] == 0
    assert out_json.is_file()
    assert out_md.is_file()
    assert json.loads(out_json.read_text(encoding="utf-8"))["total_cases"] == 13

    bad_input = tmp_path / "bad.json"
    bad_input.write_text('{"cases": 123}', encoding="utf-8")
    bad_res = subprocess.run(
        [sys.executable, str(CLI_PATH), "--input", str(bad_input)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_res.returncode == 1
    assert "error:" in bad_res.stderr


def test_extract_candidates_empty_text():
    assert extract_attack_id_candidates("") == ()
