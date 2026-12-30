# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the #673 offline Indicator suppression reason evaluation harness."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.indicator_suppression_reason_eval import (
    DECISION_EMITTED,
    DECISION_HELD_FOR_REVIEW,
    DECISION_SUPPRESSED,
    NON_BENIGNITY_CLAIMING_REASONS,
    ORIGIN_BASELINE_RECEIVED,
    ORIGIN_CTIPARSOR_CREATED,
    REASON_BENIGN_ALLOWLISTED,
    REASON_HUMAN_REFUSAL,
    REASON_MISSING_HISTORICAL_PROVENANCE,
    REASON_NON_BENIGN_SUPPRESSED,
    REASON_NON_REPRESENTABLE_PATTERN,
    REASON_TECHNICAL_FILTER,
    REASON_UNCERTAIN_ROLE,
    SCOPE_GLOBAL_ALLOWLIST,
    SCOPE_HISTORICAL_UNKNOWN,
    SCOPE_HUMAN_REVIEW,
    SCOPE_REPORT_LOCAL,
    SCOPE_TECHNICAL_PIPELINE,
    SUPPRESSION_REASONS,
    BaselineMutationAttempt,
    SupportingAssertion,
    SuppressionDecision,
    SuppressionScenario,
    build_opencti_property_audit_table,
    build_synthetic_scenarios,
    evaluate_indicator_suppression_reasons,
    evaluate_scenario,
    is_exact_safe_url_host,
    map_legacy_ledger_code,
    render_markdown_report,
    semantic_equal_ignoring_timestamps,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "eval_indicator_suppression_reason.py"


def _by_id(report):
    """Index scenario evaluations by ``scenario_id``."""
    return {ev.scenario_id: ev for ev in report.scenario_evaluations}


def test_suppression_reason_taxonomy_complete():
    expected = {
        "benign_allowlisted",
        "non_representable_pattern",
        "non_benign_suppressed",
        "uncertain_role",
        "technical_filter",
        "human_refusal",
        "missing_historical_provenance",
    }
    assert set(SUPPRESSION_REASONS) == expected
    assert REASON_BENIGN_ALLOWLISTED not in NON_BENIGNITY_CLAIMING_REASONS
    assert NON_BENIGNITY_CLAIMING_REASONS == expected - {REASON_BENIGN_ALLOWLISTED}


def test_default_synthetic_suite_metrics_and_invariants():
    report = evaluate_indicator_suppression_reasons(seed=673)
    assert report.live_opencti_executed is False
    assert report.real_llm_executed is False
    assert report.order_invariant is True

    m = report.metrics
    assert m.total_scenarios == 14
    assert m.compliant_scenarios == 14
    assert m.compliance_rate == 1.0
    assert m.reason_classification_accuracy == 1.0
    assert m.benignity_overclaim_count == 0
    assert m.non_benign_scoped_correct == m.non_benign_scoped_total
    assert m.non_benign_scoped_total == 11
    assert m.legacy_conflations_detected == 2
    assert m.diverging_role_scenarios_verified == 2
    assert m.diverging_role_scenarios_total == 2
    assert m.uncertain_role_checks_ok == 1
    assert m.technical_filter_checks_ok == 2
    assert m.human_refusal_checks_ok == 1
    assert m.missing_provenance_checks_ok == 1
    assert m.fabricated_provenance_count == 0
    assert m.ledger_reconstruction_preserved == 1
    assert m.baseline_immutability_preserved == 1
    assert m.baseline_mutation_violations == 0
    assert m.semantic_timestamp_invariance_ok == 1
    assert m.cross_issue_leak_count == 0
    assert m.opencti_core_fields_count == 5
    assert m.opencti_custom_x_fields_count == 12
    assert m.opencti_nonguaranteed_x_fields_count == 12


@pytest.mark.parametrize(
    ("no_indicator", "detail", "expected_reason", "expected_conflated"),
    [
        ("benign", "non_routable", REASON_BENIGN_ALLOWLISTED, False),
        ("benign", "public_dns", REASON_BENIGN_ALLOWLISTED, False),
        ("benign", "reference_site:security-provider-blogpost", REASON_BENIGN_ALLOWLISTED, False),
        ("benign", "popular_domain:tranco10k", REASON_BENIGN_ALLOWLISTED, False),
        ("benign", "legitimate_file:windows", REASON_BENIGN_ALLOWLISTED, False),
        ("benign", "legitimate_registry_key", REASON_BENIGN_ALLOWLISTED, False),
        ("benign", "no_ioc_type:guid", REASON_NON_REPRESENTABLE_PATTERN, True),
        ("benign", "no_ioc_type:device", REASON_NON_REPRESENTABLE_PATTERN, True),
        ("benign", "no_ioc_type:messenger_handle", REASON_NON_REPRESENTABLE_PATTERN, True),
        ("no_pattern", None, REASON_NON_REPRESENTABLE_PATTERN, False),
        ("out_of_scope", None, REASON_TECHNICAL_FILTER, False),
        ("role:undetermined", "ambiguous", REASON_UNCERTAIN_ROLE, False),
        ("role:victim", "victim_context", REASON_NON_BENIGN_SUPPRESSED, False),
        ("role:neutralized", "sinkholed", REASON_NON_BENIGN_SUPPRESSED, False),
        ("rejected_by_analyst", "analyst", REASON_HUMAN_REFUSAL, False),
        (None, None, REASON_MISSING_HISTORICAL_PROVENANCE, False),
    ],
)
def test_legacy_ledger_mapping_distinguishes_non_representable_from_benign(
    no_indicator,
    detail,
    expected_reason,
    expected_conflated,
):
    reason, conflated = map_legacy_ledger_code(no_indicator, detail)
    assert reason == expected_reason
    assert conflated is expected_conflated


def test_diverging_roles_keep_decision_rule_and_assertions_separate():
    by_id = _by_id(evaluate_indicator_suppression_reasons())
    emitted = by_id["sc-06-diverging-roles-emitted"]
    assert emitted.decision == DECISION_EMITTED
    assert emitted.reason_code is None
    assert emitted.implies_global_benignity is False
    assert emitted.diverging_roles_separated is True
    assert emitted.cross_issue_leak_detected is False

    suppressed = by_id["sc-07-diverging-roles-neutralized-suppressed"]
    assert suppressed.decision == DECISION_SUPPRESSED
    assert suppressed.reason_code == REASON_NON_BENIGN_SUPPRESSED
    assert suppressed.implies_global_benignity is False
    assert suppressed.diverging_roles_separated is True
    assert suppressed.cross_issue_leak_detected is False


def test_cross_issue_leak_detected_when_chronology_or_expiry_present():
    sc = SuppressionScenario(
        scenario_id="sc-leak-test",
        title="Leak test",
        category="diverging_roles",
        observable_id="domain-name--leak",
        observable_value="leak.example.invalid",
        observable_type="domain",
        origin=ORIGIN_CTIPARSOR_CREATED,
        decision=SuppressionDecision(
            decision=DECISION_SUPPRESSED,
            reason_code=REASON_NON_BENIGN_SUPPRESSED,
            scope=SCOPE_REPORT_LOCAL,
            implies_global_benignity=False,
            applied_rule="ioc_role:neutralized",
            rule_id="rule-leak",
            rationale="Testing leak guard.",
            actor="pipeline",
            supporting_assertions=(
                SupportingAssertion(
                    assertion_id="a1",
                    role="neutralized",
                    quote="Sinkholed.",
                    source="report_text",
                    cross_ref_issue="#1400",
                ),
            ),
            extra_metadata=(("computed_expiry", "2027-01-01"),),
        ),
        expected_decision=DECISION_SUPPRESSED,
        expected_reason_code=REASON_NON_BENIGN_SUPPRESSED,
        expected_implies_global_benignity=False,
        diverging_roles=True,
    )
    ev = evaluate_scenario(sc)
    assert ev.cross_issue_leak_detected is True
    assert ev.compliant is False


def test_benignity_overclaim_flagged_for_non_benign_reason():
    sc = SuppressionScenario(
        scenario_id="sc-overclaim",
        title="Invalid overclaim",
        category="non_representable_pattern",
        observable_id="x-obs--1",
        observable_value="bad",
        observable_type="guid",
        origin=ORIGIN_CTIPARSOR_CREATED,
        decision=SuppressionDecision(
            decision=DECISION_SUPPRESSED,
            reason_code=REASON_NON_REPRESENTABLE_PATTERN,
            scope=SCOPE_TECHNICAL_PIPELINE,
            implies_global_benignity=True,
            applied_rule="benign_reason:no_ioc_type:guid",
            rule_id="r1",
            rationale="Erroneously marked globally benign.",
            actor="pipeline",
            legacy_ledger_code="benign",
            legacy_detail="no_ioc_type:guid",
        ),
        expected_decision=DECISION_SUPPRESSED,
        expected_reason_code=REASON_NON_REPRESENTABLE_PATTERN,
        expected_implies_global_benignity=False,
    )
    ev = evaluate_scenario(sc)
    assert ev.benignity_overclaim is True
    assert ev.compliant is False


def test_human_refusal_requires_non_empty_rationale():
    sc = SuppressionScenario(
        scenario_id="sc-human-empty",
        title="Missing rationale",
        category="human_refusal",
        observable_id="domain-name--h1",
        observable_value="h1.example.net",
        observable_type="domain",
        origin=ORIGIN_CTIPARSOR_CREATED,
        decision=SuppressionDecision(
            decision=DECISION_SUPPRESSED,
            reason_code=REASON_HUMAN_REFUSAL,
            scope=SCOPE_HUMAN_REVIEW,
            implies_global_benignity=False,
            applied_rule="analyst_review:reject",
            rule_id="rule-h",
            rationale="   ",
            actor="analyst",
        ),
        expected_decision=DECISION_SUPPRESSED,
        expected_reason_code=REASON_HUMAN_REFUSAL,
        expected_implies_global_benignity=False,
    )
    ev = evaluate_scenario(sc)
    assert ev.human_refusal_ok is False
    assert ev.compliant is False


def test_baseline_mutation_violation_detected():
    sc = SuppressionScenario(
        scenario_id="sc-base-mutated",
        title="Baseline mutation violation",
        category="baseline_immutability",
        observable_id="domain-name--base",
        observable_value="base.example.com",
        observable_type="domain",
        origin=ORIGIN_BASELINE_RECEIVED,
        decision=SuppressionDecision(
            decision=DECISION_EMITTED,
            reason_code=None,
            scope=SCOPE_REPORT_LOCAL,
            implies_global_benignity=False,
            applied_rule="adr0090:baseline_preserved_intact",
            rule_id="rule-b",
            rationale="Baseline entry.",
            actor="pipeline",
        ),
        expected_decision=DECISION_EMITTED,
        expected_reason_code=None,
        expected_implies_global_benignity=False,
        baseline_mutation_attempt=BaselineMutationAttempt(
            before_status="baseline_emitted",
            attempted_after_status="suppressed",
            actual_after_status="suppressed",
            before_custom_props=(("x_vendor_tag", "keep"),),
            actual_after_custom_props=(("x_vendor_tag", "keep"),),
            mutation_blocked=False,
        ),
    )
    ev = evaluate_scenario(sc)
    assert ev.baseline_immutability_ok is False
    assert ev.compliant is False


def test_missing_historical_provenance_rejects_fabrication():
    sc = SuppressionScenario(
        scenario_id="sc-fab",
        title="Fabricated provenance",
        category="missing_historical_provenance",
        observable_id="domain-name--fab",
        observable_value="legacy.example.org",
        observable_type="domain",
        origin=ORIGIN_CTIPARSOR_CREATED,
        decision=SuppressionDecision(
            decision=DECISION_SUPPRESSED,
            reason_code=REASON_MISSING_HISTORICAL_PROVENANCE,
            scope=SCOPE_HISTORICAL_UNKNOWN,
            implies_global_benignity=False,
            applied_rule="legacy_migration:unrecorded",
            rule_id="rule-fab",
            rationale="Guessed.",
            actor="legacy_unknown",
            historical_provenance_missing=True,
            provenance_fabricated=True,
        ),
        expected_decision=DECISION_SUPPRESSED,
        expected_reason_code=REASON_MISSING_HISTORICAL_PROVENANCE,
        expected_implies_global_benignity=False,
        expected_historical_missing=True,
    )
    ev = evaluate_scenario(sc)
    assert ev.missing_provenance_ok is False
    assert ev.compliant is False


def test_semantic_comparison_ignores_volatile_timestamps_only():
    left = {"decision": "suppressed", "reason_code": "technical_filter", "decided_at": "2026-01-01T00:00:00Z"}
    right = {"decision": "suppressed", "reason_code": "technical_filter", "decided_at": "2027-02-02T03:04:05Z"}
    diff = {"decision": "suppressed", "reason_code": "human_refusal", "decided_at": "2027-02-02T03:04:05Z"}
    assert semantic_equal_ignoring_timestamps(left, right) is True
    assert semantic_equal_ignoring_timestamps(left, diff) is False


def test_url_host_check_uses_exact_hostname():
    assert is_exact_safe_url_host("https://docs.example.org/advisory/2026") is True
    assert is_exact_safe_url_host("https://docs.example.org.evil.invalid/path") is False
    assert is_exact_safe_url_host("https://evil.invalid/docs.example.org") is False


def test_opencti_audit_table_separates_core_and_nonguaranteed_x_fields():
    rows = build_opencti_property_audit_table()
    core = [r for r in rows if r.stix_category == "core_stix"]
    custom = [r for r in rows if r.stix_category != "core_stix"]
    assert core and all(r.guaranteed_in_opencti is True for r in core)
    assert custom and all(r.guaranteed_in_opencti is False for r in custom)
    assert any(r.property_name.startswith("x_ctiparsor_suppression_reason") for r in custom)


@pytest.mark.parametrize("seed", [0, 42, 673, 2026])
def test_order_invariance_across_seeds(seed):
    report = evaluate_indicator_suppression_reasons(seed=seed)
    assert report.order_invariant is True


def test_separate_checks_present_on_bundled_scenarios():
    by_id = _by_id(evaluate_indicator_suppression_reasons())
    assert by_id["sc-08-uncertain-role-undetermined"].decision == DECISION_HELD_FOR_REVIEW
    assert by_id["sc-08-uncertain-role-undetermined"].uncertain_role_ok is True
    assert by_id["sc-09-technical-filter-out-of-scope"].technical_filter_ok is True
    assert by_id["sc-11-human-refusal-with-rationale"].human_refusal_ok is True
    assert by_id["sc-12-missing-historical-provenance-legacy"].missing_provenance_ok is True
    assert by_id["sc-13-ledger-reconstruction-and-timestamps"].reconstruction_preserved is True
    assert by_id["sc-13-ledger-reconstruction-and-timestamps"].semantic_diff_ignores_timestamps is True
    assert by_id["sc-14-baseline-received-immutability"].baseline_immutability_ok is True
    assert by_id["sc-01-benign-allowlisted-non-routable"].implies_global_benignity is True
    assert by_id["sc-01-benign-allowlisted-non-routable"].reason_code == REASON_BENIGN_ALLOWLISTED
    assert SCOPE_GLOBAL_ALLOWLIST == build_synthetic_scenarios()[0].decision.scope


def test_cli_json_and_outputs(tmp_path):
    assert os.access(CLI_PATH, os.X_OK)
    json_out = tmp_path / "eval_673.json"
    md_out = tmp_path / "eval_673.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "--seed",
            "42",
            "--json",
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(md_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["live_opencti_executed"] is False
    assert data["real_llm_executed"] is False
    assert data["order_invariant"] is True
    assert data["metrics"]["compliant_scenarios"] == 14
    assert json.loads(json_out.read_text(encoding="utf-8"))["metrics"] == data["metrics"]
    md_text = md_out.read_text(encoding="utf-8")
    assert md_text.startswith("# Indicator Suppression Reason Evaluation Report (#673)")


def test_cli_custom_input_and_invalid_exit_code_2(tmp_path):
    good_payload = {
        "dataset_version": "custom-test-v1",
        "scenarios": [sc.to_dict() for sc in build_synthetic_scenarios()[:2]],
    }
    good_file = tmp_path / "good.json"
    good_file.write_text(json.dumps(good_payload), encoding="utf-8")
    proc_ok = subprocess.run(
        [sys.executable, str(CLI_PATH), "--input", str(good_file), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert json.loads(proc_ok.stdout)["dataset_version"] == "custom-test-v1"

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    proc_bad = subprocess.run(
        [sys.executable, str(CLI_PATH), "--input", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 2

    missing_file = tmp_path / "does_not_exist.json"
    proc_missing = subprocess.run(
        [sys.executable, str(CLI_PATH), "--input", str(missing_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_missing.returncode == 2

    bad_reason_file = tmp_path / "bad_reason.json"
    bad_payload = json.loads(json.dumps(good_payload))
    bad_payload["scenarios"][0]["decision"]["reason_code"] = "invented_reason"
    bad_reason_file.write_text(json.dumps(bad_payload), encoding="utf-8")
    proc_reason = subprocess.run(
        [sys.executable, str(CLI_PATH), "--input", str(bad_reason_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_reason.returncode == 2


def test_render_markdown_contains_audit_table():
    md = render_markdown_report(evaluate_indicator_suppression_reasons())
    assert "OpenCTI `x_*` Property-Loss Audit (Offline)" in md
    assert "x_ctiparsor_suppression_reason (proposed)" in md
    assert "Live OpenCTI executed:** `False`" in md
