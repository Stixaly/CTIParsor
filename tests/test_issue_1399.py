# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the offline remediation extraction evaluator (#1399)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from evaluation.remediation_extraction_eval import (
    ARM_BASELINE,
    ARM_GUARDED,
    LOSS_AMBIGUOUS_REVIEW,
    LOSS_LINKED,
    LOSS_MODEL_OMISSION,
    LOSS_RESOLUTION_FAILURE,
    LOSS_TARGET_ABSENT,
    LOSS_VALIDATION_REJECTED,
    STATUS_ALREADY_APPLIED,
    STATUS_NEGATED,
    STATUS_RECOMMENDATION,
    build_synthetic_scenarios,
    classify_action_status,
    evaluate_remediation_extraction,
    evaluate_scenario_arm,
    render_markdown_report,
    validate_coa_relationship,
    verify_quote_span,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_remediation_extraction.py"


def test_full_synthetic_suite_invariants() -> None:
    """Guarded arm achieves zero cross-links, zero generic fabrications, and determinism."""
    report = evaluate_remediation_extraction(build_synthetic_scenarios(), seed=1399)
    b = report.baseline_metrics
    g = report.guarded_metrics

    assert report.real_llm_executed is False
    assert report.live_pipeline_modified is False
    assert report.determinism_verified is True
    assert report.scenario_count == 12

    # Baseline reproduces Stage 4 coa: prefix gap and drops quotes/statuses.
    assert b.quote_verification_rate == 0.0
    assert b.loss_breakdown[LOSS_RESOLUTION_FAILURE] > 0
    assert b.link_recall < g.link_recall

    # Guarded arm preserves quotes, classifies statuses, and never cross-links.
    assert g.cross_link_errors == 0
    assert g.fabricated_generic_links == 0
    assert g.action_f1 == 1.0
    assert g.status_accuracy == 1.0
    assert g.link_precision == 1.0
    assert g.duplicate_actions_merged == 1
    assert g.ambiguous_routed_to_review == 1
    assert g.loss_breakdown[LOSS_LINKED] == 6
    assert g.loss_breakdown[LOSS_TARGET_ABSENT] == 4
    assert g.loss_breakdown[LOSS_MODEL_OMISSION] == 1
    assert g.loss_breakdown[LOSS_AMBIGUOUS_REVIEW] == 1


def test_adjacent_actions_do_not_cross_link() -> None:
    """Adjacent actions targeting different entities keep exact bindings with 0 cross-links."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario_arm(scenarios["adjacent_distinct_targets"], ARM_GUARDED)

    assert res.cross_link_errors == 0
    assert len(res.links) == 2
    pairs = {(lnk.action_label, lnk.relationship_type, lnk.target_id) for lnk in res.links}
    assert pairs == {
        ("Apply patch KB5001234", "remediates", "vuln-1001"),
        ("Block outbound traffic on port 8443", "mitigates", "mal-kestrel"),
    }
    rejected = [t for t in res.traces if t.detail == "proximity_only_rejected"]
    assert len(rejected) == 1


def test_generic_advice_remains_unlinked() -> None:
    """Generic security recommendations are never assigned fabricated targets."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario_arm(scenarios["generic_advice_no_target"], ARM_GUARDED)

    assert res.links == ()
    assert res.fabricated_generic_links == 0
    assert res.loss_counts[LOSS_TARGET_ABSENT] == 1


def test_polarity_classification_and_gating() -> None:
    """Negated and already-applied measures are distinguished and never linked."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}

    neg_res = evaluate_scenario_arm(scenarios["negated_recommendation"], ARM_GUARDED)
    assert len(neg_res.actions) == 1
    assert neg_res.actions[0].status == STATUS_NEGATED
    assert neg_res.links == ()
    assert any("non_recommendation_status:negated_recommendation" in t.detail for t in neg_res.traces)

    app_res = evaluate_scenario_arm(scenarios["already_applied_measure"], ARM_GUARDED)
    assert len(app_res.actions) == 1
    assert app_res.actions[0].status == STATUS_ALREADY_APPLIED
    assert app_res.links == ()
    assert any("non_recommendation_status:already_applied_measure" in t.detail for t in app_res.traces)


def test_coa_prefix_resolution_contrast() -> None:
    """Baseline fails without coa: prefix while guarded resolves both raw and prefixed refs."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    scn = scenarios["coa_prefix_resolution"]

    base = evaluate_scenario_arm(scn, ARM_BASELINE)
    guard = evaluate_scenario_arm(scn, ARM_GUARDED)

    assert base.links == ()
    assert base.loss_counts[LOSS_RESOLUTION_FAILURE] == 1
    assert len(guard.links) == 1
    assert guard.links[0].target_id == "ap-t1566-002"


def test_duplicate_merging_preserves_all_verified_quotes() -> None:
    """Duplicate actions across passages merge into one CoA keeping every verified quote."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario_arm(scenarios["duplicate_across_passages"], ARM_GUARDED)

    assert res.duplicate_merges == 1
    assert len(res.actions) == 1
    assert res.actions[0].merged_count == 2
    assert len(res.actions[0].quotes) == 2
    assert all(q.verified for q in res.actions[0].quotes)
    assert {q.passage_id for q in res.actions[0].quotes} == {"p1", "p2"}
    assert len(res.links) == 1


def test_invalid_reverse_direction_and_disallowed_target_rejected() -> None:
    """STIX validator rejects reverse edges and disallowed target types."""
    assert validate_coa_relationship("vulnerability", "mitigates", "course-of-action") == (
        False,
        "invalid_reverse_direction",
    )
    assert validate_coa_relationship("course-of-action", "mitigates", "threat-actor") == (
        False,
        "disallowed_target_type",
    )
    assert validate_coa_relationship("course-of-action", "remediates", "attack-pattern") == (
        False,
        "disallowed_target_type",
    )
    assert validate_coa_relationship("course-of-action", "remediates", "vulnerability") == (
        True,
        "valid",
    )
    assert validate_coa_relationship("course-of-action", "mitigates", "indicator") == (
        True,
        "valid",
    )

    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    rev = evaluate_scenario_arm(scenarios["invalid_reverse_direction"], ARM_GUARDED)
    assert rev.links == ()
    assert rev.loss_counts[LOSS_VALIDATION_REJECTED] == 1


def test_ambiguous_target_routed_to_review() -> None:
    """Ambiguous target reference is routed to review instead of guessed."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario_arm(scenarios["ambiguous_target_review"], ARM_GUARDED)

    assert res.links == ()
    assert len(res.review_queue) == 1
    assert res.review_queue[0].cause == LOSS_AMBIGUOUS_REVIEW


def test_helper_functions() -> None:
    """Quote verifier and status classifier handle edge cases deterministically."""
    text = "Teams should apply patch immediately."
    assert verify_quote_span(text, "apply patch", 13, 24) is True
    assert verify_quote_span(text, "apply patch", 0, 11) is False
    assert verify_quote_span(text, "", 0, 0) is False
    assert classify_action_status("Do not apply unsigned firmware.") == STATUS_NEGATED
    assert classify_action_status("The patch was already applied yesterday.") == STATUS_ALREADY_APPLIED
    assert classify_action_status("Apply the vendor patch immediately.") == STATUS_RECOMMENDATION


def test_cli_json_markdown_and_error_exit(tmp_path: Path) -> None:
    """CLI emits valid JSON/Markdown outputs and exits 2 on invalid input."""
    json_out = tmp_path / "report.json"
    md_out = tmp_path / "report.md"

    proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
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
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["issue"] == 1399
    assert payload["seed"] == 42
    assert payload["determinism_verified"] is True
    assert json_out.exists()
    assert md_out.exists()
    assert "# Remediation Extraction Evaluation Report (#1399)" in md_out.read_text(encoding="utf-8")

    # Verify render_markdown_report matches file output.
    report = evaluate_remediation_extraction(build_synthetic_scenarios(), seed=42)
    assert render_markdown_report(report) == md_out.read_text(encoding="utf-8")

    # Invalid input path returns exit code 2.
    bad = subprocess.run(
        [sys.executable, str(CLI), "--input", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 2
