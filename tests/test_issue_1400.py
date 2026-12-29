# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the #1400 offline IoC role-transition evaluation harness."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.ioc_role_transition_eval import (
    DECISION_ACCEPT_TRANSITION,
    PRECISIONS,
    REL_CONTRADICTION_UNORDERED,
    REL_DATED_SUCCESSION,
    REL_NEGATED_ASSERTION,
    REL_SIMPLE_REPETITION,
    ROLE_MALICIOUS,
    ROLE_NEUTRALIZED,
    ROLE_RANK,
    ROLE_REFERENCE,
    ROLES,
    ReviewDecisionRecord,
    RoleAssertion,
    baseline_max_rank_role,
    classify_assertion_pair,
    edtf_window,
    evaluate_ioc_role_transitions,
    render_markdown_report,
)
from pipeline import ioc_role

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "eval_ioc_role_transitions.py"


def _by_id(report):
    """Index scenario evaluations by scenario_id."""
    return {ev.scenario_id: ev for ev in report.scenario_evaluations}


def test_role_and_rank_parity_with_pipeline_ioc_role():
    assert set(ROLES) == set(ioc_role.ROLES)
    assert ROLE_RANK == ioc_role._ROLE_RANK
    assert "year" in PRECISIONS and "quarter" in PRECISIONS and "half" in PRECISIONS


def test_synthetic_suite_metrics_and_zero_side_effects():
    report = evaluate_ioc_role_transitions(seed=1400)
    assert report.real_llm_executed is False
    assert report.total_scenarios == 10
    assert report.metrics.transition_attribution_accuracy == 1.0
    assert report.metrics.transition_attribution_correct == 13
    assert report.metrics.transition_attribution_total == 13
    assert report.metrics.false_contradictions == 0
    assert report.metrics.non_contradiction_pairs == 11
    assert report.metrics.false_contradiction_rate == 0.0
    assert report.metrics.max_rank_baseline_loss_count == 6
    assert report.metrics.review_decisions_preserved == 1
    assert report.metrics.review_decisions_total == 1
    assert report.metrics.review_decision_stability == 1.0
    assert report.metrics.forbidden_side_effect_count == 0
    for ev in report.scenario_evaluations:
        assert ev.mismatches == ()
        assert ev.side_effects.auto_revocation_triggered is False
        assert ev.side_effects.computed_expiry_set is False
        assert ev.side_effects.global_reputation_changed is False
        assert ev.side_effects.forbidden_effects == ()


def test_reverse_chronology_ignores_paragraph_order():
    ev = _by_id(evaluate_ioc_role_transitions())["sc-01-reverse-chronology"]
    assert len(ev.relations) == 1
    rel = ev.relations[0]
    assert rel.kind == REL_DATED_SUCCESSION
    assert rel.earlier_assertion_id == "a2-body-c2"
    assert rel.later_assertion_id == "a1-summary-neut"
    assert rel.from_role == ROLE_MALICIOUS
    assert rel.to_role == ROLE_NEUTRALIZED
    assert rel.paragraph_order_reversed is True
    assert ev.baseline_comparisons[0].baseline_role == ROLE_MALICIOUS
    assert ev.baseline_comparisons[0].lost_roles == (ROLE_NEUTRALIZED,)


def test_partial_dates_and_missing_dates_stay_unordered():
    by_id = _by_id(evaluate_ioc_role_transitions())
    partial = by_id["sc-02-partial-dates-unorderable"].relations[0]
    assert partial.kind == REL_CONTRADICTION_UNORDERED
    assert partial.chronology_basis == "unorderable_partial_dates"
    assert partial.earlier_assertion_id is None
    assert partial.later_assertion_id is None

    undated = by_id["sc-09-unordered-no-dates"].relations[0]
    assert undated.kind == REL_CONTRADICTION_UNORDERED
    assert undated.chronology_basis == "missing_date"
    assert undated.earlier_assertion_id is None


def test_cross_precision_disjoint_dates_order_strictly():
    ev = _by_id(evaluate_ioc_role_transitions())["sc-10-cross-precision-disjoint"]
    rel = ev.relations[0]
    assert rel.kind == REL_DATED_SUCCESSION
    assert rel.earlier_assertion_id == "j1-2024-c2"
    assert rel.later_assertion_id == "j2-q1-2025-neut"


def test_negated_assertion_does_not_create_transition():
    ev = _by_id(evaluate_ioc_role_transitions())["sc-03-negated-event"]
    assert len(ev.relations) == 1
    rel = ev.relations[0]
    assert rel.kind == REL_NEGATED_ASSERTION
    assert ev.baseline_losses == 0
    assert ev.false_contradictions == 0


def test_neutralization_then_reactivation_preserves_full_history():
    ev = _by_id(evaluate_ioc_role_transitions())["sc-04-neutralized-then-reactivated"]
    kinds = {(r.first_assertion_id, r.second_assertion_id): r.kind for r in ev.relations}
    assert kinds[("d1-jan-c2", "d2-feb-neut")] == REL_DATED_SUCCESSION
    assert kinds[("d2-feb-neut", "d3-may-reactivated")] == REL_DATED_SUCCESSION
    assert kinds[("d1-jan-c2", "d3-may-reactivated")] == REL_SIMPLE_REPETITION
    assert ev.baseline_comparisons[0].baseline_role == ROLE_MALICIOUS
    assert ev.baseline_comparisons[0].lost_roles == (ROLE_NEUTRALIZED,)


def test_analyst_arbitration_persists_across_rebuild():
    ev = _by_id(evaluate_ioc_role_transitions())["sc-08-analyst-arbitration-rebuild"]
    assert len(ev.review_outcomes) == 1
    outcome = ev.review_outcomes[0]
    assert outcome.preserved_across_rebuild is True
    assert outcome.decision == DECISION_ACCEPT_TRANSITION
    assert outcome.chosen_role == ROLE_NEUTRALIZED
    assert outcome.new_assertions_after_decision == ("h3-jun-reactivated",)
    assert outcome.needs_attention is True
    assert ev.side_effects.forbidden_effects == ()


def test_review_decision_requires_reason():
    with pytest.raises(ValueError, match="reason"):
        ReviewDecisionRecord(
            decision_id="rev-empty",
            ioc_value="bad.example",
            chosen_role=ROLE_NEUTRALIZED,
            decision=DECISION_ACCEPT_TRANSITION,
            reason="   ",
            analyst="analyst.example",
            decided_at="2025-03-01T00:00:00Z",
        )


def test_seed_order_invariance():
    first = evaluate_ioc_role_transitions(seed=1)
    second = evaluate_ioc_role_transitions(seed=99999)
    assert first.metrics.to_dict() == second.metrics.to_dict()
    assert [ev.to_dict() for ev in first.scenario_evaluations] == [
        ev.to_dict() for ev in second.scenario_evaluations
    ]


def test_edtf_window_validation_and_pair_guards():
    assert edtf_window("2025-33", "quarter") is not None
    assert edtf_window("2025-40", "half") is not None
    assert edtf_window("2025-03", "year") is None
    with pytest.raises(ValueError, match="together"):
        RoleAssertion(
            assertion_id="bad-date",
            ioc_value="x.example",
            ioc_type="domain",
            role=ROLE_REFERENCE,
            quote="x.example",
            span_start=0,
            span_end=9,
            source="body",
            date_value="2025-03",
        )
    a = RoleAssertion("a", "one.example", "domain", ROLE_MALICIOUS, "q", 0, 1, "body")
    b = RoleAssertion("b", "two.example", "domain", ROLE_NEUTRALIZED, "q", 0, 1, "body")
    with pytest.raises(ValueError, match="different IoCs"):
        classify_assertion_pair(a, b)
    assert baseline_max_rank_role([a]) == ROLE_MALICIOUS


def test_cli_json_outputs_and_invalid_input_exit_2(tmp_path: Path):
    json_out = tmp_path / "eval_1400.json"
    md_out = tmp_path / "eval_1400.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "--seed",
            "7",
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
    payload = json.loads(proc.stdout)
    assert payload["seed"] == 7
    assert payload["real_llm_executed"] is False
    assert payload["metrics"]["forbidden_side_effect_count"] == 0
    assert json.loads(json_out.read_text(encoding="utf-8")) == payload
    assert "# IoC Role Transition Evaluation Report (#1400)" in md_out.read_text(encoding="utf-8")
    assert "## Metrics" in render_markdown_report(evaluate_ioc_role_transitions())

    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"scenarios": []}), encoding="utf-8")
    bad_proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "--input", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
