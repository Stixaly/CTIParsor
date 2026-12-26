# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the #1409 ATT&CK competing-technique quote discrimination harness."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.ttp_discrimination_eval import (
    ARM_BASELINE_CURRENT,
    ARM_PARENT_FALLBACK_1178,
    ARM_QUOTE_DISCRIMINATING_DETAIL,
    CANDIDATE_OMITTED,
    CANDIDATE_PRESENTED,
    CANDIDATE_PROPOSED,
    COMPETITION_CROSS_DOMAIN,
    COMPETITION_NO_RELEVANT,
    COMPETITION_PARENT_VS_SUB,
    COMPETITION_SIBLING_TECHNIQUES,
    OUTCOME_NEEDS_REVIEW,
    OUTCOME_SELECTED,
    POLICY_ABSTAIN,
    POLICY_DEFERRED_976_1034,
    VERIFIER_HANDOFF_FORMAT,
    CandidateTraceEntry,
    CaseArmDecision,
    TTPCompetitionCase,
    TTPDiscriminationReport,
    build_synthetic_ttp_fixtures,
    classify_competition,
    evaluate_ttp_discrimination,
    render_markdown_report,
    to_verifier_cases,
    verify_quote_span,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = REPO_ROOT / "scripts" / "eval_ttp_discrimination.py"


def _decision_map(report: TTPDiscriminationReport) -> dict[tuple[str, str], CaseArmDecision]:
    return {(d.case_id, d.arm): d for d in report.case_decisions}


def test_competition_taxonomy_covers_all_four_types():
    fixtures = build_synthetic_ttp_fixtures()
    by_id = {c.case_id: c for c in fixtures}

    assert classify_competition(by_id["ttp-01-generic-quote-parent"]) == COMPETITION_PARENT_VS_SUB
    assert classify_competition(by_id["ttp-03-sibling-techniques-verified"]) == COMPETITION_SIBLING_TECHNIQUES
    assert classify_competition(by_id["ttp-05-cross-domain-enterprise-vs-ics"]) == COMPETITION_CROSS_DOMAIN
    assert classify_competition(by_id["ttp-07-no-relevant-candidate"]) == COMPETITION_NO_RELEVANT

    report = evaluate_ttp_discrimination()
    assert report.real_llm_executed is False
    assert set(report.competition_counts.keys()) == {
        COMPETITION_CROSS_DOMAIN,
        COMPETITION_SIBLING_TECHNIQUES,
        COMPETITION_PARENT_VS_SUB,
        COMPETITION_NO_RELEVANT,
    }
    assert all(count >= 1 for count in report.competition_counts.values())


def test_quote_verification_exact_whitespace_and_fabricated():
    source = "The loader invoked\n  PowerShell with -EncodedCommand to stage the payload."

    exact = verify_quote_span(
        source,
        "PowerShell with -EncodedCommand",
        discriminating_terms=("powershell", "-encodedcommand"),
    )
    assert exact.quote_verified is True
    assert exact.detail_verified is True
    assert exact.match_mode == "exact_ci"
    assert exact.match_start is not None and exact.match_end is not None
    assert source[exact.match_start : exact.match_end] == exact.matched_text

    wrapped = verify_quote_span(
        source,
        "invoked PowerShell with -EncodedCommand",
        discriminating_terms=("powershell",),
    )
    assert wrapped.quote_verified is True
    assert wrapped.detail_verified is True
    assert wrapped.match_mode == "whitespace_normalized_ci"
    assert wrapped.match_start is not None and wrapped.match_end is not None

    generic = verify_quote_span(
        source,
        "to stage the payload",
        discriminating_terms=("powershell",),
    )
    assert generic.quote_verified is True
    assert generic.detail_verified is False
    assert generic.discriminating_terms_missing == ("powershell",)

    fabricated = verify_quote_span(
        source,
        "invoked Winlogon registry helper",
        discriminating_terms=("winlogon",),
    )
    assert fabricated.quote_verified is False
    assert fabricated.detail_verified is False
    assert fabricated.match_start is None
    assert fabricated.match_end is None


def test_candidate_trace_tracks_proposed_presented_and_omitted():
    report = evaluate_ttp_discrimination()
    summary = report.candidate_trace_summary

    assert summary[CANDIDATE_PROPOSED] >= 1
    assert summary[CANDIDATE_PRESENTED] >= 1
    assert summary[CANDIDATE_OMITTED] >= 1
    assert summary["gold_presented"] >= 1

    omitted_reasons = {
        c.reason
        for case in report.cases
        for c in case.candidates
        if c.status == CANDIDATE_OMITTED
    }
    assert "prompt_budget_trimmed_981" in omitted_reasons
    assert "retrieval_cap_40" in omitted_reasons


def test_explicit_attack_id_preserved_and_subtechnique_of_decoupled():
    report = evaluate_ttp_discrimination(subtechnique_of_policy=POLICY_ABSTAIN)
    dmap = _decision_map(report)

    for arm in (ARM_BASELINE_CURRENT, ARM_PARENT_FALLBACK_1178, ARM_QUOTE_DISCRIMINATING_DETAIL):
        dec = dmap[("ttp-06-explicit-attack-id-cited", arm)]
        assert dec.selected_id == "T1053.005"
        assert dec.explicit_id_preserved is True
        assert dec.subtechnique_of_policy == POLICY_ABSTAIN
        assert dec.subtechnique_of_emitted is False

    default_report = evaluate_ttp_discrimination()
    assert default_report.subtechnique_of_policy == POLICY_DEFERRED_976_1034
    assert all(d.subtechnique_of_emitted is False for d in default_report.case_decisions)
    assert all(
        d.subtechnique_of_policy == POLICY_DEFERRED_976_1034
        for d in default_report.case_decisions
    )


def test_three_selection_arms_behavior_and_metrics():
    report = evaluate_ttp_discrimination()
    dmap = _decision_map(report)

    # Generic quote: baseline keeps wrong sub; fallback arms downgrade to parent T1059.
    assert dmap[("ttp-01-generic-quote-parent", ARM_BASELINE_CURRENT)].selected_id == "T1059.001"
    assert dmap[("ttp-01-generic-quote-parent", ARM_PARENT_FALLBACK_1178)].selected_id == "T1059"
    assert dmap[("ttp-01-generic-quote-parent", ARM_QUOTE_DISCRIMINATING_DETAIL)].selected_id == "T1059"

    # Explicit sub-technique: parent_fallback loses T1059.001; quote_discriminating_detail retains it.
    assert dmap[("ttp-02-explicit-subtechnique-detail", ARM_BASELINE_CURRENT)].selected_id == "T1059.001"
    fb_dec = dmap[("ttp-02-explicit-subtechnique-detail", ARM_PARENT_FALLBACK_1178)]
    assert fb_dec.selected_id == "T1059"
    assert fb_dec.lost_correct_subtechnique is True
    qd_dec = dmap[("ttp-02-explicit-subtechnique-detail", ARM_QUOTE_DISCRIMINATING_DETAIL)]
    assert qd_dec.selected_id == "T1059.001"
    assert qd_dec.lost_correct_subtechnique is False

    # Sibling techniques: verified retained, unverified routed to needs_review.
    assert dmap[("ttp-03-sibling-techniques-verified", ARM_QUOTE_DISCRIMINATING_DETAIL)].selected_id == "T1547.001"
    unverif = dmap[("ttp-04-sibling-techniques-unverified-detail", ARM_QUOTE_DISCRIMINATING_DETAIL)]
    assert unverif.selected_id is None
    assert unverif.outcome_status == OUTCOME_NEEDS_REVIEW

    # No-relevant-candidate: routed to needs_review by quote_discriminating_detail.
    no_rel = dmap[("ttp-07-no-relevant-candidate", ARM_QUOTE_DISCRIMINATING_DETAIL)]
    assert no_rel.selected_id is None
    assert no_rel.outcome_status == OUTCOME_NEEDS_REVIEW

    m_base = report.arm_metrics[ARM_BASELINE_CURRENT]
    m_fb = report.arm_metrics[ARM_PARENT_FALLBACK_1178]
    m_qd = report.arm_metrics[ARM_QUOTE_DISCRIMINATING_DETAIL]

    assert m_base.direct_quote_support_count == 4
    assert m_base.direct_quote_support_denominator == 7
    assert m_fb.lost_correct_subtechniques == 1
    assert m_fb.lost_correct_subtechniques_denominator == 4
    assert m_qd.lost_correct_subtechniques == 0
    assert m_qd.needs_review_count == 2
    assert m_qd.direct_quote_support_rate == 1.0
    assert m_qd.extra_calls == 0


def test_zero_denominator_handling():
    report = evaluate_ttp_discrimination(cases=())
    assert report.total_cases == 0
    for arm_metric in report.arm_metrics.values():
        assert arm_metric.direct_quote_support_rate is None
        assert arm_metric.exact_id_accuracy is None
        assert arm_metric.parent_recall is None
        assert arm_metric.direct_quote_support_denominator == 0
        assert arm_metric.exact_id_denominator == 0
        assert arm_metric.parent_recall_denominator == 0

    md = render_markdown_report(report)
    assert "not_measurable (0/0)" in md


def test_verifier_bench_export_helper_960():
    report = evaluate_ttp_discrimination()
    exported_from_report = report.to_verifier_cases()
    exported_from_fn = to_verifier_cases(report.cases)

    assert exported_from_report == exported_from_fn
    assert len(exported_from_report) == report.total_cases
    sample = exported_from_report[0]
    assert sample["format"] == VERIFIER_HANDOFF_FORMAT
    for key in (
        "doc_id",
        "source",
        "type",
        "target",
        "categorie",
        "vrai",
        "base",
        "quote_verified",
        "detail_verified",
        "subtechnique_of_policy",
        "candidates",
    ):
        assert key in sample


def test_json_serialization_and_custom_case_roundtrip(tmp_path: Path):
    custom = TTPCompetitionCase(
        case_id="custom-01",
        doc_id="doc-x",
        chunk_id="c99",
        source_text="Operator ran PowerShell with -EncodedCommand (T1059.001).",
        gold_id="T1059.001",
        proposed_id="T1059.001",
        proposed_quote="ran PowerShell with -EncodedCommand (T1059.001)",
        candidates=(
            CandidateTraceEntry(
                technique_id="T1059.001",
                name="PowerShell",
                domain="enterprise",
                parent_id="T1059",
                status=CANDIDATE_PRESENTED,
                reason="retrieved_and_presented",
                discriminating_terms=("powershell",),
                is_gold=True,
                explicitly_cited_in_text=True,
            ),
            CandidateTraceEntry(
                technique_id="T1059",
                name="Command and Scripting Interpreter",
                domain="enterprise",
                parent_id="T1059",
                status=CANDIDATE_PRESENTED,
                reason="retrieved_and_presented",
            ),
        ),
    )
    payload = {
        "dataset_version": "unit-custom-v1",
        "real_llm_executed": False,
        "cases": [custom.to_dict()],
    }
    input_file = tmp_path / "input.json"
    input_file.write_text(json.dumps(payload), encoding="utf-8")

    report = evaluate_ttp_discrimination(input_file)
    assert report.total_cases == 1
    assert report.dataset_version == "unit-custom-v1"
    as_dict = report.to_dict()
    assert json.loads(json.dumps(as_dict))["total_cases"] == 1
    assert _decision_map(report)[("custom-01", ARM_QUOTE_DISCRIMINATING_DETAIL)].outcome_status == OUTCOME_SELECTED


def test_cli_flags_and_invalid_input(tmp_path: Path):
    help_res = subprocess.run(
        [sys.executable, str(CLI_PATH), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_res.returncode == 0
    assert "--input" in help_res.stdout
    assert "--out-json" in help_res.stdout
    assert "--out-md" in help_res.stdout

    default_res = subprocess.run(
        [sys.executable, str(CLI_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert default_res.returncode == 0
    assert "# ATT&CK Competing-Technique Quote Discrimination Report (#1409)" in default_res.stdout

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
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
    assert out_json.is_file()
    assert out_md.is_file()
    assert json.loads(out_json.read_text(encoding="utf-8"))["total_cases"] == 7

    bad_input = tmp_path / "bad.json"
    bad_input.write_text('{"cases": "not-a-list"}', encoding="utf-8")
    bad_res = subprocess.run(
        [sys.executable, str(CLI_PATH), "--input", str(bad_input)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_res.returncode == 1
    assert "error:" in bad_res.stderr


def test_invalid_policy_raises_value_error():
    with pytest.raises(ValueError, match="subtechnique_of_policy"):
        evaluate_ttp_discrimination(subtechnique_of_policy="enable_implicitly")
