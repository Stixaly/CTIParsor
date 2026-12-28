# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the hypothetical confidence harness (#1047)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.hypothetical_confidence_eval import (
    DEFAULT_POLICY_CHANGED,
    NEGATIVE_SCORING_V2_VERSION,
    ORIGIN_RULE_TITLE,
    POLICY_CAP_HYPOTHETICAL_50,
    POLICY_CAP_HYPOTHETICAL_60,
    POLICY_CAP_HYPOTHETICAL_AND_THIRD_PARTY_65,
    POLICY_REVIEW_FLAG_ONLY_NO_CAP,
    POLICY_STATUS_QUO,
    POLICY_VARIANTS,
    RECOMMENDED_DEFAULT,
    ROUTE_ANALYST_OVERRIDE,
    ROUTE_REVIEW_QUEUE,
    RelationshipEvalRecord,
    TemporalAssertionSample,
    TemporalMergeCase,
    apply_policy_to_record,
    build_claim_description_prefix,
    build_synthetic_eval_fixtures,
    build_technique_feasibility_matrix,
    derive_assertion_class,
    evaluate_hypothetical_confidence,
    evaluate_temporal_merge_cases,
    load_eval_input,
    render_markdown_report,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_hypothetical_confidence.py"


def test_default_policy_is_unchanged_and_offline() -> None:
    """Harness leaves production defaults untouched and runs offline."""
    result = evaluate_hypothetical_confidence()
    assert DEFAULT_POLICY_CHANGED is False
    assert RECOMMENDED_DEFAULT == POLICY_STATUS_QUO
    assert result.default_policy_changed is False
    assert result.recommended_default == POLICY_STATUS_QUO
    assert result.real_llm_executed is False
    assert tuple(p.policy for p in result.policies) == POLICY_VARIANTS


def test_policy_variants_cap_and_flag_orthogonally() -> None:
    """Capping variants adjust confidence without mutating status or analyst overrides."""
    hyp_rec = RelationshipEvalRecord(
        record_id="t_hyp",
        report_id="r1",
        source="ActorTest",
        relationship_type="uses",
        target="MalwareTest",
        producer_confidence=94,
        polarity="affirmed",
        modality="hypothetical",
        modality_word="may",
        epoch="current",
        assertion_source="report",
        source_reliability="C",
        evidence_text="ActorTest may use MalwareTest.",
    )
    tp_rec = RelationshipEvalRecord(
        record_id="t_tp",
        report_id="r1",
        source="ActorTest",
        relationship_type="uses",
        target="ToolTest",
        producer_confidence=92,
        polarity="affirmed",
        modality="certain",
        epoch="current",
        assertion_source="named_third_party",
        source_name="VendorTest",
        source_reliability="B",
        evidence_text="VendorTest reports ActorTest uses ToolTest.",
    )
    d_sq = apply_policy_to_record(hyp_rec, POLICY_STATUS_QUO)
    assert d_sq.effective_confidence == 94
    assert d_sq.confidence_capped is False
    assert d_sq.assertion_class == "hypothetical"

    d_60 = apply_policy_to_record(hyp_rec, POLICY_CAP_HYPOTHETICAL_60)
    assert d_60.effective_confidence == 60
    assert d_60.confidence_capped is True
    assert d_60.modality == "hypothetical"
    assert d_60.polarity == "affirmed"
    assert d_60.review_route == ROUTE_REVIEW_QUEUE

    d_50 = apply_policy_to_record(hyp_rec, POLICY_CAP_HYPOTHETICAL_50)
    assert d_50.effective_confidence == 50

    d_65_hyp = apply_policy_to_record(hyp_rec, POLICY_CAP_HYPOTHETICAL_AND_THIRD_PARTY_65)
    d_65_tp = apply_policy_to_record(tp_rec, POLICY_CAP_HYPOTHETICAL_AND_THIRD_PARTY_65)
    assert d_65_hyp.effective_confidence == 65
    assert d_65_tp.effective_confidence == 65
    assert d_65_tp.assertion_class == "attributed_third_party"

    d_flag = apply_policy_to_record(tp_rec, POLICY_REVIEW_FLAG_ONLY_NO_CAP)
    assert d_flag.effective_confidence == 92
    assert d_flag.confidence_capped is False
    assert d_flag.review_route == ROUTE_REVIEW_QUEUE


def test_orthogonal_assertion_class_and_calibration_vs_status() -> None:
    """Assertion class, source reliability, calibration error, and status stay separate."""
    assert derive_assertion_class("certain", "report") == "asserted"
    assert derive_assertion_class("hypothetical", "report") == "hypothetical"
    assert derive_assertion_class("certain", "named_third_party") == "attributed_third_party"
    assert (
        derive_assertion_class("hypothetical", "named_third_party")
        == "attributed_third_party"
    )

    result = evaluate_hypothetical_confidence()
    by_policy = {p.policy: p for p in result.policies}
    sq = by_policy[POLICY_STATUS_QUO].calibration_and_status
    c50 = by_policy[POLICY_CAP_HYPOTHETICAL_50].calibration_and_status
    assert sq.overall_status_accuracy == c50.overall_status_accuracy
    assert c50.ece_hypothetical is not None and sq.ece_hypothetical is not None
    assert c50.ece_hypothetical < sq.ece_hypothetical
    assert sq.hypothetical_in_auto_accept_tier > 0
    assert c50.hypothetical_in_auto_accept_tier == 0


def test_scoring_v2_1407_distinguishes_denied_from_false_affirmation() -> None:
    """#1407 v2 scoring separates properly denied and temporal split from violations."""
    result = evaluate_hypothetical_confidence()
    sc = result.policies[0].scoring
    assert sc.version == NEGATIVE_SCORING_V2_VERSION
    assert sc.properly_denied_count == 2
    assert sc.temporal_split_count == 1
    assert sc.affirmed_violation_count == 1
    assert sc.v2_1407_violations < sc.legacy_v1_violations
    assert sc.excluded_denied_triples == 3
    assert sc.v2_fp < sc.legacy_fp


def test_temporal_merge_preservation_1406() -> None:
    """Opposite-polarity passages across distinct periods stay distinguishable and invariant."""
    cases = (
        TemporalMergeCase(
            case_id="split_check",
            triple=("ActorX", "uses", "MalwareY"),
            affirmed_period="2022",
            denied_period="2025",
            affirmed_quote="ActorX used MalwareY in 2022.",
            denied_quote="In 2025, ActorX did not use MalwareY.",
            expected_outcome="temporal_split",
        ),
        TemporalMergeCase(
            case_id="same_period_check",
            triple=("ActorX", "uses", "MalwareZ"),
            affirmed_period="2024",
            denied_period="2024",
            affirmed_quote="ActorX used MalwareZ in 2024.",
            denied_quote="ActorX did not use MalwareZ in 2024.",
            expected_outcome="contradictory_same_period",
        ),
    )
    outcomes = evaluate_temporal_merge_cases(cases)
    assert all(o.passed for o in outcomes)
    assert all(o.order_invariant for o in outcomes)
    assert all(not o.dates_mixed and not o.quotes_mixed for o in outcomes)
    assert outcomes[0].scoring_v2_outcome == "temporal_split"
    assert outcomes[0].shipped_period == "2022"
    assert outcomes[0].held_period == "2025"
    assert outcomes[1].scoring_v2_outcome == "contradictory_same_period"


def test_surface_preservation_and_analyst_override_persistence() -> None:
    """Denied markers, ADR-0063 dates, ADR-0093 prefix, and overrides survive rebuilds."""
    result = evaluate_hypothetical_confidence()
    sp = result.surface_preservation
    assert sp.all_checks_ok is True
    assert sp.denied_marker_preserved == sp.denied_checked > 0
    assert sp.past_dates_unpadded == sp.past_dates_checked > 0
    assert sp.claim_prefix_present == sp.non_plain_checked > 0
    assert sp.plain_without_claim_prefix == sp.plain_checked > 0
    assert sp.analyst_overrides_preserved_two_rebuilds == sp.analyst_overrides_checked > 0
    assert sp.analyst_accept_raised_confidence_count == 0

    assert build_claim_description_prefix({"x_assertion_polarity": "affirmed"}) is None
    denied_prefix = build_claim_description_prefix({"x_assertion_polarity": "denied"})
    assert denied_prefix is not None and "**denies**" in denied_prefix

    accept_rec = RelationshipEvalRecord(
        record_id="t_acc",
        report_id="r1",
        source="ActorA",
        relationship_type="uses",
        target="ToolB",
        producer_confidence=72,
        polarity="affirmed",
        modality="hypothetical",
        epoch="current",
        assertion_source="report",
        source_reliability="B",
        analyst_decision="accept",
    )
    dec = apply_policy_to_record(accept_rec, POLICY_STATUS_QUO)
    assert dec.review_route == ROUTE_ANALYST_OVERRIDE
    assert dec.effective_confidence == 72
    assert dec.preserved_after_rebuild is True


def test_yara_slice_sensitivity_mirrors_adr_0154() -> None:
    """Unannotated YARA edges favor holding quoteless; annotated edges reverse the delta."""
    result = evaluate_hypothetical_confidence()
    ys = result.yara_slice_sensitivity
    assert ys.rule_title_count == 4
    assert ys.rule_title_judged_correct_count == 3
    assert ys.unannotated_hold_quoteless_f1 is not None
    assert ys.unannotated_all_kept_f1 is not None
    assert ys.unannotated_hold_quoteless_f1 > ys.unannotated_all_kept_f1
    assert ys.annotated_hold_quoteless_f1 is not None
    assert ys.annotated_all_kept_f1 is not None
    assert ys.annotated_hold_quoteless_f1 < ys.annotated_all_kept_f1


def test_technique_feasibility_matrix_respects_1409_boundary() -> None:
    """Feasibility matrix separates behavior assertion from #1409 technique selection."""
    matrix = build_technique_feasibility_matrix()
    verdicts = {row.verdict for row in matrix}
    assert {"feasible", "ambiguous", "infeasible", "out_of_scope_1409"} <= verdicts
    oos = [row for row in matrix if row.question_scope == "which_technique_supported_1409"]
    assert len(oos) == 1
    assert oos[0].verdict == "out_of_scope_1409"


def test_fixed_review_budget_cost_is_monotonically_non_increasing() -> None:
    """Residual error cost never increases as fixed review budget expands."""
    result = evaluate_hypothetical_confidence()
    for policy_summary in result.policies:
        costs = [pt.residual_error_cost for pt in policy_summary.fixed_budget_curve]
        assert all(costs[i] >= costs[i + 1] for i in range(len(costs) - 1))


def test_validation_rejects_invalid_inputs() -> None:
    """Input validation rejects bad reliability grades, padded dates, and empty records."""
    with pytest.raises(ValueError, match="source_reliability"):
        RelationshipEvalRecord(
            record_id="bad_rel",
            report_id="r1",
            source="A",
            relationship_type="uses",
            target="B",
            producer_confidence=80,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="Z",
        )
    padded = TemporalAssertionSample(
        role="within",
        time_text="in 2022",
        value="2022-01-01",
        precision="year",
    )
    assert padded.is_padded_native_bound() is True

    with pytest.raises(ValueError, match="at least one"):
        evaluate_hypothetical_confidence(records=())


def test_cli_outputs_json_and_markdown(tmp_path: Path) -> None:
    """CLI exits 0 and writes valid JSON and Markdown reports."""
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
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
    assert json_out.is_file()
    assert md_out.is_file()

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "ctiparsor-hypothetical-confidence-eval/1"
    assert payload["real_llm_executed"] is False
    assert payload["default_policy_changed"] is False
    assert len(payload["policies"]) == 5

    md_text = md_out.read_text(encoding="utf-8")
    assert md_text.startswith("# Hypothetical Relationship Confidence Evaluation (#1047)")
    assert render_markdown_report(evaluate_hypothetical_confidence()) == md_text


def test_load_eval_input_round_trip(tmp_path: Path) -> None:
    """Optional JSON replay loader reads serialized synthetic fixtures cleanly."""
    records, merge_cases = build_synthetic_eval_fixtures()
    yara_records = [r for r in records if r.origin == ORIGIN_RULE_TITLE]
    assert len(yara_records) == 4

    replay_path = tmp_path / "replay.json"
    payload = {
        "records": [r.to_dict() for r in records[:4]],
        "merge_cases": [mc.to_dict() for mc in merge_cases[:1]],
    }
    replay_path.write_text(json.dumps(payload), encoding="utf-8")
    loaded_records, loaded_merges = load_eval_input(replay_path)
    assert len(loaded_records) == 4
    assert len(loaded_merges) == 1
    assert loaded_records[0].triple == records[0].triple
