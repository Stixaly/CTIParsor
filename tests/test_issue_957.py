# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the offline non-relation temporal evaluation harness (#957)."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.temporal_non_relation_eval import (
    ANOMALY_INVERTED_FIRST_LAST,
    ANOMALY_PUBDATE_CONFUSION,
    ORIGIN_OBSERVED_DATA_WRAPPER,
    ORIGIN_PROCESSING_TIME,
    ORIGIN_REPORT_HEADER,
    PRECISION_RANK,
    SIGHTING_REJECTED_IMPLIED,
    SIGHTING_REJECTED_NEGATED,
    SIGHTING_REJECTED_PROCESSING_TIME,
    SIGHTING_REPORT_STATED,
    CandidateClaim,
    TemporalAnchor,
    decide_native_export,
    edtf_window,
    evaluate_candidate,
    evaluate_temporal_non_relations,
    fold_text,
    inspect_pipeline_temporal_contract,
    is_fabricated_padding,
    locate_expression,
    normalize_temporal_text,
    render_markdown_report,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_SCRIPT = REPO_ROOT / "scripts" / "eval_temporal_non_relations.py"
HARNESS_MODULE = REPO_ROOT / "evaluation" / "temporal_non_relation_eval.py"


def test_bundled_synthetic_suite_meets_all_invariants():
    """Bundled synthetic suite achieves exact scores with zero padding and zero ungrounded sightings."""
    report = evaluate_temporal_non_relations(seed=957)

    assert report.real_llm_executed is False
    assert report.order_invariant is True
    assert report.scenario_count == 12
    assert report.expectation_count == 22
    assert report.precision_preservation_rate == 1.0
    assert report.fabricated_padding_count == 0
    assert report.ungrounded_sighting_count == 0
    assert report.pubdate_confusion_count == 0
    assert report.value_accuracy == 1.0
    assert report.role_accuracy == 1.0
    assert report.binding_accuracy == 1.0
    assert report.end_to_end_precision == 1.0
    assert report.end_to_end_recall == 1.0
    assert report.end_to_end_f1 == 1.0
    assert report.sighting_rejection_accuracy == 1.0
    assert report.negation_handling_accuracy == 1.0
    assert report.anomaly_detection_accuracy == 1.0
    assert report.french_date_accuracy == 1.0
    assert report.relative_resolution_accuracy == 1.0
    assert report.warnings == []

    dims = {d.dimension for d in report.dimension_scores}
    assert dims == {
        "date_value_normalization",
        "role_attribution",
        "assertion_object_binding",
    }

    md = render_markdown_report(report)
    assert md.startswith("# Non-Relation Temporal Evaluation Report (#957)")
    assert "precision_preservation_rate" in md
    assert "ungrounded_sighting_count" in md


def test_order_invariance_across_seeds():
    """Aggregate metrics remain identical across different deterministic seeds."""
    baseline = evaluate_temporal_non_relations(seed=1).to_dict()["metrics"]
    for seed in (7, 42, 957, 2026):
        current = evaluate_temporal_non_relations(seed=seed)
        assert current.order_invariant is True
        assert current.to_dict()["metrics"] == baseline


def test_strict_precision_preservation_and_padding_detection():
    """Year and month expressions never pad missing components and padding attempts are flagged."""
    year = normalize_temporal_text("active since 2019")
    assert year.value == "2019"
    assert year.precision == "year"
    assert year.status == "verified"
    assert is_fabricated_padding("2019-01-01", "day", year) is True
    assert is_fabricated_padding("2019", "year", year) is False

    month = normalize_temporal_text("first observed in March 2023")
    assert month.value == "2023-03"
    assert month.precision == "month"
    assert month.status == "verified"
    assert is_fabricated_padding("2023-03-01", "day", month) is True
    assert is_fabricated_padding("2023-03-01T00:00:00Z", "instant", month) is True
    assert is_fabricated_padding("2023-03", "month", month) is False

    fr_month = normalize_temporal_text("observé dès mars 2023")
    assert fr_month.value == "2023-03"
    assert fr_month.precision == "month"
    assert fr_month.status == "verified"

    amb = normalize_temporal_text("03/04/2023")
    assert amb.status == "ambiguous"
    assert amb.reason == "numeric_order"
    assert amb.value is None


def test_relative_resolution_anchor_grades():
    """Relative expressions resolve only against publication-grade anchors."""
    pub = TemporalAnchor(value="2024-06-15", source="publication_meta", detail="datePublished")
    weak = TemporalAnchor(value="2024-06-15", source="file_metadata", detail="PDF CreationDate")

    rel = normalize_temporal_text("two weeks earlier", anchor=pub)
    assert rel.value == "2024-06-01"
    assert rel.precision == "day"
    assert rel.qualifier == "approx"
    assert rel.anchored is True
    assert rel.status == "verified"

    fr_rel = normalize_temporal_text("il y a deux semaines", anchor=TemporalAnchor("2024-05-01", "publication_meta"))
    assert fr_rel.value == "2024-04-17"
    assert fr_rel.precision == "day"
    assert fr_rel.anchored is True

    weak_res = normalize_temporal_text("last month", anchor=weak)
    assert weak_res.status == "unresolved"
    assert weak_res.reason == "weak_anchor"
    assert weak_res.value is None

    no_anchor = normalize_temporal_text("last month", anchor=None)
    assert no_anchor.status == "unresolved"
    assert no_anchor.reason == "no_anchor"
    assert no_anchor.value is None


def test_typography_folding_and_word_boundary_guard():
    """NBSP matches cleanly while digits inside CVE identifiers are rejected."""
    folded, _ = fold_text("March\u00a02023")
    assert folded == "march 2023"
    spans, miss = locate_expression("March 2023", "Observed in March\u00a02023.")
    assert miss is None
    assert len(spans) == 1

    spans_cve, miss_cve = locate_expression("2024", "Advisory covers CVE-2024-50001 only.")
    assert spans_cve == []
    assert miss_cve == "boundary"


def test_faithful_and_day_export_modes():
    """Faithful mode exports only offset-aware instants; day mode never projects month or year."""
    inst, reason = decide_native_export(
        role="sighting_observed",
        value="2024-05-10T14:32:00+02:00",
        precision="instant",
        qualifier="none",
        status="verified",
        negated=False,
        accepted=True,
        mode="faithful",
    )
    assert inst == "2024-05-10T12:32:00Z"
    assert reason is None

    day_f, reason_f = decide_native_export(
        role="first_seen",
        value="2024-05-10",
        precision="day",
        qualifier="none",
        status="verified",
        negated=False,
        accepted=True,
        mode="faithful",
    )
    assert day_f is None
    assert reason_f == "precision_below_policy"

    day_d, reason_d = decide_native_export(
        role="last_seen",
        value="2024-05-10",
        precision="day",
        qualifier="none",
        status="verified",
        negated=False,
        accepted=True,
        mode="day",
    )
    assert day_d == "2024-05-10T23:59:59.999Z"
    assert reason_d is None

    month_d, reason_m = decide_native_export(
        role="first_seen",
        value="2024-05",
        precision="month",
        qualifier="none",
        status="verified",
        negated=False,
        accepted=True,
        mode="day",
    )
    assert month_d is None
    assert reason_m == "precision_below_policy"


def test_sighting_grounding_and_pubdate_guards():
    """Sighting guard enforces ADR-0061 and blocks implied, negated, and processing-time claims."""
    anchor = TemporalAnchor("2024-06-15", "text_header", "Published: 2024-06-15")
    text = (
        "Published: 2024-06-15\n"
        "Observed 203.0.113.42 on 2024-04-12. "
        "Appendix mentions 198.51.100.14 from 2022. "
        "No sighting recorded since March 2023."
    )

    good = evaluate_candidate(
        CandidateClaim(
            "g1", "ind-1", "indicator", "203.0.113.42", "sighting_observed",
            "2024-04-12", "Observed 203.0.113.42 on 2024-04-12", sighting_hint=True,
        ),
        text, anchor,
    )
    assert good.accepted is True
    assert good.sighting_status == SIGHTING_REPORT_STATED

    implied = evaluate_candidate(
        CandidateClaim(
            "g2", "ind-2", "indicator", "198.51.100.14", "sighting_observed",
            "2022", "Appendix mentions 198.51.100.14 from 2022", sighting_hint=True,
        ),
        text, anchor,
    )
    assert implied.accepted is False
    assert implied.sighting_status == SIGHTING_REJECTED_IMPLIED

    proc = evaluate_candidate(
        CandidateClaim(
            "g3", "ind-2", "indicator", "198.51.100.14", "sighting_observed",
            "2024-06-15T00:00:00Z", "Appendix mentions 198.51.100.14 from 2022",
            origin=ORIGIN_OBSERVED_DATA_WRAPPER, sighting_hint=True,
        ),
        text, anchor,
    )
    assert proc.accepted is False
    assert proc.sighting_status == SIGHTING_REJECTED_PROCESSING_TIME

    proc2 = evaluate_candidate(
        CandidateClaim(
            "g4", "ind-2", "indicator", "198.51.100.14", "sighting_observed",
            "2024-06-15T00:00:00Z", "Appendix mentions 198.51.100.14 from 2022",
            origin=ORIGIN_PROCESSING_TIME, sighting_hint=True,
        ),
        text, anchor,
    )
    assert proc2.accepted is False
    assert proc2.sighting_status == SIGHTING_REJECTED_PROCESSING_TIME

    neg = evaluate_candidate(
        CandidateClaim(
            "g5", "ind-2", "indicator", "198.51.100.14", "sighting_observed",
            "March 2023", "No sighting recorded since March 2023", sighting_hint=True,
        ),
        text, anchor,
    )
    assert neg.accepted is False
    assert neg.sighting_status == SIGHTING_REJECTED_NEGATED

    pub_conf = evaluate_candidate(
        CandidateClaim(
            "g6", "mal-1", "malware", "GlassMoth", "first_seen",
            "2024-06-15", "Published: 2024-06-15", origin=ORIGIN_REPORT_HEADER,
        ),
        text, anchor,
    )
    assert pub_conf.accepted is False
    assert ANOMALY_PUBDATE_CONFUSION in pub_conf.anomaly_flags


def test_inverted_bounds_and_edtf_window():
    """EDTF half-open windows match year/quarter/half/month/day semantics."""
    w_year = edtf_window("2022")
    assert w_year is not None
    assert w_year[0].isoformat() == "2022-01-01T00:00:00"
    assert w_year[1].isoformat() == "2023-01-01T00:00:00"

    w_q1 = edtf_window("2024-33")
    assert w_q1 is not None
    assert w_q1[0].isoformat() == "2024-01-01T00:00:00"
    assert w_q1[1].isoformat() == "2024-04-01T00:00:00"

    report = evaluate_temporal_non_relations()
    sc09 = next(r for r in report.scenario_results if r.scenario_id == "sc-09-inverted-last-before-first")
    assert ANOMALY_INVERTED_FIRST_LAST in sc09.anomalies_detected
    assert all(c.status == "conflict" for c in sc09.evaluated_claims)

    sc12 = next(r for r in report.scenario_results if r.scenario_id == "sc-12-weak-anchor-and-coarse-equality")
    assert ANOMALY_INVERTED_FIRST_LAST not in sc12.anomalies_detected


def test_custom_input_penalizes_errors_and_detects_input_padding(tmp_path: Path):
    """Custom archived payload verifies the scorer penalizes role/binding errors and flags padding."""
    payload = {
        "dataset_version": "degraded-test-v1",
        "scenarios": [
            {
                "scenario_id": "bad-01",
                "title": "Degraded role, binding, and padded value",
                "category": "object_bounds_partial",
                "language": "en",
                "text": "CopperWasp was active since 2019.",
                "anchor": {"value": "2024-06-15", "source": "publication_meta"},
                "objects": [
                    {"object_id": "mal-a", "object_type": "malware", "name": "CopperWasp"},
                    {"object_id": "mal-b", "object_type": "malware", "name": "OtherWasp"},
                ],
                "candidates": [
                    {
                        "claim_id": "bad-c1",
                        "object_id": "mal-b",
                        "object_type": "malware",
                        "object_name": "OtherWasp",
                        "role": "last_seen",
                        "time_text": "active since 2019",
                        "quote": "CopperWasp was active since 2019",
                        "proposed_value": "2019-01-01",
                        "proposed_precision": "day",
                    }
                ],
                "expectations": [
                    {
                        "expectation_id": "bad-e1",
                        "object_id": "mal-a",
                        "object_type": "malware",
                        "role": "first_seen",
                        "expected_value": "2019",
                        "expected_precision": "year",
                        "expected_status": "verified",
                        "should_emit": True,
                    }
                ],
            }
        ],
    }
    in_path = tmp_path / "degraded.json"
    in_path.write_text(json.dumps(payload), encoding="utf-8")

    report = evaluate_temporal_non_relations(in_path, seed=11)
    assert report.source == "archived_input"
    assert report.input_padding_violations_detected == 1
    assert report.fabricated_padding_count == 0
    assert report.value_accuracy == 1.0
    assert report.role_accuracy == 0.0
    assert report.binding_accuracy == 0.0
    assert report.end_to_end_f1 == 0.0


def test_pipeline_temporal_contract_read_only_alignment():
    """Read-only AST inspection confirms alignment with pipeline/temporal.py."""
    contract = inspect_pipeline_temporal_contract(REPO_ROOT)
    assert contract["available"] is True
    assert contract["default_export_mode"] == "faithful"
    assert contract["export_modes"] == ["faithful", "day"]
    assert contract["precision_rank_aligned"] is True
    assert contract["non_relation_roles_covered_by_pipeline"] is False
    assert PRECISION_RANK["year"] < PRECISION_RANK["month"] < PRECISION_RANK["day"] < PRECISION_RANK["instant"]


def test_no_custom_error_classes_and_pure_stdlib():
    """Harness module defines no top-level *Error/*Exception classes and imports stdlib only."""
    tree = ast.parse(HARNESS_MODULE.read_text(encoding="utf-8"), filename=str(HARNESS_MODULE))
    bad_classes = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert bad_classes == []

    stdlib = sys.stdlib_module_names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in stdlib
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] in stdlib


def test_cli_json_outputs_and_invalid_input_exit_2(tmp_path: Path):
    """CLI writes JSON/Markdown reports on success (exit 0) and rejects invalid input (exit 2)."""
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"

    ok = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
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
    assert ok.returncode == 0, ok.stderr
    parsed = json.loads(ok.stdout)
    assert parsed["schema_version"] == "ctiparsor-temporal-non-relation-eval/1"
    assert parsed["metrics"]["precision_preservation_rate"] == 1.0
    assert parsed["metrics"]["fabricated_padding_count"] == 0
    assert parsed["metrics"]["ungrounded_sighting_count"] == 0
    assert json_out.is_file()
    assert md_out.is_file()

    bad = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode == 2
    assert "error:" in bad.stderr

    malformed = tmp_path / "malformed.json"
    malformed.write_text("{not-json", encoding="utf-8")
    bad2 = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(malformed)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad2.returncode == 2

    bad_schema = tmp_path / "bad_schema.json"
    bad_schema.write_text(json.dumps({"scenarios": "wrong"}), encoding="utf-8")
    bad3 = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(bad_schema)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad3.returncode == 2


@pytest.mark.parametrize("mode", ["faithful", "day"])
def test_cli_export_modes(mode: str):
    """CLI supports both faithful and day export modes."""
    proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--export-mode", mode, "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["export_mode"] == mode
