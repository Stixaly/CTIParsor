# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the #672 standalone GLiNER extended labels offline evaluation harness."""
from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.gliner_extended_labels_eval import (
    ARM_CANDIDATE_MODERNBERT,
    ARM_CANDIDATE_SECUREBERT2,
    ARM_CYNER_CONTROL,
    ARM_GLINER_DEFAULT_EXTENDED,
    ARM_GLINER_OFF,
    ARM_GLINER_PLUS_CYNER,
    ARM_GLINER_V110,
    ARM_LLM_ONLY_CONTROL,
    ARM_NAMES,
    CANDIDATE_SECURE_MODERNBERT_ID,
    CANDIDATE_SECUREBERT2_ID,
    CUSTOM_SOURCE,
    DEFAULT_ENTITY_TYPES_MAIN,
    DEFAULT_SOURCE,
    HISTORICAL_ENTITY_TYPES_V110,
    TARGET_ENTITY_TYPES,
    ArmPredictionBundle,
    SpanAnnotation,
    SyntheticReportFixture,
    build_synthetic_reports,
    evaluate_gliner_extended_labels,
    load_report_fixtures,
    render_markdown_report,
    span_iou,
)

ROOT = Path(__file__).resolve().parent.parent
HARNESS_PATH = ROOT / "evaluation" / "gliner_extended_labels_eval.py"
CLI_PATH = ROOT / "scripts" / "eval_gliner_extended_labels.py"
DOC_PATH = ROOT / "docs" / "eval" / "gliner-extended-labels-672.md"
CHANGELOG_PATH = ROOT / "changelog.d" / "672.md"


def test_honesty_flags_and_all_eight_arms_present() -> None:
    report = evaluate_gliner_extended_labels()
    assert report.source == DEFAULT_SOURCE
    assert report.live_models_executed is False
    assert report.real_llm_executed is False
    assert report.report_count == 6
    assert tuple(report.arms.keys()) == ARM_NAMES
    assert report.provenance["default_entity_types_main"] == DEFAULT_ENTITY_TYPES_MAIN
    assert report.provenance["historical_entity_types_v110"] == HISTORICAL_ENTITY_TYPES_V110
    assert CANDIDATE_SECURE_MODERNBERT_ID in report.provenance["candidate_models"]
    assert CANDIDATE_SECUREBERT2_ID in report.provenance["candidate_models"]


def test_candidate_arms_are_not_measured_with_checklists() -> None:
    report = evaluate_gliner_extended_labels()
    for arm_name in (ARM_CANDIDATE_MODERNBERT, ARM_CANDIDATE_SECUREBERT2):
        arm = report.arms[arm_name]
        assert arm.status == "not_measured"
        assert arm.macro_strict_f1 is None
        assert arm.latency_ms_per_report is None
        assert len(arm.checklist) >= 5
        items = {entry["item"] for entry in arm.checklist}
        assert "license_review" in items
        assert "weight_pinning" in items


def test_cyner_control_marks_unalignable_target_types() -> None:
    report = evaluate_gliner_extended_labels()
    cyner = report.arms[ARM_CYNER_CONTROL]
    assert cyner.status == "measured"
    assert cyner.alignable_types == ()
    for etype in TARGET_ENTITY_TYPES:
        row = cyner.per_type[etype]
        assert row.status == "not_alignable"
        assert row.strict_f1 is None
    assert cyner.out_of_scope_counts["malware"] > 0
    assert cyner.out_of_scope_counts["threat_actor"] > 0


def test_infrastructure_marginal_isolation_and_strict_vs_tolerant() -> None:
    report = evaluate_gliner_extended_labels()
    marginal = report.infrastructure_marginal
    assert marginal.status == "measured"
    assert marginal.constant_control_verified is True
    assert marginal.control_arm == ARM_GLINER_V110
    assert marginal.extended_arm == ARM_GLINER_DEFAULT_EXTENDED
    assert marginal.identity_delta_strict_f1 == pytest.approx(0.0)
    assert marginal.location_delta_strict_f1 == pytest.approx(0.0)
    assert marginal.infrastructure_delta_tp == 9
    assert marginal.infrastructure_delta_fp == 3
    assert marginal.infrastructure_delta_fn == -9
    assert marginal.infrastructure_delta_strict_f1 == pytest.approx(0.75)
    assert marginal.infrastructure_delta_tolerant_f1 == pytest.approx(11 / 12)
    assert marginal.relation_delta_tp == 10
    assert marginal.relation_delta_fp == 1

    ext_inf = report.arms[ARM_GLINER_DEFAULT_EXTENDED].per_type["infrastructure"]
    assert ext_inf.tolerant_tp > ext_inf.strict_tp
    assert ext_inf.multi_campaign_expected == 4
    assert ext_inf.multi_campaign_represented == 4
    assert report.arms[ARM_GLINER_DEFAULT_EXTENDED].lost_mentions_at_dedup == 1
    assert report.arms[ARM_GLINER_DEFAULT_EXTENDED].erroneous_merges == 1


def test_combo_and_llm_only_and_off_arms() -> None:
    report = evaluate_gliner_extended_labels()
    off = report.arms[ARM_GLINER_OFF]
    combo = report.arms[ARM_GLINER_PLUS_CYNER]
    ext = report.arms[ARM_GLINER_DEFAULT_EXTENDED]
    llm = report.arms[ARM_LLM_ONLY_CONTROL]
    assert off.macro_strict_f1 is not None and ext.macro_strict_f1 is not None
    assert off.macro_strict_f1 < ext.macro_strict_f1
    assert combo.macro_strict_f1 is not None
    assert combo.macro_strict_f1 < ext.macro_strict_f1
    assert combo.erroneous_merges > ext.erroneous_merges
    assert llm.cost_proxy_per_report is not None and ext.cost_proxy_per_report is not None
    assert llm.cost_proxy_per_report > ext.cost_proxy_per_report


def test_order_invariance_across_multiple_seeds() -> None:
    base = evaluate_gliner_extended_labels(seed=672).to_dict()
    assert base["order_invariance"]["invariant"] is True
    assert base["order_invariance"]["max_metric_diff"] == 0.0
    for seed in (1, 42, 977, 1366):
        other = evaluate_gliner_extended_labels(seed=seed).to_dict()
        assert other["order_invariance"]["invariant"] is True
        assert other["arms"] == base["arms"]
        assert other["infrastructure_marginal"] == base["infrastructure_marginal"]


def test_missing_infrastructure_annotations_reported_not_measured() -> None:
    base_reports = build_synthetic_reports()
    stripped = [
        SyntheticReportFixture(
            report_id=rep.report_id,
            split=rep.split,
            text=rep.text,
            campaign_ids=rep.campaign_ids,
            annotated_types=("identity", "location"),
            gold_spans=tuple(s for s in rep.gold_spans if s.entity_type != "infrastructure"),
            negative_spans=tuple(s for s in rep.negative_spans if s.entity_type != "infrastructure"),
            gold_relations=rep.gold_relations,
            arm_outputs=rep.arm_outputs,
        )
        for rep in base_reports
    ]
    report = evaluate_gliner_extended_labels(stripped)
    assert report.annotated_type_coverage["infrastructure"] == 0
    assert report.arms[ARM_GLINER_DEFAULT_EXTENDED].per_type["infrastructure"].status == "not_measured"
    assert report.infrastructure_marginal.status == "not_measured"
    assert any("infrastructure" in w for w in report.warnings)


def test_span_iou_and_validation_errors() -> None:
    a = SpanAnnotation("infrastructure", "staging VPS 198.51.100.42", 10, 35)
    b = SpanAnnotation("infrastructure", "VPS 198.51.100.42", 18, 35)
    c = SpanAnnotation("infrastructure", "other", 50, 55)
    assert span_iou(a, b) == pytest.approx(17 / 25)
    assert span_iou(a, c) == 0.0

    with pytest.raises(ValueError, match="overlap_iou_threshold"):
        evaluate_gliner_extended_labels(overlap_iou_threshold=0.0)
    with pytest.raises(ValueError, match="overlap_iou_threshold"):
        evaluate_gliner_extended_labels(overlap_iou_threshold=1.5)
    with pytest.raises(ValueError, match="at least one"):
        evaluate_gliner_extended_labels([])
    with pytest.raises(ValueError, match="seed"):
        evaluate_gliner_extended_labels(seed=True)  # type: ignore[arg-type]


def test_cli_json_markdown_outputs_and_custom_input(tmp_path: Path) -> None:
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
            "--seed",
            "672",
            "--overlap-iou",
            "0.5",
            "--json",
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(md_out),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["live_models_executed"] is False
    assert payload["real_llm_executed"] is False
    assert json.loads(json_out.read_text(encoding="utf-8")) == payload
    md_text = md_out.read_text(encoding="utf-8")
    assert md_text.startswith("# GLiNER Extended Labels Offline Evaluation (#672)")
    assert "candidate_secure_modernbert_ner" in md_text
    assert render_markdown_report(evaluate_gliner_extended_labels()) == md_text

    # Custom input supplying candidate predictions marks candidate as measured.
    custom = [build_synthetic_reports()[0].to_dict()]
    custom[0]["arm_outputs"][ARM_CANDIDATE_SECUREBERT2] = ArmPredictionBundle(
        status="measured",
        status_reason="precomputed_test_input",
        alignable_types=TARGET_ENTITY_TYPES,
        predictions=(SpanAnnotation("infrastructure", "relay cluster", 164, 177),),
        latency_ms=420.0,
        peak_memory_mb=1800.0,
        cost_proxy=1.25,
        device_note="precomputed_unit_test",
    ).to_dict()
    custom_file = tmp_path / "custom.json"
    custom_file.write_text(json.dumps({"reports": custom}), encoding="utf-8")
    loaded = load_report_fixtures(custom_file)
    custom_report = evaluate_gliner_extended_labels(loaded, source=CUSTOM_SOURCE)
    assert custom_report.source == CUSTOM_SOURCE
    assert custom_report.arms[ARM_CANDIDATE_SECUREBERT2].status == "measured"

    proc_custom = subprocess.run(
        [sys.executable, str(CLI_PATH), "--input", str(custom_file), "--json"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc_custom.returncode == 0, proc_custom.stderr
    assert json.loads(proc_custom.stdout)["source"] == CUSTOM_SOURCE


def test_cli_exits_2_on_invalid_input(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    bad_schema = tmp_path / "bad_schema.json"
    bad_schema.write_text(json.dumps({"reports": []}), encoding="utf-8")

    for target in (missing, bad_json, bad_schema):
        proc = subprocess.run(
            [sys.executable, str(CLI_PATH), "--input", str(target)],
            check=False,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 2
        assert proc.stderr.strip()

    proc_bad_iou = subprocess.run(
        [sys.executable, str(CLI_PATH), "--overlap-iou", "2.0"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc_bad_iou.returncode == 2


def test_repo_hygiene_spdx_docstrings_no_error_classes_and_executable() -> None:
    for path in (HARNESS_PATH, CLI_PATH, Path(__file__)):
        lines = path.read_text(encoding="utf-8").splitlines()
        offset = 1 if lines[0].startswith("#!") else 0
        expected_copyright = "# SPDX" + "-FileCopyrightText: CTIParsor contributors"
        expected_license = "# SPDX" + "-License-Identifier: AGPL-3.0-only"
        assert lines[offset] == expected_copyright
        assert lines[offset + 1] == expected_license

    tree = ast.parse(HARNESS_PATH.read_text(encoding="utf-8"))
    assert ast.get_docstring(tree)
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            assert not node.name.endswith(("Error", "Exception")), node.name
            assert ast.get_docstring(node), node.name
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and not child.name.startswith("_"):
                    assert ast.get_docstring(child), f"{node.name}.{child.name}"
        elif isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
            assert ast.get_docstring(node), node.name

    mode = os.stat(CLI_PATH).st_mode
    assert bool(mode & stat.S_IXUSR)

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert doc_text.startswith("# ")
    assert not doc_text.startswith("<!--")

    cl_text = CHANGELOG_PATH.read_text(encoding="utf-8").strip()
    assert cl_text.startswith("- **")
    assert "(#672)." in cl_text
    assert "###" not in cl_text
