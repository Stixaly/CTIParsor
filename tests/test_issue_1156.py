"""Tests for the clean-room public benchmark harness and CLI (#1156)."""
from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.public_benchmark import (
    BENCHMARK_SCHEMA_VERSION,
    DEFAULT_TLP,
    EVALUATION_SOURCE,
    REFERENCE_PUBLISHED_SCORES,
    ReportPredictionSet,
    compare_pipeline_vs_single_call,
    convert_azerg_records,
    convert_tram2_sok_records,
    default_synthetic_benchmark_fixture,
    score_per_report_and_pooled,
    verify_dataset_sha256,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_public_benchmark.py"


def test_no_top_level_error_or_exception_classes() -> None:
    module_path = ROOT / "evaluation" / "public_benchmark.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
    offenders = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert offenders == []


def test_verify_dataset_sha256_match_and_mismatch() -> None:
    payload = b'{"synthetic":true}'
    expected = hashlib.sha256(payload).hexdigest()
    assert verify_dataset_sha256(payload, expected) == expected
    assert verify_dataset_sha256(payload, expected.upper()) == expected
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_dataset_sha256(payload + b"!", expected)
    with pytest.raises(ValueError, match="Invalid expected SHA-256"):
        verify_dataset_sha256(payload, "not-a-digest")


def test_per_report_and_pooled_micro_f1_math_and_zero_predictions() -> None:
    # Report 1: 1 TP, 0 FP, 0 FN -> F1 = 1.0
    # Report 2: 0 TP, 1 FP, 2 FN -> F1 = 0.0
    # Report 3: 0 TP, 0 FP, 3 FN -> F1 = 0.0 (zero predictions)
    # Per-report mean = (1.0 + 0.0 + 0.0) / 3 = 0.3333
    # Pooled micro-F1 = 2*1 / (2*1 + 1 + 5) = 2/8 = 0.2500
    reports = [
        ReportPredictionSet("r1", ("T1059",), ("T1059",)),
        ReportPredictionSet("r2", ("T1027", "T1055"), ("T1082",)),
        ReportPredictionSet("r3", ("T1190", "T1053", "T1078"), ()),
    ]
    summary = score_per_report_and_pooled(
        reports,
        dataset_id="annoctr",
        split="test-synthetic",
        system_id="sys-a",
        model_id="m1",
        seed=1156,
        iterations=500,
    )
    assert summary.per_report_f1.mean == pytest.approx(0.3333, abs=1e-4)
    assert summary.pooled_micro_f1 == pytest.approx(0.25, abs=1e-4)
    assert summary.report_count == 3
    assert summary.zero_prediction_reports == 1
    assert summary.protocol_version == BENCHMARK_SCHEMA_VERSION
    assert summary.per_report_f1.low <= summary.per_report_f1.mean <= summary.per_report_f1.high

    repeat = score_per_report_and_pooled(
        reports,
        dataset_id="annoctr",
        split="test-synthetic",
        system_id="sys-a",
        model_id="m1",
        seed=1156,
        iterations=500,
    )
    assert repeat.per_report_f1 == summary.per_report_f1


def test_score_rejects_duplicate_ids_and_bad_iterations() -> None:
    reports = [
        ReportPredictionSet("dup", ("T1059",), ("T1059",)),
        ReportPredictionSet("dup", ("T1027",), ("T1027",)),
    ]
    with pytest.raises(ValueError, match="Duplicate report_id"):
        score_per_report_and_pooled(reports, dataset_id="d", split="s", system_id="x", model_id="m")
    with pytest.raises(ValueError, match="iterations"):
        score_per_report_and_pooled(reports[:1], dataset_id="d", split="s", system_id="x", model_id="m", iterations=0)


def test_convert_tram2_sok_records_exact_ids_and_normalization() -> None:
    converted = convert_tram2_sok_records(
        [
            {
                "report_id": "t1",
                "gold_ids": ["T1059.001", "T1566"],
                "predicted_ids": ["  t1059.001 ", "t1566.002"],
            }
        ]
    )
    assert converted[0].gold_items == ("T1059.001", "T1566")
    assert converted[0].predicted_items == ("T1059.001", "T1566.002")
    with pytest.raises(ValueError, match="Invalid ATT&CK technique ID"):
        convert_tram2_sok_records([{"report_id": "bad", "gold_ids": ["INVALID"]}])


def test_convert_azerg_records_entities_relations_and_version_pin() -> None:
    with pytest.raises(ValueError, match="version_pin"):
        convert_azerg_records([], version_pin="   ")

    converted = convert_azerg_records(
        [
            {
                "report_id": "a1",
                "gold_entities": [{"type": "Threat-Actor", "name": "APT 29"}],
                "predicted_entities": [{"type": "threat-actor", "name": "  apt   29 "}],
                "gold_relations": [("APT 29", "USES", "WellMess")],
                "predicted_relations": [{"source": "apt   29", "rel_type": "uses", "target": "wellmess"}],
            }
        ],
        version_pin="azerg-raid2025-v1",
    )
    assert converted[0].gold_items == (
        "ent:threat-actor:apt 29",
        "rel:apt 29|uses|wellmess",
    )
    assert converted[0].predicted_items == converted[0].gold_items


def test_paired_pipeline_vs_single_call_comparison() -> None:
    pipe = [
        ReportPredictionSet("r1", ("T1059", "T1566"), ("T1059", "T1566")),  # F1 1.0
        ReportPredictionSet("r2", ("T1027",), ("T1027",)),  # F1 1.0
    ]
    single = [
        ReportPredictionSet("r1", ("T1059", "T1566"), ("T1059",)),  # F1 2/3
        ReportPredictionSet("r2", ("T1027",), ()),  # F1 0.0
    ]
    paired = compare_pipeline_vs_single_call(
        pipe, single, dataset_id="annoctr", model_id="m1", seed=1156, iterations=400
    )
    assert paired.is_paired is True
    assert paired.paired_report_count == 2
    assert paired.delta_per_report_f1.mean == pytest.approx((1.0 - 2.0 / 3.0 + 1.0) / 2.0, abs=1e-4)

    unpaired_model = compare_pipeline_vs_single_call(
        pipe, single, dataset_id="annoctr", model_id="m1", single_call_model_id="m2"
    )
    assert unpaired_model.is_paired is False
    assert unpaired_model.paired_report_count == 0

    unpaired_ids = compare_pipeline_vs_single_call(
        pipe, [ReportPredictionSet("other", ("T1059",), ("T1059",))], dataset_id="annoctr", model_id="m1"
    )
    assert unpaired_ids.is_paired is False
    assert unpaired_ids.paired_report_count == 0


def test_external_comparability_and_synthetic_fixture_metadata() -> None:
    assert REFERENCE_PUBLISHED_SCORES
    for row in REFERENCE_PUBLISHED_SCORES:
        assert row.paired is False
        assert row.directly_comparable is False
        assert row.reason.strip()
        assert row.to_dict()["paired"] is False

    fixture = default_synthetic_benchmark_fixture()
    assert fixture["schema_version"] == BENCHMARK_SCHEMA_VERSION
    assert fixture["evaluation_source"] == EVALUATION_SOURCE
    assert fixture["tlp"] == DEFAULT_TLP
    assert fixture["real_llm_executed"] is False
    assert fixture["datasets_downloaded"] is False
    assert set(fixture["datasets"]) == {"annoctr", "tram2_sok", "azerg"}


def test_cli_help_json_and_output_files(tmp_path: Path) -> None:
    help_proc = subprocess.run([sys.executable, str(CLI), "--help"], capture_output=True, text=True, check=False)
    assert help_proc.returncode == 0
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    run_proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "--json",
            "--seed",
            "42",
            "--iterations",
            "200",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_proc.returncode == 0, run_proc.stderr
    data = json.loads(run_proc.stdout)
    assert data["schema_version"] == BENCHMARK_SCHEMA_VERSION
    assert data["seed"] == 42
    assert data["iterations"] == 200
    assert data["real_llm_executed"] is False
    assert data["datasets_downloaded"] is False
    assert len(data["scores"]) == 6
    assert len(data["paired_comparisons"]) == 3
    assert json.loads(out_json.read_text(encoding="utf-8")) == data
    md = out_md.read_text(encoding="utf-8")
    assert "TLP:CLEAR" in md
    assert "External Published Scores" in md
