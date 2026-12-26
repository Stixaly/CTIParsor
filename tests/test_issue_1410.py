# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for per-usage LLM cost accounting and 3doc evaluation harness (#1410)."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.llm_usage_3doc_eval import (
    CORE_USAGE_CATEGORIES,
    EVALUATION_SOURCE_SYNTHETIC,
    ISOLATED_USAGE_CATEGORIES,
    USAGE_CATEGORIES,
    build_synthetic_usage_fixtures,
    evaluate_three_doc_arms,
    evaluate_usage_and_3doc,
    load_usage_eval_input,
    merge_interval_duration_s,
    reconcile_usage_records,
    render_markdown_report,
    run_usage_eval,
    validate_bounded_dimensions,
    validate_call_record_mapping,
)
from evaluation.settings_recommender import _normalize_call_counts

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "eval_llm_usage_3doc.py"


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("eval_llm_usage_3doc_cli", CLI_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_merge_interval_duration_unions_overlapping_and_disjoint():
    assert merge_interval_duration_s([]) == 0.0
    assert merge_interval_duration_s([(0.0, 4.0), (1.0, 5.0)]) == 5.0
    assert merge_interval_duration_s([(0.0, 4.0), (1.0, 5.0), (7.0, 10.0)]) == 8.0
    assert merge_interval_duration_s([(2.0, 5.0), (0.0, 2.0)]) == 5.0
    with pytest.raises(ValueError, match="end_s"):
        merge_interval_duration_s([(5.0, 2.0)])


def test_reconcile_overlapping_calls_retries_resumes_and_failures():
    calls = [
        validate_call_record_mapping(
            {
                "report_id": "r1",
                "usage": "chunk_extract",
                "logical_call_id": "c1",
                "attempt": 1,
                "status": "ok",
                "provider_call": True,
                "start_s": 0.0,
                "end_s": 4.0,
                "wait_s": 0.1,
                "input_tokens": 500,
                "output_tokens": 100,
            }
        ),
        validate_call_record_mapping(
            {
                "report_id": "r1",
                "usage": "chunk_extract",
                "logical_call_id": "c2",
                "attempt": 1,
                "status": "failed",
                "provider_call": True,
                "start_s": 1.0,
                "end_s": 5.0,
                "wait_s": 0.2,
                "input_tokens": 400,
                "output_tokens": 0,
                "retry_reason": "timeout",
            }
        ),
        validate_call_record_mapping(
            {
                "report_id": "r1",
                "usage": "chunk_extract",
                "logical_call_id": "c2",
                "attempt": 2,
                "status": "ok",
                "provider_call": True,
                "is_retry": True,
                "start_s": 6.0,
                "end_s": 8.0,
                "wait_s": 0.5,
                "input_tokens": 400,
                "output_tokens": 120,
            }
        ),
        validate_call_record_mapping(
            {
                "report_id": "r1",
                "usage": "chunk_extract",
                "logical_call_id": "c3",
                "attempt": 1,
                "status": "ok",
                "provider_call": False,
                "is_resume": True,
                "duration_s": 0.0,
                "wait_s": 0.0,
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
            }
        ),
    ]
    reports, by_usage, core, isolated, total = reconcile_usage_records(calls)
    assert len(reports) == 1
    assert len(by_usage) == 1
    assert isolated.logical_calls == 0
    assert core.logical_calls == 3
    assert total.provider_calls == 3
    assert total.retries == 1
    assert total.failures == 1
    assert total.resumes == 1
    # Overlapping [0,4] U [1,5] U [6,8] = 7.0s wall vs 4 + 4 + 2 + 0 = 10.0s cumulative.
    assert total.wall_elapsed_s == 7.0
    assert total.cumulative_call_s == 10.0
    assert total.wait_s == 0.8
    assert total.input_tokens == 1300
    assert total.output_tokens == 220
    assert total.total_tokens == 1520
    assert total.outcome_status == "degraded"
    assert total.has_unavailable_metrics is False


def test_cross_report_wall_times_are_not_merged_as_concurrent():
    calls = [
        validate_call_record_mapping(
            {
                "report_id": "rep-a",
                "usage": "chunk_extract",
                "logical_call_id": "c1",
                "status": "ok",
                "provider_call": True,
                "start_s": 0.0,
                "end_s": 4.0,
                "input_tokens": 100,
                "output_tokens": 50,
            }
        ),
        validate_call_record_mapping(
            {
                "report_id": "rep-b",
                "usage": "chunk_extract",
                "logical_call_id": "c1",
                "status": "ok",
                "provider_call": True,
                "start_s": 0.0,
                "end_s": 3.0,
                "input_tokens": 100,
                "output_tokens": 50,
            }
        ),
    ]
    _, _, _, _, total = reconcile_usage_records(calls)
    assert total.wall_elapsed_s == 7.0
    assert total.cumulative_call_s == 7.0


def test_none_unavailable_vs_measured_zero_is_preserved():
    payload = {
        "calls": [
            {
                "report_id": "r1",
                "usage": "verify_3d",
                "logical_call_id": "v1",
                "status": "not_recorded",
                "provider_call": True,
                "start_s": None,
                "end_s": None,
                "duration_s": None,
                "wait_s": None,
                "input_tokens": None,
                "output_tokens": None,
                "total_tokens": None,
            },
            {
                "report_id": "r1",
                "usage": "ttp_select_3f",
                "logical_call_id": "t1",
                "status": "skipped",
                "provider_call": False,
                "duration_s": 0.0,
                "wait_s": 0.0,
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
            },
        ]
    }
    result = evaluate_usage_and_3doc(payload)
    by_usage = {entry.label: entry for entry in result.by_usage}

    verify = by_usage["verify_3d"]
    assert verify.wall_elapsed_s is None
    assert verify.cumulative_call_s is None
    assert verify.wait_s is None
    assert verify.input_tokens is None
    assert verify.output_tokens is None
    assert verify.total_tokens is None
    assert verify.has_unavailable_metrics is True
    assert dict(verify.unavailable_counts)["duration_s"] == 1
    assert verify.outcome_status == "not_recorded"

    ttp = by_usage["ttp_select_3f"]
    assert ttp.wall_elapsed_s == 0.0
    assert ttp.cumulative_call_s == 0.0
    assert ttp.wait_s == 0.0
    assert ttp.input_tokens == 0
    assert ttp.output_tokens == 0
    assert ttp.total_tokens == 0
    assert ttp.has_unavailable_metrics is False
    assert all(count == 0 for _, count in ttp.unavailable_counts)
    assert ttp.outcome_status == "skipped"

    md = render_markdown_report(result)
    assert "unavailable" in md


def test_bounded_dimensions_reject_free_text_and_secret_keys():
    assert validate_bounded_dimensions({"usage": "chunk_extract", "provider": "vllm"}) == (
        ("provider", "vllm"),
        ("usage", "chunk_extract"),
    )
    for bad in (
        {"prompt": "hello"},
        {"api_key": "placeholder"},
        {"cti_text": "malware"},
        {"provider": "Bearer somevalue"},
        {"provider": "a\nb"},
        {"provider": "x" * 100},
        {"usage": "unknown_stage"},
    ):
        with pytest.raises(ValueError):
            validate_bounded_dimensions(bad)

    with pytest.raises(ValueError, match="Disallowed key"):
        validate_call_record_mapping(
            {
                "report_id": "r1",
                "usage": "chunk_extract",
                "logical_call_id": "c1",
                "status": "ok",
                "provider_call": True,
                "raw_prompt": "must be rejected",
            }
        )


def test_synthetic_fixtures_isolation_and_consumer_counter_exports():
    fixtures = build_synthetic_usage_fixtures()
    assert fixtures["real_llm_executed"] is False
    result = evaluate_usage_and_3doc(None)
    assert result.source == EVALUATION_SOURCE_SYNTHETIC
    assert result.real_llm_executed is False
    assert result.defaults_modified is False

    # #1408 and #1511 are isolated from core_total.
    assert result.isolated_total.provider_calls == 2
    assert result.core_total.provider_calls + result.isolated_total.provider_calls == result.total.provider_calls
    assert set(USAGE_CATEGORIES) == set(CORE_USAGE_CATEGORIES) | set(ISOLATED_USAGE_CATEGORIES)

    counters = result.to_consumer_counters()
    rec_section = counters["settings_recommender_1458"]
    normalized = _normalize_call_counts(rec_section["call_counts"])
    assert normalized is not None
    assert normalized["batch_overflow_1408"] == 1
    assert normalized["failed_chunk_retry_1511"] == 1
    assert normalized["ttp_select_3f"] == 1
    assert "batch_overflow_1408" not in rec_section["core_only_call_counts"]
    assert "failed_chunk_retry_1511" not in rec_section["core_only_call_counts"]

    # When verify_3d has only not_recorded calls, #1458 export keeps None.
    only_unavail = evaluate_usage_and_3doc(
        {
            "calls": [
                {
                    "report_id": "r1",
                    "usage": "verify_3d",
                    "logical_call_id": "v1",
                    "status": "not_recorded",
                    "provider_call": True,
                },
                {
                    "report_id": "r1",
                    "usage": "ttp_select_3f",
                    "logical_call_id": "t1",
                    "status": "skipped",
                    "provider_call": False,
                    "duration_s": 0.0,
                    "wait_s": 0.0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                },
            ]
        }
    )
    unavail_counts = only_unavail.to_consumer_counters()["settings_recommender_1458"]["call_counts"]
    assert unavail_counts["verify_3d"] is None
    assert unavail_counts["ttp_select_3f"] == 0

    bench = counters["inference_bench_1435"]
    assert bench["core"]["provider_calls"] < bench["total"]["provider_calls"]
    assert bench["isolated"]["provider_calls"] == 2

    obs = counters["observability_705"]
    assert obs["bounded_label_keys"] == ["usage", "scope", "status"]
    assert all(set(item["labels"].keys()) == {"usage", "scope", "status"} for item in obs["counters"])


def test_three_doc_comparison_net_contribution_and_zero_denominator():
    result = evaluate_usage_and_3doc(None)
    comp = result.three_doc_comparison
    assert comp is not None
    assert comp.constant_conditions_verified is True

    arms = {arm.arm: arm for arm in comp.arms}
    base = arms["chunks_only"]
    current = arms["chunks_plus_3doc_current"]
    targeted = arms["chunks_plus_3doc_cross_chunk_targeted"]

    assert base.net_correct_delta == 0
    assert base.tokens_per_added_correct is None
    assert base.tokens_per_added_correct_status == "not_measurable"

    assert current.net_correct_delta == 0
    assert current.tokens_per_added_correct is None
    assert current.tokens_per_added_correct_status == "not_measurable"
    assert current.seconds_per_added_correct is None
    assert current.seconds_per_added_correct_status == "not_measurable"

    assert targeted.net_correct_delta == 4
    assert targeted.delta_tokens == 3200
    assert targeted.tokens_per_added_correct == 800.0
    assert targeted.tokens_per_added_correct_status == "measured"
    assert targeted.delta_wall_elapsed_s == 4.0
    assert targeted.seconds_per_added_correct == 1.0
    assert targeted.seconds_per_added_correct_status == "measured"

    # Negative net_correct_delta is also not_measurable.
    negative_arms = [
        {
            "arm": "chunks_only",
            "model": "m",
            "seed": 1,
            "options_fingerprint": "o1",
            "correct_relations_total": 10,
            "correct_relations_added": 0,
            "correct_relations_lost": 0,
            "false_positives": 1,
            "duplicates": 0,
            "expected_relations": 12,
            "tokens": 1000,
            "wall_elapsed_s": 5.0,
            "cumulative_call_s": 6.0,
        },
        {
            "arm": "chunks_plus_3doc_current",
            "model": "m",
            "seed": 1,
            "options_fingerprint": "o1",
            "correct_relations_total": 9,
            "correct_relations_added": 0,
            "correct_relations_lost": 1,
            "false_positives": 2,
            "duplicates": 1,
            "expected_relations": 12,
            "tokens": 1400,
            "wall_elapsed_s": 7.0,
            "cumulative_call_s": 8.0,
        },
        {
            "arm": "chunks_plus_3doc_cross_chunk_targeted",
            "model": "m",
            "seed": 1,
            "options_fingerprint": "o1",
            "correct_relations_total": 11,
            "correct_relations_added": 2,
            "correct_relations_lost": 1,
            "false_positives": 1,
            "duplicates": 0,
            "expected_relations": 12,
            "tokens": 1300,
            "wall_elapsed_s": 6.5,
            "cumulative_call_s": 7.5,
        },
    ]
    neg_comp = evaluate_three_doc_arms(negative_arms)
    neg_arms = {arm.arm: arm for arm in neg_comp.arms}
    assert neg_arms["chunks_plus_3doc_current"].net_correct_delta == -1
    assert neg_arms["chunks_plus_3doc_current"].tokens_per_added_correct is None
    assert neg_arms["chunks_plus_3doc_current"].tokens_per_added_correct_status == "not_measurable"

    # Non-constant seed is rejected.
    bad_arms = [dict(a) for a in negative_arms]
    bad_arms[1]["seed"] = 99
    with pytest.raises(ValueError, match="constant model/seed/options"):
        evaluate_three_doc_arms(bad_arms)


def test_load_input_and_markdown_json_rendering(tmp_path: Path):
    payload = build_synthetic_usage_fixtures()
    in_path = tmp_path / "input.json"
    in_path.write_text(json.dumps(payload), encoding="utf-8")
    loaded = load_usage_eval_input(in_path)
    result = run_usage_eval(in_path)
    assert loaded["dataset_version"] == result.dataset_version
    data = result.to_dict()
    assert data["real_llm_executed"] is False
    assert data["defaults_modified"] is False
    md = render_markdown_report(result)
    assert "chunks_plus_3doc_cross_chunk_targeted" in md
    assert "not_measurable" in md
    assert "batch_overflow_1408" in md
    assert "failed_chunk_retry_1511" in md


def test_cli_flags_and_invalid_input(tmp_path: Path):
    help_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    default_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert default_proc.returncode == 0
    assert "Per-Usage LLM Cost Accounting" in default_proc.stdout

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    json_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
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
    assert json_proc.returncode == 0
    parsed = json.loads(json_proc.stdout)
    assert parsed["real_llm_executed"] is False
    assert out_json.is_file()
    assert out_md.is_file()

    bad_input = tmp_path / "bad.json"
    bad_input.write_text('{"calls": [{"prompt": "nope"}]}', encoding="utf-8")
    cli = _load_cli_module()
    assert cli.main(["--input", str(bad_input)]) == 1
