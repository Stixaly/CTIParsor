"""Offline tests for measured extraction settings recommendation (#1458)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from evaluation.settings_recommender import (
    DECISION_ABSTAIN,
    DECISION_RECOMMEND,
    SCHEMA_VERSION,
    AdminPreviewPayload,
    RecommendationPolicy,
    TargetEnvironment,
    recommend_settings,
    render_recommendation_markdown,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "recommend_settings.py"


def _target(**overrides: Any) -> TargetEnvironment:
    defaults: dict[str, Any] = {
        "provider": "vllm",
        "model": "qwen-test-local",
        "corpus": "annoctr-dev",
        "hardware_profile": "1x-gpu",
        "modality": "text",
    }
    defaults.update(overrides)
    return TargetEnvironment(**defaults)


def _normalized_report(**overrides: Any) -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "baseline_id": "baseline",
        "split": "dev",
        "selectable": True,
        "dry_run": False,
        "provider": "vllm",
        "model": "qwen-test-local",
        "corpus": "annoctr-dev",
        "hardware_profile": "1x-gpu",
        "modality": "text",
        "variants": [
            {
                "variant_id": "baseline",
                "is_baseline": True,
                "parameters": {"temperature": 0.0, "max_output_tokens": 1024},
                "quality_f1": 0.72,
                "quality_stddev": 0.01,
                "duration_s": 10.0,
                "total_tokens": 1000,
                "call_counts": {"llm_calls": 4, "vision_calls": 0},
                "passes": 2,
                "failure_rate": 0.0,
            },
            {
                "variant_id": "tok-2048",
                "parameters": {"temperature": 0.0, "max_output_tokens": 2048},
                "quality_f1": 0.78,
                "quality_stddev": 0.015,
                "duration_s": 12.5,
                "total_tokens": 1350,
                "call_counts": {"llm_calls": 4, "vision_calls": 0},
                "passes": 2,
                "failure_rate": 0.0,
            },
        ],
    }
    defaults.update(overrides)
    return defaults


def _bench_report(**overrides: Any) -> dict[str, Any]:
    """Build a minimal #1435 comparison report payload."""
    base: dict[str, Any] = {
        "schema_version": "1.0",
        "provenance": {
            "matrix_name": "annoctr-dev",
            "modality": "text",
            "split": "dev",
            "selectable": True,
            "diagnostic_only": False,
            "provider": "vllm",
            "model": "qwen-test-local",
            "hardware": "1x-gpu",
            "config_fingerprint": "a" * 64,
            "defaults_modified": False,
            "variants": {
                "baseline": {
                    "variant_id": "baseline",
                    "repeats": 2,
                    "sent_params": {"temperature": 0.0, "max_output_tokens": 1024},
                    "selectable": True,
                },
                "fast-temp": {
                    "variant_id": "fast-temp",
                    "repeats": 2,
                    "sent_params": {"temperature": 0.2, "max_output_tokens": 1024},
                    "selectable": True,
                },
            },
        },
        "plan": {
            "matrix_name": "annoctr-dev",
            "baseline": {"variant_id": "baseline", "params": {"temperature": 0.0, "max_output_tokens": 1024}},
            "provider_calls": 0,  # #1435 embeds plan_matrix output even on live runs
        },
        "quality": {
            "baseline": {
                "f1": 0.70,
                "repeats": [{"repeat": 1, "f1": 0.70}, {"repeat": 2, "f1": 0.70}],
                "scored_passes": 4,
                "total_passes": 4,
            },
            "fast-temp": {
                "f1": 0.74,
                "repeats": [{"repeat": 1, "f1": 0.73}, {"repeat": 2, "f1": 0.75}],
                "scored_passes": 4,
                "total_passes": 4,
            },
        },
        "performance": {
            "baseline": {
                "total_duration_s": 20.0,
                "total_tokens": 2000,
                "call_counts": {"llm_calls": 4, "vision_calls": None},
                "failure_count": 0,
                "expected_passes": 4,
            },
            "fast-temp": {
                "total_duration_s": 16.0,
                "total_tokens": 1800,
                "call_counts": {"llm_calls": 4, "vision_calls": 0},
                "failure_count": 0,
                "expected_passes": 4,
            },
        },
        "deltas_vs_baseline": {
            "fast-temp": {"baseline_id": "baseline"},
        },
    }
    base.update(overrides)
    return base


def test_winning_recommendation_preview_diffs_gains_and_regressions() -> None:
    report = _normalized_report()
    rec = recommend_settings(report, _target(), RecommendationPolicy(objective="maximize_quality"))

    assert rec.schema_version == SCHEMA_VERSION
    assert rec.decision == DECISION_RECOMMEND
    assert rec.recommended_variant_id == "tok-2048"
    assert rec.baseline_variant_id == "baseline"
    assert rec.abstention_reasons == ()
    assert rec.parameter_diffs == {"max_output_tokens": {"before": 1024, "after": 2048}}
    assert rec.gains == {"quality_f1": pytest.approx(0.06)}
    assert rec.regressions == {"duration_s_added": pytest.approx(2.5), "total_tokens_added": 350}

    assert rec.preview is not None
    assert rec.preview.auto_apply is False
    assert rec.preview.requires_human_approval is True
    assert rec.preview.proposed_parameters == {"temperature": 0.0, "max_output_tokens": 2048}
    assert rec.preview.expected_gains == rec.gains
    assert rec.preview.expected_regressions == rec.regressions

    as_dict = rec.to_dict()
    assert as_dict["preview"]["auto_apply"] is False
    assert as_dict["preview"]["requires_human_approval"] is True

    md = render_recommendation_markdown(rec)
    assert "# Settings Recommendation" in md
    assert "`recommend`" in md
    assert "tok-2048" in md
    assert "max_output_tokens" in md
    assert "auto_apply:** `false`" in md
    assert "requires_human_approval:** `true`" in md


def test_preview_payload_refuses_auto_apply_or_unapproved() -> None:
    with pytest.raises(ValueError, match="auto_apply"):
        AdminPreviewPayload(
            schema_version=SCHEMA_VERSION,
            target_scope={},
            auto_apply=True,
            requires_human_approval=True,
            current_baseline_parameters={},
            proposed_parameters={},
            parameter_diffs={},
            expected_gains={},
            expected_regressions={},
            limits=(),
        )
    with pytest.raises(ValueError, match="requires_human_approval"):
        AdminPreviewPayload(
            schema_version=SCHEMA_VERSION,
            target_scope={},
            auto_apply=False,
            requires_human_approval=False,
            current_baseline_parameters={},
            proposed_parameters={},
            parameter_diffs={},
            expected_gains={},
            expected_regressions={},
            limits=(),
        )


def test_bench_report_format_accepted_and_plan_provider_calls_zero_not_dry_run() -> None:
    rec = recommend_settings(_bench_report(), _target())
    assert rec.decision == DECISION_RECOMMEND
    assert rec.recommended_variant_id == "fast-temp"
    assert rec.gains["quality_f1"] == pytest.approx(0.04)
    assert rec.gains["duration_s_saved"] == pytest.approx(4.0)
    assert rec.gains["total_tokens_saved"] == 200
    assert rec.regressions == {}

    by_id = {ev.variant_id: ev for ev in rec.candidate_summary}
    assert by_id["baseline"].call_counts == {"llm_calls": 4, "vision_calls": None}
    assert by_id["fast-temp"].call_counts == {"llm_calls": 4, "vision_calls": 0}
    assert any("vision_calls" in lim for lim in rec.limits)

    md = render_recommendation_markdown(rec)
    assert "vision_calls=unavailable" in md
    assert "vision_calls=0" in md


def test_dry_run_report_abstains() -> None:
    rec = recommend_settings(_normalized_report(dry_run=True), _target())
    assert rec.decision == DECISION_ABSTAIN
    assert "dry_run_report_not_measured" in rec.abstention_reasons
    assert rec.preview is None

    rec_mode = recommend_settings(_normalized_report(mode="dry_run"), _target())
    assert rec_mode.decision == DECISION_ABSTAIN
    assert "dry_run_report_not_measured" in rec_mode.abstention_reasons

    # Plan-only #1435 output without quality/performance sections
    rec_plan_only = recommend_settings({"plan": {"split": "dev", "provider_calls": 0}}, _target())
    assert rec_plan_only.decision == DECISION_ABSTAIN
    assert "dry_run_report_not_measured" in rec_plan_only.abstention_reasons


@pytest.mark.parametrize(
    ("split", "selectable"),
    [
        ("test", True),
        ("inhouse", True),
        ("dev", False),
        ("train", False),
    ],
)
def test_adr0060_non_selectable_split_abstains(split: str, selectable: bool) -> None:
    rec = recommend_settings(_normalized_report(split=split, selectable=selectable), _target())
    assert rec.decision == DECISION_ABSTAIN
    assert "adr0060_non_selectable_split" in rec.abstention_reasons


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("provider", "ollama"),
        ("model", "other-model"),
        ("hardware_profile", "cpu-only"),
        ("corpus", "other-corpus"),
        ("modality", "vision"),
    ],
)
def test_incompatible_target_environment_abstains(field: str, value: str) -> None:
    rec = recommend_settings(_normalized_report(**{field: value}), _target())
    assert rec.decision == DECISION_ABSTAIN
    assert "incompatible_target_environment" in rec.abstention_reasons


def test_missing_metrics_none_abstains_while_explicit_zero_is_valid() -> None:
    # Missing (None) total_tokens triggers abstention
    missing_report = _normalized_report()
    missing_report["variants"][1]["total_tokens"] = None
    rec_missing = recommend_settings(
        missing_report,
        _target(),
        RecommendationPolicy(objective="maximize_quality"),
    )
    assert rec_missing.decision == DECISION_ABSTAIN
    assert "missing_required_metrics" in rec_missing.abstention_reasons

    # Explicit 0 duration_s and 0 total_tokens are VALID measured zeros
    zero_report = _normalized_report()
    zero_report["variants"][0]["duration_s"] = 0.0
    zero_report["variants"][0]["total_tokens"] = 0
    zero_report["variants"][1]["duration_s"] = 0.0
    zero_report["variants"][1]["total_tokens"] = 0
    rec_zero = recommend_settings(
        zero_report,
        _target(),
        RecommendationPolicy(objective="maximize_quality"),
    )
    assert rec_zero.decision == DECISION_RECOMMEND
    assert rec_zero.recommended_variant_id == "tok-2048"


def test_insufficient_passes_unstable_stddev_and_unreliable_variant_abstain() -> None:
    # Insufficient passes
    low_pass = _normalized_report()
    low_pass["variants"][1]["passes"] = 1
    rec_pass = recommend_settings(low_pass, _target(), RecommendationPolicy(min_passes=2))
    assert rec_pass.decision == DECISION_ABSTAIN
    assert "insufficient_passes" in rec_pass.abstention_reasons

    # Unstable stddev
    unstable = _normalized_report()
    unstable["variants"][1]["quality_stddev"] = 0.12
    rec_unstable = recommend_settings(unstable, _target(), RecommendationPolicy(max_quality_stddev=0.05))
    assert rec_unstable.decision == DECISION_ABSTAIN
    assert "unstable_measurements" in rec_unstable.abstention_reasons

    # Unreliable variant (failure_rate > 0)
    unreliable = _normalized_report()
    unreliable["variants"][1]["failure_rate"] = 0.25
    rec_unrel = recommend_settings(unreliable, _target())
    assert rec_unrel.decision == DECISION_ABSTAIN
    assert "unreliable_variant" in rec_unrel.abstention_reasons


def test_contradictory_pass_outcomes_and_flag_abstain() -> None:
    # Pass 1 improves F1 while pass 2 regresses F1 vs baseline 0.72
    contra = _normalized_report()
    contra["variants"][1]["pass_outcomes"] = [{"f1": 0.80}, {"f1": 0.65}]
    rec = recommend_settings(contra, _target(), RecommendationPolicy(objective="maximize_quality"))
    assert rec.decision == DECISION_ABSTAIN
    assert "contradictory_results" in rec.abstention_reasons

    # Explicit contradictory=True flag
    contra_flag = _normalized_report()
    contra_flag["variants"][1]["contradictory"] = True
    rec_flag = recommend_settings(contra_flag, _target(), RecommendationPolicy(objective="maximize_quality"))
    assert rec_flag.decision == DECISION_ABSTAIN
    assert "contradictory_results" in rec_flag.abstention_reasons


def test_tie_between_top_candidates_abstains_and_lists_ids() -> None:
    report = _normalized_report()
    report["variants"].append(
        {
            "variant_id": "tok-2048-b",
            "parameters": {"temperature": 0.1, "max_output_tokens": 2048},
            "quality_f1": 0.78,
            "quality_stddev": 0.015,
            "duration_s": 12.5,
            "total_tokens": 1350,
            "call_counts": {"llm_calls": 4, "vision_calls": 0},
            "passes": 2,
            "failure_rate": 0.0,
        }
    )
    rec = recommend_settings(report, _target(), RecommendationPolicy(objective="maximize_quality"))
    assert rec.decision == DECISION_ABSTAIN
    assert "tie_between_top_candidates" in rec.abstention_reasons
    joined = " ".join(rec.limits)
    assert "tok-2048" in joined
    assert "tok-2048-b" in joined


def test_constraint_violations_and_missing_baseline_abstain() -> None:
    report = _normalized_report()
    rec_tok = recommend_settings(
        report,
        _target(),
        RecommendationPolicy(objective="maximize_quality", max_total_tokens=1200),
    )
    assert rec_tok.decision == DECISION_ABSTAIN
    assert "constraints_not_met" in rec_tok.abstention_reasons
    cand = next(ev for ev in rec_tok.candidate_summary if ev.variant_id == "tok-2048")
    assert "max_total_tokens_exceeded" in cand.constraint_violations

    no_base = _normalized_report(baseline_id="missing")
    no_base["variants"] = [no_base["variants"][1]]
    rec_no_base = recommend_settings(no_base, _target())
    assert rec_no_base.decision == DECISION_ABSTAIN
    assert "missing_baseline" in rec_no_base.abstention_reasons


def test_policy_validation_errors() -> None:
    with pytest.raises(ValueError, match="objective"):
        RecommendationPolicy(objective="invalid")
    with pytest.raises(ValueError, match="min_quality_f1"):
        RecommendationPolicy(min_quality_f1=1.5)
    with pytest.raises(ValueError, match="min_passes"):
        RecommendationPolicy(min_passes=0)
    with pytest.raises(ValueError, match="max_quality_stddev"):
        RecommendationPolicy(max_quality_stddev=-0.1)


def test_cli_exit_codes_and_outputs(tmp_path: Path) -> None:
    # Exit 0: recommend
    win_file = tmp_path / "win.json"
    win_file.write_text(json.dumps(_normalized_report()), encoding="utf-8")
    out_json = tmp_path / "rec.json"
    out_md = tmp_path / "rec.md"
    proc_ok = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--input",
            str(win_file),
            "--provider",
            "vllm",
            "--model",
            "qwen-test-local",
            "--corpus",
            "annoctr-dev",
            "--hardware-profile",
            "1x-gpu",
            "--objective",
            "maximize_quality",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr
    parsed = json.loads(proc_ok.stdout)
    assert parsed["decision"] == "recommend"
    assert parsed["recommended_variant_id"] == "tok-2048"
    assert parsed["preview"]["auto_apply"] is False
    assert out_json.exists() and out_md.exists()

    # Exit 2: abstain (dry-run report)
    abstain_file = tmp_path / "abstain.json"
    abstain_file.write_text(json.dumps(_normalized_report(dry_run=True)), encoding="utf-8")
    proc_abs = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--input",
            str(abstain_file),
            "--provider",
            "vllm",
            "--model",
            "qwen-test-local",
            "--corpus",
            "annoctr-dev",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_abs.returncode == 2
    assert json.loads(proc_abs.stdout)["decision"] == "abstain"

    # Exit 1: invalid input file / malformed JSON
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not-json", encoding="utf-8")
    proc_bad = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--input",
            str(bad_file),
            "--provider",
            "vllm",
            "--model",
            "qwen-test-local",
            "--corpus",
            "annoctr-dev",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 1
