# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the standalone offline NLI second-opinion evaluation harness (#961)."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation import nli_second_opinion_eval as mod
from scripts import eval_nli_second_opinion as cli

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "eval_nli_second_opinion.py"


def test_default_benchmark_covers_all_required_scenarios() -> None:
    """The built-in synthetic benchmark includes every required scenario and both labels."""
    scenarios = {case.scenario for case in mod.DEFAULT_BENCHMARK_CASES}
    assert set(mod.SCENARIO_ORDER).issubset(scenarios)
    assert len(mod.DEFAULT_BENCHMARK_CASES) == 24
    assert any(case.gold_entailed for case in mod.DEFAULT_BENCHMARK_CASES)
    assert any(not case.gold_entailed for case in mod.DEFAULT_BENCHMARK_CASES)
    case_ids = [case.case_id for case in mod.DEFAULT_BENCHMARK_CASES]
    assert len(case_ids) == len(set(case_ids))


def test_no_top_level_error_or_exception_classes() -> None:
    """Evaluation module declares no top-level *Error or *Exception classes."""
    source_path = ROOT / "evaluation" / "nli_second_opinion_eval.py"
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    offending = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert offending == []


def test_report_marks_offline_fixture_and_is_order_invariant() -> None:
    """Repeated runs are deterministic and aggregate metrics do not depend on seed order."""
    report_a = mod.evaluate_second_opinion(seed=961)
    report_b = mod.evaluate_second_opinion(seed=961)
    report_c = mod.evaluate_second_opinion(seed=42)

    assert report_a.real_model_executed is False
    assert report_a.source == "synthetic_offline_fixture"
    assert report_a.to_dict() == report_b.to_dict()
    assert report_a.evaluated_order != report_c.evaluated_order

    for arm in mod.ARM_NAMES:
        assert report_a.arms[arm].to_dict() == report_c.arms[arm].to_dict()


def test_arm_cost_latency_and_fp_catch_tradeoffs() -> None:
    """NLI arms beat Stage 3d FP catch rate while costing far less than Stage 3e."""
    report = mod.evaluate_second_opinion()
    s3d = report.arms[mod.ARM_STAGE3D_ONLY]
    s3e = report.arms[mod.ARM_STAGE3E_SECOND_LLM]
    nli_all = report.arms[mod.ARM_NLI_ALL]
    nli_sel = report.arms[mod.ARM_NLI_SELECTIVE]

    assert s3d.relative_cost_factor == 1.0
    assert s3e.relative_cost_factor == 2.0
    assert 1.0 < nli_sel.relative_cost_factor <= nli_all.relative_cost_factor < 2.0

    assert nli_all.false_positive_catch_rate > s3d.false_positive_catch_rate
    assert nli_sel.false_positive_catch_rate > s3d.false_positive_catch_rate
    assert nli_all.precision > s3d.precision
    assert nli_all.f1 > s3d.f1
    assert nli_sel.precision == nli_all.precision
    assert nli_sel.f1 == nli_all.f1

    assert nli_sel.within_latency_budget is True
    assert s3e.within_latency_budget is False
    assert nli_sel.nli_invocation_rate < nli_all.nli_invocation_rate


def test_model_unavailable_always_fails_closed() -> None:
    """Unavailable verifier verdicts never result in accepted disposition."""
    report = mod.evaluate_second_opinion()
    for arm in mod.ARM_NAMES:
        decisions = report.case_decisions[arm]
        for decision in decisions:
            if decision.abstained_fail_closed:
                assert decision.final_verdict == mod.VERDICT_MODEL_UNAVAILABLE_ABSTAIN
                assert decision.disposition == mod.DISPOSITION_REVIEW
                assert decision.disposition != mod.DISPOSITION_ACCEPTED

    assert report.arms[mod.ARM_NLI_ALL].abstain_fail_closed_count == 3
    assert report.arms[mod.ARM_NLI_SELECTIVE].abstain_fail_closed_count == 3

    for item in report.scenario_breakdown:
        if item.scenario == mod.SCENARIO_MODEL_UNAVAILABLE:
            assert item.arm_outcomes[mod.ARM_NLI_ALL]["accepted"] == 0
            assert item.arm_outcomes[mod.ARM_NLI_SELECTIVE]["accepted"] == 0
            assert item.arm_outcomes[mod.ARM_NLI_ALL]["held_for_review"] == 3


def test_direction_reversal_negation_neutral_and_rare_supported() -> None:
    """Targeted scenarios show contradiction marking, neutral holding, and rare-claim retention."""
    report = mod.evaluate_second_opinion()
    by_scenario = {item.scenario: item for item in report.scenario_breakdown}

    rev = by_scenario[mod.SCENARIO_DIRECTION_REVERSAL]
    assert rev.arm_outcomes[mod.ARM_NLI_ALL]["accepted"] == 0
    assert rev.arm_outcomes[mod.ARM_NLI_ALL]["marked_denied"] == 3

    neg = by_scenario[mod.SCENARIO_NEGATED_CLAIM]
    assert neg.arm_outcomes[mod.ARM_NLI_ALL]["accepted"] == 0
    assert neg.arm_outcomes[mod.ARM_NLI_ALL]["marked_denied"] == 3

    neu = by_scenario[mod.SCENARIO_INSUFFICIENT_NEUTRAL]
    assert neu.arm_outcomes[mod.ARM_NLI_ALL]["accepted"] == 0
    assert neu.arm_outcomes[mod.ARM_NLI_ALL]["held_for_review"] == 3

    amb = by_scenario[mod.SCENARIO_AMBIGUOUS_MULTI_ENTITY]
    assert amb.arm_outcomes[mod.ARM_NLI_ALL]["accepted"] == 1
    assert amb.arm_outcomes[mod.ARM_NLI_ALL]["held_for_review"] == 1
    assert amb.arm_outcomes[mod.ARM_NLI_ALL]["marked_denied"] == 1

    rare = by_scenario[mod.SCENARIO_GENUINE_RARE]
    assert rare.arm_outcomes[mod.ARM_NLI_ALL]["accepted"] == 3
    assert rare.arm_outcomes[mod.ARM_NLI_SELECTIVE]["accepted"] == 3
    assert rare.arm_outcomes[mod.ARM_STAGE3E_SECOND_LLM]["accepted"] == 2


def test_doubt_threshold_controls_selective_invocation_rate() -> None:
    """Higher doubt_threshold routes at least as many claims to NLI as a lower threshold."""
    low = mod.evaluate_second_opinion(doubt_threshold=0.0)
    high = mod.evaluate_second_opinion(doubt_threshold=1.0)
    assert low.arms[mod.ARM_NLI_SELECTIVE].nli_invocation_rate <= high.arms[mod.ARM_NLI_SELECTIVE].nli_invocation_rate
    assert low.arms[mod.ARM_NLI_SELECTIVE].nli_invocation_rate < 1.0


def test_custom_json_loading_and_validation(tmp_path: Path) -> None:
    """Custom JSON files accept both list and wrapped formats and reject bad entries."""
    sample_cases = [case.to_dict() for case in mod.DEFAULT_BENCHMARK_CASES[:3]]
    list_file = tmp_path / "list.json"
    list_file.write_text(json.dumps(sample_cases), encoding="utf-8")
    wrapped_file = tmp_path / "wrapped.json"
    wrapped_file.write_text(json.dumps({"cases": sample_cases}), encoding="utf-8")

    assert len(mod.load_benchmark_cases(list_file)) == 3
    assert len(mod.load_benchmark_cases(wrapped_file)) == 3

    bad_case = dict(sample_cases[0])
    bad_case["nli_verdict"] = "maybe_supported"
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps([bad_case]), encoding="utf-8")
    with pytest.raises(ValueError, match="nli_verdict"):
        mod.load_benchmark_cases(bad_file)


def test_cli_outputs_json_and_markdown_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """CLI writes JSON and Markdown files and supports --json stdout mode."""
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    exit_code = cli.main([
        "--seed", "961",
        "--doubt-threshold", "0.75",
        "--json",
        "--json-out", str(json_out),
        "--markdown-out", str(md_out),
    ])
    assert exit_code == 0
    captured = capsys.readouterr()
    parsed_stdout = json.loads(captured.out)
    parsed_file = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed_stdout == parsed_file
    assert parsed_file["real_model_executed"] is False
    assert parsed_file["total_cases"] == 24
    md_text = md_out.read_text(encoding="utf-8")
    assert md_text.startswith("# NLI Second-Opinion Verification Offline Evaluation (#961)")


@pytest.mark.parametrize("bad_args", [
    ["--doubt-threshold", "1.5"],
    ["--doubt-threshold", "nan"],
    ["--latency-budget-ms", "-5"],
    ["--input", "does_not_exist_961.json"],
])
def test_cli_rejects_invalid_arguments_with_exit_2(bad_args: list[str]) -> None:
    """Invalid CLI flags or missing input files return exit code 2."""
    assert cli.main(bad_args) == 2


def test_cli_script_is_executable_and_runs() -> None:
    """The CLI script carries the executable bit and exits 0 via subprocess."""
    assert os.access(SCRIPT_PATH, os.X_OK)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["schema_version"] == mod.SCHEMA_VERSION
    assert set(payload["arms"]) == set(mod.ARM_NAMES)


def test_combine_verdicts_precedence_and_checklist() -> None:
    """Conservative verdict combination honors fail-closed precedence."""
    assert mod.combine_verdicts(mod.VERDICT_ENTAILED, mod.VERDICT_ENTAILED) == mod.VERDICT_ENTAILED
    assert (
        mod.combine_verdicts(mod.VERDICT_ENTAILED, mod.VERDICT_NEUTRAL_INSUFFICIENT)
        == mod.VERDICT_NEUTRAL_INSUFFICIENT
    )
    assert (
        mod.combine_verdicts(mod.VERDICT_NEUTRAL_INSUFFICIENT, mod.VERDICT_MODEL_UNAVAILABLE_ABSTAIN)
        == mod.VERDICT_MODEL_UNAVAILABLE_ABSTAIN
    )
    assert (
        mod.combine_verdicts(mod.VERDICT_MODEL_UNAVAILABLE_ABSTAIN, mod.VERDICT_CONTRADICTED)
        == mod.VERDICT_CONTRADICTED
    )
    assert any(item.category == "licensing" for item in mod.DEFAULT_AIR_GAP_CHECKLIST)
    assert any(item.category == "air-gap" for item in mod.DEFAULT_AIR_GAP_CHECKLIST)
