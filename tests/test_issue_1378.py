# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the conditional second-pass tool recall harness (#1378)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.tool_recall_second_pass_eval import (
    ARM_BASELINE,
    ARM_CLOSED_TOOLS,
    ARM_GENERAL,
    ARM_NAMES,
    CATEGORY_DUAL_USE_SOFTWARE,
    CATEGORY_HIJACKED_SERVICE,
    CATEGORY_SYSTEM_TOOL,
    CONTEXT_COMPARISON,
    CONTEXT_DEFENSIVE_RECOMMENDATION,
    CONTEXT_THREAT_ACTIVITY,
    DISPOSITION_ACCEPTED_FP,
    DISPOSITION_ACCEPTED_TP,
    DISPOSITION_DUPLICATE,
    DISPOSITION_REJECTED_NON_THREAT_CONTEXT,
    DISPOSITION_REJECTED_OBSERVABLE_ONLY,
    DISPOSITION_REJECTED_QUOTE_MISSING,
    DISPOSITION_REJECTED_QUOTE_NOT_IN_SOURCE,
    DISPOSITION_ROUTED_1383,
    DISPOSITION_ROUTED_1384,
    ELIGIBILITY_ELIGIBLE,
    ELIGIBILITY_PARTIAL_READ,
    ELIGIBILITY_SKIPPED_971,
    ELIGIBILITY_TRUNCATED_1148,
    EVALUATION_SOURCE,
    JUSTIFICATION_OBSERVABLE_ONLY,
    PROVENANCE_BASELINE,
    PROVENANCE_CLOSED_TOOLS,
    PROVENANCE_GENERAL,
    ArmSummary,
    ExtraPhaseCost,
    GoldTool,
    ToolCandidate,
    ToolRecallChunk,
    build_synthetic_tool_recall_fixtures,
    classify_chunk_eligibility,
    evaluate_tool_recall_second_pass,
    load_tool_recall_input,
    render_markdown_report,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "eval_tool_recall_second_pass.py"


def _by_arm(arms: tuple[ArmSummary, ...]) -> dict[str, ArmSummary]:
    """Index arm summaries by arm name."""
    return {arm.arm_name: arm for arm in arms}


def test_eligibility_isolation_excludes_971_1148_and_partial_reads() -> None:
    """#971 skips, #1148 truncations, and partial reads stay out of arm scoring."""
    chunks = (
        ToolRecallChunk(doc_id="d", chunk_id="c-ok", text="ran wbadmin"),
        ToolRecallChunk(
            doc_id="d", chunk_id="c-971", text="", skipped_upstream_971=True, truncated_upstream_1148=True
        ),
        ToolRecallChunk(doc_id="d", chunk_id="c-1148", text="", truncated_upstream_1148=True),
        ToolRecallChunk(doc_id="d", chunk_id="c-partial", text="", fully_read=False),
    )
    assert classify_chunk_eligibility(chunks[0]) == ELIGIBILITY_ELIGIBLE
    assert classify_chunk_eligibility(chunks[1]) == ELIGIBILITY_SKIPPED_971
    assert classify_chunk_eligibility(chunks[2]) == ELIGIBILITY_TRUNCATED_1148
    assert classify_chunk_eligibility(chunks[3]) == ELIGIBILITY_PARTIAL_READ


def test_synthetic_fixture_end_to_end_metrics_and_provenance() -> None:
    """Default synthetic fixture verifies all 3 arms, routing, rejections, and budget refusal."""
    fixtures = build_synthetic_tool_recall_fixtures()
    result = evaluate_tool_recall_second_pass(fixtures, timeout_budget_s=120.0)

    assert result.real_llm_executed is False
    assert result.source == EVALUATION_SOURCE
    assert tuple(arm.arm_name for arm in result.arms) == ARM_NAMES

    elig = result.eligibility
    assert elig.total_chunks == 7
    assert elig.eligible_chunks == 4
    assert elig.skipped_upstream_971_chunks == 1
    assert elig.truncated_upstream_1148_chunks == 2
    assert elig.eligible_gold_tools == 9
    assert elig.total_corpus_gold_tools == 12
    assert elig.total_missed_tools == 9
    assert elig.missed_tools_971 == 1
    assert elig.missed_tools_1148 == 2
    assert elig.upstream_971_1148_missed_tools == 3
    assert elig.upstream_971_1148_missed_share == pytest.approx(3 / 9)
    assert result.abandonment.majority_upstream_explained is False

    arms = _by_arm(result.arms)
    base = arms[ARM_BASELINE]
    closed = arms[ARM_CLOSED_TOOLS]
    general = arms[ARM_GENERAL]

    assert base.provenance_source == PROVENANCE_BASELINE
    assert base.baseline_tp == 3
    assert base.baseline_fp == 1
    assert base.baseline_precision == pytest.approx(0.75)
    assert base.baseline_recall == pytest.approx(3 / 9)
    assert base.abandon_recommended is False

    assert closed.provenance_source == PROVENANCE_CLOSED_TOOLS
    assert closed.added_tp == 4
    assert closed.added_fp == 0
    assert closed.added_precision == pytest.approx(1.0)
    assert closed.total_recall == pytest.approx(7 / 9)
    assert closed.duplicates == 1
    assert closed.routed_to_1383 == 1
    assert closed.routed_to_1384 == 1
    assert closed.rejected_observable_only == 1
    assert closed.rejected_non_threat_context == 1
    assert closed.rejected_quote_not_in_source == 0
    assert closed.refused_by_timeout_budget == 1
    assert closed.extra_calls == 3
    assert closed.extra_duration_s == pytest.approx(79.0)
    assert closed.extra_tokens == 5400
    assert closed.accepted_by_category[CATEGORY_SYSTEM_TOOL] == 4
    assert closed.abandon_recommended is False

    assert general.provenance_source == PROVENANCE_GENERAL
    assert general.added_tp == 5
    assert general.added_fp == 2
    assert general.added_precision == pytest.approx(5 / 7)
    assert general.total_recall == pytest.approx(8 / 9)
    assert general.duplicates == 1
    assert general.review_count == 3
    assert general.routed_to_1383 == 1
    assert general.routed_to_1384 == 1
    assert general.rejected_observable_only == 1
    assert general.rejected_quote_not_in_source == 1
    assert general.rejected_non_threat_context == 2
    assert general.refused_by_timeout_budget == 1
    assert general.accepted_by_category[CATEGORY_HIJACKED_SERVICE] == 1
    assert general.accepted_by_category[CATEGORY_DUAL_USE_SOFTWARE] == 2
    assert general.precision_below_baseline is True
    assert general.abandon_recommended is True
    assert "added_precision_below_baseline" in general.abandon_reasons

    assert result.abandonment.abandon_recommended is True
    assert result.abandonment.arms_failing_precision == (ARM_GENERAL,)


def test_higher_timeout_budget_processes_previously_refused_chunk() -> None:
    """Increasing timeout_budget_s allows the fourth eligible chunk to execute."""
    fixtures = build_synthetic_tool_recall_fixtures()
    result = evaluate_tool_recall_second_pass(fixtures, timeout_budget_s=180.0)
    arms = _by_arm(result.arms)
    assert arms[ARM_CLOSED_TOOLS].refused_by_timeout_budget == 0
    assert arms[ARM_CLOSED_TOOLS].added_tp == 5
    assert arms[ARM_GENERAL].refused_by_timeout_budget == 0
    assert arms[ARM_GENERAL].added_tp == 6


def test_call_bound_refuses_chunk_exceeding_one_extra_call() -> None:
    """Chunks requesting more than one extra call per chunk are refused."""
    chunk = ToolRecallChunk(
        doc_id="d1",
        chunk_id="c1",
        text="ran whoami",
        gold_tools=(GoldTool(name="whoami"),),
        closed_candidates=(ToolCandidate(name="whoami", usage_quote="ran whoami"),),
        closed_cost=ExtraPhaseCost(extra_calls=2, extra_duration_s=5.0, extra_tokens=100),
    )
    result = evaluate_tool_recall_second_pass((chunk,), timeout_budget_s=60.0)
    closed = _by_arm(result.arms)[ARM_CLOSED_TOOLS]
    assert closed.refused_by_call_bound == 1
    assert closed.added_tp == 0
    assert closed.extra_calls == 0


def test_majority_upstream_971_1148_triggers_abandonment() -> None:
    """When #971 + #1148 explain >50% of missed tools, abandon_recommended is True."""
    chunks = (
        ToolRecallChunk(
            doc_id="d1",
            chunk_id="c-eligible",
            text="ran wbadmin delete catalog",
            gold_tools=(GoldTool(name="wbadmin"),),
            baseline_predictions=(),
            closed_candidates=(
                ToolCandidate(
                    name="wbadmin",
                    usage_quote="ran wbadmin delete catalog",
                    category=CATEGORY_SYSTEM_TOOL,
                ),
            ),
        ),
        ToolRecallChunk(
            doc_id="d1",
            chunk_id="c-971",
            text="icacls note",
            skipped_upstream_971=True,
            gold_tools=(GoldTool(name="icacls"),),
        ),
        ToolRecallChunk(
            doc_id="d1",
            chunk_id="c-1148",
            text="bitsadmin cut off",
            truncated_upstream_1148=True,
            gold_tools=(GoldTool(name="bitsadmin"),),
        ),
    )
    result = evaluate_tool_recall_second_pass(chunks, timeout_budget_s=60.0)
    assert result.eligibility.upstream_971_1148_missed_tools == 2
    assert result.eligibility.total_missed_tools == 3
    assert result.eligibility.upstream_971_1148_missed_share == pytest.approx(2 / 3)
    assert result.abandonment.majority_upstream_explained is True
    assert result.abandonment.abandon_recommended is True
    assert "majority_missed_explained_by_971_and_1148" in result.abandonment.reasons
    for arm in result.arms:
        assert arm.abandon_recommended is True


def test_exact_50_percent_upstream_share_does_not_trigger_majority_abandon() -> None:
    """Strictly greater than 50% is required to trigger majority upstream abandonment."""
    chunks = (
        ToolRecallChunk(
            doc_id="d1",
            chunk_id="c-eligible",
            text="ran wbadmin",
            gold_tools=(GoldTool(name="wbadmin"),),
        ),
        ToolRecallChunk(
            doc_id="d1",
            chunk_id="c-971",
            text="icacls note",
            skipped_upstream_971=True,
            gold_tools=(GoldTool(name="icacls"),),
        ),
    )
    result = evaluate_tool_recall_second_pass(chunks)
    assert result.eligibility.upstream_971_1148_missed_share == pytest.approx(0.5)
    assert result.abandonment.majority_upstream_explained is False
    assert result.abandonment.abandon_recommended is False


def test_all_candidate_gate_dispositions() -> None:
    """Exercise routing, duplicate, observable-only, quote, context, and TP/FP dispositions."""
    chunk = ToolRecallChunk(
        doc_id="d1",
        chunk_id="c-all",
        text=(
            "Executed wbadmin and takeown. Defenders check certutil. "
            "Compared with netsh. Observed 198.51.100.9. ImplantX ran. WinSCP alias."
        ),
        gold_tools=(
            GoldTool(name="wbadmin", category=CATEGORY_SYSTEM_TOOL),
            GoldTool(name="takeown", category=CATEGORY_SYSTEM_TOOL),
            GoldTool(
                name="certutil",
                category=CATEGORY_SYSTEM_TOOL,
                context=CONTEXT_DEFENSIVE_RECOMMENDATION,
            ),
            GoldTool(name="netsh", category=CATEGORY_SYSTEM_TOOL, context=CONTEXT_COMPARISON),
        ),
        baseline_predictions=("wbadmin",),
        closed_candidates=(
            ToolCandidate(name="ImplantX", usage_quote="ImplantX ran", retyped_as_malware=True),
            ToolCandidate(
                name="WinSCP", usage_quote="WinSCP alias", alias_collision=True, alias_target="sw-1"
            ),
            ToolCandidate(name="wbadmin", usage_quote="Executed wbadmin"),
            ToolCandidate(
                name="198.51.100.9",
                usage_quote="198.51.100.9",
                justification_kind=JUSTIFICATION_OBSERVABLE_ONLY,
            ),
            ToolCandidate(name="missingq", usage_quote="   "),
            ToolCandidate(name="badq", usage_quote="not present anywhere"),
            ToolCandidate(
                name="certutil",
                usage_quote="Defenders check certutil",
                passage_context=CONTEXT_DEFENSIVE_RECOMMENDATION,
            ),
            ToolCandidate(
                name="netsh",
                usage_quote="Compared with netsh",
                passage_context=CONTEXT_COMPARISON,
            ),
            ToolCandidate(
                name="takeown",
                usage_quote="and takeown",
                category=CATEGORY_SYSTEM_TOOL,
                passage_context=CONTEXT_THREAT_ACTIVITY,
            ),
            ToolCandidate(
                name="extrautil",
                usage_quote="Executed wbadmin",
                category=CATEGORY_DUAL_USE_SOFTWARE,
                passage_context=CONTEXT_THREAT_ACTIVITY,
            ),
        ),
    )
    result = evaluate_tool_recall_second_pass((chunk,))
    dispositions = [d.disposition for d in result.decisions if d.arm_name == ARM_CLOSED_TOOLS]
    assert dispositions == [
        DISPOSITION_ROUTED_1383,
        DISPOSITION_ROUTED_1384,
        DISPOSITION_DUPLICATE,
        DISPOSITION_REJECTED_OBSERVABLE_ONLY,
        DISPOSITION_REJECTED_QUOTE_MISSING,
        DISPOSITION_REJECTED_QUOTE_NOT_IN_SOURCE,
        DISPOSITION_REJECTED_NON_THREAT_CONTEXT,
        DISPOSITION_REJECTED_NON_THREAT_CONTEXT,
        DISPOSITION_ACCEPTED_TP,
        DISPOSITION_ACCEPTED_FP,
    ]


def test_zero_denominator_handling_and_rendering() -> None:
    """Empty input yields None ratios in JSON and n/a in Markdown without ZeroDivisionError."""
    result = evaluate_tool_recall_second_pass(())
    payload = result.to_dict()
    assert payload["eligibility"]["upstream_971_1148_missed_share"] is None
    for arm_dict in payload["arms"]:
        assert arm_dict["baseline_precision"] is None
        assert arm_dict["baseline_recall"] is None
        assert arm_dict["added_precision"] is None
        assert arm_dict["total_precision"] is None
        assert arm_dict["total_recall"] is None
    markdown = render_markdown_report(result)
    assert "n/a" in markdown
    assert "real_llm_executed=false" in markdown


def test_load_input_and_cli_flags(tmp_path: Path) -> None:
    """Verify JSON loader, CLI stdout/file flags, and invalid input exit codes."""
    input_path = tmp_path / "chunks.json"
    input_path.write_text(
        json.dumps(
            {
                "source": "replay_unit_test",
                "real_llm_executed": False,
                "model_name": "fixed-model",
                "seed": 42,
                "chunks": [
                    {
                        "doc_id": "doc-1",
                        "chunk_id": "c-1",
                        "text": "The actor ran whoami to check user context.",
                        "gold_tools": [{"name": "whoami", "category": "system_tool"}],
                        "baseline_predictions": [],
                        "closed_candidates": [
                            {
                                "name": "whoami",
                                "usage_quote": "The actor ran whoami",
                                "category": "system_tool",
                            }
                        ],
                        "closed_cost": {"extra_calls": 1, "extra_duration_s": 10.0, "extra_tokens": 500},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    chunks, source, real_llm, model_name, seed = load_tool_recall_input(input_path)
    assert len(chunks) == 1
    assert source == "replay_unit_test"
    assert real_llm is False
    assert model_name == "fixed-model"
    assert seed == 42

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--input",
            str(input_path),
            "--timeout-budget-s",
            "60.0",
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
    assert proc.returncode == 0, proc.stderr
    stdout_payload = json.loads(proc.stdout)
    assert stdout_payload["source"] == "replay_unit_test"
    assert json.loads(out_json.read_text(encoding="utf-8")) == stdout_payload
    assert "# Conditional Second-Pass Tool Recall Report (#1378)" in out_md.read_text(encoding="utf-8")

    help_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"], capture_output=True, text=True, check=False
    )
    assert help_proc.returncode == 0
    assert "--timeout-budget-s" in help_proc.stdout

    bad_budget = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--timeout-budget-s", "-1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_budget.returncode == 2

    bad_input = tmp_path / "bad.json"
    bad_input.write_text('{"wrong": []}', encoding="utf-8")
    bad_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(bad_input)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
