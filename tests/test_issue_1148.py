# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the Stage-3 truncation evaluation harness (#1148)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.stage3_truncation_eval import (
    ADR0110_BOUND_ID,
    ADR0110_ENV_VAR,
    CAUSE_LOOPING_RESPONSE,
    CAUSE_NOT_TRUNCATED,
    CAUSE_RESPONSE_TOO_LONG,
    CAUSE_SKIPPED_UPSTREAM_971,
    EVALUATION_SOURCE,
    STRATEGY_NAMES,
    RecoveryOutcome,
    StrategySummary,
    TruncationItem,
    build_synthetic_truncation_fixtures,
    classify_truncation_cause,
    evaluate_stage3_truncation,
    load_truncation_input,
    render_markdown_report,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "eval_stage3_truncation.py"


def _by_strategy(summaries: tuple[StrategySummary, ...]) -> dict[str, StrategySummary]:
    """Index strategy summaries by strategy name."""
    return {s.strategy: s for s in summaries}


def test_classify_response_too_long_vs_looping_vs_healthy_vs_971() -> None:
    """Classifier separates dense JSON cut-offs, loops, healthy payloads, and #971 skips."""
    dense_rows = [
        f'{{"type": "ipv4-addr", "value": "198.51.100.{i}", "note": "observed beacon #{i} port {800 + i}"}}'
        for i in range(1, 9)
    ]
    dense_json = '{"entities": [' + ", ".join(dense_rows) + ', {"type": "domain-name", "value": "cut'
    cls_too_long = classify_truncation_cause(dense_json, at_ceiling=True)
    assert cls_too_long.cause == CAUSE_RESPONSE_TOO_LONG
    assert cls_too_long.is_truncated is True
    assert cls_too_long.has_unclosed_structure is True
    assert cls_too_long.open_braces >= 1
    assert cls_too_long.open_brackets >= 1
    assert cls_too_long.unclosed_string is True

    repeated_obj = '{"type": "malware", "name": "DemoLoader", "summary": "repeated loader entry"}'
    loop_json = '{"entities": [' + ", ".join([repeated_obj] * 4) + ', {"type": "malware"'
    cls_obj_loop = classify_truncation_cause(loop_json, at_ceiling=True)
    assert cls_obj_loop.cause == CAUSE_LOOPING_RESPONSE
    assert cls_obj_loop.repeated_object_count >= 2
    assert "repeated_object_loop" in cls_obj_loop.reason

    ngram_loop = "Candidate T1498 matches this passage better than T1499. " * 6
    cls_ngram_loop = classify_truncation_cause(ngram_loop, at_ceiling=True)
    assert cls_ngram_loop.cause == CAUSE_LOOPING_RESPONSE
    assert cls_ngram_loop.repeated_ngram_ratio >= 0.40
    assert "repeated_ngram_loop" in cls_ngram_loop.reason

    repeated_lines = "\n".join(["repeating line about actor attribution"] * 5)
    cls_line_loop = classify_truncation_cause(repeated_lines, at_ceiling=True)
    assert cls_line_loop.cause == CAUSE_LOOPING_RESPONSE
    assert cls_line_loop.repeated_line_count >= 3
    assert "repeated_line_loop" in cls_line_loop.reason

    cls_healthy = classify_truncation_cause('{"entities": []}', at_ceiling=False)
    assert cls_healthy.cause == CAUSE_NOT_TRUNCATED
    assert cls_healthy.is_truncated is False

    cls_971 = classify_truncation_cause("", at_ceiling=True, skipped_upstream_971=True)
    assert cls_971.cause == CAUSE_SKIPPED_UPSTREAM_971
    assert cls_971.at_ceiling is False
    assert cls_971.is_truncated is False


def test_single_retry_skips_loops_and_enforces_timeout_and_depth_bounds() -> None:
    """single_retry_higher_ceiling skips loops and enforces depth<=1 and timeout budget."""
    repeated_obj = '{"type": "tool", "name": "LoopTool", "summary": "identical generated record"}'
    items = (
        TruncationItem(
            doc_id="d1",
            item_id="c-loop",
            call_scope="chunk",
            response_text='{"entities": [' + ", ".join([repeated_obj] * 4),
            provider_at_ceiling=True,
            retry_outcome=RecoveryOutcome(
                entities=99, extra_tokens=8192, extra_latency_s=10.0, resolved=True, depth=1
            ),
            split_outcome=RecoveryOutcome(
                entities=2, relations=1, iocs=1, extra_tokens=1500, extra_latency_s=15.0,
                resolved=True, depth=1, sub_calls=2,
            ),
        ),
        TruncationItem(
            doc_id="d1",
            item_id="c-deep",
            call_scope="chunk",
            response_text='{"entities": [{"type": "ipv4-addr", "value": "192.0.2.5"',
            provider_at_ceiling=True,
            retry_outcome=RecoveryOutcome(
                entities=5, extra_tokens=1200, extra_latency_s=5.0, resolved=True, depth=2
            ),
            split_outcome=RecoveryOutcome(
                entities=5, relations=2, iocs=3, extra_tokens=2000, extra_latency_s=20.0,
                resolved=True, depth=2, sub_calls=4,
            ),
        ),
        TruncationItem(
            doc_id="d1",
            item_id="c-fit",
            call_scope="chunk",
            response_text='{"entities": [{"type": "domain-name", "value": "a.example.invalid"',
            provider_at_ceiling=True,
            retry_outcome=RecoveryOutcome(
                entities=3, relations=4, iocs=2, extra_tokens=1800, extra_latency_s=25.0,
                resolved=True, depth=1, sub_calls=1,
            ),
            split_outcome=RecoveryOutcome(
                entities=3, relations=4, iocs=2, extra_tokens=1600, extra_latency_s=20.0,
                resolved=True, depth=1, sub_calls=2,
            ),
        ),
        TruncationItem(
            doc_id="d1",
            item_id="c-over-budget",
            call_scope="chunk",
            response_text='{"entities": [{"type": "domain-name", "value": "b.example.invalid"',
            provider_at_ceiling=True,
            retry_outcome=RecoveryOutcome(
                entities=4, relations=5, iocs=3, extra_tokens=2500, extra_latency_s=20.0,
                resolved=True, depth=1, sub_calls=1,
            ),
            split_outcome=RecoveryOutcome(
                entities=4, relations=5, iocs=3, extra_tokens=2200, extra_latency_s=15.0,
                resolved=True, depth=1, sub_calls=2,
            ),
        ),
    )

    result = evaluate_stage3_truncation(items, timeout_budget_s=30.0)
    by_strat = _by_strategy(result.strategies)

    retry = by_strat["single_retry_higher_ceiling"]
    assert retry.skipped_as_loop == 1
    assert retry.refused_by_depth_bound == 1
    assert retry.refused_by_timeout_budget == 1
    assert retry.recovered_items == 1
    assert retry.entities_recovered == 3
    assert retry.extra_tokens == 1800
    assert retry.extra_calls == 1
    assert retry.residual_cutoffs == 3

    split = by_strat["split_chunk_half"]
    assert split.refused_by_depth_bound == 1
    assert split.refused_by_timeout_budget == 1
    assert split.recovered_items == 2
    assert split.entities_recovered == 6
    assert split.extra_calls == 4
    assert split.timeout_spent_s == 30.0
    assert split.residual_cutoffs == 2
    split_by_id = {d.item_id: d for d in split.decisions}
    assert split_by_id["c-fit"].action == "refused_by_timeout_budget"
    assert split_by_id["c-over-budget"].action == "split_chunk_half"
    assert split_by_id["c-over-budget"].resolved is True


def test_synthetic_fixture_counts_and_adr0110_residuals() -> None:
    """Synthetic fixture separates #971 skips and emits ADR-0110 residual records."""
    result = evaluate_stage3_truncation(build_synthetic_truncation_fixtures())
    assert result.source == EVALUATION_SOURCE
    assert result.real_llm_executed is False
    assert result.total_items == 10
    assert result.total_chunk_items == 8
    assert result.total_document_items == 2
    assert result.skipped_upstream_971_count == 2
    assert result.not_truncated_count == 3
    assert result.response_too_long_count == 3
    assert result.looping_response_count == 2
    assert result.provider_at_ceiling_count == 5
    assert result.chunk_cutoffs == 4
    assert result.document_cutoffs == 1
    assert tuple(s.strategy for s in result.strategies) == STRATEGY_NAMES

    by_strat = _by_strategy(result.strategies)
    base = by_strat["baseline_no_retry"]
    retry = by_strat["single_retry_higher_ceiling"]
    split = by_strat["split_chunk_half"]

    assert base.residual_cutoffs == 5
    assert base.extra_calls == 0
    assert retry.skipped_as_loop == 2
    assert retry.refused_by_timeout_budget == 1
    assert retry.residual_cutoffs == 3
    assert retry.entities_recovered == 8
    assert retry.relations_recovered == 19
    assert retry.iocs_recovered == 14
    assert split.refused_by_timeout_budget == 1
    assert split.residual_cutoffs == 2
    assert split.entities_recovered == 11
    assert split.relations_recovered == 21
    assert split.iocs_recovered == 17

    for rec in base.stage_report_residual_records:
        d = rec.to_dict()
        assert d["status"] == "ran"
        assert d["stage"] in ("3", "3doc")
        assert len(d["partial_reads"]) == 1
        pr = d["partial_reads"][0]
        assert pr["bound"] == ADR0110_BOUND_ID
        assert pr["env"] == ADR0110_ENV_VAR
        assert pr["read"] < pr["total"]
        assert pr["message"]

    wider = evaluate_stage3_truncation(build_synthetic_truncation_fixtures(), timeout_budget_s=180.0)
    wider_by_strat = _by_strategy(wider.strategies)
    assert wider_by_strat["single_retry_higher_ceiling"].refused_by_timeout_budget == 0
    assert wider_by_strat["single_retry_higher_ceiling"].residual_cutoffs == 2
    assert wider_by_strat["split_chunk_half"].refused_by_timeout_budget == 0
    assert wider_by_strat["split_chunk_half"].residual_cutoffs == 1


def test_json_and_markdown_rendering_and_loader(tmp_path: Path) -> None:
    """load_truncation_input, to_dict(), and render_markdown_report() round-trip cleanly."""
    payload = {
        "source": "replay_unit_test",
        "real_llm_executed": False,
        "items": [
            {
                "doc_id": "doc-x",
                "item_id": "doc-x:3doc",
                "call_scope": "document",
                "response_text": '{"relationships": [{"source": "A", "target": "B"',
                "provider_at_ceiling": True,
                "output_tokens_limit": 4096,
                "tokens_used": 4096,
                "latency_s": 33.0,
                "retry_outcome": {
                    "entities": 1,
                    "relations": 4,
                    "iocs": 0,
                    "extra_tokens": 2200,
                    "extra_latency_s": 18.0,
                    "resolved": True,
                    "depth": 1,
                    "sub_calls": 1,
                },
            }
        ],
    }
    in_path = tmp_path / "input.json"
    in_path.write_text(json.dumps(payload), encoding="utf-8")

    items, source, real_llm = load_truncation_input(in_path)
    assert source == "replay_unit_test"
    assert real_llm is False
    assert len(items) == 1

    result = evaluate_stage3_truncation(items, source=source, real_llm_executed=real_llm)
    as_dict = result.to_dict()
    assert as_dict["counts"]["document_cutoffs"] == 1
    assert as_dict["strategies"][0]["stage_report_residual_records"][0]["stage"] == "3doc"

    md = render_markdown_report(result)
    assert "## Stage-3 Truncation Classification & Bounded Recovery (#1148)" in md
    assert "### ADR-0110 Residual Stage-Report Records" in md
    assert "replay_unit_test" in md


def test_validation_rejects_bad_inputs(tmp_path: Path) -> None:
    """Invalid timeout budget, depth, or malformed JSON fail with ValueError."""
    with pytest.raises(ValueError, match="timeout_budget_s"):
        evaluate_stage3_truncation((), timeout_budget_s=-1.0)
    with pytest.raises(ValueError, match="max_retry_depth"):
        evaluate_stage3_truncation((), max_retry_depth=2)
    with pytest.raises(ValueError, match="does not exist"):
        load_truncation_input(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_truncation_input(bad_json)

    missing_items = tmp_path / "no_items.json"
    missing_items.write_text(json.dumps({"wrong": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="'items' list"):
        load_truncation_input(missing_items)


def test_cli_flags_and_outputs(tmp_path: Path) -> None:
    """CLI supports --help, default, --timeout-budget-s, --json, --out-json, --out-md, errors."""
    help_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--timeout-budget-s" in help_proc.stdout
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    default_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert default_proc.returncode == 0
    assert "Stage-3 Truncation Classification" in default_proc.stdout

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
    json_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--timeout-budget-s",
            "180",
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
    assert parsed["counts"]["provider_at_ceiling"] == 5
    assert parsed["counts"]["skipped_upstream_971"] == 2
    assert parsed["timeout_budget_s"] == 180.0
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed
    assert "Stage-3 Truncation Classification" in out_md.read_text(encoding="utf-8")

    bad_budget = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--timeout-budget-s", "-5"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_budget.returncode == 2
    assert "error:" in bad_budget.stderr

    missing_input = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(tmp_path / "absent.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_input.returncode == 2
    assert "error:" in missing_input.stderr
