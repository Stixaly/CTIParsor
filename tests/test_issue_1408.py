# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the IoC cap-30 overflow batching harness (#1408)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.ioc_batch_overflow_eval import (
    ARM_BASELINE_CAP_30,
    ARM_BOUNDED_OVERFLOW_BATCHES,
    ARM_LAYOUT_EVIDENCE_1144,
    REASON_BATCH_COOCCURRENCE_ONLY,
    REASON_BATCH_UNANSWERED,
    REASON_BUDGET_MAX_CALLS,
    REASON_BUDGET_MAX_TOKENS,
    REASON_BUDGET_TIMEOUT,
    REASON_INPUT_CAP_30_OMITTED,
    REASON_ROLE_EXCLUDED,
    ROLE_BENIGN,
    ROLE_MALICIOUS,
    ROLE_NEUTRALIZED,
    ROLE_VICTIM,
    USAGE_BATCH_OVERFLOW_1408,
    ObservableRecord,
    OutputCutoffWitness,
    OverflowBudget,
    OverflowFixtureReport,
    build_synthetic_overflow_fixtures,
    check_permutation_invariance,
    evaluate_arm_on_report,
    evaluate_ioc_batch_overflow,
    load_overflow_input,
    render_markdown_report,
)
from evaluation.llm_usage_3doc_eval import ALLOWED_CALL_KEYS, ALLOWED_DIMENSION_KEYS

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_ioc_batch_overflow.py"


def _make_obs(index: int, **kwargs: object) -> ObservableRecord:
    """Create a deterministic synthetic ObservableRecord for unit tests."""
    return ObservableRecord(
        value=f"node-{index:03d}.example",
        ioc_type="domain",
        role=kwargs.get("role", ROLE_MALICIOUS),  # type: ignore[arg-type]
        row_threat=kwargs.get("row_threat"),  # type: ignore[arg-type]
        header_threat=kwargs.get("header_threat"),  # type: ignore[arg-type]
        ambiguous_threats=kwargs.get("ambiguous_threats", ()),  # type: ignore[arg-type]
        evidence_quote=kwargs.get("evidence_quote"),  # type: ignore[arg-type]
        batch_only_threat=kwargs.get("batch_only_threat"),  # type: ignore[arg-type]
        model_response_threat=kwargs.get("model_response_threat"),  # type: ignore[arg-type]
        batch_unanswered=kwargs.get("batch_unanswered", False),  # type: ignore[arg-type]
        expected_threat=kwargs.get("expected_threat"),  # type: ignore[arg-type]
        source_line=kwargs.get("source_line", index),  # type: ignore[arg-type]
    )


def test_synthetic_fixture_sizes_and_real_llm_flag() -> None:
    """Synthetic fixtures cover 29, 30, 31, and 90 values with real_llm_executed=False."""
    fixtures = build_synthetic_overflow_fixtures()
    sizes = [len(rep.observables) for rep in fixtures]
    assert 29 in sizes
    assert 30 in sizes
    assert 31 in sizes
    assert 90 in sizes

    result = evaluate_ioc_batch_overflow(fixtures)
    assert result.real_llm_executed is False

    by_rep_arm = {(r.report_id, r.arm): r for r in result.reports}
    assert by_rep_arm[("synth_29", ARM_BASELINE_CAP_30)].input_cap_30_omitted_count == 0
    assert by_rep_arm[("synth_30", ARM_BASELINE_CAP_30)].input_cap_30_omitted_count == 0
    assert by_rep_arm[("synth_31", ARM_BASELINE_CAP_30)].input_cap_30_omitted_count == 1
    assert by_rep_arm[("synth_90", ARM_BASELINE_CAP_30)].input_cap_30_omitted_count == 60


def test_layout_isolation_precedes_overflow_batches() -> None:
    """#1144 row/header links resolve with zero LLM calls before overflow batching."""
    observables = tuple(
        _make_obs(i, row_threat="APT-One", expected_threat="APT-One") for i in range(1, 35)
    ) + (
        _make_obs(
            35,
            ambiguous_threats=("APT-One", "APT-Two"),
            evidence_quote="Explicit quote linking node-035.example to APT-Two.",
            model_response_threat="APT-Two",
            expected_threat="APT-Two",
        ),
    )
    report = OverflowFixtureReport("r_layout", "Layout isolation test", observables)

    layout_res = evaluate_arm_on_report(report, ARM_LAYOUT_EVIDENCE_1144)
    assert layout_res.llm_calls_used == 0
    assert layout_res.tokens_used == 0
    assert layout_res.layout_isolated_count == 34
    assert layout_res.true_positives == 34
    assert layout_res.false_negatives == 1

    bounded_res = evaluate_arm_on_report(report, ARM_BOUNDED_OVERFLOW_BATCHES)
    assert bounded_res.layout_isolated_count == 34
    assert bounded_res.llm_calls_used == 1
    assert len(bounded_res.batch_traces[0].item_values) == 1
    assert bounded_res.batch_traces[0].item_values == ("node-035.example",)
    assert bounded_res.true_positives == 35
    assert bounded_res.false_negatives == 0


def test_batch_cooccurrence_only_is_rejected() -> None:
    """Sharing a batch with a threat never emits a relation without explicit evidence."""
    observables = (
        _make_obs(
            1,
            evidence_quote="Confirmed beacon for node-001.example tied to APT-One.",
            model_response_threat="APT-One",
            expected_threat="APT-One",
        ),
        _make_obs(
            2,
            batch_only_threat="APT-One",
            model_response_threat="APT-One",
            evidence_quote=None,
            expected_threat=None,
        ),
        _make_obs(
            3,
            batch_only_threat="APT-One",
            model_response_threat=None,
            evidence_quote=None,
            expected_threat=None,
        ),
    )
    report = OverflowFixtureReport("r_coocc", "Co-occurrence rejection test", observables)
    for arm in (ARM_BASELINE_CAP_30, ARM_BOUNDED_OVERFLOW_BATCHES):
        res = evaluate_arm_on_report(report, arm)
        emitted_vals = {rel.value for rel in res.emitted_relations}
        assert emitted_vals == {"node-001.example"}
        coocc_rej = [
            rej.value
            for rej in res.rejected_candidates
            if rej.reason == REASON_BATCH_COOCCURRENCE_ONLY
        ]
        assert "node-002.example" in coocc_rej
        assert "node-003.example" in coocc_rej
        assert res.batch_cooccurrence_rejected_count == 2
        assert res.false_positives == 0


def test_observable_role_guard_excludes_non_malicious_roles() -> None:
    """Benign, victim, and neutralized observables are excluded from indicates links."""
    observables = (
        _make_obs(1, role=ROLE_BENIGN, row_threat="APT-One", expected_threat=None),
        _make_obs(2, role=ROLE_VICTIM, header_threat="APT-One", expected_threat=None),
        _make_obs(
            3,
            role=ROLE_NEUTRALIZED,
            evidence_quote="Sinkholed host node-003.example.",
            model_response_threat="APT-One",
            expected_threat=None,
        ),
        _make_obs(4, role=ROLE_MALICIOUS, row_threat="APT-One", expected_threat="APT-One"),
    )
    report = OverflowFixtureReport("r_roles", "Role guard test", observables)
    for arm in (ARM_BASELINE_CAP_30, ARM_LAYOUT_EVIDENCE_1144, ARM_BOUNDED_OVERFLOW_BATCHES):
        res = evaluate_arm_on_report(report, arm)
        assert {rel.value for rel in res.emitted_relations} == {"node-004.example"}
        assert res.role_excluded_count == 3
        excluded_vals = {
            rej.value for rej in res.rejected_candidates if rej.reason == REASON_ROLE_EXCLUDED
        }
        assert excluded_vals == {"node-001.example", "node-002.example", "node-003.example"}


def test_relation_deduplication_counts_drops() -> None:
    """Duplicate (value, ioc_type, threat) relations are deduplicated cleanly."""
    observables = (
        _make_obs(1, row_threat="APT-One", expected_threat="APT-One"),
        _make_obs(1, header_threat="APT-One", expected_threat="APT-One"),
        _make_obs(2, row_threat="APT-Two", expected_threat="APT-Two"),
    )
    report = OverflowFixtureReport("r_dedup", "Deduplication test", observables)
    res = evaluate_arm_on_report(report, ARM_BOUNDED_OVERFLOW_BATCHES)
    assert len(res.emitted_relations) == 2
    assert res.deduplicated_drop_count == 1
    assert res.true_positives == 2
    assert res.false_positives == 0


def test_budget_refusals_for_calls_tokens_and_timeout() -> None:
    """Call, token, and timeout budgets explicitly refuse excess overflow batches."""
    observables = tuple(
        _make_obs(
            i,
            evidence_quote=f"Quote {i} for node-{i:03d}.example.",
            model_response_threat="APT-One",
            expected_threat="APT-One",
        )
        for i in range(1, 13)
    )
    report = OverflowFixtureReport("r_budget", "Budget refusal test", observables)

    call_res = evaluate_arm_on_report(
        report,
        ARM_BOUNDED_OVERFLOW_BATCHES,
        budget=OverflowBudget(batch_size=4, max_calls=1, max_tokens=100000, timeout_budget_s=100.0),
    )
    assert call_res.llm_calls_used == 1
    assert len(call_res.budget_refused_batches) == 2
    assert all(
        bt.reason == REASON_BUDGET_MAX_CALLS for bt in call_res.batch_traces[1:]
    )
    assert len(call_res.omitted_iocs) == 8

    tok_res = evaluate_arm_on_report(
        report,
        ARM_BOUNDED_OVERFLOW_BATCHES,
        budget=OverflowBudget(
            batch_size=4,
            max_calls=10,
            max_tokens=900,
            tokens_overhead_per_batch=200,
            tokens_per_item_in=100,
            tokens_per_item_out=50,
            timeout_budget_s=100.0,
        ),
    )
    assert tok_res.llm_calls_used == 1
    assert len(tok_res.budget_refused_batches) == 2
    assert all(
        bt.reason == REASON_BUDGET_MAX_TOKENS for bt in tok_res.batch_traces[1:]
    )

    timeout_res = evaluate_arm_on_report(
        report,
        ARM_BOUNDED_OVERFLOW_BATCHES,
        budget=OverflowBudget(
            batch_size=4,
            max_calls=10,
            max_tokens=100000,
            timeout_budget_s=11.0,
            per_batch_timeout_s=10.0,
        ),
    )
    assert timeout_res.llm_calls_used == 1
    assert len(timeout_res.budget_refused_batches) == 2
    assert all(
        bt.reason == REASON_BUDGET_TIMEOUT for bt in timeout_res.batch_traces[1:]
    )


def test_unanswered_batch_tracking_and_cutoff_1148_separation() -> None:
    """Unanswered batches are tracked explicitly and #1148 cut-offs stay disjoint."""
    observables = tuple(
        _make_obs(
            i,
            evidence_quote=f"Quote {i} for node-{i:03d}.example.",
            model_response_threat="APT-One",
            batch_unanswered=(i == 4),
            expected_threat="APT-One",
        )
        for i in range(1, 7)
    )
    witness = OutputCutoffWitness(
        call_id="r_unans:chunk_01",
        call_scope="chunk",
        cause="response_too_long",
        note="Output ceiling witness kept separate from input_cap_30_omitted.",
    )
    report = OverflowFixtureReport(
        "r_unans",
        "Unanswered batch and #1148 separation test",
        observables,
        output_cutoff_witnesses=(witness,),
        budget=OverflowBudget(input_cap=5, batch_size=3, max_calls=4),
    )
    res = evaluate_arm_on_report(report, ARM_BOUNDED_OVERFLOW_BATCHES)
    assert len(res.unanswered_batches) == 1
    assert res.unanswered_batches == ("r_unans:overflow_b02",)
    assert len(res.omitted_iocs) == 3
    assert any(rej.reason == REASON_BATCH_UNANSWERED for rej in res.rejected_candidates)
    assert res.input_cap_30_omitted_count == 0
    assert res.output_cutoff_1148_count == 1
    assert res.output_cutoff_1148_witnesses == (witness,)

    base_res = evaluate_arm_on_report(report, ARM_BASELINE_CAP_30)
    assert base_res.input_cap_30_omitted_count == 1
    assert base_res.output_cutoff_1148_count == 1
    assert any(rej.reason == REASON_INPUT_CAP_30_OMITTED for rej in base_res.rejected_candidates)


def test_permutation_invariance_1393() -> None:
    """Bounded overflow and #1144 arms are invariant; cap-30 baseline is order-sensitive."""
    fixtures = build_synthetic_overflow_fixtures()
    synth_90 = next(f for f in fixtures if f.report_id == "synth_90")

    base_perm = check_permutation_invariance(synth_90, ARM_BASELINE_CAP_30, seed=1408)
    assert base_perm.is_invariant is False
    assert base_perm.symmetric_difference_count > 0

    layout_perm = check_permutation_invariance(synth_90, ARM_LAYOUT_EVIDENCE_1144, seed=1408)
    assert layout_perm.is_invariant is True
    assert layout_perm.symmetric_difference_count == 0

    bounded_perm = check_permutation_invariance(synth_90, ARM_BOUNDED_OVERFLOW_BATCHES, seed=1408)
    assert bounded_perm.is_invariant is True
    assert bounded_perm.symmetric_difference_count == 0


def test_usage_counters_1410_compatibility() -> None:
    """Exported #1410 counter records match the bounded #1410 schema allowlists."""
    result = evaluate_ioc_batch_overflow(build_synthetic_overflow_fixtures())
    counters = result.to_usage_counters_1410()
    assert counters["usage"] == USAGE_BATCH_OVERFLOW_1408
    assert counters["scope"] == "isolated"
    assert counters["real_llm_executed"] is False
    assert counters["calls"]

    allowed_with_scope = ALLOWED_CALL_KEYS | {"scope"}
    for call in counters["calls"]:
        assert call["usage"] == USAGE_BATCH_OVERFLOW_1408
        assert call["scope"] == "isolated"
        assert set(call.keys()).issubset(allowed_with_scope)
        assert set(call["dimensions"].keys()).issubset(ALLOWED_DIMENSION_KEYS)


def test_markdown_and_json_rendering_and_cli_flags(tmp_path: Path) -> None:
    """Markdown/JSON renderers and CLI flags (--help, --json, --out-json, --out-md, --input) work."""
    result = evaluate_ioc_batch_overflow(build_synthetic_overflow_fixtures())
    md = render_markdown_report(result)
    assert "# IoC Cap-30 Overflow Batching Evaluation Report (#1408)" in md
    assert "bounded_overflow_batches" in md
    assert "input_cap_30_omitted" in md

    help_proc = subprocess.run(
        [sys.executable, str(CLI), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    out_json = tmp_path / "overflow.json"
    out_md = tmp_path / "overflow.md"
    run_proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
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
    assert run_proc.returncode == 0
    parsed = json.loads(run_proc.stdout)
    assert parsed["real_llm_executed"] is False
    assert parsed["usage_counters_1410"]["usage"] == USAGE_BATCH_OVERFLOW_1408
    assert out_json.is_file()
    assert out_md.is_file()

    # Valid --input replay round-trip
    replay_path = tmp_path / "replay.json"
    replay_path.write_text(
        json.dumps(
            {
                "reports": [
                    {
                        "report_id": "replay_01",
                        "description": "Replay fixture",
                        "observables": [
                            {
                                "value": "198.51.100.10",
                                "ioc_type": "ipv4",
                                "role": "malicious",
                                "row_threat": "APT-Replay",
                                "expected_threat": "APT-Replay",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    replay_proc = subprocess.run(
        [sys.executable, str(CLI), "--input", str(replay_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert replay_proc.returncode == 0
    replay_data = json.loads(replay_proc.stdout)
    assert replay_data["source"] == str(replay_path)
    assert replay_data["aggregates"][0]["total_input_iocs"] == 1


def test_load_overflow_input_rejects_invalid_payloads(tmp_path: Path) -> None:
    """Invalid JSON, missing reports, and malformed budget/role values raise ValueError."""
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        load_overflow_input(bad_json)

    missing_reports = tmp_path / "empty.json"
    missing_reports.write_text(json.dumps({"reports": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="non-empty 'reports'"):
        load_overflow_input(missing_reports)

    bad_cli = subprocess.run(
        [sys.executable, str(CLI), "--input", str(bad_json)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_cli.returncode == 2
    assert "error:" in bad_cli.stderr

    with pytest.raises(ValueError, match="input_cap"):
        OverflowBudget(input_cap=True)  # type: ignore[arg-type]
