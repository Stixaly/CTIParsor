# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit, invariance, wiring-audit, and CLI tests for #1380 evaluation harness."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.object_property_infer_eval import (
    ARM_LEXICON_ONLY,
    ARM_RETIRE_DEAD_PARAMETER,
    ARM_WIRE_LLM_DEFAULT_OFF_MOCK,
    ARMS,
    DECISION_KEEP_OFF_UNTIL_ANNOTATED_EVAL,
    DECISION_RETIRE_PARAMETER,
    DECISION_WIRE_BEHIND_FLAG,
    DISPOSITION_COMPETING_KEPT_LEXICON,
    DISPOSITION_CONCORDANT_LEXICON_WON,
    DISPOSITION_OVERRIDE_APPLIED,
    DISPOSITION_REJECTED_DISALLOWED_TYPE,
    DISPOSITION_REJECTED_OUT_OF_VOCAB,
    DISPOSITION_REJECTED_SHORT,
    DISPOSITION_REJECTED_UNLOCATABLE,
    DISPOSITION_SUPPRESSED_REJECTED,
    EVALUATED_PROPERTIES,
    SCHEMA_VERSION,
    SOURCE_ANALYST_OVERRIDE,
    SOURCE_ANALYST_REJECTED,
    SOURCE_LEXICON,
    SOURCE_LLM_INFERRED,
    AnalystDecision,
    MockLlmCandidate,
    PropertyEntityFixture,
    PropertyReportFixture,
    build_synthetic_fixtures,
    evaluate_object_property_infer,
    inspect_wiring_static,
    load_eval_input,
    locate_verbatim_span,
    render_markdown_report,
)

ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = ROOT / "scripts" / "eval_object_property_infer.py"


def test_locate_verbatim_span_exact_and_whitespace_normalized() -> None:
    """Span lookup locates exact and wrapped whitespace quotes, rejecting fabrications."""
    text = "Alpha group runs\n  multi-stage   backdoors against utilities."
    exact_span = locate_verbatim_span("Alpha group runs", text)
    assert exact_span == (0, 16)
    norm_span = locate_verbatim_span("runs multi-stage backdoors", text)
    assert norm_span is not None
    assert "multi-stage" in text[norm_span[0] : norm_span[1]]
    assert locate_verbatim_span("never written anywhere in report", text) is None
    assert locate_verbatim_span("   ", text) is None


def test_synthetic_baseline_arms_metrics_and_provenance() -> None:
    """Bundled synthetic run computes expected metrics, rejections, and conflicts."""
    result = evaluate_object_property_infer(seed=1380, repo_root=ROOT)
    assert result.schema_version == SCHEMA_VERSION
    assert result.real_llm_executed is False
    assert result.is_annotated_eval is False
    assert result.report_count == 6
    assert result.entity_count == 7
    assert result.evaluated_properties == EVALUATED_PROPERTIES
    assert tuple(a.arm for a in result.arms) == ARMS

    by_arm = {a.arm: a for a in result.arms}
    lex = by_arm[ARM_LEXICON_ONLY]
    wire = by_arm[ARM_WIRE_LLM_DEFAULT_OFF_MOCK]
    retire = by_arm[ARM_RETIRE_DEAD_PARAMETER]

    # retire_dead_parameter matches lexicon_only with zero LLM cost.
    assert retire.total_tp == lex.total_tp == 8
    assert retire.total_fp == lex.total_fp == 1
    assert retire.total_fn == lex.total_fn == 7
    assert retire.micro_f1 == lex.micro_f1 == 0.6667
    assert lex.estimated_calls == 0
    assert retire.estimated_calls == 0

    # wire_llm_default_off_mock adds valid paraphrased/goals values with quote guards.
    assert wire.total_tp == 15
    assert wire.total_fp == 1
    assert wire.total_fn == 0
    assert wire.micro_precision == 0.9375
    assert wire.micro_recall == 1.0
    assert wire.micro_f1 == 0.9677
    assert wire.net_valid_additions_beyond_lexicon == 7
    assert wire.unsupported_quote_rejections == 2
    assert wire.out_of_vocab_rejections == 1
    assert wire.disallowed_type_rejections == 2
    assert wire.concordant_count == 4
    assert wire.competing_conflict_count == 1
    assert wire.estimated_calls == 7
    assert wire.estimated_total_tokens > 0

    dispositions = {r.disposition for r in wire.provenance}
    for expected in (
        DISPOSITION_CONCORDANT_LEXICON_WON,
        DISPOSITION_COMPETING_KEPT_LEXICON,
        DISPOSITION_SUPPRESSED_REJECTED,
        DISPOSITION_OVERRIDE_APPLIED,
        DISPOSITION_REJECTED_UNLOCATABLE,
        DISPOSITION_REJECTED_SHORT,
        DISPOSITION_REJECTED_OUT_OF_VOCAB,
        DISPOSITION_REJECTED_DISALLOWED_TYPE,
    ):
        assert expected in dispositions

    sources = {r.source for r in wire.provenance}
    assert SOURCE_LEXICON in sources
    assert SOURCE_LLM_INFERRED in sources
    assert SOURCE_ANALYST_OVERRIDE in sources

    # Scalar competing conflict explicitly captured.
    assert len(wire.conflicts) == 1
    conflict = wire.conflicts[0]
    assert conflict.property_name == "primary_motivation"
    assert conflict.lexicon_value == "espionage"
    assert conflict.llm_value == "financial-gain"

    # Synthetic runs always stay conservative per ADR-0139 amendment.
    assert result.decision.recommendation == DECISION_KEEP_OFF_UNTIL_ANNOTATED_EVAL
    assert result.decision.hypothetical_annotated_verdict == DECISION_WIRE_BEHIND_FLAG


def test_seed_invariance_of_aggregate_metrics() -> None:
    """Changing deterministic seed shuffles report order without altering metrics."""
    r_a = evaluate_object_property_infer(seed=1380)
    r_b = evaluate_object_property_infer(seed=99)
    for arm_a, arm_b in zip(r_a.arms, r_b.arms, strict=True):
        assert arm_a.total_tp == arm_b.total_tp
        assert arm_a.total_fp == arm_b.total_fp
        assert arm_a.total_fn == arm_b.total_fn
        assert arm_a.competing_conflict_count == arm_b.competing_conflict_count
        assert arm_a.unsupported_quote_rejections == arm_b.unsupported_quote_rejections
        assert arm_a.rebuild_check.to_dict() == arm_b.rebuild_check.to_dict()


def test_rebuild_persistence_blocks_rejected_values_in_all_arms() -> None:
    """Previously rejected values never reappear and analyst overrides survive (#1398)."""
    result = evaluate_object_property_infer(seed=1380)
    for arm in result.arms:
        rc = arm.rebuild_check
        assert rc.all_ok is True
        assert rc.reappearance_free is True
        assert rc.overrides_preserved is True
        assert rc.lexicon_editable_and_traceable is True
        assert rc.rejected_reappeared_count == 0
        assert rc.overrides_lost_count == 0
        assert rc.analyst_rejected_unique_suppressed == rc.analyst_rejected_total == 1
        assert rc.analyst_override_preserved == rc.analyst_override_total == 1
        assert rc.lexicon_values_with_span == rc.lexicon_values_total

        # Rejected value ("activist") never appears with emitted disposition.
        emitted_activist = [
            p
            for p in arm.provenance
            if p.property_name == "threat_actor_types"
            and p.value == "activist"
            and p.disposition == "emitted"
        ]
        assert emitted_activist == []

    wire = next(a for a in result.arms if a.arm == ARM_WIRE_LLM_DEFAULT_OFF_MOCK)
    # Blocked once for lexicon and once for mock LLM on synth_analyst_rebuild_1398.
    assert wire.rebuild_check.analyst_rejection_block_events == 2


def test_static_wiring_audit_on_repo_and_mock_tree(tmp_path: Path) -> None:
    """Static AST audit confirms object_property_infer is unwired in production."""
    audit = inspect_wiring_static(ROOT)
    assert audit.is_wired_in_production is False
    assert audit.production_call_sites == ()
    assert any("stage4_stix_mapping.py" in d for d in audit.definition_sites)
    assert any("property_infer=object_property_infer" in f for f in audit.internal_forwarding_sites)
    assert len(audit.test_call_sites) >= 2

    # Verify the audit detects a wired production call site when one exists.
    pipe_dir = tmp_path / "pipeline"
    pipe_dir.mkdir()
    (pipe_dir / "stage4_fake.py").write_text(
        "def build_stix_bundle(x, object_property_infer=None):\n"
        "    return object_property_infer\n"
        "def caller():\n"
        "    return build_stix_bundle(1, object_property_infer=lambda *a: '')\n",
        encoding="utf-8",
    )
    wired_audit = inspect_wiring_static(tmp_path)
    assert wired_audit.is_wired_in_production is True
    assert len(wired_audit.production_call_sites) == 1


def test_decision_rubric_branches_on_annotated_inputs() -> None:
    """Rubric returns wire_behind_flag or retire_parameter on annotated eval payloads."""
    s1 = "Cedar Lynx operates as an advanced actor aiming to steal industrial schematics."
    wire_fixture = (
        PropertyReportFixture(
            report_id="ann_good",
            description="Annotated report with clear LLM goal gain.",
            report_text=s1,
            split="annotated",
            entities=(
                PropertyEntityFixture(
                    object_id="threat-actor--aaaa",
                    object_name="Cedar Lynx",
                    stix_type="threat-actor",
                    mention_sentences=(s1,),
                    gold_values={
                        "sophistication": ("advanced",),
                        "goals": ("steal industrial schematics",),
                    },
                    mock_llm_candidates=(
                        MockLlmCandidate("goals", "steal industrial schematics", s1),
                    ),
                ),
            ),
        ),
    )
    good = evaluate_object_property_infer(
        wire_fixture, is_annotated_eval=True, real_llm_executed=True
    )
    assert good.decision.recommendation == DECISION_WIRE_BEHIND_FLAG

    retire_fixture = (
        PropertyReportFixture(
            report_id="ann_bad",
            description="Annotated report where mock LLM only adds false positives.",
            report_text=s1,
            split="annotated",
            entities=(
                PropertyEntityFixture(
                    object_id="threat-actor--bbbb",
                    object_name="Cedar Lynx",
                    stix_type="threat-actor",
                    mention_sentences=(s1,),
                    gold_values={"sophistication": ("advanced",)},
                    mock_llm_candidates=(
                        MockLlmCandidate("goals", "unsupported extra goal claim", s1),
                        MockLlmCandidate("goals", "second noisy hallucinated goal", s1),
                    ),
                ),
            ),
        ),
    )
    bad = evaluate_object_property_infer(
        retire_fixture, is_annotated_eval=True, real_llm_executed=True
    )
    assert bad.decision.recommendation == DECISION_RETIRE_PARAMETER


def test_cli_outputs_executable_and_invalid_input_exit_2(tmp_path: Path) -> None:
    """CLI is executable, supports all flags, and exits 2 on invalid JSON inputs."""
    mode = os.stat(CLI_SCRIPT).st_mode
    assert bool(mode & stat.S_IXUSR)

    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--seed",
            "1380",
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
    parsed = json.loads(proc.stdout)
    assert parsed["schema_version"] == SCHEMA_VERSION
    assert json.loads(json_out.read_text(encoding="utf-8"))["seed"] == 1380
    assert md_out.read_text(encoding="utf-8").startswith("# Object Property Infer Evaluation")

    # Round-trip external input file with explicit analyst decisions.
    sample = build_synthetic_fixtures(seed=1380)[0]
    payload = {
        "seed": 77,
        "is_annotated_eval": False,
        "real_llm_executed": False,
        "reports": [
            {
                "report_id": sample.report_id,
                "description": sample.description,
                "report_text": sample.report_text,
                "entities": [e.to_dict() for e in sample.entities],
            }
        ],
    }
    in_file = tmp_path / "input.json"
    in_file.write_text(json.dumps(payload), encoding="utf-8")
    loaded, is_ann, real_llm, f_seed = load_eval_input(in_file)
    assert len(loaded) == 1
    assert is_ann is False
    assert real_llm is False
    assert f_seed == 77

    # Invalid JSON -> exit 2.
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not json", encoding="utf-8")
    bad_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(bad_file)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert bad_proc.returncode == 2
    assert "error:" in bad_proc.stderr

    # Missing file -> exit 2.
    miss_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(tmp_path / "missing.json")],
        check=False,
        capture_output=True,
        text=True,
    )
    assert miss_proc.returncode == 2


def test_validation_rejects_bad_analyst_action_and_markdown_rendering() -> None:
    """Validation refuses invalid actions, and markdown renders all key sections."""
    with pytest.raises(ValueError, match="action must be"):
        AnalystDecision("goals", "test", action="unknown_action")

    result = evaluate_object_property_infer(seed=1380, repo_root=ROOT)
    md = render_markdown_report(result)
    assert "## Option comparison" in md
    assert "## Per-property metrics" in md
    assert "## Static wiring audit" in md
    assert "## Rebuild persistence (#1398 boundary)" in md
    assert "## Decision rubric" in md
    assert "## Limitations" in md
    assert SOURCE_ANALYST_REJECTED not in md  # table uses readable labels
