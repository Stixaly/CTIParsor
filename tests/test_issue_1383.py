# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the entity-type cross-citation evaluation harness (#1383)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.entity_type_cross_citation_eval import (
    ROLE_ACTIVE_SUBJECT,
    ROLE_HISTORICAL,
    STATUS_ALREADY_RESOLVED,
    STATUS_HELD_REVIEW,
    STATUS_HUMAN_LOCKED,
    STATUS_RETYPED,
    STATUS_UNCONTESTED_KEPT,
    STRATEGY_DISABLED,
    STRATEGY_SINGLE_PHASE_3T,
    STRATEGY_TARGETED_EXCERPT,
    STRATEGY_TARGETED_RETRY,
    VERDICT_CONTRADICTION,
    VERDICT_FABRICATED_QUOTE,
    VERDICT_NO_EVIDENCE,
    VERDICT_NO_RESPONSE,
    VERDICT_UNRESOLVED_REVIEW,
    CrossCitationReport,
    EntityCandidate,
    EvalBudget,
    MockEntityBehavior,
    SourceProposal,
    build_synthetic_fixtures,
    check_repeated_excerpt_invariance,
    deduplicate_overlapping_spans,
    evaluate_cross_citations,
    evaluate_strategy,
    evaluate_targeting,
    gather_cross_citations,
    load_eval_input,
    locate_quote_in_text,
    name_whole_word_in,
    render_markdown_report,
    verify_quote_strict,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_entity_type_cross_citation.py"


def test_synthetic_fixtures_cover_all_required_scenarios() -> None:
    """Bundled synthetic fixtures include every required #1383 scenario."""
    fixtures = build_synthetic_fixtures()
    scenarios = {r.scenario for r in fixtures}
    expected = {
        "tool_vs_malware_conflict_1365",
        "software_history_vs_incident",
        "two_homonyms",
        "two_contradictory_passages",
        "fabricated_quote",
        "partial_batch_retry",
        "repeated_excerpt_invariance",
        "human_locked_protection",
        "single_source_contradiction",
        "clean_uncontested_entity",
    }
    assert expected.issubset(scenarios)


def test_candidate_targeting_rules_and_protections() -> None:
    """Conflicting sources and single-source contradictions trigger; locked/resolved/clean skip."""
    fixtures = {r.report_id: r for r in build_synthetic_fixtures()}

    # Tool vs malware conflict (#1365)
    r1 = fixtures["scen_01_tool_vs_malware_1365"]
    cit_net = gather_cross_citations(r1.text, r1.candidates[0])
    targeted, reason = evaluate_targeting(r1.candidates[0], cit_net)
    assert targeted is True
    assert reason == "conflicting_source_types:malware_vs_tool"

    # Human-locked and already-resolved protections
    r8 = fixtures["scen_08_human_locked_and_resolved"]
    cit_human = gather_cross_citations(r8.text, r8.candidates[0])
    assert evaluate_targeting(r8.candidates[0], cit_human) == (False, "human_locked")
    cit_resolved = gather_cross_citations(r8.text, r8.candidates[1])
    assert evaluate_targeting(r8.candidates[1], cit_resolved) == (False, "already_resolved")

    # Single-source explicit contradiction
    r9 = fixtures["scen_09_single_source_contradiction"]
    cit_single = gather_cross_citations(r9.text, r9.candidates[0])
    assert cit_single.has_contradiction_cue is True
    assert evaluate_targeting(r9.candidates[0], cit_single) == (
        True,
        "single_source_contradiction",
    )

    # Clean uncontested entity
    r10 = fixtures["scen_10_clean_uncontested"]
    cit_clean = gather_cross_citations(r10.text, r10.candidates[0])
    assert evaluate_targeting(r10.candidates[0], cit_clean) == (False, None)


def test_cross_citation_overlap_dedup_counter_examples_and_roles() -> None:
    """Overlapping spans deduplicate, counter-examples stay retained, roles align with #952."""
    deduped, dropped = deduplicate_overlapping_spans([(0, 20), (5, 18), (20, 40), (25, 30)])
    assert deduped == [(0, 20), (20, 40)]
    assert dropped == 2

    fixtures = {r.report_id: r for r in build_synthetic_fixtures()}
    r2 = fixtures["scen_02_history_vs_incident"]
    cit2 = gather_cross_citations(r2.text, r2.candidates[0])
    assert ROLE_HISTORICAL in cit2.mention_roles
    assert ROLE_ACTIVE_SUBJECT in cit2.mention_roles
    assert cit2.counter_example_count >= 1

    # Counter-example retention under tight max_excerpts=1
    report = CrossCitationReport(
        report_id="r_counter",
        scenario="counter_retention",
        description="Counter-example retained even when max_excerpts=1.",
        text=(
            "AlphaTool was observed in network logs. "
            "AlphaTool was executed during lateral movement. "
            "AlphaTool is a legitimate dual-use administration tool."
        ),
        candidates=(
            EntityCandidate(
                entity_id="e_alpha",
                name="AlphaTool",
                baseline_type="malware",
                gold_type="tool",
                proposals=(SourceProposal("cyner", "malware"),),
            ),
        ),
    )
    cit_tight = gather_cross_citations(report.text, report.candidates[0], max_excerpts=1)
    assert len(cit_tight.excerpts) == 1
    assert cit_tight.excerpts[0].is_counter_example is True


def test_repeated_excerpt_invariance() -> None:
    """Repeating identical excerpts never changes verdict, final type, or unique evidence count."""
    fixtures = {r.report_id: r for r in build_synthetic_fixtures()}
    r7 = fixtures["scen_07_repeated_excerpt"]
    cit7 = gather_cross_citations(r7.text, r7.candidates[0])
    assert cit7.unique_evidence_count == 1
    assert cit7.repeated_excerpt_count == 2

    check = check_repeated_excerpt_invariance(r7, "e_copperwrench", repeat_count=5)
    assert check["is_invariant"] is True
    assert check["base_unique_evidence"] == 1
    assert check["augmented_unique_evidence"] == 1
    assert check["augmented_repeated_excerpts"] == check["base_repeated_excerpts"] + 5


def test_strict_quote_verification_catches_fabricated_and_partial_names() -> None:
    """Word-for-word grounding and whole-word entity checks block fabricated quotes."""
    text = "Inspectors recovered BeaconX200 samples. CobaltLark communicated over HTTPS."
    assert locate_quote_in_text("CobaltLark communicated over HTTPS.", text) is not None
    assert locate_quote_in_text("CobaltLark is a Rust wiper.", text) is None
    assert name_whole_word_in("BeaconX", "BeaconX200 samples") is False
    assert name_whole_word_in("BeaconX", "BeaconX samples") is True

    v_missing, span_missing = verify_quote_strict("CobaltLark", "", text)
    assert v_missing == VERDICT_NO_EVIDENCE
    assert span_missing is None

    v_fab, span_fab = verify_quote_strict("CobaltLark", "CobaltLark is a Rust wiper.", text)
    assert v_fab == VERDICT_FABRICATED_QUOTE
    assert span_fab is None

    v_part, span_part = verify_quote_strict(
        "BeaconX", "Inspectors recovered BeaconX200 samples.", text
    )
    assert v_part == VERDICT_FABRICATED_QUOTE
    assert span_part is not None

    v_ok, span_ok = verify_quote_strict("CobaltLark", "CobaltLark communicated over HTTPS.", text)
    assert v_ok is None
    assert span_ok is not None


def test_strategy_comparison_retry_and_protections() -> None:
    """Targeted bounded retry resolves omitted items without re-triggering resolved entities."""
    fixtures = build_synthetic_fixtures()
    result = evaluate_cross_citations(fixtures)
    assert result.real_llm_executed is False
    by_strat = {s.strategy: s for s in result.strategies}

    disabled = by_strat[STRATEGY_DISABLED]
    assert disabled.llm_calls == 0
    assert disabled.total_tokens == 0
    assert disabled.review_count == 0

    single = by_strat[STRATEGY_SINGLE_PHASE_3T]
    assert single.adr_0121_gate is not None
    assert single.adr_0121_gate.clause_b_true_lost_met is False
    assert single.adr_0121_gate.recommendation == "keep_off_by_default"

    targeted = by_strat[STRATEGY_TARGETED_EXCERPT]
    retry = by_strat[STRATEGY_TARGETED_RETRY]

    assert targeted.human_locked_modified == 0
    assert retry.human_locked_modified == 0
    assert targeted.already_resolved_retriggered == 0
    assert retry.already_resolved_retriggered == 0

    # Partial batch omission held as no_response without retry, resolved with bounded retry.
    tgt_amber = next(d for d in targeted.decisions if d.entity_id == "e_ambervault")
    assert tgt_amber.verdict == VERDICT_NO_RESPONSE
    assert tgt_amber.status == STATUS_HELD_REVIEW

    ret_amber = next(d for d in retry.decisions if d.entity_id == "e_ambervault")
    assert ret_amber.retried is True
    assert ret_amber.retry_count == 1
    assert ret_amber.verdict == VERDICT_CONTRADICTION
    assert ret_amber.status == STATUS_RETYPED
    assert ret_amber.final_type == "malware"

    # Already-resolved entity in initial batch is never retried.
    ret_querykit = next(d for d in retry.decisions if d.entity_id == "e_querykit")
    assert ret_querykit.retried is False
    assert ret_querykit.retry_count == 0

    # Persistent omission stays no_response even after retry.
    ret_quartz = next(d for d in retry.decisions if d.entity_id == "e_quartzdrop")
    assert ret_quartz.retried is True
    assert ret_quartz.verdict == VERDICT_NO_RESPONSE
    assert ret_quartz.status == STATUS_HELD_REVIEW

    # Human-locked and already-resolved entities keep their protected status.
    ret_human = next(d for d in retry.decisions if d.entity_id == "e_silverpin")
    assert ret_human.status == STATUS_HUMAN_LOCKED
    assert ret_human.final_type == "tool"
    ret_resolved = next(d for d in retry.decisions if d.entity_id == "e_northkite")
    assert ret_resolved.status == STATUS_ALREADY_RESOLVED
    assert ret_resolved.final_type == "threat_actor"

    # Clean uncontested entity is kept untouched without targeting.
    ret_clean = next(d for d in retry.decisions if d.entity_id == "e_velvetbear")
    assert ret_clean.status == STATUS_UNCONTESTED_KEPT
    assert ret_clean.is_targeted is False

    # Fabricated quote, homonym, and contradictory passages are held with exact verdicts.
    ret_fab = next(d for d in retry.decisions if d.entity_id == "e_cobaltlark")
    assert ret_fab.verdict == VERDICT_FABRICATED_QUOTE
    ret_hom = next(d for d in retry.decisions if d.entity_id == "e_harbordesk")
    assert ret_hom.verdict == VERDICT_UNRESOLVED_REVIEW
    ret_con = next(d for d in retry.decisions if d.entity_id == "e_driftrelay")
    assert ret_con.verdict == VERDICT_UNRESOLVED_REVIEW
    assert ret_con.counter_example_count >= 1


def test_budget_and_egress_limits_are_enforced() -> None:
    """Tight call, token, duration, and egress limits prevent extra calls."""
    report = CrossCitationReport(
        report_id="r_lim",
        scenario="limit_check",
        description="Verify budget refusal.",
        text="ToolA is a legitimate admin tool. ToolB is a custom backdoor.",
        candidates=(
            EntityCandidate(
                entity_id="e_a",
                name="ToolA",
                baseline_type="malware",
                gold_type="tool",
                proposals=(SourceProposal("cyner", "malware"), SourceProposal("gazetteer", "tool")),
                mock_behavior=MockEntityBehavior(
                    targeted_behavior="answer",
                    targeted_type="tool",
                    targeted_quote="ToolA is a legitimate admin tool.",
                ),
            ),
            EntityCandidate(
                entity_id="e_b",
                name="ToolB",
                baseline_type="tool",
                gold_type="malware",
                proposals=(SourceProposal("gliner", "tool"), SourceProposal("llm", "malware")),
                mock_behavior=MockEntityBehavior(
                    targeted_behavior="answer",
                    targeted_type="malware",
                    targeted_quote="ToolB is a custom backdoor.",
                ),
            ),
        ),
    )
    tight = EvalBudget(targeted_batch_size=1, max_calls=1, max_egress_calls=1)
    res = evaluate_strategy([report], STRATEGY_TARGETED_EXCERPT, budget=tight)
    assert res.llm_calls == 1
    assert res.egress_calls == 1
    assert res.all_limits_respected is True
    assert any(bt.status == "skipped_budget" for bt in res.batch_traces)
    assert any(d.verdict == VERDICT_NO_RESPONSE for d in res.decisions)


def test_cli_outputs_json_and_markdown_and_validates_input(tmp_path: Path) -> None:
    """CLI supports --json-out, --markdown-out, --json, --input and rejects bad payloads."""
    result = evaluate_cross_citations()
    md = render_markdown_report(result)
    assert "# Entity-Type Cross-Citation Evaluation Report (#1383)" in md
    assert "targeted_bounded_retry" in md

    json_out = tmp_path / "eval1383.json"
    md_out = tmp_path / "eval1383.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(md_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert json_out.is_file()
    assert md_out.is_file()
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["real_llm_executed"] is False
    assert len(parsed["strategies"]) == 4

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{invalid", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        load_eval_input(bad_json)

    bad_proc = subprocess.run(
        [sys.executable, str(CLI), "--input", str(bad_json)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
