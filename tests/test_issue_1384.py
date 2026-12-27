# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the pre-merge alias conflict guard harness (#1384)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.alias_conflict_guard_eval import (
    CUE_KIND_NEGATED_EQUIVALENCE,
    DECISION_FLAG_SPLIT,
    DECISION_HOLD_FOR_REVIEW,
    DECISION_MERGE_ALLOW,
    MUTATION_LOCAL_SPLIT,
    MUTATION_NONE,
    MUTATION_SHARED_DICT_CANDIDATE,
    REASON_AMBIGUOUS_ATTACK_HOMONYM,
    REASON_CONTRADICTORY_CUES,
    REASON_DISTINCTION_CUE,
    REASON_NEGATED_EQUIVALENCE,
    AliasConflictScenario,
    EntityMentionInput,
    ExpectedPairLabel,
    build_synthetic_scenarios,
    evaluate_alias_conflict_guard,
    evaluate_scenario,
    load_scenarios_input,
    render_markdown_report,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_alias_conflict_guard.py"


def test_full_synthetic_suite_metrics_and_determinism() -> None:
    """All built-in synthetic scenarios pass with full determinism and zero dict edits."""
    result = evaluate_alias_conflict_guard(build_synthetic_scenarios())
    agg = result.aggregates

    assert result.real_llm_executed is False
    assert result.live_pipeline_modified is False
    assert agg.scenario_count == 13
    assert agg.gold_checks_passed == agg.gold_checks_total == 13
    assert agg.baseline_improper_merges == 8
    assert agg.avoided_improper_merges == 8
    assert agg.unjustified_splits == 0
    assert agg.review_load_count == 8
    assert agg.review_load_rate == pytest.approx(8 / 13, abs=1e-4)
    assert agg.shared_dictionary_mutations == 0
    assert agg.replay_determinism_rate == 1.0
    assert agg.reverse_order_determinism_rate == 1.0
    assert agg.stix_id_stability_rate == 1.0
    assert agg.unexpected_duplicate_stix_ids_baseline == 0
    assert agg.unexpected_duplicate_stix_ids_guard == 0
    assert agg.confusion.true_positives == 8
    assert agg.confusion.false_positives == 0
    assert agg.confusion.false_negatives == 0
    assert agg.confusion.true_negatives == 5
    assert agg.confusion.exact_3class_accuracy == 1.0


def test_empire_empyre_collision_preserves_distinct_objects_without_hardcoding() -> None:
    """Synthetic Empire/EMPYRE inspired-by fixture splits cleanly via generic cue logic."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario(scenarios["empire_empyre_like_gazetteer"])

    assert len(res.exported_objects_baseline) == 1
    assert len(res.exported_objects_guard) == 2
    guard_names = {obj.name for obj in res.exported_objects_guard}
    assert guard_names == {"Empire", "EMPYRE"}

    pd = res.pair_decisions[0]
    assert pd.mitre_id == "S0363"
    assert pd.merge_reason == "alias_canonical"
    assert pd.guard_decision == DECISION_FLAG_SPLIT
    assert pd.guard_reason == REASON_DISTINCTION_CUE
    assert pd.mutation_scope == MUTATION_LOCAL_SPLIT
    assert pd.is_exportable_alias_adr0132 is False
    assert pd.left_citations and pd.right_citations


def test_french_inspired_by_links_stage2g_conflict_signal() -> None:
    """French distinction scenario matches #1389 stage2g comparison signals."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario(scenarios["french_inspired_by_stage2g"])

    assert res.stage2g_signal_count >= 1
    pd = res.pair_decisions[0]
    assert pd.guard_decision == DECISION_FLAG_SPLIT
    assert any(c.stage2g_signal_matched for c in pd.linked_cues)


def test_isolated_marker_does_not_trigger_conflict() -> None:
    """A distinction cue in a sentence missing one or both names must not trigger a split."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario(scenarios["isolated_marker_false_positive"])

    pd = res.pair_decisions[0]
    assert pd.guard_decision == DECISION_MERGE_ALLOW
    assert pd.mutation_scope == MUTATION_NONE
    assert pd.is_exportable_alias_adr0132 is True
    assert len(pd.linked_cues) == 0
    assert len(pd.isolated_markers) == 1
    assert pd.isolated_markers[0].linked_both_names is False


def test_negated_equivalence_suppresses_embedded_positive_cue() -> None:
    """'is not an alias of' must classify as negated_equivalence without matching 'alias of'."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario(scenarios["negated_equivalence"])

    pd = res.pair_decisions[0]
    assert pd.guard_decision == DECISION_FLAG_SPLIT
    assert pd.guard_reason == REASON_NEGATED_EQUIVALENCE
    assert len(pd.linked_cues) == 1
    assert pd.linked_cues[0].cue_kind == CUE_KIND_NEGATED_EQUIVALENCE


def test_contradictory_cues_and_homonym_hold_for_review() -> None:
    """Contradictory sentences and multi-ID ATT&CK homonyms both return hold_for_review."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}

    contra = evaluate_scenario(scenarios["contradictory_separate_sentences"])
    assert contra.pair_decisions[0].guard_decision == DECISION_HOLD_FOR_REVIEW
    assert contra.pair_decisions[0].guard_reason == REASON_CONTRADICTORY_CUES

    homonym = evaluate_scenario(scenarios["homonym_ambiguous_attack_snake"])
    pd = homonym.pair_decisions[0]
    assert pd.guard_decision == DECISION_HOLD_FOR_REVIEW
    assert pd.guard_reason == REASON_AMBIGUOUS_ATTACK_HOMONYM
    assert pd.is_exportable_alias_adr0132 is False
    assert set(pd.attack_ids_left) == {"G0010", "S0022"}


def test_local_split_vs_shared_dictionary_review_candidate() -> None:
    """Suspect shared-dictionary mapping flags review scope without mutating dictionary."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario(scenarios["local_vs_shared_dictionary_review"])
    pd = res.pair_decisions[0]
    assert pd.guard_decision == DECISION_FLAG_SPLIT
    assert pd.mutation_scope == MUTATION_SHARED_DICT_CANDIDATE
    assert pd.shared_dictionary_modified is False


def test_relation_endpoint_integrity_preserved_after_split() -> None:
    """Baseline collapses Kestrelite onto Kestrel; guard keeps both relation endpoints intact."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario(scenarios["relation_endpoint_integrity"])

    assert all(r.endpoints_present for r in res.relation_outcomes_baseline)
    assert any(not r.owner_preserved for r in res.relation_outcomes_baseline)
    assert all(r.endpoints_present and r.owner_preserved for r in res.relation_outcomes_guard)


def test_adr0132_blocks_non_attack_and_withheld_aliases() -> None:
    """Non-ATT&CK names and withheld names are never marked ADR-0132 exportable."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    non_attack = evaluate_scenario(scenarios["adr0132_non_attack_alias"])
    assert non_attack.pair_decisions[0].is_exportable_alias_adr0132 is False

    withheld = AliasConflictScenario(
        scenario_id="withheld_attack_pair",
        category="adr0132_policy",
        description="Withheld ATT&CK name must not be exported as an alias.",
        report_text="APT29, also known as Cozy Bear, used a custom dropper.",
        entities=(
            EntityMentionInput("APT29", "intrusion-set"),
            EntityMentionInput("Cozy Bear", "intrusion-set"),
        ),
        withheld_names=("Cozy Bear",),
        expected_pairs=(
            ExpectedPairLabel(
                left_surface="APT29",
                right_surface="Cozy Bear",
                stix_type="intrusion-set",
                expected_decision=DECISION_MERGE_ALLOW,
                expected_exportable_adr0132=False,
            ),
        ),
    )
    withheld_res = evaluate_scenario(withheld)
    assert withheld_res.pair_decisions[0].is_exportable_alias_adr0132 is False
    assert withheld_res.pair_decisions[0].adr0132_reason == "withheld_or_denied"


def test_duplicate_exact_dedup_is_order_independent() -> None:
    """Case-insensitive exact duplicates collapse identically regardless of entity order."""
    scenarios = {s.scenario_id: s for s in build_synthetic_scenarios()}
    res = evaluate_scenario(scenarios["duplicate_exact_dedup"])
    assert res.duplicate_exact_merges == 1
    assert res.reverse_order_decisions_match is True
    assert res.reverse_order_stix_ids_match is True


def test_cli_outputs_markdown_json_and_replay_validation(tmp_path: Path) -> None:
    """CLI supports --json-out, --markdown-out, --json, --input, and rejects invalid inputs."""
    result = evaluate_alias_conflict_guard(build_synthetic_scenarios())
    md = render_markdown_report(result)
    assert "# Pre-Merge Alias Conflict Guard Evaluation Report (#1384)" in md
    assert "Avoided improper merges" in md

    json_out = tmp_path / "alias_1384.json"
    md_out = tmp_path / "alias_1384.md"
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
    assert "Pre-Merge Alias Conflict Guard Evaluation Report (#1384)" in proc.stdout
    assert json_out.is_file()
    assert md_out.is_file()
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["aggregates"]["avoided_improper_merges"] == 8
    assert payload["aggregates"]["stix_id_stability_rate"] == 1.0

    replay_file = tmp_path / "replay.json"
    replay_file.write_text(
        json.dumps(
            {
                "scenarios": [
                    {
                        "scenario_id": "custom_01",
                        "description": "Custom replay scenario",
                        "report_text": "Lark2 is derived from Lark.",
                        "entities": [
                            {"surface": "Lark", "stix_type": "tool"},
                            {"surface": "Lark2", "stix_type": "tool"},
                        ],
                        "local_alias_map": [["Lark2", "Lark"]],
                        "expected_pairs": [
                            {
                                "left_surface": "Lark",
                                "right_surface": "Lark2",
                                "stix_type": "tool",
                                "expected_decision": "flag_split",
                                "expected_mutation_scope": "local_split",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    replay_proc = subprocess.run(
        [sys.executable, str(CLI), "--input", str(replay_file), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert replay_proc.returncode == 0
    replay_payload = json.loads(replay_proc.stdout)
    assert replay_payload["aggregates"]["avoided_improper_merges"] == 1

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{invalid", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        load_scenarios_input(bad_file)
    bad_proc = subprocess.run(
        [sys.executable, str(CLI), "--input", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
    assert "error:" in bad_proc.stderr
