# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for the subject vs. cited mention evaluation harness (#952)."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation import gold_fields
from evaluation.subject_vs_cited_eval import (
    CITED_SUBTYPE_COMPARISON,
    CITED_SUBTYPE_HISTORICAL,
    CITED_SUBTYPE_REFERENCE,
    CONVENTION_BASELINE_FLAT,
    CONVENTION_KEEP_WITH_ROLE,
    CONVENTION_OMIT_FROM_BUNDLE,
    GOLD_FIELD_ROLE_MAP,
    ROLE_CITED_MENTION,
    ROLE_REPORT_SUBJECT,
    ROLE_SECONDARY_ACTOR,
    ClassifierConfig,
    EntityMention,
    EntityRecord,
    ScenarioReport,
    build_synthetic_scenarios,
    classify_entity_role,
    compute_agreement,
    detect_cues_in_mention,
    evaluate_subject_vs_cited,
    load_subject_vs_cited_input,
    render_markdown_report,
)

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "scripts" / "eval_subject_vs_cited.py"
HARNESS = ROOT / "evaluation" / "subject_vs_cited_eval.py"


def test_synthetic_scenarios_cover_all_required_cases() -> None:
    """Eight deterministic scenarios cover English, French, vendor, history, and traps."""
    scenarios = build_synthetic_scenarios()
    assert len(scenarios) == 8
    kinds = {s.scenario_kind for s in scenarios}
    assert kinds == {
        "single_subject_comparison",
        "multi_actor_campaign",
        "vendor_tool_mention",
        "historical_reference",
        "section_scoped_references",
        "french_comparison_phrase",
        "isolated_cue_false_positive",
        "history_and_active_incident",
    }

    result = evaluate_subject_vs_cited(scenarios)
    assert result.real_llm_executed is False
    assert result.report_count == 8
    assert result.entity_count == 27
    assert result.rule_vs_gold.exact_accuracy is not None
    assert result.rule_vs_gold.exact_accuracy >= 0.9
    assert result.rule_vs_gold.cohens_kappa is not None
    assert result.rule_vs_gold.cohens_kappa >= 0.85
    assert result.cited_subtype_accuracy == 1.0


def test_gold_fields_mapping_and_971_isolation() -> None:
    """Harness roles map cleanly to gold_fields.ENTITY_ROLES and stay isolated from #971."""
    assert set(GOLD_FIELD_ROLE_MAP.values()) == set(gold_fields.ENTITY_ROLES)

    tree = ast.parse(HARNESS.read_text(encoding="utf-8"), filename=str(HARNESS))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module)
    assert not any("chunk_signal_filter" in name for name in imported)
    assert not any(name.startswith("pipeline") for name in imported)
    assert not any(name.startswith("api") for name in imported)

    # Confirm no top-level *Error or *Exception classes.
    top_errors = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert top_errors == []


def test_bilingual_directional_cue_scoping() -> None:
    """Directional EN/FR comparison and tool cues target the following entity only."""
    en_sent = "Unlike APT-Compare, APT-Prime deployed IronGate."
    assert detect_cues_in_mention(en_sent, "APT-Compare")[CITED_SUBTYPE_COMPARISON] == ("en:unlike",)
    assert detect_cues_in_mention(en_sent, "APT-Prime")[CITED_SUBTYPE_COMPARISON] == ()

    fr_sent = "Contrairement à Groupe-Ancien, Groupe-Actif a déployé ChargeX."
    assert detect_cues_in_mention(fr_sent, "Groupe-Ancien")[CITED_SUBTYPE_COMPARISON] == (
        "fr:contrairement_a",
    )
    assert detect_cues_in_mention(fr_sent, "Groupe-Actif")[CITED_SUBTYPE_COMPARISON] == ()

    fr_sim = "ChargeX reste similaire à Outil-Histo sur sa boucle réseau."
    assert detect_cues_in_mention(fr_sim, "Outil-Histo")[CITED_SUBTYPE_COMPARISON] == ("fr:similaire_a",)
    assert detect_cues_in_mention(fr_sim, "ChargeX")[CITED_SUBTYPE_COMPARISON] == ()

    tool_sent = "DriftShell was reverse-engineered using GhidraLens."
    assert detect_cues_in_mention(tool_sent, "GhidraLens")[CITED_SUBTYPE_REFERENCE] == (
        "en:reverse_engineered_with",
    )
    assert detect_cues_in_mention(tool_sent, "DriftShell")[CITED_SUBTYPE_REFERENCE] == ()


def test_isolated_cue_and_dual_history_active_entities() -> None:
    """Active entities with one historical cue or dual history+active context are retained."""
    scenarios = {s.scenario_kind: s for s in build_synthetic_scenarios()}

    iso = scenarios["isolated_cue_false_positive"]
    iso_preds = {e.entity_id: classify_entity_role(e, iso) for e in iso.entities}
    assert iso_preds["e_fp_actor"].predicted_role == ROLE_REPORT_SUBJECT
    assert iso_preds["e_fp_malware"].predicted_role != ROLE_CITED_MENTION

    dual = scenarios["history_and_active_incident"]
    dual_preds = {e.entity_id: classify_entity_role(e, dual) for e in dual.entities}
    assert dual_preds["e_dual_actor"].predicted_role == ROLE_REPORT_SUBJECT
    assert dual_preds["e_dual_tool"].predicted_role == ROLE_SECONDARY_ACTOR
    assert dual_preds["e_hist_only"].predicted_role == ROLE_CITED_MENTION
    assert dual_preds["e_hist_only"].predicted_cited_subtype == CITED_SUBTYPE_HISTORICAL


def test_section_tag_ablation_965_boundary() -> None:
    """Optional #965 section tags catch cue-free bibliography mentions."""
    result = evaluate_subject_vs_cited(build_synthetic_scenarios())
    ab = result.section_tag_ablation
    assert ab.with_section_tags_accuracy is not None
    assert ab.without_section_tags_accuracy is not None
    assert ab.with_section_tags_accuracy > ab.without_section_tags_accuracy
    assert "scen_05_section_scoped_references:e_bib_group" in ab.changed_entity_ids


def test_annotation_conventions_and_spurious_edge_elimination() -> None:
    """Role-aware conventions raise bundle F1, drop spurious edges, and stop false multi-actor triggers."""
    result = evaluate_subject_vs_cited(build_synthetic_scenarios())
    by_conv = {c.convention: c for c in result.conventions}

    flat = by_conv[CONVENTION_BASELINE_FLAT]
    keep = by_conv[CONVENTION_KEEP_WITH_ROLE]
    omit = by_conv[CONVENTION_OMIT_FROM_BUNDLE]

    assert flat.bundle_precision is not None and flat.bundle_precision < 1.0
    assert flat.spurious_comention_eliminated == 0
    assert flat.spurious_graph_completion_eliminated == 0
    assert flat.multi_actor_guard_false_triggers == 3

    assert keep.bundle_precision == 1.0
    assert keep.bundle_recall == 1.0
    assert keep.bundle_f1 == 1.0
    assert keep.all_entity_coverage == 1.0
    assert keep.role_tagged_cited_count == 10
    assert keep.omitted_cited_count == 0
    assert keep.spurious_comention_eliminated == keep.total_spurious_comention
    assert keep.spurious_graph_completion_eliminated == keep.total_spurious_graph_completion
    assert keep.multi_actor_guard_false_triggers == 0

    assert omit.bundle_precision == 1.0
    assert omit.bundle_recall == 1.0
    assert omit.omitted_cited_count == 10
    assert omit.all_entity_coverage is not None and omit.all_entity_coverage < 1.0
    assert omit.multi_actor_guard_false_triggers == 0


def test_compute_agreement_edge_cases() -> None:
    """Cohen's kappa handles perfect, constant-label, empty, and length-mismatch inputs."""
    perfect = compute_agreement(
        [ROLE_REPORT_SUBJECT, ROLE_CITED_MENTION, ROLE_SECONDARY_ACTOR],
        [ROLE_REPORT_SUBJECT, ROLE_CITED_MENTION, ROLE_SECONDARY_ACTOR],
    )
    assert perfect.exact_accuracy == 1.0
    assert perfect.cohens_kappa == 1.0

    constant = compute_agreement([ROLE_REPORT_SUBJECT, ROLE_REPORT_SUBJECT], [ROLE_REPORT_SUBJECT, ROLE_REPORT_SUBJECT])
    assert constant.exact_accuracy == 1.0
    assert constant.cohens_kappa is None

    empty = compute_agreement([], [])
    assert empty.sample_size == 0
    assert empty.exact_accuracy is None
    assert empty.cohens_kappa is None

    with pytest.raises(ValueError, match="same length"):
        compute_agreement([ROLE_REPORT_SUBJECT], [])


def test_load_input_and_cli_flags(tmp_path: Path) -> None:
    """CLI supports --seed, --json, --json-out, --markdown-out, --input, and exit 2 on invalid input."""
    result = evaluate_subject_vs_cited(build_synthetic_scenarios(), seed=952)
    md = render_markdown_report(result)
    assert "# Subject vs. Cited Mention Evaluation Report (#952)" in md
    assert "keep_with_role_metadata" in md
    assert "omit_cited_from_bundle" in md

    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "--seed",
            "123",
            "--json",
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
    parsed = json.loads(proc.stdout)
    assert parsed["real_llm_executed"] is False
    assert parsed["seed"] == 123
    assert parsed["inter_annotator"] is not None
    assert json_out.is_file()
    assert md_out.is_file()

    replay_path = tmp_path / "replay.json"
    replay_path.write_text(
        json.dumps(
            {
                "seed": 77,
                "scenarios": [
                    {
                        "report_id": "rep_01",
                        "entities": [
                            {
                                "entity_id": "e1",
                                "name": "APT-Test",
                                "entity_type": "threat_actor",
                                "gold_role": "report_subject",
                                "mentions": [
                                    {
                                        "section_id": "s1",
                                        "text": "APT-Test targeted utilities.",
                                        "section_type": "title",
                                        "in_title_or_summary": True,
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded, _cfg, seed = load_subject_vs_cited_input(replay_path)
    assert seed == 77
    assert len(loaded) == 1

    replay_proc = subprocess.run(
        [sys.executable, str(CLI), "--input", str(replay_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert replay_proc.returncode == 0
    replay_json = json.loads(replay_proc.stdout)
    assert replay_json["source"] == str(replay_path)
    assert replay_json["entity_count"] == 1

    bad_path = tmp_path / "bad.json"
    bad_path.write_text("{invalid", encoding="utf-8")
    bad_proc = subprocess.run(
        [sys.executable, str(CLI), "--input", str(bad_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
    assert "error:" in bad_proc.stderr

    missing_proc = subprocess.run(
        [sys.executable, str(CLI), "--input", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_proc.returncode == 2


def test_validation_rejects_invalid_types_and_roles() -> None:
    """Dataclass validation rejects boolean-as-int config, invalid subtypes, and bad mentions."""
    with pytest.raises(ValueError, match="min_active_mentions_to_keep"):
        ClassifierConfig(min_active_mentions_to_keep=True)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="cue_demote_ratio"):
        ClassifierConfig(cue_demote_ratio=1.5)

    with pytest.raises(ValueError, match="gold_cited_subtype"):
        EntityRecord(
            entity_id="e1",
            name="Bad",
            entity_type="malware",
            gold_role=ROLE_REPORT_SUBJECT,
            gold_cited_subtype=CITED_SUBTYPE_COMPARISON,
            mentions=(EntityMention("s1", "Bad malware."),),
        )

    from evaluation.subject_vs_cited_eval import REL_ORIGIN_ASSERTED, RelationEdge

    with pytest.raises(ValueError, match="unknown entity_id"):
        ScenarioReport(
            report_id="r1",
            scenario_kind="test",
            language="en",
            description="Invalid relation endpoint",
            entities=(
                EntityRecord(
                    entity_id="e1",
                    name="Good",
                    entity_type="malware",
                    gold_role=ROLE_REPORT_SUBJECT,
                    mentions=(EntityMention("s1", "Good malware."),),
                ),
            ),
            relations=(RelationEdge("e1", "uses", "e_missing", REL_ORIGIN_ASSERTED),),
        )
