# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the standalone offline multi-report dossier evaluation harness (#1426)."""
from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from evaluation import multi_report_dossier_eval as mrd
from scripts import eval_multi_report_dossier as cli

ROOT = Path(__file__).resolve().parent.parent


def test_module_is_pure_stdlib_and_has_no_error_classes() -> None:
    """Ensure the harness imports no repo runtime modules and defines no *Error/*Exception classes."""
    source_path = ROOT / "evaluation" / "multi_report_dossier_eval.py"
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            assert not node.name.endswith(("Error", "Exception"))
        if isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(("pipeline", "api", "models"))
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(("pipeline", "api", "models"))


def test_all_public_symbols_have_docstrings() -> None:
    """Verify every module, public class, method, and function has a docstring."""
    for rel in (
        "evaluation/multi_report_dossier_eval.py",
        "scripts/eval_multi_report_dossier.py",
    ):
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        assert ast.get_docstring(tree), f"Missing module docstring in {rel}"
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not node.name.startswith("_"):
                    assert ast.get_docstring(node), f"Missing docstring on {rel}:{node.name}"
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                assert ast.get_docstring(node), f"Missing class docstring on {rel}:{node.name}"
                for child in node.body:
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                        not child.name.startswith("_") or child.name == "__post_init__"
                    ):
                        assert ast.get_docstring(child), (
                            f"Missing docstring on {rel}:{node.name}.{child.name}"
                        )


def test_mode_comparison_and_hard_invariants() -> None:
    """Check metrics progression and every hard invariant across the three aggregation modes."""
    report = mrd.evaluate_dossier_suite(seed=1426)

    assert report.source == mrd.EVALUATION_SOURCE
    assert report.modes == mrd.AGGREGATION_MODES
    assert report.distinct_date_pairs_verified is True
    assert report.baseline_mutated is False
    assert report.baseline_sha256_before == report.baseline_sha256_after
    assert report.source_reports_mutated is False
    assert report.same_publisher_relay_and_novel_verified is True
    assert report.order_invariant_all_modes is True

    by_mode = {metric.mode: metric for metric in report.mode_metrics}
    naive = by_mode[mrd.MODE_NAIVE_COUNT]
    dedup = by_mode[mrd.MODE_DOCUMENTARY_DEDUP]
    origin = by_mode[mrd.MODE_CLAIM_ORIGIN_GROUPING]

    # Exact counts across modes.
    assert naive.declared_confirmations == 21
    assert naive.true_independent_confirmations == 8
    assert naive.abusive_confirmations == 13
    assert naive.copy_translation_inflates_confirmation is True
    assert naive.copy_translation_inflates_confidence is True
    assert naive.unknown_origin_counted_as_confirmation is True

    assert dedup.declared_confirmations == 13
    assert dedup.true_independent_confirmations == 8
    assert dedup.abusive_confirmations == 5
    assert dedup.copy_translation_inflates_confirmation is False
    assert dedup.copy_translation_inflates_confidence is False
    assert dedup.unknown_origin_counted_as_confirmation is True

    assert origin.declared_confirmations == 8
    assert origin.true_independent_confirmations == 8
    assert origin.abusive_confirmations == 0
    assert origin.abusive_confirmation_rate == 0.0
    assert origin.copy_translation_inflates_confirmation is False
    assert origin.copy_translation_inflates_confidence is False
    assert origin.unknown_origin_counted_as_confirmation is False

    # Invariants across all modes.
    for metric in report.mode_metrics:
        assert metric.correctly_grouped_pairs == 10
        assert metric.expected_grouped_pairs == 10
        assert metric.common_name_false_merges == 0
        assert metric.uncertain_matches_kept_unmerged == 1
        assert metric.contradictions_preserved == 2
        assert metric.contradictions_annotated == 2
        assert metric.novel_info_recovered == 6
        assert metric.novel_info_expected == 6
        assert metric.orphaned_evidence_after_removal == 0
        assert metric.provenance_retained_after_removal == metric.provenance_expected_after_removal
        assert metric.co_presence_relations_created == 0
        assert metric.order_invariant is True

    # Matching cost and analyst review cost proxies are separated and reported.
    assert origin.analyst_review_cost_items < dedup.analyst_review_cost_items < naive.analyst_review_cost_items
    assert origin.matching_cost_comparisons > 0


def test_common_name_alone_never_merges_and_rationales_preserved() -> None:
    """Common name ShadowFox without shared strong identifiers stays uncertain_match."""
    suite = mrd.build_default_suite()
    decisions = mrd.match_object_mentions(suite.mentions)
    by_pair = {(d.left_id, d.right_id): d for d in decisions}

    shadowfox = by_pair[("mnt-alpha-shadowfox", "mnt-beta-shadowfox")]
    assert shadowfox.decision == mrd.DECISION_UNCERTAIN_MATCH
    assert shadowfox.merged is False
    assert "shadowfox" in shadowfox.shared_names
    assert "Common name alone" in shadowfox.rationale

    campaigns = by_pair[("mnt-alpha-campaign", "mnt-beta-campaign")]
    assert campaigns.decision == mrd.DECISION_IDENTICAL_OBJECT
    assert campaigns.merged is True
    assert "sha256:aaa111" in campaigns.shared_strong_identifiers


def test_unknown_origin_never_counts_as_independent_confirmation() -> None:
    """CobaltMock claims with unknown_origin produce zero confirmations under origin grouping."""
    report = mrd.evaluate_dossier_suite()
    origin_groups = report.claim_groups_by_mode[mrd.MODE_CLAIM_ORIGIN_GROUPING]
    cobalt = next(g for g in origin_groups if g.statement_value == "CobaltMock")

    assert cobalt.declared_confirmations == 0
    assert cobalt.true_independent_confirmations == 0
    assert cobalt.unknown_origin_mentions == 2
    assert cobalt.abusive_confirmations == 0


def test_access_control_denies_restricted_source_and_rechecks_export() -> None:
    """Unauthorized analyst is denied TLP:RED source access and live export re-checks permissions."""
    suite = mrd.build_default_suite()
    report = mrd.evaluate_dossier_suite(suite)

    assert report.access_check.restricted_source_denied is True
    assert report.access_check.export_permission_rechecked is True
    assert report.access_check.export_denied_for_unauthorized_analyst is True
    assert report.access_check.redacted_claim_count == 3
    assert report.access_check.allowed_analyst_can_access is True

    cleared = mrd.AnalystContext(
        analyst_id="analyst-cleared",
        max_tlp="TLP:RED",
        allow_restricted_sources=True,
    )
    export_ok = mrd.export_dossier_view(suite, cleared, include_restricted=True)
    assert export_ok.allowed is True
    assert export_ok.permission_rechecked is True
    assert export_ok.exported_claim_count == len(suite.claims)


def test_report_removal_leaves_zero_orphaned_evidence() -> None:
    """Removing rpt-beta retains all remaining provenance and flags upstream links."""
    report = mrd.evaluate_dossier_suite()
    removal = report.removal_check
    assert removal.removed_report_id == "rpt-beta"
    assert removal.orphaned_evidence_after_removal == 0
    assert removal.provenance_retained_after_removal == 17
    assert removal.provenance_expected_after_removal == 17
    assert any("clm-beta-fr-attr-contradict" in link for link in removal.flagged_upstream_links)


def test_cli_json_and_outputs_and_invalid_input(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify CLI writes JSON/Markdown outputs, honors --input, and exits 2 on invalid input."""
    json_out = tmp_path / "dossier.json"
    md_out = tmp_path / "dossier.md"

    code = cli.main(["--json", "--seed", "1426", "--json-out", str(json_out), "--markdown-out", str(md_out)])
    assert code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["suite_id"] == "issue-1426-synthetic-dossier-v1"
    assert json.loads(json_out.read_text(encoding="utf-8")) == payload
    assert "# Multi-Report CTI Dossier Evaluation (#1426)" in md_out.read_text(encoding="utf-8")

    # Round-trip custom JSON input via --input.
    custom_in = tmp_path / "custom.json"
    custom_in.write_text(json.dumps(mrd.build_default_suite().to_dict()), encoding="utf-8")
    code = cli.main(["--input", str(custom_in), "--json"])
    assert code == 0
    roundtrip = json.loads(capsys.readouterr().out)
    assert roundtrip["baseline_mutated"] is False

    # Invalid JSON exits 2.
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    assert cli.main(["--input", str(bad_json)]) == 2

    # Missing required field exits 2.
    bad_schema = tmp_path / "bad_schema.json"
    bad_schema.write_text(json.dumps({"suite_id": "x"}), encoding="utf-8")
    assert cli.main(["--input", str(bad_schema)]) == 2
