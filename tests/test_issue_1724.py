# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit and CLI tests for relation FN first-attested-loss reconciliation (#1724)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.relation_fn_reconcile import (
    ALL_CAUSES,
    CAUSE_INDETERMINATE,
    DEFAULT_SYNTHETIC_DATASET_VERSION,
    EVALUATOR_VERSION,
    SCHEMA_VERSION,
    bootstrap_family_ci,
    build_synthetic_fn_fixtures,
    canonical_oriented_triple,
    compute_cohen_kappa,
    compute_recoverable_recall_bounds,
    load_fn_reconcile_input,
    reconcile_relation_fns,
    render_markdown_report,
    resolve_alias,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "reconcile_relation_fn.py"


def _by_key(result):
    return {item.triple_key: item for item in result.fn_attributions}


# ── Synthetic fixture coverage & zero-discrepancy reconciliation ─────────────


def test_synthetic_fixture_reconciles_all_issue_1724_cases() -> None:
    result = reconcile_relation_fns()

    assert result.schema_version == SCHEMA_VERSION
    assert result.evaluator_version == EVALUATOR_VERSION
    assert result.dataset_version == DEFAULT_SYNTHETIC_DATASET_VERSION
    assert result.source == "synthetic_offline_fixture"
    assert result.real_llm_executed is False

    # Zero unexplained discrepancy against relations.stated across all docs.
    assert result.reconciliation_ok is True
    assert result.discrepancies == ()

    # Archive with missing bundle_relations is explicitly marked non_comparable.
    assert result.comparability_status == "non_comparable"
    assert result.non_comparable_documents == ("syn-delta-noncomparable",)

    # Exact partition: sum of primary causes equals total FN (no double-counting).
    assert result.total_tp == 4
    assert result.total_fn == 8
    assert result.total_fp == 0
    assert result.total_positive_gold == 12
    assert sum(result.primary_cause_counts.values()) == result.total_fn
    assert result.indeterminate_fn_count == 2
    assert result.attested_fn_count == 6
    assert result.attested_coverage == pytest.approx(6 / 8)

    by_key = _by_key(result)

    # Alias resolution FN.
    alias_fn = by_key["syn-alpha-1|apt28|targets|defense sector"]
    assert alias_fn.primary_cause == "alias_resolution"
    assert alias_fn.primary_branch == "merge"

    # Reversed subject/object FN.
    rev_fn = by_key["syn-alpha-1|apt28|uses|mimikatz"]
    assert rev_fn.primary_cause == "direction_reversed"
    assert rev_fn.primary_branch == "verify_3d"

    # Recovered TP had its earlier drop cancelled (not an FN).
    assert "syn-alpha-1|apt28|uses|sofacy" not in by_key
    assert len(result.recovered_tp_cancelled_drops) == 1
    assert result.recovered_tp_cancelled_drops[0]["triple_key"] == "syn-alpha-1|apt28|uses|sofacy"

    # Held for review FN.
    held_fn = by_key["syn-beta-1|lazarus|targets|financial sector"]
    assert held_fn.primary_cause == "held_for_review"
    assert held_fn.primary_branch == "review"

    # Duplicate merge collision FN.
    merge_fn = by_key["syn-beta-1|lazarus|uses|blindingcan"]
    assert merge_fn.primary_cause == "merge_collision"
    assert merge_fn.primary_branch == "merge"

    # Earlier proposal drop cancelled by recovery; persistent break is serialization.
    ser_fn = by_key["syn-beta-1|lazarus|uses|dtrack"]
    assert ser_fn.primary_cause == "stix_serialization"
    assert ser_fn.primary_branch == "stix_serialize"
    assert len(ser_fn.cancelled_drops) == 1
    assert ser_fn.cancelled_drops[0].stage == "proposal"
    assert ser_fn.cancelled_drops[0].cancelled_by_branch == "3doc"

    # Ambiguous "the group" hypothesis does NOT promote to attested cause.
    hyp_fn = by_key["syn-gamma-1|sandworm|targets|energy grid"]
    assert hyp_fn.primary_cause == CAUSE_INDETERMINATE
    assert len(hyp_fn.hypotheses) == 1
    assert hyp_fn.hypotheses[0].hypothesis_type == "coreference_hypothesis"

    # Concurrent causes: primary + alternative without double-counting.
    conc_fn = by_key["syn-gamma-1|sandworm|uses|caddywiper"]
    assert conc_fn.primary_cause == "alias_resolution"
    assert conc_fn.alternative_causes == ("direction_reversed",)
    assert result.alternative_cause_counts == {"direction_reversed": 1}

    # Missing bundle_relations forces non_comparable + indeterminate without guessing.
    non_comp_fn = by_key["syn-delta-noncomparable|turla|uses|snake"]
    assert non_comp_fn.comparability_status == "non_comparable"
    assert non_comp_fn.primary_cause == CAUSE_INDETERMINATE

    # Denied assertion without positive gold is isolated and NOT counted as FN.
    assert len(result.denied_assertions) == 1
    denied = result.denied_assertions[0]
    assert denied.triple_key == "syn-alpha-1|apt28|uses|credstealer"
    assert denied.counted_as_positive_fn is False
    assert denied.has_positive_gold_conflict is False
    assert denied.triple_key not in by_key

    # Statistical summaries populated on synthetic fixture.
    assert result.family_bootstrap_ci is not None
    assert result.family_bootstrap_ci.seed == 13
    assert result.family_bootstrap_ci.n_resamples == 10000
    assert result.cohen_kappa is not None
    assert result.cohen_kappa.status == "ok"


def test_discrepancy_detection_flags_mismatch_with_relations_stated() -> None:
    payload = {
        "documents": [
            {
                "doc_id": "doc-mismatch",
                "has_bundle_relations": True,
                "gold_relations": [
                    {"source": "A", "predicate": "uses", "target": "B"},
                ],
                "bundle_relations": [],
                "relations_stated": {
                    "uses": {"tp": 0, "fn": 2, "fp": 1, "gold": 2},
                },
            }
        ]
    }
    result = reconcile_relation_fns(payload)
    assert result.reconciliation_ok is False
    metrics = {item.metric for item in result.discrepancies}
    assert metrics == {"fn", "fp", "gold"}
    deltas = {item.metric: item.delta for item in result.discrepancies}
    assert deltas == {"fn": -1, "fp": -1, "gold": -1}


# ── Orientation, alias resolution, recovery, polarity, non_comparable ────────


def test_canonical_oriented_triple_preserves_direction_and_resolves_aliases() -> None:
    aliases = {"Fancy Bear": "APT28"}
    assert resolve_alias(" fancy  bear ", aliases) == "apt28"
    forward = canonical_oriented_triple("Fancy Bear", "USES", "X-Agent", aliases=aliases)
    reverse = canonical_oriented_triple("X-Agent", "uses", "APT28", aliases=aliases)
    assert forward == ("apt28", "uses", "x-agent")
    assert reverse == ("x-agent", "uses", "apt28")
    assert forward != reverse


def test_recovered_drop_without_later_persistent_break_stays_indeterminate() -> None:
    payload = {
        "documents": [
            {
                "doc_id": "doc-rec",
                "has_bundle_relations": True,
                "gold_relations": [{"source": "A", "predicate": "uses", "target": "B"}],
                "bundle_relations": [],
                "stage_events": [
                    {
                        "source": "A",
                        "predicate": "uses",
                        "target": "B",
                        "stage": "proposal",
                        "branch": "chunk_extract",
                        "outcome": "dropped",
                        "seq": 1,
                    },
                    {
                        "source": "A",
                        "predicate": "uses",
                        "target": "B",
                        "stage": "proposal",
                        "branch": "3doc",
                        "outcome": "recovered",
                        "seq": 2,
                    },
                ],
            }
        ]
    }
    result = reconcile_relation_fns(payload)
    fn = result.fn_attributions[0]
    assert fn.primary_cause == CAUSE_INDETERMINATE
    assert fn.primary_reason == "recovered_drop_cancelled_no_persistent_break"
    assert len(fn.cancelled_drops) == 1


def test_denied_assertion_conflict_with_positive_gold_is_flagged() -> None:
    payload = {
        "documents": [
            {
                "doc_id": "doc-pol",
                "has_bundle_relations": True,
                "gold_relations": [{"source": "A", "predicate": "uses", "target": "B"}],
                "relations_polarity": [
                    {
                        "source": "A",
                        "predicate": "uses",
                        "target": "B",
                        "polarity": "denied",
                        "quote": "A does not use B",
                    },
                    {
                        "source": "A",
                        "predicate": "uses",
                        "target": "C",
                        "polarity": "denied",
                        "quote": "A does not use C",
                    },
                ],
                "bundle_relations": [],
            }
        ]
    }
    result = reconcile_relation_fns(payload)
    assert result.total_fn == 1
    assert result.fn_attributions[0].has_denied_conflict is True
    assert result.documents[0].denied_non_fn_count == 1
    assert len(result.denied_assertions) == 2


def test_non_comparable_archive_when_bundle_relations_absent() -> None:
    payload = {
        "documents": [
            {
                "doc_id": "doc-no-bundle",
                "gold_relations": [{"source": "A", "predicate": "targets", "target": "Org"}],
                "relations": [],
                "stage_events": [
                    {
                        "source": "A",
                        "predicate": "targets",
                        "target": "Org",
                        "stage": "filtering",
                        "branch": "verify_3d",
                        "outcome": "filtered",
                    }
                ],
            }
        ]
    }
    result = reconcile_relation_fns(payload)
    assert result.comparability_status == "non_comparable"
    assert result.documents[0].has_bundle_relations is False
    assert result.fn_attributions[0].primary_cause == CAUSE_INDETERMINATE


# ── Recoverable recall bounds, bootstrap CI, Cohen's kappa ───────────────────


def test_recoverable_recall_bounds_and_zero_denominator() -> None:
    empty_bounds = compute_recoverable_recall_bounds({"alias_resolution": 0}, 0, 0)
    assert len(empty_bounds) == len(ALL_CAUSES)
    assert all(item.upper_bound is None and item.status == "not_measurable" for item in empty_bounds)

    bounds = compute_recoverable_recall_bounds({"alias_resolution": 2, "indeterminate": 1}, 5, 3)
    by_cause = {item.cause: item for item in bounds}
    assert by_cause["alias_resolution"].upper_bound == pytest.approx(2 / 8)
    assert by_cause["indeterminate"].upper_bound == pytest.approx(1 / 8)
    assert by_cause["proposal"].upper_bound == pytest.approx(0.0)


def test_bootstrap_family_ci_determinism_and_edge_cases() -> None:
    pairs = [
        {"family_id": "f1", "baseline": 0.4, "candidate": 0.6},
        {"family_id": "f2", "baseline": 0.5, "candidate": 0.5},
        {"family_id": "f3", "baseline": 0.2, "candidate": 0.7},
    ]
    res_a = bootstrap_family_ci(pairs, n_resamples=10000, seed=13)
    res_b = bootstrap_family_ci(pairs, n_resamples=10000, seed=13)
    assert res_a == res_b
    assert res_a.status == "ok"
    assert res_a.mean_delta is not None
    assert res_a.ci_low is not None and res_a.ci_high is not None
    assert res_a.ci_low <= res_a.mean_delta <= res_a.ci_high

    empty = bootstrap_family_ci([], n_resamples=100, seed=13)
    assert empty.status == "not_measurable"
    assert empty.mean_delta is None

    with pytest.raises(ValueError, match="n_resamples"):
        bootstrap_family_ci(pairs, n_resamples=0)
    with pytest.raises(ValueError, match="confidence"):
        bootstrap_family_ci(pairs, confidence=1.0)
    with pytest.raises(ValueError, match="positive"):
        bootstrap_family_ci([{"family_id": "f1", "baseline": 0.1, "candidate": 0.2, "weight": 0.0}])


def test_cohen_kappa_values_and_edge_cases() -> None:
    res = compute_cohen_kappa(["a", "a", "b", "b"], ["a", "b", "b", "b"])
    # p_o = 3/4 = 0.75, p_e = (0.5*0.25 + 0.5*0.75) = 0.5, kappa = 0.5
    assert res.status == "ok"
    assert res.observed_agreement == pytest.approx(0.75)
    assert res.expected_agreement == pytest.approx(0.5)
    assert res.kappa == pytest.approx(0.5)
    assert res.disagreements == 1

    perfect = compute_cohen_kappa(["alias_resolution"] * 3, ["alias_resolution"] * 3)
    assert perfect.status == "degenerate_perfect_agreement"
    assert perfect.kappa == pytest.approx(1.0)

    empty = compute_cohen_kappa([], [])
    assert empty.status == "not_measurable"
    assert empty.kappa is None

    with pytest.raises(ValueError, match="equal length"):
        compute_cohen_kappa(["a"], ["a", "b"])


# ── Serialization, rendering, and CLI ────────────────────────────────────────


def test_json_and_markdown_rendering_round_trip() -> None:
    result = reconcile_relation_fns()
    data = result.to_dict()
    encoded = json.dumps(data)
    decoded = json.loads(encoded)
    assert decoded["schema_version"] == SCHEMA_VERSION
    assert decoded["totals"]["denominator_includes_indeterminate"] is True
    assert decoded["comparability_status"] == "non_comparable"

    md = render_markdown_report(result)
    assert "# Relation FN First-Loss Reconciliation Report (#1724)" in md
    assert "non_comparable" in md
    assert "syn-delta-noncomparable" in md
    assert "indeterminate" in md
    assert "Cohen's kappa" in md


def test_load_fn_reconcile_input_rejects_non_object(tmp_path: Path) -> None:
    bad = tmp_path / "array.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="top-level object"):
        load_fn_reconcile_input(bad)


def test_cli_help_default_json_outputs_and_invalid_input(tmp_path: Path) -> None:
    help_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--input" in help_proc.stdout
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    default_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert default_proc.returncode == 0
    assert "# Relation FN First-Loss Reconciliation Report (#1724)" in default_proc.stdout

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    json_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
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
    assert parsed["real_llm_executed"] is False
    assert parsed["reconciliation_ok"] is True
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed
    assert "Paired family-level bootstrap CI" in out_md.read_text(encoding="utf-8")

    # Custom valid JSON input file round-trip.
    fixture_file = tmp_path / "fixture.json"
    fixture_file.write_text(json.dumps(build_synthetic_fn_fixtures()), encoding="utf-8")
    in_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(fixture_file), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert in_proc.returncode == 0
    assert json.loads(in_proc.stdout)["source"] == "archived_trace_input"

    # Invalid input files fail cleanly with exit code 1.
    missing_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(tmp_path / "missing.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_proc.returncode == 1
    assert missing_proc.stderr.startswith("error:")

    bad_stage = tmp_path / "bad_stage.json"
    bad_stage.write_text(
        json.dumps({
            "documents": [{
                "doc_id": "d1",
                "has_bundle_relations": True,
                "gold_relations": [{"source": "A", "predicate": "uses", "target": "B"}],
                "bundle_relations": [],
                "stage_events": [{
                    "source": "A",
                    "predicate": "uses",
                    "target": "B",
                    "stage": "made_up_stage",
                    "outcome": "dropped",
                }],
            }]
        }),
        encoding="utf-8",
    )
    bad_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(bad_stage)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 1
    assert "Unknown relation FN cause stage" in bad_proc.stderr
