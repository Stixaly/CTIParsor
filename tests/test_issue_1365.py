# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the standalone recall regression diagnostics harness (#1365)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.recall_regression_diag import (
    EVALUATION_SOURCE,
    FIRST_DROP_STAGES,
    SCHEMA_VERSION,
    TOOL_MISS_SOURCES,
    ComparisonPairInput,
    GoldItem,
    IocAuditCounts,
    PredictedItem,
    ReportComparisonInput,
    RunMetadata,
    StageTrace,
    build_synthetic_recall_fixtures,
    evaluate_comparison_pair,
    load_diagnostic_inputs_from_json,
    match_layer_one_to_one,
    normalize_item_value,
    render_markdown_report,
    run_recall_diagnostics,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "diag_recall_regression.py"


def _base_meta(model: str = "const-model", commit: str = "aaa111", vision: str = "auto") -> RunMetadata:
    return RunMetadata(
        run_id=f"run-{commit}",
        commit=commit,
        model=model,
        vision_config=vision,
        generation_params={"temperature": 0.0, "seed": 13},
        resources={"gpu_mib": 16384},
        input_hashes={"r1": "sha256:r1"},
    )


def test_synthetic_suite_metadata_and_reconciliation() -> None:
    """Synthetic fixture sets real_llm_executed=False and reconciles every layer delta."""
    pairs = build_synthetic_recall_fixtures()
    suite = run_recall_diagnostics(pairs)

    assert suite.schema_version == SCHEMA_VERSION
    assert suite.source == EVALUATION_SOURCE
    assert suite.real_llm_executed is False
    assert len(suite.pairs) == 2

    serialized = suite.to_dict()
    assert serialized["real_llm_executed"] is False
    assert serialized["source"] == "synthetic_offline_fixture"

    for pair in suite.pairs:
        for report in pair.reports:
            for layer_delta in (report.tools, report.iocs):
                assert layer_delta.gained_count - layer_delta.lost_count == layer_delta.net_delta
                assert layer_delta.candidate.tp - layer_delta.baseline.tp == layer_delta.net_delta
                assert layer_delta.baseline.recall == pytest.approx(
                    round(layer_delta.baseline.tp / layer_delta.baseline.gold_total, 4)
                    if layer_delta.baseline.gold_total
                    else 0.0
                )
                assert layer_delta.baseline.precision == pytest.approx(
                    round(layer_delta.baseline.tp / layer_delta.baseline.predicted_total, 4)
                    if layer_delta.baseline.predicted_total
                    else 0.0
                )
        for total in (pair.totals_tools, pair.totals_iocs):
            assert total.gained_count - total.lost_count == total.net_delta
            assert total.candidate.tp - total.baseline.tp == total.net_delta


def test_model_changed_vs_constant_model_attribution_guard() -> None:
    """Cross-model pairs never claim pipeline-only attribution; constant-model pairs can."""
    pairs = build_synthetic_recall_fixtures()
    suite = run_recall_diagnostics(pairs)
    by_id = {pair.pair_id: pair for pair in suite.pairs}

    hist = by_id["historical-cross-model-1377"]
    assert hist.model_changed is True
    assert hist.attribution_status == "non_attributable_cross_model"
    assert hist.attributable_to_pipeline_only is False
    assert "model" in hist.unneutralized_config_diffs
    assert "vision_config" in hist.unneutralized_config_diffs

    ctrl = by_id["constant-model-controlled-1365"]
    assert ctrl.model_changed is False
    assert ctrl.attribution_status == "constant_model_controlled"
    assert ctrl.attributable_to_pipeline_only is True
    assert list(ctrl.unneutralized_config_diffs.keys()) == ["commit"]


def test_confounded_non_model_config_diff_blocks_pipeline_only_attribution() -> None:
    """Constant model with vision_config drift is flagged as confounded."""
    pair = ComparisonPairInput(
        pair_id="confounded-vision",
        description="Same model, different vision_config.",
        baseline_meta=_base_meta(vision="off", commit="a1"),
        candidate_meta=_base_meta(vision="auto", commit="b2"),
        reports=(
            ReportComparisonInput(
                report_id="r1",
                gold_tools=(GoldItem("g1", "tools", "PsExec"),),
                baseline_tools=(PredictedItem("p1", "tools", "PsExec"),),
                candidate_tools=(),
            ),
        ),
    )
    result = evaluate_comparison_pair(pair)
    assert result.model_changed is False
    assert result.attribution_status == "confounded_config_diff"
    assert result.attributable_to_pipeline_only is False
    assert "vision_config" in result.unneutralized_config_diffs
    # Missing trace on constant-model pair falls back to indeterminate.
    assert result.reports[0].lost_attributions[0].first_drop_stage == "indeterminate"


def test_missing_trace_on_cross_model_defaults_to_model_variation() -> None:
    """Untraced losses in cross-model comparisons default to model_variation."""
    pair = ComparisonPairInput(
        pair_id="cross-model-default-stage",
        description="Model changed without explicit trace.",
        baseline_meta=_base_meta(model="model-1", commit="a1"),
        candidate_meta=_base_meta(model="model-2", commit="b2"),
        reports=(
            ReportComparisonInput(
                report_id="r1",
                gold_tools=(GoldItem("g1", "tools", "PsExec"),),
                baseline_tools=(PredictedItem("p1", "tools", "PsExec"),),
                candidate_tools=(),
            ),
        ),
    )
    result = evaluate_comparison_pair(pair)
    assert result.reports[0].lost_attributions[0].first_drop_stage == "model_variation"


def test_one_to_one_matching_primary_vs_alias_and_collision() -> None:
    """Primary matches outrank aliases and one-to-one matching surfaces EMPIRE/EMPYRE collision."""
    gold = (
        GoldItem("g-empire", "tools", "EMPIRE"),
        GoldItem("g-empyre", "tools", "EMPYRE"),
        GoldItem("g-mimi", "tools", "Mimikatz", ("Mimi",)),
    )
    preds = (
        PredictedItem("p-merged", "tools", "EMPIRE", aliases=("EMPYRE",), source="llm"),
        PredictedItem("p-mimi-alias", "tools", "Mimi", source="dictionary"),
    )
    metrics, records = match_layer_one_to_one(preds, gold, "tools")
    assert metrics.tp == 2
    assert metrics.fp == 0
    assert metrics.fn == 1
    assert metrics.primary_matches == 1
    assert metrics.alias_matches == 1
    by_gold = {rec.gold_item_id: rec for rec in records}
    assert by_gold["g-empire"].match_kind == "primary"
    assert by_gold["g-mimi"].match_kind == "alias"
    assert "g-empyre" not in by_gold


def test_url_normalization_preserves_path_case() -> None:
    """Scheme and host are lowercased while URL path casing stays distinct."""
    a = normalize_item_value("HTTPS://CDN.Example.Test/Payload.bin", "iocs", "url")
    b = normalize_item_value("https://cdn.example.test/Payload.bin", "iocs", "url")
    c = normalize_item_value("https://cdn.example.test/payload.bin", "iocs", "url")
    assert a == b
    assert a != c


def test_all_first_drop_stages_and_breakdowns_covered_by_fixtures() -> None:
    """Synthetic suite exercises every stage, tool breakdown source, and IoC audit metric."""
    suite = run_recall_diagnostics(build_synthetic_recall_fixtures())

    total_stages = {stage: 0 for stage in FIRST_DROP_STAGES}
    for pair in suite.pairs:
        for stage, count in pair.stage_counts.items():
            total_stages[stage] += count
    for stage in FIRST_DROP_STAGES:
        assert total_stages[stage] >= 1, f"Expected synthetic coverage for stage {stage}"

    ctrl = next(p for p in suite.pairs if p.pair_id == "constant-model-controlled-1365")
    tb = ctrl.tool_breakdown
    assert tb.found_as_malware_1383_total == 4
    assert set(tb.found_as_malware_1383_by_source.keys()) == set(TOOL_MISS_SOURCES)
    for src in ("cyner", "spacy", "llm", "dictionary"):
        assert tb.found_as_malware_1383_by_source[src] == 1
    assert tb.absent_from_four_families_1378_total == 2
    assert tb.absent_from_four_families_1378_present_as_file_or_domain == 1
    assert tb.alias_merge_collision_1384_total == 1
    assert tb.collisions[0]["colliding_values"] == ["EMPIRE", "EMPYRE"]
    assert tb.collisions[0]["exported_object_value"] == "EMPIRE"

    ib = ctrl.ioc_breakdown
    assert ib.url_path_case_1390_total == 1
    assert ib.same_host_email_1391_total == 1
    assert ib.defanged_domain_ingestion_1392_total == 1
    assert ib.defanged_examples[0]["original_form"] == "c2[.]example[.]test"
    assert ib.defanged_examples[0]["ingested_form"] == "c2.example"
    assert ib.schemeless_url_path_1006_1033_lost == 1

    sl_base = ib.schemeless_url_path_audit["baseline"]
    sl_cand = ib.schemeless_url_path_audit["candidate"]
    assert sl_base["total"] == 6
    assert sl_base["extracted_ratio"] == "6/6"
    assert sl_base["pattern_valid_ratio"] == "5/6"
    assert sl_base["opencti_matched_ratio"] == "5/6"
    assert sl_cand["extracted_ratio"] == "5/6"
    assert sl_cand["pattern_valid_ratio"] == "3/6"
    assert sl_cand["opencti_matched_ratio"] == "2/6"

    rules_cand = ib.targeted_indicator_rule_1196_1278["candidate"]
    assert rules_cand["rule_1196_vendor_noise"]["removed"] == 4
    assert rules_cand["rule_1196_vendor_noise"]["recovered"] == 1
    assert rules_cand["rule_1196_vendor_noise"]["sent_to_review"] == 2
    assert rules_cand["rule_1278_example_domain"]["removed"] == 2

    ip_base = ib.ipv4_ambiguous_rejection_1226_1304["baseline"]
    ip_cand = ib.ipv4_ambiguous_rejection_1226_1304["candidate"]
    assert ip_base["valid_recall_ratio"] == "7/7"
    assert ip_base["ambiguous_rejection_ratio"] == "4/4"
    assert ip_cand["valid_recall_ratio"] == "6/7"
    assert ip_cand["ambiguous_rejection_ratio"] == "3/4"


def test_markdown_report_contains_required_sections_and_denominators() -> None:
    """Rendered Markdown report surfaces attribution status, ratios, and caveats."""
    suite = run_recall_diagnostics(build_synthetic_recall_fixtures())
    md = render_markdown_report(suite)
    assert "# Recall Regression Diagnostics (#1365)" in md
    assert "real_llm_executed=False" in md
    assert "non_attributable_cross_model" in md
    assert "constant_model_controlled" in md
    assert "found_as_malware_1383" in md
    assert "absent_from_four_families_1378" in md
    assert "alias_merge_collision_1384" in md
    assert "url_path_case_1390" in md
    assert "same_host_email_1391" in md
    assert "defanged_domain_ingestion_1392" in md
    assert "rule_1196_vendor_noise" in md
    assert "EMPIRE" in md and "EMPYRE" in md
    assert "5/6" in md and "6/7" in md


def test_json_round_trip_loader_and_validation(tmp_path: Path) -> None:
    """External JSON replay loads cleanly and rejects malformed inputs."""
    fixtures = build_synthetic_recall_fixtures()
    payload = {
        "source": "archived_1377_synthetic_copy",
        "real_llm_executed": False,
        "pairs": [pair.to_dict() for pair in fixtures],
    }
    valid_path = tmp_path / "valid.json"
    valid_path.write_text(json.dumps(payload), encoding="utf-8")
    loaded_pairs, source, real_llm = load_diagnostic_inputs_from_json(valid_path)
    assert source == "archived_1377_synthetic_copy"
    assert real_llm is False
    assert len(loaded_pairs) == 2

    invalid_path = tmp_path / "invalid.json"
    invalid_path.write_text(json.dumps({"pairs": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="non-empty"):
        load_diagnostic_inputs_from_json(invalid_path)

    with pytest.raises(ValueError, match="exceed"):
        IocAuditCounts(valid_ipv4_total=2, valid_ipv4_recalled=3)

    with pytest.raises(ValueError, match="first_drop_stage"):
        StageTrace(gold_item_id="x", first_drop_stage="unknown_stage")


def test_cli_flags_and_invalid_input(tmp_path: Path) -> None:
    """CLI supports --help, default, --json, --out-json, --out-md, and invalid input exit codes."""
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
    assert "# Recall Regression Diagnostics (#1365)" in default_proc.stdout

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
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
    assert out_json.is_file() and out_md.is_file()
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed

    # Replay via --input using serialized input payload.
    replay_in = tmp_path / "replay_in.json"
    replay_in.write_text(
        json.dumps(
            {
                "source": "replay_test",
                "real_llm_executed": False,
                "pairs": [p.to_dict() for p in build_synthetic_recall_fixtures()],
            }
        ),
        encoding="utf-8",
    )
    replay_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(replay_in), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert replay_proc.returncode == 0
    assert json.loads(replay_proc.stdout)["source"] == "replay_test"

    missing_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(tmp_path / "does_not_exist.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_proc.returncode != 0

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    bad_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--input", str(bad_json)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode != 0
