# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the GLiNER per-label calibration and windowing harness (#671)."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.gliner_calibration import (
    DEFAULT_ENTITY_TYPES_MAIN,
    LEGACY_ENTITY_TYPES_1_1_0,
    STAGE2E_BATCH_SIZE,
    STAGE2E_CHUNK_CHARS,
    STAGE2E_CHUNK_TOKENS,
    STAGE2E_DEFAULT_ENABLED,
    STAGE2E_DEFAULT_THRESHOLD,
    STAGE2E_FLAT_NER,
    STAGE2E_HIGH_PRECISION_SOURCES,
    STAGE2E_HIGH_PRECISION_TYPES,
    STAGE2E_LABEL_MAP,
    STAGE2E_MIN_CHUNK_CHARS,
    STAGE2E_MIN_VALUE_LENGTH,
    STAGE2E_MODEL_ID,
    STAGE2E_MODEL_TOKEN_LIMIT,
    STAGE2E_MULTI_LABEL,
    STAGE2E_NUMERIC_VERSION_PATTERN,
    STAGE2E_OVERLAP_CHARS,
    STAGE2E_OVERLAP_TOKENS,
    STAGE2E_UNREAD_WARN_RATIO,
    FilterConfig,
    GlinerCalibrationInput,
    GoldMention,
    RawPrediction,
    RunTelemetry,
    apply_filters,
    build_synthetic_gliner_fixtures,
    deduplicate_cross_window,
    evaluate_gliner_calibration,
    fit_threshold_adr0060,
    inventory_stage2e_settings,
    load_gliner_eval_input,
    match_one_to_one,
    parse_entity_types,
    render_markdown_report,
)

ROOT = Path(__file__).resolve().parent.parent
STAGE2E_PATH = ROOT / "pipeline" / "stage2e_gliner.py"
CLI_PATH = ROOT / "scripts" / "eval_gliner_calibration.py"


def _extract_stage2e_ast_info() -> tuple[dict[str, ast.AST], str]:
    """Parse pipeline/stage2e_gliner.py read-only without importing heavy deps."""
    source = STAGE2E_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(STAGE2E_PATH))
    assignments: dict[str, ast.AST] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assignments[target.id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            assignments[node.target.id] = node.value
    return assignments, source


def _call_default_value(node: ast.AST) -> object:
    """Extract the literal default argument from env_* helper calls in AST."""
    assert isinstance(node, ast.Call)
    for kw in node.keywords:
        if kw.arg == "default":
            return ast.literal_eval(kw.value)
    if len(node.args) >= 2:
        return ast.literal_eval(node.args[1])
    raise AssertionError(f"no default found in {ast.dump(node)}")


def test_stage2e_inventory_matches_pipeline_source_read_only() -> None:
    """Mirrored constants must match pipeline/stage2e_gliner.py exactly."""
    assignments, source = _extract_stage2e_ast_info()

    assert ast.literal_eval(assignments["_DEFAULT_ENTITY_TYPES"]) == DEFAULT_ENTITY_TYPES_MAIN
    assert ast.literal_eval(assignments["_OVERLAP_CHARS"]) == STAGE2E_OVERLAP_CHARS
    assert ast.literal_eval(assignments["_MODEL_TOKEN_LIMIT"]) == STAGE2E_MODEL_TOKEN_LIMIT
    assert _call_default_value(assignments["_GLINER_THRESHOLD"]) == STAGE2E_DEFAULT_THRESHOLD
    assert _call_default_value(assignments["_GLINER_ENABLED"]) == STAGE2E_DEFAULT_ENABLED
    assert _call_default_value(assignments["_CHUNK_CHARS"]) == STAGE2E_CHUNK_CHARS
    assert STAGE2E_MIN_CHUNK_CHARS == STAGE2E_CHUNK_CHARS // 4
    assert _call_default_value(assignments["_CHUNK_TOKENS"]) == STAGE2E_CHUNK_TOKENS
    assert _call_default_value(assignments["_OVERLAP_TOKENS"]) == STAGE2E_OVERLAP_TOKENS
    assert _call_default_value(assignments["_UNREAD_WARN_RATIO"]) == STAGE2E_UNREAD_WARN_RATIO
    assert _call_default_value(assignments["_BATCH_SIZE"]) == STAGE2E_BATCH_SIZE

    # _GLINER_MODEL_ID = os.getenv("GLINER_MODEL", "urchade/gliner_large-v2.1")
    model_call = assignments["_GLINER_MODEL_ID"]
    assert isinstance(model_call, ast.Call)
    assert ast.literal_eval(model_call.args[1]) == STAGE2E_MODEL_ID

    # _LABEL_MAP keys and EntityType member names match STAGE2E_LABEL_MAP.
    label_dict = assignments["_LABEL_MAP"]
    assert isinstance(label_dict, ast.Dict)
    parsed_labels = {
        ast.literal_eval(k): v.attr.lower()
        for k, v in zip(label_dict.keys, label_dict.values, strict=True)
        if k is not None and isinstance(v, ast.Attribute)
    }
    assert parsed_labels == STAGE2E_LABEL_MAP

    assert f"len(value) < {STAGE2E_MIN_VALUE_LENGTH}" in source
    assert STAGE2E_NUMERIC_VERSION_PATTERN in source
    assert f"flat_ner={STAGE2E_FLAT_NER}" in source
    assert f"multi_label={STAGE2E_MULTI_LABEL}" in source
    for src_name in STAGE2E_HIGH_PRECISION_SOURCES:
        assert f'"{src_name}"' in source
    assert STAGE2E_HIGH_PRECISION_TYPES == ("malware", "threat_actor")


def test_entity_types_main_vs_1_1_0_reference_recorded() -> None:
    """Harness records active main default alongside 1.1.0 reference setting."""
    inv_main = inventory_stage2e_settings(DEFAULT_ENTITY_TYPES_MAIN)
    inv_ref = inventory_stage2e_settings(LEGACY_ENTITY_TYPES_1_1_0)

    assert inv_main.active_entity_types == "identity,location,infrastructure"
    assert inv_main.active_labels == ("targeted sector", "targeted country", "attack infrastructure")
    assert inv_ref.active_entity_types == "identity,location"
    assert inv_ref.active_labels == ("targeted sector", "targeted country")

    accepted, unknown = parse_entity_types("identity, threat-actor, bogus_type")
    assert accepted == ("threat_actor", "identity")
    assert unknown == ("bogus_type",)

    result = evaluate_gliner_calibration(build_synthetic_gliner_fixtures())
    assert result.inventory.active_entity_types == "identity,location,infrastructure"
    assert result.reference_inventory.active_entity_types == "identity,location"


def test_one_to_one_matching_nested_acronym_homonym_and_cross_window_dedup() -> None:
    """Nested spans, acronyms, and homonyms stay distinct; cross-window dup collapses (#1711)."""
    gold = (
        GoldMention("d1", "targeted sector", "Central Bank of Freedonia", 0, 25, "dev", ("nested",)),
        GoldMention("d1", "targeted country", "Freedonia", 16, 25, "dev", ("nested",)),
        GoldMention("d1", "targeted sector", "ECB", 30, 33, "dev", ("acronym",)),
        GoldMention("d1", "targeted sector", "Delta", 50, 55, "dev", ("homonym",)),
        GoldMention("d1", "targeted sector", "Delta", 150, 155, "dev", ("homonym",)),
    )
    raw = (
        RawPrediction(
            "d1", "targeted sector", "Central Bank of Freedonia", 0.90, 0, 25,
            "w0", "token", "dev", "gliner_only", "b0",
        ),
        RawPrediction("d1", "targeted country", "Freedonia", 0.84, 16, 25, "w0", "token", "dev", "gliner_only", "b0"),
        RawPrediction("d1", "targeted sector", "ECB", 0.72, 30, 33, "w0", "token", "dev", "gliner_only", "b0"),
        # Homonyms at distinct offsets must remain separate.
        RawPrediction("d1", "targeted sector", "Delta", 0.81, 50, 55, "w0", "token", "dev", "gliner_only", "b0"),
        RawPrediction("d1", "targeted sector", "Delta", 0.79, 150, 155, "w1", "token", "dev", "gliner_only", "b1"),
        # Cross-window overlapping duplicate of first Delta (50..55) must collapse to one.
        RawPrediction("d1", "targeted sector", "Delta", 0.65, 50, 55, "w1", "token", "dev", "gliner_only", "b1"),
    )

    deduped, removed = deduplicate_cross_window(raw, enabled=True)
    assert removed == 1
    assert len(deduped) == 5

    # Without dedup, duplicate prediction becomes unmatched_pred (FP), never double-TP.
    raw_as_norm, _ = deduplicate_cross_window(raw, enabled=False)
    raw_pairs = match_one_to_one(gold, raw_as_norm)
    assert sum(1 for p in raw_pairs if p.match_kind == "exact") == 5
    assert sum(1 for p in raw_pairs if p.match_kind == "unmatched_pred") == 1

    # After dedup, strict one-to-one yields 5 exact hits and 0 FP.
    norm_pairs = match_one_to_one(gold, deduped)
    assert sum(1 for p in norm_pairs if p.match_kind == "exact") == 5
    assert sum(1 for p in norm_pairs if p.match_kind == "unmatched_pred") == 0
    assert sum(1 for p in norm_pairs if p.match_kind == "unmatched_gold") == 0


def test_empty_labels_batch_outputs_and_disabled_filter_equivalence() -> None:
    """Empty labels are tracked explicitly and disabled filters preserve every prediction."""
    fixture = build_synthetic_gliner_fixtures()
    disabled_kept, drops = apply_filters(fixture.predictions, FilterConfig.disabled())
    assert disabled_kept == list(fixture.predictions)
    assert sum(drops.values()) == 0

    enabled_kept, enabled_drops = apply_filters(fixture.predictions, FilterConfig())
    assert enabled_drops["empty_label"] == 1
    assert enabled_drops["min_length"] == 1
    assert enabled_drops["numeric_version"] == 1
    assert len(enabled_kept) == len(fixture.predictions) - 3

    result = evaluate_gliner_calibration(fixture)
    assert result.empty_label_count == 1
    assert dict(result.disabled_filter_check)["exact_preservation"] is True

    # Multiple batches are preserved in merged cross-window normalized predictions.
    deduped, _ = deduplicate_cross_window(fixture.predictions, enabled=True)
    merged = [p for p in deduped if p.raw_count > 1]
    assert merged
    assert any(len(p.batch_ids) >= 2 for p in merged)


def test_pr_curves_zero_support_handoff_and_windowing_isolation() -> None:
    """PR curves compare before/after norm, sparse/zero support hand off to #672, and windowing is isolated."""
    result = evaluate_gliner_calibration(build_synthetic_gliner_fixtures())
    by_label = {item.label: item for item in result.per_label}

    sector = by_label["targeted sector"]
    assert sector.threshold_fit.no_defensible_threshold is False
    assert sector.threshold_fit.learned_threshold is not None
    assert sector.cross_window_dedup_dropped == 1
    # Before normalization has an extra FP at threshold 0.40 from cross-window overlap.
    before_04 = next(p for p in sector.pr_curve_before_norm if p.threshold == 0.4)
    after_04 = next(p for p in sector.pr_curve_after_norm if p.threshold == 0.4)
    assert before_04.fp > after_04.fp
    assert before_04.tp == after_04.tp

    campaign = by_label["attack campaign"]
    assert campaign.support_train == 0
    assert campaign.threshold_fit.no_defensible_threshold is True
    assert campaign.threshold_fit.handoff_issue == "#672"
    assert campaign.threshold_fit.precision_ci.lower is None
    assert campaign.threshold_fit.recall_ci.lower is None

    infra = by_label["attack infrastructure"]
    assert infra.threshold_fit.no_defensible_threshold is True
    assert infra.threshold_fit.handoff_issue == "#672"
    assert "attack campaign" in result.handoff_672_labels
    assert "attack infrastructure" in result.handoff_672_labels

    # Char vs token and gliner_only vs stix_bundle appear as distinct rows at threshold 0.40.
    combos = {(r.window_mode, r.fusion_scope, r.split): r for r in result.windowing_comparison}
    char_dev = combos[("char", "gliner_only", "dev")]
    token_dev = combos[("token", "gliner_only", "dev")]
    bundle_dev = combos[("token", "stix_bundle", "dev")]
    assert char_dev.threshold == token_dev.threshold == bundle_dev.threshold == 0.40
    assert token_dev.peak_memory_mib is None  # unavailable
    assert token_dev.truncated_chunks == 0    # measured zero
    assert token_dev.unread_ratio == 0.0
    assert char_dev.truncated_chunks == 2
    with pytest.raises(ValueError, match="latency_ms"):
        RunTelemetry("token", "gliner_only", "dev", latency_ms=-1.0)


def test_adr0060_refuses_internal_holdout_and_dev_fit() -> None:
    """ADR-0060 strictly refuses fitting thresholds on internal holdout or dev."""
    with pytest.raises(ValueError, match="internal"):
        fit_threshold_adr0060("targeted sector", (), 6, fit_split="internal", eval_split="dev")

    with pytest.raises(ValueError, match="train"):
        fit_threshold_adr0060("targeted sector", (), 6, fit_split="dev", eval_split="internal")

    with pytest.raises(ValueError, match="internal"):
        GlinerCalibrationInput(
            gold_mentions=(),
            predictions=(),
            fit_split="internal",
            eval_split="dev",
        )

    # evaluate_internal=True only evaluates the frozen train-learned threshold.
    result = evaluate_gliner_calibration(build_synthetic_gliner_fixtures(), evaluate_internal=True)
    sector = next(item for item in result.per_label if item.label == "targeted sector")
    assert sector.internal_holdout_evaluated is True
    assert sector.internal_metrics_at_threshold is not None
    assert sector.threshold_fit.fit_split == "train"


def test_json_round_trip_and_markdown_rendering(tmp_path: Path) -> None:
    """Input JSON round-trips cleanly and Markdown distinguishes N/A from 0."""
    fixture = build_synthetic_gliner_fixtures()
    input_path = tmp_path / "input.json"
    input_path.write_text(json.dumps(fixture.to_dict(), indent=2), encoding="utf-8")

    loaded = load_gliner_eval_input(input_path)
    result = evaluate_gliner_calibration(loaded)
    md = render_markdown_report(result)

    assert "real_llm_executed=False" in md
    assert "real_gliner_executed=False" in md
    assert "no_defensible_threshold" in md
    assert "identity,location,infrastructure" in md
    assert "identity,location" in md
    assert "| `token` | `gliner_only` | `dev` |" in md
    assert " N/A | 0.0000 | 0 |" in md


def test_cli_modes_and_invalid_input(tmp_path: Path) -> None:
    """CLI supports --help, default, --json, --out-json, --out-md, and rejects invalid input."""
    help_proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--input" in help_proc.stdout
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    default_proc = subprocess.run(
        [sys.executable, str(CLI_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert default_proc.returncode == 0
    assert "Per-Label Calibration" in default_proc.stdout

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
    json_proc = subprocess.run(
        [
            sys.executable,
            str(CLI_PATH),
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
    assert parsed["real_gliner_executed"] is False
    assert parsed["real_llm_executed"] is False
    assert out_json.is_file()
    assert out_md.is_file()

    bad_input = tmp_path / "bad.json"
    bad_input.write_text(
        json.dumps({"gold_mentions": [], "predictions": [], "fit_split": "internal"}),
        encoding="utf-8",
    )
    bad_proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "--input", str(bad_input)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode == 2
    assert "internal" in bad_proc.stderr
