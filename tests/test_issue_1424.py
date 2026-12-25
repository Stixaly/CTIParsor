"""Tests for the offline stage ablation matrix model and CLI harness (#1424)."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.ablation_matrix import (
    ABLATION_SCHEMA_VERSION,
    DEFAULT_STAGE_INVENTORY,
    DISABLEABLE_STAGES,
    EVALUATION_SOURCE,
    NON_DISABLEABLE_INVARIANTS,
    AblationVariantInput,
    ComentionAuditMetrics,
    StageExecutionObservation,
    StageInventoryEntry,
    build_ablation_matrix,
    compute_layer_delta,
    default_synthetic_ablation_inputs,
    render_ablation_matrix_markdown,
    summarize_baseline_variability,
    validate_ablation_variant,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MODULE_PATH = REPO_ROOT / "evaluation" / "ablation_matrix.py"
CLI_PATH = REPO_ROOT / "scripts" / "run_ablation_matrix.py"


def _obs(
    stage_id: str,
    *,
    ran: bool = True,
    status: str = "ran",
    cache_reused: bool = False,
    cache_compatible: bool = True,
    duration_ms: float = 10.0,
    llm_calls: int = 0,
    peak_memory_mib: float = 512.0,
) -> StageExecutionObservation:
    return StageExecutionObservation(
        stage_id=stage_id,
        ran=ran,
        status=status,
        cache_reused=cache_reused,
        cache_compatible=cache_compatible,
        duration_ms=duration_ms,
        llm_calls=llm_calls,
        peak_memory_mib=peak_memory_mib,
    )


def _baseline_and_variant_base() -> tuple[AblationVariantInput, list[StageExecutionObservation]]:
    baseline_runs, _ = default_synthetic_ablation_inputs()
    baseline = baseline_runs[0]
    exec_report = list(baseline.execution_report)
    return baseline, exec_report


def test_module_is_pure_stdlib_and_defines_no_error_classes() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    error_classes = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert error_classes == []

    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".", 1)[0])
    assert imported_roots <= set(sys.stdlib_module_names)


def test_inventory_disables_zero_stages_by_default_and_separates_4b_passes() -> None:
    assert all(entry.default_enabled is True for entry in DEFAULT_STAGE_INVENTORY)
    disableable_ids = {entry.stage_id for entry in DISABLEABLE_STAGES}
    assert disableable_ids == {
        "2b_gazetteer",
        "2c_ttp_semantic",
        "2d_cyner",
        "2e_gliner",
        "3d_verify",
        "3doc_relations",
        "4b_reference_edges",
        "4b_comention_marking",
    }
    by_id = {entry.stage_id: entry for entry in DISABLEABLE_STAGES}
    assert "#666" in by_id["4b_reference_edges"].references
    assert "#1035" in by_id["4b_reference_edges"].references
    assert "#667" in by_id["4b_comention_marking"].references
    assert "#1174" in by_id["4b_comention_marking"].references
    assert "ADR-0135" in by_id["4b_comention_marking"].references
    assert "ADR-0101" in by_id["4b_comention_marking"].references
    assert "ADR-0060" in by_id["4b_comention_marking"].references


@pytest.mark.parametrize("invariant_id", NON_DISABLEABLE_INVARIANTS)
def test_non_disableable_invariants_are_rejected(invariant_id: str) -> None:
    baseline, _ = _baseline_and_variant_base()
    obs = tuple(
        _obs(o.stage_id, ran=(o.stage_id != invariant_id), status="skipped" if o.stage_id == invariant_id else "ran")
        for o in baseline.execution_report
    )
    variant = AblationVariantInput(
        variant_id=f"drop-{invariant_id}",
        disabled_stages=(invariant_id,),
        split=baseline.split,
        document_set_id=baseline.document_set_id,
        model_id=baseline.model_id,
        settings_fingerprint=baseline.settings_fingerprint,
        execution_report=obs,
        layer_counts=baseline.layer_counts,
        stage_cost_ms=baseline.stage_cost_ms,
        total_cost_ms=baseline.total_cost_ms,
        total_llm_calls=baseline.total_llm_calls,
        peak_memory_mib=baseline.peak_memory_mib,
    )
    valid, reason = validate_ablation_variant(baseline, variant)
    assert valid is False
    assert reason == f"non_disableable_invariant:{invariant_id}"


def test_dependency_violation_is_rejected() -> None:
    baseline, _ = _baseline_and_variant_base()
    custom_inventory = (
        StageInventoryEntry("stage1_ingestion", False, True, (), "req", ()),
        StageInventoryEntry("stage2_regex_iocs", False, True, (), "req", ()),
        StageInventoryEntry("stage3b_quote_validation", False, True, (), "req", ()),
        StageInventoryEntry("stage5_stix_validation", False, True, (), "req", ()),
        StageInventoryEntry("security_egress_guards", False, True, (), "req", ()),
        StageInventoryEntry("2c_ttp_semantic", True, True, ("stage1_ingestion",), None, ()),
        StageInventoryEntry("3d_verify", True, True, ("2c_ttp_semantic",), None, ()),
    )
    obs = tuple(
        _obs(
            o.stage_id,
            ran=(o.stage_id != "2c_ttp_semantic"),
            status="skipped" if o.stage_id == "2c_ttp_semantic" else "ran",
        )
        for o in baseline.execution_report
    )
    variant = AblationVariantInput(
        variant_id="drop-2c-breaks-3d",
        disabled_stages=("2c_ttp_semantic",),
        split=baseline.split,
        document_set_id=baseline.document_set_id,
        model_id=baseline.model_id,
        settings_fingerprint=baseline.settings_fingerprint,
        execution_report=obs,
        layer_counts=baseline.layer_counts,
        stage_cost_ms=baseline.stage_cost_ms,
        total_cost_ms=baseline.total_cost_ms,
        total_llm_calls=baseline.total_llm_calls,
        peak_memory_mib=baseline.peak_memory_mib,
    )
    valid, reason = validate_ablation_variant(baseline, variant, custom_inventory)
    assert valid is False
    assert reason == "dependency_violated:3d_verify_requires_2c_ttp_semantic"


def test_execution_report_catches_flag_off_when_stage_actually_ran() -> None:
    baseline, _ = _baseline_and_variant_base()
    # Claim 2e_gliner is disabled, but execution report says ran=True.
    variant = AblationVariantInput(
        variant_id="lying-flag-2e",
        disabled_stages=("2e_gliner",),
        split=baseline.split,
        document_set_id=baseline.document_set_id,
        model_id=baseline.model_id,
        settings_fingerprint=baseline.settings_fingerprint,
        execution_report=baseline.execution_report,
        layer_counts=baseline.layer_counts,
        stage_cost_ms=baseline.stage_cost_ms,
        total_cost_ms=baseline.total_cost_ms,
        total_llm_calls=baseline.total_llm_calls,
        peak_memory_mib=baseline.peak_memory_mib,
    )
    valid, reason = validate_ablation_variant(baseline, variant)
    assert valid is False
    assert reason == "disabled_stage_actually_ran:2e_gliner"


def test_incompatible_cache_and_mismatched_metadata_are_rejected() -> None:
    baseline, _ = _baseline_and_variant_base()
    bad_cache_obs = tuple(
        _obs(
            o.stage_id,
            ran=(o.stage_id != "2d_cyner"),
            status="skipped" if o.stage_id == "2d_cyner" else "ran",
            cache_reused=(o.stage_id == "2c_ttp_semantic"),
            cache_compatible=(o.stage_id != "2c_ttp_semantic"),
        )
        for o in baseline.execution_report
    )
    clean_obs = tuple(
        _obs(o.stage_id, ran=(o.stage_id != "2d_cyner"), status="skipped" if o.stage_id == "2d_cyner" else "ran")
        for o in baseline.execution_report
    )

    def _make(**overrides: object) -> AblationVariantInput:
        base_kwargs: dict[str, object] = {
            "variant_id": "v",
            "disabled_stages": ("2d_cyner",),
            "split": baseline.split,
            "document_set_id": baseline.document_set_id,
            "model_id": baseline.model_id,
            "settings_fingerprint": baseline.settings_fingerprint,
            "execution_report": clean_obs,
            "layer_counts": baseline.layer_counts,
            "stage_cost_ms": baseline.stage_cost_ms,
            "total_cost_ms": baseline.total_cost_ms,
            "total_llm_calls": baseline.total_llm_calls,
            "peak_memory_mib": baseline.peak_memory_mib,
        }
        base_kwargs.update(overrides)
        return AblationVariantInput(**base_kwargs)  # type: ignore[arg-type]

    assert validate_ablation_variant(baseline, _make(execution_report=bad_cache_obs)) == (
        False,
        "incompatible_cache:2c_ttp_semantic",
    )
    assert validate_ablation_variant(baseline, _make(document_set_id="other-docs")) == (
        False,
        f"document_set_mismatch:{baseline.document_set_id}_vs_other-docs",
    )
    assert validate_ablation_variant(baseline, _make(model_id="other-model")) == (
        False,
        f"model_mismatch:{baseline.model_id}_vs_other-model",
    )
    assert validate_ablation_variant(baseline, _make(settings_fingerprint="other-fp")) == (
        False,
        "settings_fingerprint_mismatch",
    )
    assert validate_ablation_variant(baseline, _make(split="reference")) == (
        False,
        "split_mismatch:dev_vs_reference",
    )
    assert validate_ablation_variant(baseline, _make(split="test")) == (
        False,
        "invalid_split:test",
    )


def test_single_stage_isolation_is_enforced_when_requested() -> None:
    baseline, _ = _baseline_and_variant_base()
    obs_two_off = tuple(
        _obs(
            o.stage_id,
            ran=o.stage_id not in {"2d_cyner", "2e_gliner"},
            status="skipped" if o.stage_id in {"2d_cyner", "2e_gliner"} else "ran",
        )
        for o in baseline.execution_report
    )
    variant = AblationVariantInput(
        variant_id="two-off",
        disabled_stages=("2d_cyner", "2e_gliner"),
        split=baseline.split,
        document_set_id=baseline.document_set_id,
        model_id=baseline.model_id,
        settings_fingerprint=baseline.settings_fingerprint,
        execution_report=obs_two_off,
        layer_counts=baseline.layer_counts,
        stage_cost_ms=baseline.stage_cost_ms,
        total_cost_ms=baseline.total_cost_ms,
        total_llm_calls=baseline.total_llm_calls,
        peak_memory_mib=baseline.peak_memory_mib,
    )
    assert validate_ablation_variant(baseline, variant, require_single_stage=True) == (
        False,
        "single_stage_isolation_violated:disabled_count=2",
    )
    assert validate_ablation_variant(baseline, variant, require_single_stage=False) == (True, None)


def test_compute_layer_delta_and_edge_cases() -> None:
    m = compute_layer_delta(
        "relations",
        {"tp": 10, "fp": 5, "fn": 5},
        {"tp": 8, "fp": 2, "fn": 7, "tp_gained": 1, "tp_lost": 3},
    )
    assert m.layer == "relations"
    assert m.tp == 8 and m.fp == 2 and m.fn == 7
    assert m.tp_gained == 1 and m.tp_lost == 3
    assert m.precision == 0.8
    assert m.recall == 0.5333
    assert m.f1 == 0.64
    assert m.review_load == 10

    zero = compute_layer_delta("ttps", {"tp": 0, "fp": 0, "fn": 0}, {"tp": 0, "fp": 0, "fn": 0})
    assert zero.precision == 0.0 and zero.recall == 0.0 and zero.f1 == 0.0

    with pytest.raises(ValueError, match="non-negative integer"):
        compute_layer_delta("ttps", {"tp": -1, "fp": 0, "fn": 0}, {"tp": 0, "fp": 0, "fn": 0})


def test_baseline_variability_and_matrix_report_structure() -> None:
    baseline_runs, variants = default_synthetic_ablation_inputs()
    variability = summarize_baseline_variability(baseline_runs)
    assert variability.runs_count == 2
    assert variability.f1_spread >= 0.0
    assert variability.f1_min <= variability.f1_mean <= variability.f1_max
    assert variability.cost_spread_ms == 18.0

    with pytest.raises(ValueError, match="at least one run"):
        summarize_baseline_variability(())

    report = build_ablation_matrix(baseline_runs, variants)
    assert report.schema_version == ABLATION_SCHEMA_VERSION
    assert report.source == EVALUATION_SOURCE
    assert report.real_llm_executed is False
    assert report.baseline_variant_id == "baseline-dev-r1"

    by_id = {v.variant_id: v for v in report.variants}
    assert by_id["ablate-4b_reference_edges"].valid_comparison is True
    assert by_id["ablate-4b_comention_marking"].valid_comparison is True
    audit = by_id["ablate-4b_comention_marking"].comention_audit
    assert isinstance(audit, ComentionAuditMetrics)
    assert audit.unmarked_inferences == 12
    assert audit.missing_annotation_count == 4

    assert by_id["ablate-2c_ttp_semantic-stale-cache"].valid_comparison is False
    assert by_id["ablate-2c_ttp_semantic-stale-cache"].exclusion_reason == "incompatible_cache:3doc_relations"
    assert by_id["ablate-2c_ttp_semantic-stale-cache"].delta_total_cost_ms is None

    assert by_id["ablate-stage3b_quote_validation"].valid_comparison is False
    assert by_id["ablate-stage3b_quote_validation"].exclusion_reason == (
        "non_disableable_invariant:stage3b_quote_validation"
    )

    assert by_id["ablate-3doc_relations-unmeasurable"].valid_comparison is False
    assert by_id["ablate-3doc_relations-unmeasurable"].exclusion_reason == "missing_gold_annotations:#933"
    assert len(report.unmeasurable_cases) == 3

    payload = json.loads(json.dumps(report.to_dict()))
    assert payload["schema_version"] == ABLATION_SCHEMA_VERSION
    assert payload["real_llm_executed"] is False
    md = render_ablation_matrix_markdown(report)
    assert "real_llm_executed=False" in md
    assert "ablate-4b_reference_edges" in md
    assert "ablate-4b_comention_marking" in md


def test_cli_help_json_and_file_outputs(tmp_path: Path) -> None:
    help_proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "--help"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "--json" in help_proc.stdout
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    out_json = tmp_path / "matrix.json"
    out_md = tmp_path / "matrix.md"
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
        check=True,
    )
    data = json.loads(json_proc.stdout)
    assert data["schema_version"] == ABLATION_SCHEMA_VERSION
    assert data["real_llm_executed"] is False
    assert json.loads(out_json.read_text(encoding="utf-8")) == data
    assert "### Variant Deltas" in out_md.read_text(encoding="utf-8")

    md_proc = subprocess.run(
        [sys.executable, str(CLI_PATH)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "### Baseline Variability" in md_proc.stdout
    assert "real_llm_executed=False" in md_proc.stdout
