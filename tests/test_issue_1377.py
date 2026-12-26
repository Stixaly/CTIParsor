# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the shipped-config measurement manifest and drift checker (#1377)."""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from evaluation.shipped_config_manifest import (
    CONSUMING_ISSUES,
    DEFAULT_DOWNSTREAM_HANDOFF_NOTES,
    PROVENANCE_DEV_RUN,
    PROVENANCE_EXECUTED_IMAGE,
    PROVENANCE_RELEASE_BUILD,
    SHIPPED_DEFAULT_PROFILE,
    STAGE_STATUS_DISABLED_BY_CONFIG,
    STAGE_STATUS_ENABLED,
    STAGE_STATUS_MODEL_UNAVAILABLE,
    STAGE_STATUS_SKIPPED,
    ModelIdentity,
    StageExecutionState,
    build_synthetic_shipped_config_fixtures,
    check_config_drift,
    compare_manifests,
    compute_reference_manifest_id,
    evaluate_manifests,
    load_manifest_input,
    render_markdown_report,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "check_shipped_eval_config.py"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI_SCRIPT), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_shipped_default_profile_matches_repo_decisions() -> None:
    profile = SHIPPED_DEFAULT_PROFILE
    assert profile.cyner_enabled is False
    assert profile.spacy_model_present_in_image is False
    assert profile.gliner_enabled is True
    assert profile.gliner_entity_types == ("identity", "infrastructure", "location")
    assert profile.stage3t_enabled is False
    assert profile.stage3doc_enabled is True
    assert profile.vision_provider == "auto"
    assert profile.cve_enrichment_enabled is False
    assert profile.cve_cache_state == "disabled_by_config"
    assert profile.llm_provider_default == "anthropic"
    assert profile.qualified_llm_provider == "vllm"
    assert profile.qualified_llm_model == "Inferact/Qwen3.8-27B-NVFP4"
    assert profile.qualified_llm_quantization == "NVFP4"
    expected_map = profile.expected_stage_status_map()
    assert expected_map["2"] == STAGE_STATUS_MODEL_UNAVAILABLE
    assert expected_map["2d"] == STAGE_STATUS_DISABLED_BY_CONFIG
    assert expected_map["2e"] == STAGE_STATUS_ENABLED
    assert expected_map["3t"] == STAGE_STATUS_DISABLED_BY_CONFIG


def test_clean_synthetic_shipped_manifest_has_no_drift_but_is_not_qualified() -> None:
    shipped, _ = build_synthetic_shipped_config_fixtures()
    drift = check_config_drift(shipped)
    assert drift.drift_detected is False
    assert drift.has_errors is False
    assert drift.error_count == 0
    assert drift.warning_count == 0
    assert drift.skipped_stages_not_valid_ablations == ()
    assert drift.qualified_eligible is False
    assert "non_real_llm_excluded_by_qualified_summary_policy" in drift.qualification_exclusion_reasons


def test_cyner_spacy_drift_is_detected_with_errors_and_dev_run_warning() -> None:
    _, drift_run = build_synthetic_shipped_config_fixtures()
    drift = check_config_drift(drift_run)
    assert drift.drift_detected is True
    assert drift.has_errors is True
    fields = {item.field: item.severity for item in drift.findings}
    assert fields["effective_flags.stage2d_cyner_enabled"] == "error"
    assert fields["effective_flags.stage2_spacy_model_present"] == "error"
    assert fields["stage_states.2d"] == "error"
    assert fields["stage_states.2"] == "error"
    assert fields["image_digest"] == "warning"


def test_vision_cache_3doc_and_model_drift_classification() -> None:
    shipped, _ = build_synthetic_shipped_config_fixtures()
    mutated = replace(
        shipped,
        effective_flags=replace(
            shipped.effective_flags,
            stage1f_vision_provider="none",
            stage2f_cve_enrichment_enabled=True,
            stage2f_cve_cache_state="available",
        ),
        cve_cache_state="available",
        stage3doc_status="failed",
        model=ModelIdentity(
            provider="vllm",
            model_id="qwen4-35b-a3b",
            revision="r2",
            quantization="FP8",
        ),
    )
    drift = check_config_drift(mutated)
    by_field = {item.field: item.severity for item in drift.findings}
    assert by_field["effective_flags.stage1f_vision_provider"] == "error"
    assert by_field["effective_flags.stage2f_cve_enrichment_enabled"] == "warning"
    assert by_field["cve_cache_state"] == "warning"
    assert by_field["stage3doc_status"] == "error"
    assert by_field["model.model_id"] == "warning"
    assert by_field["model.quantization"] == "warning"


def test_disabled_vs_model_unavailable_vs_skipped_and_ablation_validity() -> None:
    enabled = StageExecutionState(stage_id="2e", status=STAGE_STATUS_ENABLED)
    disabled = StageExecutionState(stage_id="2d", status=STAGE_STATUS_DISABLED_BY_CONFIG)
    unavailable = StageExecutionState(stage_id="2", status=STAGE_STATUS_MODEL_UNAVAILABLE)
    skipped = StageExecutionState(stage_id="2d", status=STAGE_STATUS_SKIPPED, reason="timeout")

    assert enabled.is_valid_ablation() is True
    assert disabled.is_valid_ablation() is True
    assert unavailable.is_valid_ablation() is False
    assert skipped.is_valid_ablation() is False

    shipped, _ = build_synthetic_shipped_config_fixtures()
    new_states = tuple(
        skipped if state.stage_id == "2d" else state for state in shipped.stage_states
    )
    with_skipped = replace(shipped, stage_states=new_states)
    drift = check_config_drift(with_skipped)
    assert drift.has_errors is True
    assert drift.skipped_stages_not_valid_ablations == ("2d",)
    assert any(
        item.category == "ablation_validity" and "NOT a valid ablation" in item.message
        for item in drift.findings
    )


def test_provenance_and_mock_model_qualification_guards() -> None:
    shipped, _ = build_synthetic_shipped_config_fixtures()

    real_exec = replace(shipped, real_llm_executed=True, provenance_kind=PROVENANCE_EXECUTED_IMAGE)
    assert real_exec.is_qualified_eligible() is True
    assert check_config_drift(real_exec).qualified_eligible is True

    mock_model = replace(
        real_exec,
        model=ModelIdentity(provider="vllm", model_id="mock-qwen-simulated"),
    )
    assert mock_model.is_qualified_eligible() is False
    assert "mock_llm_not_qualified" in mock_model.qualification_exclusion_reasons()

    release_meta = replace(real_exec, provenance_kind=PROVENANCE_RELEASE_BUILD)
    assert release_meta.is_qualified_eligible() is False
    assert "release_build_metadata_not_executed_run" in release_meta.qualification_exclusion_reasons()

    missing_digest = replace(real_exec, image_digest="")
    drift = check_config_drift(missing_digest)
    assert any(item.field == "image_digest" and item.severity == "error" for item in drift.findings)

    dev_run_no_digest = replace(real_exec, provenance_kind=PROVENANCE_DEV_RUN, image_digest="")
    dev_drift = check_config_drift(dev_run_no_digest)
    assert any(
        item.field == "image_digest" and item.severity == "warning" for item in dev_drift.findings
    )


def test_compare_manifests_isolation_guards() -> None:
    shipped, drift_run = build_synthetic_shipped_config_fixtures()

    same = compare_manifests(shipped, shipped)
    assert same.comparison_kind == "shipped_reproduction"
    assert same.model_changed is False
    assert same.annotations_changed is False
    assert same.isolated_comparison is True
    assert same.changed_stage_flags == ()

    controlled = compare_manifests(shipped, drift_run)
    assert controlled.comparison_kind == "isolated_ablation"
    assert controlled.model_changed is False
    assert controlled.annotations_changed is False
    assert controlled.isolated_comparison is True
    assert "stage2d_cyner_enabled" in controlled.changed_stage_flags
    assert "stage2_spacy_model_present" in controlled.changed_stage_flags

    model_changed = compare_manifests(
        shipped,
        replace(drift_run, model=ModelIdentity(provider="vllm", model_id="other-model")),
    )
    assert model_changed.model_changed is True
    assert model_changed.isolated_comparison is False
    assert model_changed.comparison_kind == "confounded_comparison"

    ann_changed = compare_manifests(
        shipped,
        replace(drift_run, annotations_version="gold-v3-synth"),
    )
    assert ann_changed.annotations_changed is True
    assert ann_changed.isolated_comparison is False

    skipped_states = tuple(
        StageExecutionState(stage_id="2d", status=STAGE_STATUS_SKIPPED, reason="missing")
        if s.stage_id == "2d"
        else s
        for s in drift_run.stage_states
    )
    skipped_comp = compare_manifests(shipped, replace(drift_run, stage_states=skipped_states))
    assert skipped_comp.isolated_comparison is False
    assert skipped_comp.skipped_stage_ids == ("2d",)


def test_reference_manifest_id_is_deterministic_and_reusable() -> None:
    shipped, drift_run = build_synthetic_shipped_config_fixtures()
    id_a = compute_reference_manifest_id(shipped)
    id_b = compute_reference_manifest_id(replace(shipped, notes=("different note only",)))
    id_c = compute_reference_manifest_id(drift_run)

    assert id_a.startswith("manifest-")
    assert len(id_a) == len("manifest-") + 16
    assert id_a == id_b
    assert id_a != id_c
    assert shipped.reference_manifest_id == id_a
    assert CONSUMING_ISSUES == ("#1365", "#1366", "#1424", "#1435")


def test_downstream_handoff_tracks_synthetic_only_prs() -> None:
    by_pr = {entry.pr_number: entry for entry in DEFAULT_DOWNSTREAM_HANDOFF_NOTES}
    assert set(by_pr) == {"#1707", "#1708", "#1710"}
    assert by_pr["#1707"].issue_number == "#1365"
    assert by_pr["#1708"].issue_number == "#971"
    assert by_pr["#1710"].issue_number == "#1366"
    for entry in DEFAULT_DOWNSTREAM_HANDOFF_NOTES:
        assert entry.evidence_scope == "synthetic_offline_fixture_only"
        assert entry.real_llm_executed is False


def test_zero_vs_missing_call_counts_and_markdown_json_rendering(tmp_path: Path) -> None:
    shipped, _ = build_synthetic_shipped_config_fixtures()
    with_null = replace(
        shipped,
        usage_call_counts=(("llm_extract", 12), ("vision_1f", 0), ("llm_3doc", None)),
    )
    in_path = tmp_path / "manifest.json"
    in_path.write_text(json.dumps(with_null.to_dict()), encoding="utf-8")

    loaded = load_manifest_input(in_path)
    assert len(loaded) == 1
    counts = loaded[0].usage_call_counts_dict()
    assert counts["vision_1f"] == 0
    assert counts["llm_3doc"] is None

    result = evaluate_manifests(in_path)
    md = render_markdown_report(result)
    assert "# Shipped-Config Measurement Manifest & Drift Report (#1377)" in md
    assert "`vision_1f`=0" in md
    assert "`llm_3doc`=unavailable" in md
    assert "#1707" in md and "#1708" in md and "#1710" in md


def test_cli_help_default_json_outputs_and_strict_drift(tmp_path: Path) -> None:
    help_proc = _run_cli("--help")
    assert help_proc.returncode == 0
    assert "--strict-drift" in help_proc.stdout
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout

    default_proc = _run_cli()
    assert default_proc.returncode == 0
    assert "synth-shipped-default-1377" in default_proc.stdout
    assert "synth-cyner-spacy-drift-1377" in default_proc.stdout

    strict_proc = _run_cli("--strict-drift")
    assert strict_proc.returncode == 2

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "out.md"
    json_proc = _run_cli("--json", "--out-json", str(out_json), "--out-md", str(out_md))
    assert json_proc.returncode == 0
    parsed = json.loads(json_proc.stdout)
    assert parsed["schema_version"] == "ctiparsor-shipped-config-manifest/1"
    assert parsed["real_llm_executed"] is False
    assert parsed["any_drift_detected"] is True
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed
    assert "# Shipped-Config Measurement Manifest & Drift Report (#1377)" in out_md.read_text(
        encoding="utf-8"
    )

    clean_manifest, _ = build_synthetic_shipped_config_fixtures()
    clean_file = tmp_path / "clean.json"
    clean_file.write_text(json.dumps(clean_manifest.to_dict()), encoding="utf-8")
    clean_strict = _run_cli("--input", str(clean_file), "--strict-drift")
    assert clean_strict.returncode == 0

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    bad_proc = _run_cli("--input", str(bad_file))
    assert bad_proc.returncode == 1
    assert "error:" in bad_proc.stderr

    missing_proc = _run_cli("--input", str(tmp_path / "does_not_exist.json"))
    assert missing_proc.returncode == 1
    assert "error:" in missing_proc.stderr


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"run_id": "x"},
        {"manifests": []},
        {
            "run_id": "x",
            "commit": "abc1234",
            "provenance_kind": "unknown_kind",
            "real_llm_executed": False,
            "model": {"provider": "vllm", "model_id": "m"},
            "stage_states": [],
            "effective_flags": {},
            "cve_cache_state": "disabled_by_config",
            "stage3doc_status": "ran",
            "hashes": {},
            "annotations_version": "v1",
        },
    ],
)
def test_load_manifest_input_rejects_invalid_schemas(
    tmp_path: Path, bad_payload: dict[str, object]
) -> None:
    bad_path = tmp_path / "invalid.json"
    bad_path.write_text(json.dumps(bad_payload), encoding="utf-8")
    with pytest.raises(ValueError):
        load_manifest_input(bad_path)
