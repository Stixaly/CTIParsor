# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Shipped-config measurement manifest and drift checker (#1377).

This module is pure stdlib and runs offline on either:

* the bundled synthetic offline fixture pair returned by
  :func:`build_synthetic_shipped_config_fixtures`
  (``real_llm_executed=False``), or
* a JSON manifest or manifest bundle loaded by :func:`load_manifest_input`.

Design invariants:

* **Shipped default profile.** :data:`SHIPPED_DEFAULT_PROFILE` captures the
  repository's effective shipped configuration: Stage 2d (CyNER) disabled by
  default (ADR-0099), spaCy language model absent from the default Docker
  image, Stage 2e (GLiNER) enabled with ``GLINER_ENTITY_TYPES`` set to
  ``("identity", "location", "infrastructure")`` (ADR-0098 / #977), Stage 3t
  disabled by default (ADR-0121), Stage 1f vision set to ``auto``, Stage 2f
  CVE enrichment disabled by default, and Stage 3doc enabled (#1403).
* **Execution-status semantics.** Stages distinguish ``enabled``,
  ``disabled_by_config``, ``model_unavailable``, and ``skipped``. A
  ``skipped`` stage is **never** a valid ablation.
* **Provenance and qualification guard.** Runs distinguish ``release_build``,
  ``executed_image``, and ``dev_run``. Any run with
  ``real_llm_executed=False`` or a mock/fake/stub/simulated model identifier
  is excluded from qualified release results per
  ``docs/eval/qualified-summary.md``.
* **Zero vs missing call counts (#1410).** Explicit integer ``0`` is a valid
  measured zero; ``None`` means the counter is unavailable.
* **No custom top-level exception classes.** Validation errors raise standard
  ``ValueError``.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-shipped-config-manifest/1"
EVALUATOR_VERSION = "shipped_config_manifest/1.0"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-shipped-config-v1"
SOURCE_SYNTHETIC_FIXTURE = "synthetic_offline_fixture"
SOURCE_MANIFEST_INPUT = "manifest_json_input"

STAGE_STATUS_ENABLED = "enabled"
STAGE_STATUS_DISABLED_BY_CONFIG = "disabled_by_config"
STAGE_STATUS_MODEL_UNAVAILABLE = "model_unavailable"
STAGE_STATUS_SKIPPED = "skipped"
VALID_STAGE_STATUSES: frozenset[str] = frozenset(
    {
        STAGE_STATUS_ENABLED,
        STAGE_STATUS_DISABLED_BY_CONFIG,
        STAGE_STATUS_MODEL_UNAVAILABLE,
        STAGE_STATUS_SKIPPED,
    }
)

PROVENANCE_RELEASE_BUILD = "release_build"
PROVENANCE_EXECUTED_IMAGE = "executed_image"
PROVENANCE_DEV_RUN = "dev_run"
VALID_PROVENANCE_KINDS: frozenset[str] = frozenset(
    {
        PROVENANCE_RELEASE_BUILD,
        PROVENANCE_EXECUTED_IMAGE,
        PROVENANCE_DEV_RUN,
    }
)

VALID_CACHE_STATES: frozenset[str] = frozenset(
    {
        "disabled_by_config",
        "available",
        "unavailable",
        "empty",
        "unknown",
    }
)

VALID_PASS_3DOC_STATUSES: frozenset[str] = frozenset(
    {
        "ran",
        "disabled_by_config",
        "failed",
        "skipped",
        "unknown",
    }
)

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
VALID_DRIFT_SEVERITIES: frozenset[str] = frozenset({SEVERITY_ERROR, SEVERITY_WARNING})

CONSUMING_ISSUES: tuple[str, ...] = ("#1365", "#1366", "#1424", "#1435")

ADR_0060_NOTE = (
    "Measurement integrity guard under ADR-0060: detects silent configuration "
    "drift and separates shipped-config reproduction from isolated ablations "
    "without tuning thresholds, prompts, or pipeline defaults."
)

_MOCK_MODEL_PATTERN = re.compile(r"\b(?:mock|fake|stub|simulated)\b", re.IGNORECASE)

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Synthetic offline fixtures only (real_llm_executed=False): validates manifest "
    "serialization, drift detection, isolation guards, and ID determinism, not "
    "real-world extraction accuracy.",
    "No real Docker image build or live LLM execution was performed in this change.",
    "Downstream harnesses (#1707/#1365, #1708/#971, #1710/#1366) were validated "
    "only on synthetic offline fixtures pending real-data #1377 replays.",
    ADR_0060_NOTE,
)


def _require_mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    """Ensure ``value`` is a mapping, raising ``ValueError`` otherwise."""
    if not isinstance(value, Mapping):
        raise ValueError(f"{field_name} must be a JSON object, got {type(value).__name__}.")
    return value


def _require_sequence(value: Any, field_name: str) -> Sequence[Any]:
    """Ensure ``value`` is a list or tuple rather than a string, bytes, or mapping."""
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Sequence):
        raise ValueError(f"{field_name} must be a JSON array, got {type(value).__name__}.")
    return value


def _require_non_empty_str(value: Any, field_name: str) -> str:
    """Ensure ``value`` is a non-empty string after stripping whitespace."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _require_str(value: Any, field_name: str) -> str:
    """Ensure ``value`` is a string (empty allowed) and return it stripped."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string, got {type(value).__name__}.")
    return value.strip()


def _require_bool(value: Any, field_name: str) -> bool:
    """Ensure ``value`` is strictly a boolean."""
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean, got {type(value).__name__}.")
    return value


def _require_non_negative_int(value: Any, field_name: str) -> int:
    """Ensure ``value`` is a non-negative integer (rejecting booleans)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer, got {value!r}.")
    return value


def _norm_entity_types(values: Sequence[Any]) -> tuple[str, ...]:
    """Normalize GLiNER entity type names into a sorted deduplicated tuple."""
    normalized = {
        str(item).strip().lower().replace("-", "_")
        for item in values
        if isinstance(item, str) and item.strip()
    }
    return tuple(sorted(normalized))


def _ratio(numerator: int, denominator: int) -> float:
    """Compute a four-decimal ratio, returning ``0.0`` when denominator is zero."""
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 4)


def _compute_layer_metrics(layer: str, tp: int, fp: int, fn: int) -> LayerMetrics:
    """Build a :class:`LayerMetrics` instance from raw confusion counts."""
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = 0.0 if (precision + recall) <= 0.0 else round(2.0 * precision * recall / (precision + recall), 4)
    return LayerMetrics(
        layer=layer,
        tp=tp,
        fp=fp,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
    )


def _aggregate_layers(reports: Sequence[ReportMetrics]) -> tuple[LayerMetrics, ...]:
    """Aggregate per-report metrics into micro per-type metrics."""
    totals: dict[str, list[int]] = {}
    for report in reports:
        for layer in report.layers:
            bucket = totals.setdefault(layer.layer, [0, 0, 0])
            bucket[0] += layer.tp
            bucket[1] += layer.fp
            bucket[2] += layer.fn
    return tuple(
        _compute_layer_metrics(name, counts[0], counts[1], counts[2])
        for name, counts in sorted(totals.items())
    )


@dataclass(frozen=True)
class StageExecutionState:
    """Execution status recorded for one pipeline stage during a run."""

    stage_id: str
    status: str
    reason: str = ""
    model_name: str | None = None
    config_flag: str | None = None

    def is_valid_ablation(self) -> bool:
        """Return ``True`` only for explicit execution states, never ``skipped`` or unavailable."""
        return self.status in {STAGE_STATUS_ENABLED, STAGE_STATUS_DISABLED_BY_CONFIG}

    def to_dict(self) -> dict[str, Any]:
        """Serialize this stage execution state to a JSON-compatible dictionary."""
        return {
            "stage_id": self.stage_id,
            "status": self.status,
            "reason": self.reason,
            "model_name": self.model_name,
            "config_flag": self.config_flag,
            "valid_ablation_state": self.is_valid_ablation(),
        }


@dataclass(frozen=True)
class EffectiveStageFlags:
    """Effective configuration flags across key measurement-sensitive stages."""

    stage2_spacy_model_present: bool
    stage2_spacy_status: str
    stage2d_cyner_enabled: bool
    stage2d_cyner_status: str
    stage2e_gliner_enabled: bool
    stage2e_gliner_entity_types: tuple[str, ...]
    stage2e_gliner_status: str
    stage3t_entity_type_verification_enabled: bool
    stage3t_status: str
    stage1f_vision_provider: str
    stage1f_vision_status: str
    stage2f_cve_enrichment_enabled: bool
    stage2f_cve_cache_state: str
    stage3doc_enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize effective stage flags to a JSON-compatible dictionary."""
        return {
            "stage2_spacy_model_present": self.stage2_spacy_model_present,
            "stage2_spacy_status": self.stage2_spacy_status,
            "stage2d_cyner_enabled": self.stage2d_cyner_enabled,
            "stage2d_cyner_status": self.stage2d_cyner_status,
            "stage2e_gliner_enabled": self.stage2e_gliner_enabled,
            "stage2e_gliner_entity_types": list(self.stage2e_gliner_entity_types),
            "stage2e_gliner_status": self.stage2e_gliner_status,
            "stage3t_entity_type_verification_enabled": self.stage3t_entity_type_verification_enabled,
            "stage3t_status": self.stage3t_status,
            "stage1f_vision_provider": self.stage1f_vision_provider,
            "stage1f_vision_status": self.stage1f_vision_status,
            "stage2f_cve_enrichment_enabled": self.stage2f_cve_enrichment_enabled,
            "stage2f_cve_cache_state": self.stage2f_cve_cache_state,
            "stage3doc_enabled": self.stage3doc_enabled,
        }


@dataclass(frozen=True)
class ShippedConfigProfile:
    """Canonical description of CTIParsor's shipped default measurement profile."""

    profile_id: str
    version: str
    cyner_enabled: bool
    spacy_model_present_in_image: bool
    gliner_enabled: bool
    gliner_entity_types: tuple[str, ...]
    stage3t_enabled: bool
    stage3doc_enabled: bool
    vision_provider: str
    cve_enrichment_enabled: bool
    cve_cache_state: str
    llm_provider_default: str
    qualified_llm_provider: str
    qualified_llm_model: str
    qualified_llm_quantization: str
    expected_stage_statuses: tuple[tuple[str, str], ...]
    reference_notes: tuple[str, ...]

    def expected_stage_status_map(self) -> dict[str, str]:
        """Return the expected stage statuses as a dictionary keyed by stage ID."""
        return dict(self.expected_stage_statuses)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this shipped profile to a JSON-compatible dictionary."""
        return {
            "profile_id": self.profile_id,
            "version": self.version,
            "cyner_enabled": self.cyner_enabled,
            "spacy_model_present_in_image": self.spacy_model_present_in_image,
            "gliner_enabled": self.gliner_enabled,
            "gliner_entity_types": list(self.gliner_entity_types),
            "stage3t_enabled": self.stage3t_enabled,
            "stage3doc_enabled": self.stage3doc_enabled,
            "vision_provider": self.vision_provider,
            "cve_enrichment_enabled": self.cve_enrichment_enabled,
            "cve_cache_state": self.cve_cache_state,
            "llm_provider_default": self.llm_provider_default,
            "qualified_llm_provider": self.qualified_llm_provider,
            "qualified_llm_model": self.qualified_llm_model,
            "qualified_llm_quantization": self.qualified_llm_quantization,
            "expected_stage_statuses": self.expected_stage_status_map(),
            "reference_notes": list(self.reference_notes),
        }


SHIPPED_DEFAULT_PROFILE = ShippedConfigProfile(
    profile_id="ctiparsor-shipped-default/1",
    version="1.0",
    cyner_enabled=False,
    spacy_model_present_in_image=False,
    gliner_enabled=True,
    gliner_entity_types=("identity", "infrastructure", "location"),
    stage3t_enabled=False,
    stage3doc_enabled=True,
    vision_provider="auto",
    cve_enrichment_enabled=False,
    cve_cache_state="disabled_by_config",
    llm_provider_default="anthropic",
    qualified_llm_provider="vllm",
    qualified_llm_model="Inferact/Qwen3.8-27B-NVFP4",
    qualified_llm_quantization="NVFP4",
    expected_stage_statuses=(
        ("2", STAGE_STATUS_MODEL_UNAVAILABLE),
        ("2d", STAGE_STATUS_DISABLED_BY_CONFIG),
        ("2e", STAGE_STATUS_ENABLED),
        ("3t", STAGE_STATUS_DISABLED_BY_CONFIG),
        ("1f", STAGE_STATUS_ENABLED),
        ("2f", STAGE_STATUS_DISABLED_BY_CONFIG),
        ("3doc", STAGE_STATUS_ENABLED),
    ),
    reference_notes=(
        "ADR-0099: Stage 2d (CyNER) is disabled by default (CYNER_ENABLED=false).",
        "Dockerfile installs the spacy package without downloading en_core_web_sm or en_core_web_lg.",
        "ADR-0098 (#977): GLINER_ENTITY_TYPES defaults to identity,location,infrastructure.",
        "ADR-0121: Stage 3t (entity type verification) is disabled by default.",
        "ADR-0100: .env.example keeps LLM_PROVIDER=anthropic; qualified evaluation uses "
        "local vLLM Inferact/Qwen3.8-27B-NVFP4 (NVFP4) with figure reading on.",
        "#1403: Stage 3doc records failed/ran/skipped explicitly rather than masking empty failures.",
    ),
)


@dataclass(frozen=True)
class ModelIdentity:
    """Identity metadata for the LLM serving a measured run."""

    provider: str
    model_id: str
    revision: str = ""
    quantization: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize model identity metadata to a JSON-compatible dictionary."""
        return {
            "provider": self.provider,
            "model_id": self.model_id,
            "revision": self.revision,
            "quantization": self.quantization,
        }


@dataclass(frozen=True)
class ArtifactHashes:
    """Reproducibility hashes bound to a single measurement run."""

    scorer_hash: str
    annotation_guide_hash: str
    input_hash: str
    output_hash: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize artifact hashes to a JSON-compatible dictionary."""
        return {
            "scorer_hash": self.scorer_hash,
            "annotation_guide_hash": self.annotation_guide_hash,
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
        }


@dataclass(frozen=True)
class LayerMetrics:
    """Confusion counts and precision/recall/F1 for one entity or layer type."""

    layer: str
    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize layer metrics to a JSON-compatible dictionary."""
        return {
            "layer": self.layer,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class ReportMetrics:
    """Per-report metrics across one or more entity/extraction layers."""

    doc_id: str
    layers: tuple[LayerMetrics, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize per-report metrics to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "layers": [layer.to_dict() for layer in self.layers],
        }


@dataclass(frozen=True)
class DownstreamHandoffEntry:
    """Tracks whether a related diagnostic PR ran on synthetic fixtures or real data."""

    pr_number: str
    issue_number: str
    title: str
    evidence_scope: str
    real_llm_executed: bool
    pending_real_data_action: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this downstream handoff entry to a JSON-compatible dictionary."""
        return {
            "pr_number": self.pr_number,
            "issue_number": self.issue_number,
            "title": self.title,
            "evidence_scope": self.evidence_scope,
            "real_llm_executed": self.real_llm_executed,
            "pending_real_data_action": self.pending_real_data_action,
        }


DEFAULT_DOWNSTREAM_HANDOFF_NOTES: tuple[DownstreamHandoffEntry, ...] = (
    DownstreamHandoffEntry(
        pr_number="#1707",
        issue_number="#1365",
        title="Recall regression diagnostics for tools and IoCs",
        evidence_scope="synthetic_offline_fixture_only",
        real_llm_executed=False,
        pending_real_data_action="Replay archived real-data #1377 comparison pairs using reference_manifest_id.",
    ),
    DownstreamHandoffEntry(
        pr_number="#1708",
        issue_number="#971",
        title="Chunk signal filter evaluation harness",
        evidence_scope="synthetic_offline_fixture_only",
        real_llm_executed=False,
        pending_real_data_action=(
            "Replay AnnoCTR dev and archived internal chunk exports against a pinned #1377 manifest."
        ),
    ),
    DownstreamHandoffEntry(
        pr_number="#1710",
        issue_number="#1366",
        title="Campaign F1 funnel diagnostics and review/rebuild parity",
        evidence_scope="synthetic_offline_fixture_only",
        real_llm_executed=False,
        pending_real_data_action=(
            "Replay archived real-data #1377 campaign traces and verify live multi-campaign parity."
        ),
    ),
)


@dataclass(frozen=True)
class RunManifest:
    """Complete measurement manifest capturing provenance, effective config, and metrics."""

    run_id: str
    label: str
    commit: str
    provenance_kind: str
    real_llm_executed: bool
    source: str
    image_digest: str
    model: ModelIdentity
    stage_states: tuple[StageExecutionState, ...]
    effective_flags: EffectiveStageFlags
    cve_cache_state: str
    stage3doc_status: str
    stage3doc_detail: str
    restored_chunks_count: int
    usage_call_counts: tuple[tuple[str, int | None], ...]
    hashes: ArtifactHashes
    annotations_version: str
    per_report_metrics: tuple[ReportMetrics, ...]
    per_type_metrics: tuple[LayerMetrics, ...]
    reference_manifest_id: str = ""
    notes: tuple[str, ...] = ()

    def usage_call_counts_dict(self) -> dict[str, int | None]:
        """Return per-usage call counts (#1410) preserving explicit ``0`` vs ``None``."""
        return dict(self.usage_call_counts)

    def qualification_exclusion_reasons(self) -> tuple[str, ...]:
        """Return reasons this run is excluded from qualified release summaries."""
        reasons: list[str] = []
        if not self.real_llm_executed:
            reasons.append("non_real_llm_excluded_by_qualified_summary_policy")
        if _MOCK_MODEL_PATTERN.search(self.model.model_id) or _MOCK_MODEL_PATTERN.search(
            self.model.provider
        ):
            reasons.append("mock_llm_not_qualified")
        if self.provenance_kind == PROVENANCE_RELEASE_BUILD:
            reasons.append("release_build_metadata_not_executed_run")
        return tuple(reasons)

    def is_qualified_eligible(self) -> bool:
        """Return ``True`` only when the run satisfies qualified-summary policy guards."""
        return len(self.qualification_exclusion_reasons()) == 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize this run manifest to a JSON-compatible dictionary."""
        manifest_id = self.reference_manifest_id or compute_reference_manifest_id(self)
        exclusion_reasons = self.qualification_exclusion_reasons()
        return {
            "run_id": self.run_id,
            "label": self.label,
            "reference_manifest_id": manifest_id,
            "commit": self.commit,
            "provenance_kind": self.provenance_kind,
            "real_llm_executed": self.real_llm_executed,
            "qualified_eligible": len(exclusion_reasons) == 0,
            "qualification_exclusion_reasons": list(exclusion_reasons),
            "source": self.source,
            "image_digest": self.image_digest,
            "model": self.model.to_dict(),
            "stage_states": [state.to_dict() for state in self.stage_states],
            "effective_flags": self.effective_flags.to_dict(),
            "cve_cache_state": self.cve_cache_state,
            "stage3doc_status": self.stage3doc_status,
            "stage3doc_detail": self.stage3doc_detail,
            "restored_chunks_count": self.restored_chunks_count,
            "usage_call_counts": self.usage_call_counts_dict(),
            "hashes": self.hashes.to_dict(),
            "annotations_version": self.annotations_version,
            "per_report_metrics": [report.to_dict() for report in self.per_report_metrics],
            "per_type_metrics": [layer.to_dict() for layer in self.per_type_metrics],
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class DriftFinding:
    """Single detected deviation between a run manifest and a shipped profile."""

    field: str
    expected: Any
    actual: Any
    severity: str
    category: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this drift finding to a JSON-compatible dictionary."""
        return {
            "field": self.field,
            "expected": self.expected,
            "actual": self.actual,
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
        }


@dataclass(frozen=True)
class DriftCheckResult:
    """Aggregated drift validation result for one run manifest."""

    run_id: str
    reference_manifest_id: str
    profile_id: str
    drift_detected: bool
    has_errors: bool
    error_count: int
    warning_count: int
    findings: tuple[DriftFinding, ...]
    skipped_stages_not_valid_ablations: tuple[str, ...]
    qualified_eligible: bool
    qualification_exclusion_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this drift check result to a JSON-compatible dictionary."""
        return {
            "run_id": self.run_id,
            "reference_manifest_id": self.reference_manifest_id,
            "profile_id": self.profile_id,
            "drift_detected": self.drift_detected,
            "has_errors": self.has_errors,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "findings": [finding.to_dict() for finding in self.findings],
            "skipped_stages_not_valid_ablations": list(self.skipped_stages_not_valid_ablations),
            "qualified_eligible": self.qualified_eligible,
            "qualification_exclusion_reasons": list(self.qualification_exclusion_reasons),
        }


@dataclass(frozen=True)
class ManifestComparisonResult:
    """Comparison result separating shipped reproduction from isolated ablations."""

    baseline_run_id: str
    candidate_run_id: str
    baseline_manifest_id: str
    candidate_manifest_id: str
    comparison_kind: str
    model_changed: bool
    annotations_changed: bool
    changed_stage_flags: tuple[str, ...]
    skipped_stage_ids: tuple[str, ...]
    isolated_comparison: bool
    attribution_note: str
    per_type_deltas: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this comparison result to a JSON-compatible dictionary."""
        return {
            "baseline_run_id": self.baseline_run_id,
            "candidate_run_id": self.candidate_run_id,
            "baseline_manifest_id": self.baseline_manifest_id,
            "candidate_manifest_id": self.candidate_manifest_id,
            "comparison_kind": self.comparison_kind,
            "model_changed": self.model_changed,
            "annotations_changed": self.annotations_changed,
            "changed_stage_flags": list(self.changed_stage_flags),
            "skipped_stage_ids": list(self.skipped_stage_ids),
            "isolated_comparison": self.isolated_comparison,
            "attribution_note": self.attribution_note,
            "per_type_deltas": [dict(entry) for entry in self.per_type_deltas],
        }


@dataclass(frozen=True)
class EvaluationBundleResult:
    """Top-level report returned by :func:`evaluate_manifests`."""

    schema_version: str
    evaluator_version: str
    source: str
    real_llm_executed: bool
    profile: ShippedConfigProfile
    manifests: tuple[RunManifest, ...]
    drift_results: tuple[DriftCheckResult, ...]
    comparisons: tuple[ManifestComparisonResult, ...]
    downstream_handoff: tuple[DownstreamHandoffEntry, ...]
    consuming_issues: tuple[str, ...]
    any_drift_detected: bool
    any_drift_errors: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation bundle result to JSON-compatible form."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "profile": self.profile.to_dict(),
            "manifests": [manifest.to_dict() for manifest in self.manifests],
            "drift_results": [result.to_dict() for result in self.drift_results],
            "comparisons": [comparison.to_dict() for comparison in self.comparisons],
            "downstream_handoff": [entry.to_dict() for entry in self.downstream_handoff],
            "consuming_issues": list(self.consuming_issues),
            "any_drift_detected": self.any_drift_detected,
            "any_drift_errors": self.any_drift_errors,
            "limitations": list(self.limitations),
        }


def compute_reference_manifest_id(manifest: RunManifest) -> str:
    """Compute a deterministic reusable ID over canonical manifest fields.

    Consumable by downstream harnesses (#1365, #1366, #1424, #1435) to anchor
    replays to an exact shipped-config measurement manifest.
    """
    payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": manifest.run_id,
        "commit": manifest.commit,
        "provenance_kind": manifest.provenance_kind,
        "real_llm_executed": manifest.real_llm_executed,
        "image_digest": manifest.image_digest,
        "model": manifest.model.to_dict(),
        "effective_flags": manifest.effective_flags.to_dict(),
        "cve_cache_state": manifest.cve_cache_state,
        "stage3doc_status": manifest.stage3doc_status,
        "restored_chunks_count": manifest.restored_chunks_count,
        "usage_call_counts": dict(sorted(manifest.usage_call_counts_dict().items())),
        "annotations_version": manifest.annotations_version,
        "hashes": manifest.hashes.to_dict(),
        "stage_states": [
            {
                "stage_id": state.stage_id,
                "status": state.status,
                "model_name": state.model_name,
                "config_flag": state.config_flag,
            }
            for state in sorted(manifest.stage_states, key=lambda item: item.stage_id)
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"manifest-{digest[:16]}"


def _with_reference_id(manifest: RunManifest) -> RunManifest:
    """Return a copy of ``manifest`` populated with its deterministic reference ID."""
    computed = compute_reference_manifest_id(manifest)
    if manifest.reference_manifest_id == computed:
        return manifest
    return RunManifest(
        run_id=manifest.run_id,
        label=manifest.label,
        commit=manifest.commit,
        provenance_kind=manifest.provenance_kind,
        real_llm_executed=manifest.real_llm_executed,
        source=manifest.source,
        image_digest=manifest.image_digest,
        model=manifest.model,
        stage_states=manifest.stage_states,
        effective_flags=manifest.effective_flags,
        cve_cache_state=manifest.cve_cache_state,
        stage3doc_status=manifest.stage3doc_status,
        stage3doc_detail=manifest.stage3doc_detail,
        restored_chunks_count=manifest.restored_chunks_count,
        usage_call_counts=manifest.usage_call_counts,
        hashes=manifest.hashes,
        annotations_version=manifest.annotations_version,
        per_report_metrics=manifest.per_report_metrics,
        per_type_metrics=manifest.per_type_metrics,
        reference_manifest_id=computed,
        notes=manifest.notes,
    )


def check_config_drift(
    manifest: RunManifest,
    profile: ShippedConfigProfile = SHIPPED_DEFAULT_PROFILE,
) -> DriftCheckResult:
    """Detect and classify deviations between ``manifest`` and ``profile``.

    Separates configuration drift findings (``error`` vs ``warning``) from
    qualified-summary exclusion reasons (``real_llm_executed=False`` and mock
    model identifiers). Explicitly rejects ``skipped`` stages as invalid
    ablation states.
    """
    findings: list[DriftFinding] = []
    flags = manifest.effective_flags

    if flags.stage2d_cyner_enabled != profile.cyner_enabled:
        findings.append(
            DriftFinding(
                field="effective_flags.stage2d_cyner_enabled",
                expected=profile.cyner_enabled,
                actual=flags.stage2d_cyner_enabled,
                severity=SEVERITY_ERROR,
                category="stage_flag",
                message=(
                    "Stage 2d (CyNER) deviates from shipped default (ADR-0099); "
                    "prevents silent CyNER drift such as the 1.1.0 run."
                ),
            )
        )

    if flags.stage2_spacy_model_present != profile.spacy_model_present_in_image:
        findings.append(
            DriftFinding(
                field="effective_flags.stage2_spacy_model_present",
                expected=profile.spacy_model_present_in_image,
                actual=flags.stage2_spacy_model_present,
                severity=SEVERITY_ERROR,
                category="stage_flag",
                message=(
                    "spaCy language model availability deviates from the default "
                    "Docker image (model absent by default)."
                ),
            )
        )

    if flags.stage2e_gliner_enabled != profile.gliner_enabled:
        findings.append(
            DriftFinding(
                field="effective_flags.stage2e_gliner_enabled",
                expected=profile.gliner_enabled,
                actual=flags.stage2e_gliner_enabled,
                severity=SEVERITY_ERROR,
                category="stage_flag",
                message="Stage 2e (GLiNER) enablement deviates from shipped default.",
            )
        )

    expected_gliner_types = _norm_entity_types(profile.gliner_entity_types)
    actual_gliner_types = _norm_entity_types(flags.stage2e_gliner_entity_types)
    if actual_gliner_types != expected_gliner_types:
        findings.append(
            DriftFinding(
                field="effective_flags.stage2e_gliner_entity_types",
                expected=list(expected_gliner_types),
                actual=list(actual_gliner_types),
                severity=SEVERITY_ERROR,
                category="stage_flag",
                message=(
                    "GLINER_ENTITY_TYPES deviates from shipped default "
                    "identity,infrastructure,location (ADR-0098 / #977)."
                ),
            )
        )

    if flags.stage3t_entity_type_verification_enabled != profile.stage3t_enabled:
        findings.append(
            DriftFinding(
                field="effective_flags.stage3t_entity_type_verification_enabled",
                expected=profile.stage3t_enabled,
                actual=flags.stage3t_entity_type_verification_enabled,
                severity=SEVERITY_ERROR,
                category="stage_flag",
                message=(
                    "Stage 3t (entity type verification) deviates from shipped "
                    "default (ADR-0121)."
                ),
            )
        )

    if flags.stage3doc_enabled != profile.stage3doc_enabled:
        findings.append(
            DriftFinding(
                field="effective_flags.stage3doc_enabled",
                expected=profile.stage3doc_enabled,
                actual=flags.stage3doc_enabled,
                severity=SEVERITY_ERROR,
                category="stage_flag",
                message="Stage 3doc enablement deviates from shipped default.",
            )
        )

    actual_vision = flags.stage1f_vision_provider.strip().lower()
    expected_vision = profile.vision_provider.strip().lower()
    if actual_vision != expected_vision:
        severity = SEVERITY_ERROR if actual_vision == "none" else SEVERITY_WARNING
        findings.append(
            DriftFinding(
                field="effective_flags.stage1f_vision_provider",
                expected=expected_vision,
                actual=actual_vision,
                severity=severity,
                category="stage_flag",
                message=(
                    "Stage 1f vision provider differs from shipped default "
                    f"'{expected_vision}' (got '{actual_vision}')."
                ),
            )
        )

    if flags.stage2f_cve_enrichment_enabled != profile.cve_enrichment_enabled:
        findings.append(
            DriftFinding(
                field="effective_flags.stage2f_cve_enrichment_enabled",
                expected=profile.cve_enrichment_enabled,
                actual=flags.stage2f_cve_enrichment_enabled,
                severity=SEVERITY_WARNING,
                category="cache_state",
                message="Stage 2f CVE enrichment flag differs from shipped default.",
            )
        )

    if manifest.cve_cache_state != profile.cve_cache_state:
        findings.append(
            DriftFinding(
                field="cve_cache_state",
                expected=profile.cve_cache_state,
                actual=manifest.cve_cache_state,
                severity=SEVERITY_WARNING,
                category="cache_state",
                message=(
                    f"CVE cache availability state is '{manifest.cve_cache_state}', "
                    f"expected '{profile.cve_cache_state}'."
                ),
            )
        )

    if flags.stage2f_cve_cache_state != manifest.cve_cache_state:
        findings.append(
            DriftFinding(
                field="effective_flags.stage2f_cve_cache_state",
                expected=manifest.cve_cache_state,
                actual=flags.stage2f_cve_cache_state,
                severity=SEVERITY_ERROR,
                category="cache_state",
                message=(
                    "Inconsistent CVE cache state between effective_flags and "
                    "top-level manifest field."
                ),
            )
        )

    if profile.stage3doc_enabled and manifest.stage3doc_status != "ran":
        severity = (
            SEVERITY_ERROR
            if manifest.stage3doc_status in {"failed", "skipped"}
            else SEVERITY_WARNING
        )
        findings.append(
            DriftFinding(
                field="stage3doc_status",
                expected="ran",
                actual=manifest.stage3doc_status,
                severity=severity,
                category="stage3doc",
                message=(
                    f"Stage 3doc status is '{manifest.stage3doc_status}' instead of 'ran' "
                    "(#1403 requires explicit tracking of failed/skipped 3doc passes)."
                ),
            )
        )

    expected_statuses = profile.expected_stage_status_map()
    skipped_stages: list[str] = []
    for state in manifest.stage_states:
        if state.status == STAGE_STATUS_SKIPPED:
            skipped_stages.append(state.stage_id)
            findings.append(
                DriftFinding(
                    field=f"stage_states.{state.stage_id}",
                    expected=expected_statuses.get(state.stage_id, STAGE_STATUS_ENABLED),
                    actual=state.status,
                    severity=SEVERITY_ERROR,
                    category="ablation_validity",
                    message=(
                        f"Stage '{state.stage_id}' is marked 'skipped' "
                        f"({state.reason or 'no reason given'}); a skipped stage is "
                        "NOT a valid ablation or explicit disabled_by_config setting."
                    ),
                )
            )
            continue

        expected_status = expected_statuses.get(state.stage_id)
        if expected_status is not None and state.status != expected_status:
            severity = SEVERITY_ERROR
            if state.stage_id == "2f" and state.status in {
                STAGE_STATUS_ENABLED,
                STAGE_STATUS_MODEL_UNAVAILABLE,
            }:
                severity = SEVERITY_WARNING
            findings.append(
                DriftFinding(
                    field=f"stage_states.{state.stage_id}",
                    expected=expected_status,
                    actual=state.status,
                    severity=severity,
                    category="stage_status",
                    message=(
                        f"Stage '{state.stage_id}' executed with status '{state.status}', "
                        f"expected '{expected_status}' under profile '{profile.profile_id}'."
                    ),
                )
            )

    if manifest.provenance_kind in {PROVENANCE_EXECUTED_IMAGE, PROVENANCE_RELEASE_BUILD}:
        if not manifest.image_digest:
            findings.append(
                DriftFinding(
                    field="image_digest",
                    expected="non-empty image digest",
                    actual="",
                    severity=SEVERITY_ERROR,
                    category="image_digest",
                    message=(
                        f"Provenance kind '{manifest.provenance_kind}' requires a "
                        "non-empty image_digest."
                    ),
                )
            )
    elif manifest.provenance_kind == PROVENANCE_DEV_RUN and not manifest.image_digest:
        findings.append(
            DriftFinding(
                field="image_digest",
                expected="pinned image digest",
                actual="",
                severity=SEVERITY_WARNING,
                category="provenance",
                message=(
                    "Run provenance is 'dev_run' with no image_digest; source-checkout "
                    "runs cannot alone certify shipped Docker image parity."
                ),
            )
        )

    if manifest.model.provider.lower() != profile.qualified_llm_provider.lower():
        findings.append(
            DriftFinding(
                field="model.provider",
                expected=profile.qualified_llm_provider,
                actual=manifest.model.provider,
                severity=SEVERITY_WARNING,
                category="model_identity",
                message=(
                    f"Model provider '{manifest.model.provider}' differs from ADR-0100 "
                    f"qualified provider '{profile.qualified_llm_provider}'."
                ),
            )
        )

    if manifest.model.model_id != profile.qualified_llm_model:
        findings.append(
            DriftFinding(
                field="model.model_id",
                expected=profile.qualified_llm_model,
                actual=manifest.model.model_id,
                severity=SEVERITY_WARNING,
                category="model_identity",
                message=(
                    f"Model '{manifest.model.model_id}' differs from ADR-0100 qualified "
                    f"model '{profile.qualified_llm_model}'."
                ),
            )
        )

    if (
        manifest.model.quantization
        and manifest.model.quantization.upper() != profile.qualified_llm_quantization.upper()
    ):
        findings.append(
            DriftFinding(
                field="model.quantization",
                expected=profile.qualified_llm_quantization,
                actual=manifest.model.quantization,
                severity=SEVERITY_WARNING,
                category="model_identity",
                message=(
                    f"Model quantization '{manifest.model.quantization}' differs from "
                    f"qualified quantization '{profile.qualified_llm_quantization}'."
                ),
            )
        )

    for hash_name, hash_value in manifest.hashes.to_dict().items():
        if not hash_value:
            findings.append(
                DriftFinding(
                    field=f"hashes.{hash_name}",
                    expected="non-empty hash",
                    actual="",
                    severity=SEVERITY_WARNING,
                    category="provenance",
                    message=f"Missing reproducibility hash '{hash_name}'.",
                )
            )

    error_count = sum(1 for item in findings if item.severity == SEVERITY_ERROR)
    warning_count = sum(1 for item in findings if item.severity == SEVERITY_WARNING)
    exclusion_reasons = manifest.qualification_exclusion_reasons()
    manifest_id = manifest.reference_manifest_id or compute_reference_manifest_id(manifest)

    return DriftCheckResult(
        run_id=manifest.run_id,
        reference_manifest_id=manifest_id,
        profile_id=profile.profile_id,
        drift_detected=len(findings) > 0,
        has_errors=error_count > 0,
        error_count=error_count,
        warning_count=warning_count,
        findings=tuple(findings),
        skipped_stages_not_valid_ablations=tuple(sorted(set(skipped_stages))),
        qualified_eligible=len(exclusion_reasons) == 0,
        qualification_exclusion_reasons=exclusion_reasons,
    )


def compare_manifests(
    baseline: RunManifest,
    candidate: RunManifest,
) -> ManifestComparisonResult:
    """Compare two run manifests while guarding attribution and isolation.

    Distinguishes shipped-config reproduction (no flag, model, or annotation
    changes), controlled isolation (same model, same annotations, no skipped
    stages, explicit flag change), and confounded comparisons (model changed,
    annotations changed, or a stage was skipped).
    """
    baseline_id = baseline.reference_manifest_id or compute_reference_manifest_id(baseline)
    candidate_id = candidate.reference_manifest_id or compute_reference_manifest_id(candidate)

    model_changed = (
        baseline.model.provider.lower(),
        baseline.model.model_id,
        baseline.model.revision,
        baseline.model.quantization.upper(),
    ) != (
        candidate.model.provider.lower(),
        candidate.model.model_id,
        candidate.model.revision,
        candidate.model.quantization.upper(),
    )

    annotations_changed = (
        baseline.annotations_version != candidate.annotations_version
        or baseline.hashes.annotation_guide_hash != candidate.hashes.annotation_guide_hash
    )

    base_flags = baseline.effective_flags.to_dict()
    cand_flags = candidate.effective_flags.to_dict()
    changed_flags = sorted(
        key for key in base_flags if base_flags.get(key) != cand_flags.get(key)
    )
    if baseline.cve_cache_state != candidate.cve_cache_state:
        changed_flags.append("cve_cache_state")
    if baseline.stage3doc_status != candidate.stage3doc_status:
        changed_flags.append("stage3doc_status")
    changed_flags = sorted(set(changed_flags))

    skipped_stage_ids = sorted(
        {
            state.stage_id
            for state in (*baseline.stage_states, *candidate.stage_states)
            if state.status == STAGE_STATUS_SKIPPED
        }
    )

    if model_changed or annotations_changed or skipped_stage_ids:
        isolated = False
        comparison_kind = "confounded_comparison"
        reasons: list[str] = []
        if model_changed:
            reasons.append("model changed")
        if annotations_changed:
            reasons.append("annotations changed")
        if skipped_stage_ids:
            reasons.append(
                f"skipped stage(s) {skipped_stage_ids} are not valid ablations"
            )
        attribution_note = (
            "Non-isolated comparison ("
            + "; ".join(reasons)
            + "): deltas cannot be attributed solely to the changed stage flags."
        )
    elif not changed_flags:
        isolated = True
        comparison_kind = "shipped_reproduction"
        attribution_note = (
            "Parity/reproduction comparison: model, annotations, and effective stage "
            "flags match with no skipped stages."
        )
    else:
        isolated = True
        comparison_kind = "isolated_ablation"
        attribution_note = (
            "Controlled flag comparison: model and annotations are constant with no "
            f"skipped stages; changed flags: {', '.join(changed_flags)}."
        )

    base_by_layer = {item.layer: item for item in baseline.per_type_metrics}
    cand_by_layer = {item.layer: item for item in candidate.per_type_metrics}
    deltas: list[dict[str, Any]] = []
    for layer_name in sorted(set(base_by_layer) | set(cand_by_layer)):
        base_m = base_by_layer.get(layer_name)
        cand_m = cand_by_layer.get(layer_name)
        base_p = base_m.precision if base_m else 0.0
        base_r = base_m.recall if base_m else 0.0
        base_f1 = base_m.f1 if base_m else 0.0
        cand_p = cand_m.precision if cand_m else 0.0
        cand_r = cand_m.recall if cand_m else 0.0
        cand_f1 = cand_m.f1 if cand_m else 0.0
        deltas.append(
            {
                "layer": layer_name,
                "baseline_precision": base_p,
                "candidate_precision": cand_p,
                "precision_delta": round(cand_p - base_p, 4),
                "baseline_recall": base_r,
                "candidate_recall": cand_r,
                "recall_delta": round(cand_r - base_r, 4),
                "baseline_f1": base_f1,
                "candidate_f1": cand_f1,
                "f1_delta": round(cand_f1 - base_f1, 4),
                "tp_delta": (cand_m.tp if cand_m else 0) - (base_m.tp if base_m else 0),
                "fp_delta": (cand_m.fp if cand_m else 0) - (base_m.fp if base_m else 0),
                "fn_delta": (cand_m.fn if cand_m else 0) - (base_m.fn if base_m else 0),
            }
        )

    return ManifestComparisonResult(
        baseline_run_id=baseline.run_id,
        candidate_run_id=candidate.run_id,
        baseline_manifest_id=baseline_id,
        candidate_manifest_id=candidate_id,
        comparison_kind=comparison_kind,
        model_changed=model_changed,
        annotations_changed=annotations_changed,
        changed_stage_flags=tuple(changed_flags),
        skipped_stage_ids=tuple(skipped_stage_ids),
        isolated_comparison=isolated,
        attribution_note=attribution_note,
        per_type_deltas=tuple(deltas),
    )


def build_synthetic_shipped_config_fixtures() -> tuple[RunManifest, RunManifest]:
    """Build the bundled synthetic offline pair comparing shipped vs CyNER+spaCy runs.

    Both manifests carry ``real_llm_executed=False`` and
    ``source="synthetic_offline_fixture"``.
    """
    shipped_reports = (
        ReportMetrics(
            doc_id="synth-doc-alpha",
            layers=(
                _compute_layer_metrics("iocs", tp=14, fp=4, fn=6),
                _compute_layer_metrics("threat_actor", tp=4, fp=2, fn=1),
                _compute_layer_metrics("malware", tp=12, fp=5, fn=2),
                _compute_layer_metrics("tool", tp=9, fp=3, fn=3),
                _compute_layer_metrics("technique", tp=16, fp=4, fn=5),
            ),
        ),
        ReportMetrics(
            doc_id="synth-doc-beta",
            layers=(
                _compute_layer_metrics("iocs", tp=10, fp=3, fn=5),
                _compute_layer_metrics("threat_actor", tp=3, fp=1, fn=1),
                _compute_layer_metrics("malware", tp=8, fp=4, fn=2),
                _compute_layer_metrics("tool", tp=7, fp=2, fn=4),
                _compute_layer_metrics("technique", tp=11, fp=3, fn=4),
            ),
        ),
    )

    drift_reports = (
        ReportMetrics(
            doc_id="synth-doc-alpha",
            layers=(
                _compute_layer_metrics("iocs", tp=14, fp=5, fn=6),
                _compute_layer_metrics("threat_actor", tp=4, fp=7, fn=1),
                _compute_layer_metrics("malware", tp=13, fp=19, fn=1),
                _compute_layer_metrics("tool", tp=8, fp=4, fn=4),
                _compute_layer_metrics("technique", tp=16, fp=5, fn=5),
            ),
        ),
        ReportMetrics(
            doc_id="synth-doc-beta",
            layers=(
                _compute_layer_metrics("iocs", tp=10, fp=4, fn=5),
                _compute_layer_metrics("threat_actor", tp=3, fp=5, fn=1),
                _compute_layer_metrics("malware", tp=8, fp=14, fn=2),
                _compute_layer_metrics("tool", tp=6, fp=3, fn=5),
                _compute_layer_metrics("technique", tp=11, fp=4, fn=4),
            ),
        ),
    )

    shared_model = ModelIdentity(
        provider="vllm",
        model_id="Inferact/Qwen3.8-27B-NVFP4",
        revision="synth-rev-1",
        quantization="NVFP4",
    )
    shared_hashes_base = {
        "scorer_hash": "sha256:synth-scorer-v1",
        "annotation_guide_hash": "sha256:synth-guide-v1",
        "input_hash": "sha256:synth-corpus-v1",
    }

    shipped = _with_reference_id(
        RunManifest(
            run_id="synth-shipped-default-1377",
            label="Synthetic shipped-default profile run (offline fixture)",
            commit="987418ed",
            provenance_kind=PROVENANCE_EXECUTED_IMAGE,
            real_llm_executed=False,
            source=SOURCE_SYNTHETIC_FIXTURE,
            image_digest="sha256:synth-shipped-image-v1",
            model=shared_model,
            stage_states=(
                StageExecutionState(
                    stage_id="2",
                    status=STAGE_STATUS_MODEL_UNAVAILABLE,
                    reason="spaCy model absent from default Docker image",
                    model_name="en_core_web_lg",
                    config_flag="SPACY_MODEL",
                ),
                StageExecutionState(
                    stage_id="2d",
                    status=STAGE_STATUS_DISABLED_BY_CONFIG,
                    reason="ADR-0099 default: CYNER_ENABLED=false",
                    model_name="PranavaKailash/CyNER-2.0-DeBERTa-v3-base",
                    config_flag="CYNER_ENABLED",
                ),
                StageExecutionState(
                    stage_id="2e",
                    status=STAGE_STATUS_ENABLED,
                    reason="ADR-0098 default entity types active",
                    model_name="urchade/gliner_large-v2.1",
                    config_flag="GLINER_ENTITY_TYPES",
                ),
                StageExecutionState(
                    stage_id="3t",
                    status=STAGE_STATUS_DISABLED_BY_CONFIG,
                    reason="ADR-0121 default: ENABLE_ENTITY_TYPE_VERIFICATION=false",
                    config_flag="ENABLE_ENTITY_TYPE_VERIFICATION",
                ),
                StageExecutionState(
                    stage_id="1f",
                    status=STAGE_STATUS_ENABLED,
                    reason="VISION_PROVIDER=auto resolved to local vLLM",
                    config_flag="VISION_PROVIDER",
                ),
                StageExecutionState(
                    stage_id="2f",
                    status=STAGE_STATUS_DISABLED_BY_CONFIG,
                    reason="CVE_ENRICHMENT=false default",
                    config_flag="CVE_ENRICHMENT",
                ),
                StageExecutionState(
                    stage_id="3doc",
                    status=STAGE_STATUS_ENABLED,
                    reason="ENABLE_DOCUMENT_LEVEL_RELATIONS=true (#1403)",
                    config_flag="ENABLE_DOCUMENT_LEVEL_RELATIONS",
                ),
            ),
            effective_flags=EffectiveStageFlags(
                stage2_spacy_model_present=False,
                stage2_spacy_status=STAGE_STATUS_MODEL_UNAVAILABLE,
                stage2d_cyner_enabled=False,
                stage2d_cyner_status=STAGE_STATUS_DISABLED_BY_CONFIG,
                stage2e_gliner_enabled=True,
                stage2e_gliner_entity_types=("identity", "infrastructure", "location"),
                stage2e_gliner_status=STAGE_STATUS_ENABLED,
                stage3t_entity_type_verification_enabled=False,
                stage3t_status=STAGE_STATUS_DISABLED_BY_CONFIG,
                stage1f_vision_provider="auto",
                stage1f_vision_status=STAGE_STATUS_ENABLED,
                stage2f_cve_enrichment_enabled=False,
                stage2f_cve_cache_state="disabled_by_config",
                stage3doc_enabled=True,
            ),
            cve_cache_state="disabled_by_config",
            stage3doc_status="ran",
            stage3doc_detail="2/2 synthetic documents completed Stage 3doc cleanly",
            restored_chunks_count=0,
            usage_call_counts=(
                ("llm_extract", 12),
                ("llm_verify_3d", 6),
                ("llm_verify_3f", 6),
                ("llm_3doc", 2),
                ("vision_1f", 0),
            ),
            hashes=ArtifactHashes(
                output_hash="sha256:synth-output-shipped-v1",
                **shared_hashes_base,
            ),
            annotations_version="gold-v2-synth",
            per_report_metrics=shipped_reports,
            per_type_metrics=_aggregate_layers(shipped_reports),
            notes=(
                "Synthetic offline fixture mirroring SHIPPED_DEFAULT_PROFILE.",
                "real_llm_executed=False: excluded from qualified release summaries.",
            ),
        )
    )

    cyner_spacy = _with_reference_id(
        RunManifest(
            run_id="synth-cyner-spacy-drift-1377",
            label="Synthetic CyNER+spaCy drift run (mirrors 1.1.0 drift pattern)",
            commit="987418ed",
            provenance_kind=PROVENANCE_DEV_RUN,
            real_llm_executed=False,
            source=SOURCE_SYNTHETIC_FIXTURE,
            image_digest="",
            model=shared_model,
            stage_states=(
                StageExecutionState(
                    stage_id="2",
                    status=STAGE_STATUS_ENABLED,
                    reason="en_core_web_lg installed locally outside default Docker image",
                    model_name="en_core_web_lg",
                    config_flag="SPACY_MODEL",
                ),
                StageExecutionState(
                    stage_id="2d",
                    status=STAGE_STATUS_ENABLED,
                    reason="CYNER_ENABLED=true override drifting from ADR-0099",
                    model_name="PranavaKailash/CyNER-2.0-DeBERTa-v3-base",
                    config_flag="CYNER_ENABLED",
                ),
                StageExecutionState(
                    stage_id="2e",
                    status=STAGE_STATUS_ENABLED,
                    reason="ADR-0098 default entity types active",
                    model_name="urchade/gliner_large-v2.1",
                    config_flag="GLINER_ENTITY_TYPES",
                ),
                StageExecutionState(
                    stage_id="3t",
                    status=STAGE_STATUS_DISABLED_BY_CONFIG,
                    reason="ADR-0121 default: ENABLE_ENTITY_TYPE_VERIFICATION=false",
                    config_flag="ENABLE_ENTITY_TYPE_VERIFICATION",
                ),
                StageExecutionState(
                    stage_id="1f",
                    status=STAGE_STATUS_ENABLED,
                    reason="VISION_PROVIDER=auto resolved to local vLLM",
                    config_flag="VISION_PROVIDER",
                ),
                StageExecutionState(
                    stage_id="2f",
                    status=STAGE_STATUS_DISABLED_BY_CONFIG,
                    reason="CVE_ENRICHMENT=false default",
                    config_flag="CVE_ENRICHMENT",
                ),
                StageExecutionState(
                    stage_id="3doc",
                    status=STAGE_STATUS_ENABLED,
                    reason="ENABLE_DOCUMENT_LEVEL_RELATIONS=true (#1403)",
                    config_flag="ENABLE_DOCUMENT_LEVEL_RELATIONS",
                ),
            ),
            effective_flags=EffectiveStageFlags(
                stage2_spacy_model_present=True,
                stage2_spacy_status=STAGE_STATUS_ENABLED,
                stage2d_cyner_enabled=True,
                stage2d_cyner_status=STAGE_STATUS_ENABLED,
                stage2e_gliner_enabled=True,
                stage2e_gliner_entity_types=("identity", "infrastructure", "location"),
                stage2e_gliner_status=STAGE_STATUS_ENABLED,
                stage3t_entity_type_verification_enabled=False,
                stage3t_status=STAGE_STATUS_DISABLED_BY_CONFIG,
                stage1f_vision_provider="auto",
                stage1f_vision_status=STAGE_STATUS_ENABLED,
                stage2f_cve_enrichment_enabled=False,
                stage2f_cve_cache_state="disabled_by_config",
                stage3doc_enabled=True,
            ),
            cve_cache_state="disabled_by_config",
            stage3doc_status="ran",
            stage3doc_detail="2/2 synthetic documents completed Stage 3doc cleanly",
            restored_chunks_count=0,
            usage_call_counts=(
                ("llm_extract", 12),
                ("llm_verify_3d", 6),
                ("llm_verify_3f", 6),
                ("llm_3doc", 2),
                ("vision_1f", 0),
            ),
            hashes=ArtifactHashes(
                output_hash="sha256:synth-output-cyner-spacy-v1",
                **shared_hashes_base,
            ),
            annotations_version="gold-v2-synth",
            per_report_metrics=drift_reports,
            per_type_metrics=_aggregate_layers(drift_reports),
            notes=(
                "Synthetic offline fixture mirroring CyNER+spaCy drift relative to default image.",
                "real_llm_executed=False: excluded from qualified release summaries.",
            ),
        )
    )

    return (shipped, cyner_spacy)


def _parse_stage_state(raw: Any, index: int) -> StageExecutionState:
    """Parse one stage execution state entry from a JSON mapping."""
    obj = _require_mapping(raw, f"stage_states[{index}]")
    stage_id = _require_non_empty_str(obj.get("stage_id"), f"stage_states[{index}].stage_id")
    status = _require_non_empty_str(obj.get("status"), f"stage_states[{index}].status").lower()
    if status not in VALID_STAGE_STATUSES:
        raise ValueError(
            f"stage_states[{index}].status must be one of {sorted(VALID_STAGE_STATUSES)}, got {status!r}."
        )
    reason = _require_str(obj.get("reason", ""), f"stage_states[{index}].reason")
    model_raw = obj.get("model_name")
    model_name = None if model_raw is None else _require_str(model_raw, f"stage_states[{index}].model_name") or None
    flag_raw = obj.get("config_flag")
    config_flag = None if flag_raw is None else _require_str(flag_raw, f"stage_states[{index}].config_flag") or None
    return StageExecutionState(
        stage_id=stage_id,
        status=status,
        reason=reason,
        model_name=model_name,
        config_flag=config_flag,
    )


def _parse_effective_flags(raw: Any) -> EffectiveStageFlags:
    """Parse effective stage flags from a JSON mapping."""
    obj = _require_mapping(raw, "effective_flags")
    for status_field in (
        "stage2_spacy_status",
        "stage2d_cyner_status",
        "stage2e_gliner_status",
        "stage3t_status",
        "stage1f_vision_status",
    ):
        value = _require_non_empty_str(obj.get(status_field), f"effective_flags.{status_field}").lower()
        if value not in VALID_STAGE_STATUSES:
            raise ValueError(
                f"effective_flags.{status_field} must be one of {sorted(VALID_STAGE_STATUSES)}, got {value!r}."
            )

    cve_cache_state = _require_non_empty_str(
        obj.get("stage2f_cve_cache_state"), "effective_flags.stage2f_cve_cache_state"
    ).lower()
    if cve_cache_state not in VALID_CACHE_STATES:
        raise ValueError(
            f"effective_flags.stage2f_cve_cache_state must be one of {sorted(VALID_CACHE_STATES)}, "
            f"got {cve_cache_state!r}."
        )

    entity_types = _norm_entity_types(
        _require_sequence(obj.get("stage2e_gliner_entity_types", ()), "effective_flags.stage2e_gliner_entity_types")
    )

    return EffectiveStageFlags(
        stage2_spacy_model_present=_require_bool(
            obj.get("stage2_spacy_model_present"), "effective_flags.stage2_spacy_model_present"
        ),
        stage2_spacy_status=_require_non_empty_str(
            obj.get("stage2_spacy_status"), "effective_flags.stage2_spacy_status"
        ).lower(),
        stage2d_cyner_enabled=_require_bool(
            obj.get("stage2d_cyner_enabled"), "effective_flags.stage2d_cyner_enabled"
        ),
        stage2d_cyner_status=_require_non_empty_str(
            obj.get("stage2d_cyner_status"), "effective_flags.stage2d_cyner_status"
        ).lower(),
        stage2e_gliner_enabled=_require_bool(
            obj.get("stage2e_gliner_enabled"), "effective_flags.stage2e_gliner_enabled"
        ),
        stage2e_gliner_entity_types=entity_types,
        stage2e_gliner_status=_require_non_empty_str(
            obj.get("stage2e_gliner_status"), "effective_flags.stage2e_gliner_status"
        ).lower(),
        stage3t_entity_type_verification_enabled=_require_bool(
            obj.get("stage3t_entity_type_verification_enabled"),
            "effective_flags.stage3t_entity_type_verification_enabled",
        ),
        stage3t_status=_require_non_empty_str(
            obj.get("stage3t_status"), "effective_flags.stage3t_status"
        ).lower(),
        stage1f_vision_provider=_require_non_empty_str(
            obj.get("stage1f_vision_provider"), "effective_flags.stage1f_vision_provider"
        ).lower(),
        stage1f_vision_status=_require_non_empty_str(
            obj.get("stage1f_vision_status"), "effective_flags.stage1f_vision_status"
        ).lower(),
        stage2f_cve_enrichment_enabled=_require_bool(
            obj.get("stage2f_cve_enrichment_enabled"),
            "effective_flags.stage2f_cve_enrichment_enabled",
        ),
        stage2f_cve_cache_state=cve_cache_state,
        stage3doc_enabled=_require_bool(
            obj.get("stage3doc_enabled", True), "effective_flags.stage3doc_enabled"
        ),
    )


def _parse_layer_metrics(raw: Any, field_name: str) -> LayerMetrics:
    """Parse one layer confusion-count record from JSON."""
    obj = _require_mapping(raw, field_name)
    layer = _require_non_empty_str(obj.get("layer"), f"{field_name}.layer")
    tp = _require_non_negative_int(obj.get("tp"), f"{field_name}.tp")
    fp = _require_non_negative_int(obj.get("fp"), f"{field_name}.fp")
    fn = _require_non_negative_int(obj.get("fn"), f"{field_name}.fn")
    return _compute_layer_metrics(layer, tp, fp, fn)


def _parse_usage_call_counts(raw: Any) -> tuple[tuple[str, int | None], ...]:
    """Parse per-usage call counts (#1410), preserving ``0`` vs ``None``."""
    obj = _require_mapping(raw, "usage_call_counts")
    items: list[tuple[str, int | None]] = []
    for key, value in sorted(obj.items()):
        name = _require_non_empty_str(key, "usage_call_counts key")
        if value is None:
            items.append((name, None))
        else:
            items.append((name, _require_non_negative_int(value, f"usage_call_counts.{name}")))
    return tuple(items)


def _parse_manifest(raw: Any, default_source: str = SOURCE_MANIFEST_INPUT) -> RunManifest:
    """Parse and validate a single :class:`RunManifest` from JSON data."""
    obj = _require_mapping(raw, "manifest")
    run_id = _require_non_empty_str(obj.get("run_id"), "run_id")
    label = _require_non_empty_str(obj.get("label", run_id), "label")
    commit = _require_non_empty_str(obj.get("commit"), "commit")
    provenance_kind = _require_non_empty_str(obj.get("provenance_kind"), "provenance_kind").lower()
    if provenance_kind not in VALID_PROVENANCE_KINDS:
        raise ValueError(
            f"provenance_kind must be one of {sorted(VALID_PROVENANCE_KINDS)}, got {provenance_kind!r}."
        )
    real_llm_executed = _require_bool(obj.get("real_llm_executed"), "real_llm_executed")
    source = _require_non_empty_str(obj.get("source", default_source), "source")
    image_digest = _require_str(obj.get("image_digest", ""), "image_digest")

    model_obj = _require_mapping(obj.get("model"), "model")
    model = ModelIdentity(
        provider=_require_non_empty_str(model_obj.get("provider"), "model.provider"),
        model_id=_require_non_empty_str(model_obj.get("model_id"), "model.model_id"),
        revision=_require_str(model_obj.get("revision", ""), "model.revision"),
        quantization=_require_str(model_obj.get("quantization", ""), "model.quantization"),
    )

    states_raw = _require_sequence(obj.get("stage_states"), "stage_states")
    stage_states = tuple(_parse_stage_state(item, idx) for idx, item in enumerate(states_raw))
    effective_flags = _parse_effective_flags(obj.get("effective_flags"))

    cve_cache_state = _require_non_empty_str(obj.get("cve_cache_state"), "cve_cache_state").lower()
    if cve_cache_state not in VALID_CACHE_STATES:
        raise ValueError(
            f"cve_cache_state must be one of {sorted(VALID_CACHE_STATES)}, got {cve_cache_state!r}."
        )

    stage3doc_status = _require_non_empty_str(obj.get("stage3doc_status"), "stage3doc_status").lower()
    if stage3doc_status not in VALID_PASS_3DOC_STATUSES:
        raise ValueError(
            f"stage3doc_status must be one of {sorted(VALID_PASS_3DOC_STATUSES)}, got {stage3doc_status!r}."
        )
    stage3doc_detail = _require_str(obj.get("stage3doc_detail", ""), "stage3doc_detail")
    restored_chunks_count = _require_non_negative_int(
        obj.get("restored_chunks_count", 0), "restored_chunks_count"
    )
    usage_call_counts = _parse_usage_call_counts(obj.get("usage_call_counts", {}))

    hashes_obj = _require_mapping(obj.get("hashes"), "hashes")
    hashes = ArtifactHashes(
        scorer_hash=_require_str(hashes_obj.get("scorer_hash", ""), "hashes.scorer_hash"),
        annotation_guide_hash=_require_str(
            hashes_obj.get("annotation_guide_hash", ""), "hashes.annotation_guide_hash"
        ),
        input_hash=_require_str(hashes_obj.get("input_hash", ""), "hashes.input_hash"),
        output_hash=_require_str(hashes_obj.get("output_hash", ""), "hashes.output_hash"),
    )

    annotations_version = _require_non_empty_str(
        obj.get("annotations_version"), "annotations_version"
    )

    reports_raw = _require_sequence(obj.get("per_report_metrics", ()), "per_report_metrics")
    per_report: list[ReportMetrics] = []
    for r_idx, r_item in enumerate(reports_raw):
        r_obj = _require_mapping(r_item, f"per_report_metrics[{r_idx}]")
        doc_id = _require_non_empty_str(r_obj.get("doc_id"), f"per_report_metrics[{r_idx}].doc_id")
        layers_raw = _require_sequence(
            r_obj.get("layers", ()), f"per_report_metrics[{r_idx}].layers"
        )
        layers = tuple(
            _parse_layer_metrics(l_item, f"per_report_metrics[{r_idx}].layers[{l_idx}]")
            for l_idx, l_item in enumerate(layers_raw)
        )
        per_report.append(ReportMetrics(doc_id=doc_id, layers=layers))

    per_type_raw = obj.get("per_type_metrics")
    if per_type_raw is None:
        per_type = _aggregate_layers(per_report)
    else:
        per_type_seq = _require_sequence(per_type_raw, "per_type_metrics")
        per_type = tuple(
            _parse_layer_metrics(item, f"per_type_metrics[{idx}]")
            for idx, item in enumerate(per_type_seq)
        )

    notes_raw = _require_sequence(obj.get("notes", ()), "notes")
    notes = tuple(_require_str(note, f"notes[{idx}]") for idx, note in enumerate(notes_raw))

    manifest = RunManifest(
        run_id=run_id,
        label=label,
        commit=commit,
        provenance_kind=provenance_kind,
        real_llm_executed=real_llm_executed,
        source=source,
        image_digest=image_digest,
        model=model,
        stage_states=stage_states,
        effective_flags=effective_flags,
        cve_cache_state=cve_cache_state,
        stage3doc_status=stage3doc_status,
        stage3doc_detail=stage3doc_detail,
        restored_chunks_count=restored_chunks_count,
        usage_call_counts=usage_call_counts,
        hashes=hashes,
        annotations_version=annotations_version,
        per_report_metrics=tuple(per_report),
        per_type_metrics=per_type,
        notes=notes,
    )
    return _with_reference_id(manifest)


def load_manifest_input(path: str | Path) -> tuple[RunManifest, ...]:
    """Load one or more validated :class:`RunManifest` objects from a JSON file.

    Accepts either a single manifest object or a wrapper object containing a
    non-empty ``"manifests"`` array.
    """
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    obj = _require_mapping(payload, "input")
    if "manifests" in obj:
        manifests_raw = _require_sequence(obj.get("manifests"), "manifests")
        if not manifests_raw:
            raise ValueError("manifests must be a non-empty JSON array.")
        default_source = _require_non_empty_str(
            obj.get("source", SOURCE_MANIFEST_INPUT), "source"
        )
        return tuple(_parse_manifest(item, default_source=default_source) for item in manifests_raw)
    return (_parse_manifest(obj, default_source=SOURCE_MANIFEST_INPUT),)


def evaluate_manifests(
    input_path: str | Path | None = None,
    profile: ShippedConfigProfile = SHIPPED_DEFAULT_PROFILE,
) -> EvaluationBundleResult:
    """Validate manifests against ``profile`` and emit drift and comparison results.

    When ``input_path`` is ``None``, evaluates the bundled synthetic offline
    fixture pair comparing a shipped-default run against a CyNER+spaCy drift
    run (``real_llm_executed=False``).
    """
    manifests: tuple[RunManifest, ...]
    if input_path is None:
        manifests = build_synthetic_shipped_config_fixtures()
        source = SOURCE_SYNTHETIC_FIXTURE
    else:
        manifests = load_manifest_input(input_path)
        source = SOURCE_MANIFEST_INPUT

    drift_results = tuple(check_config_drift(manifest, profile=profile) for manifest in manifests)
    comparisons: list[ManifestComparisonResult] = []
    if len(manifests) >= 2:
        baseline = manifests[0]
        for candidate in manifests[1:]:
            comparisons.append(compare_manifests(baseline, candidate))

    real_llm_executed = all(manifest.real_llm_executed for manifest in manifests)
    any_drift_detected = any(result.drift_detected for result in drift_results)
    any_drift_errors = any(result.has_errors for result in drift_results)

    return EvaluationBundleResult(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        source=source,
        real_llm_executed=real_llm_executed,
        profile=profile,
        manifests=manifests,
        drift_results=drift_results,
        comparisons=tuple(comparisons),
        downstream_handoff=DEFAULT_DOWNSTREAM_HANDOFF_NOTES,
        consuming_issues=CONSUMING_ISSUES,
        any_drift_detected=any_drift_detected,
        any_drift_errors=any_drift_errors,
        limitations=DEFAULT_LIMITATIONS,
    )


def render_markdown_report(result: EvaluationBundleResult) -> str:
    """Render an :class:`EvaluationBundleResult` as a human-readable Markdown report."""
    lines: list[str] = [
        "# Shipped-Config Measurement Manifest & Drift Report (#1377)",
        "",
        (
            f"Schema: `{result.schema_version}` | "
            f"Evaluator: `{result.evaluator_version}` | "
            f"Source: `{result.source}` | "
            f"`real_llm_executed={str(result.real_llm_executed).lower()}`"
        ),
        "",
        (
            f"Profile: `{result.profile.profile_id}` | "
            f"Drift detected: `{str(result.any_drift_detected).lower()}` | "
            f"Drift errors: `{str(result.any_drift_errors).lower()}`"
        ),
        "",
        "> **Qualification note:** Runs with `real_llm_executed=False` or mock/stub/fake/simulated "
        "model names are excluded from qualified release results per "
        "`docs/eval/qualified-summary.md`.",
        "",
        "## Manifest Summary",
        "",
        (
            "| Run ID | Reference Manifest ID | Provenance | Real LLM | Qualified | "
            "CyNER (2d) | spaCy Model | GLiNER Types | 3doc (#1403) | CVE Cache | "
            "Restored Chunks | Drift |"
        ),
        "|---|---|---|---|---|---|---|---|---|---|---:|---|",
    ]

    drift_by_run = {item.run_id: item for item in result.drift_results}
    for manifest in result.manifests:
        drift = drift_by_run[manifest.run_id]
        flags = manifest.effective_flags
        drift_label = (
            f"error ({drift.error_count}e/{drift.warning_count}w)"
            if drift.has_errors
            else (f"warning ({drift.warning_count}w)" if drift.drift_detected else "clean")
        )
        lines.append(
            f"| `{manifest.run_id}` | `{drift.reference_manifest_id}` | "
            f"`{manifest.provenance_kind}` | `{str(manifest.real_llm_executed).lower()}` | "
            f"`{str(drift.qualified_eligible).lower()}` | "
            f"`{flags.stage2d_cyner_status}` | `{flags.stage2_spacy_status}` | "
            f"`{','.join(flags.stage2e_gliner_entity_types)}` | "
            f"`{manifest.stage3doc_status}` | `{manifest.cve_cache_state}` | "
            f"{manifest.restored_chunks_count} | {drift_label} |"
        )

    lines.extend(["", "## Drift Findings", ""])
    any_finding = False
    for drift in result.drift_results:
        if not drift.findings:
            lines.append(f"- **`{drift.run_id}`**: clean (0 drift findings).")
            continue
        any_finding = True
        lines.append(
            f"- **`{drift.run_id}`** ({drift.error_count} error(s), {drift.warning_count} warning(s)):"
        )
        for finding in drift.findings:
            lines.append(
                f"  - `[{finding.severity}]` `{finding.field}` ({finding.category}): "
                f"expected `{finding.expected}`, got `{finding.actual}` — {finding.message}"
            )
    if not any_finding and not result.drift_results:
        lines.append("- None.")

    lines.extend(["", "## Per-Type Metrics", ""])
    for manifest in result.manifests:
        lines.append(f"### `{manifest.run_id}`")
        lines.append("")
        lines.append("| Layer | TP | FP | FN | Precision | Recall | F1 |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|")
        for layer in manifest.per_type_metrics:
            lines.append(
                f"| `{layer.layer}` | {layer.tp} | {layer.fp} | {layer.fn} | "
                f"{layer.precision:.4f} | {layer.recall:.4f} | {layer.f1:.4f} |"
            )
        call_items = [
            f"`{k}`={'unavailable' if v is None else v}"
            for k, v in sorted(manifest.usage_call_counts_dict().items())
        ]
        lines.append("")
        lines.append(
            f"Call counts (#1410): {', '.join(call_items) if call_items else 'none'}."
        )
        lines.append("")

    if result.comparisons:
        lines.extend(["## Isolation Comparisons", ""])
        for comp in result.comparisons:
            lines.append(
                f"### `{comp.baseline_run_id}` vs `{comp.candidate_run_id}` (`{comp.comparison_kind}`)"
            )
            lines.append("")
            lines.append(
                f"- `model_changed={str(comp.model_changed).lower()}` | "
                f"`annotations_changed={str(comp.annotations_changed).lower()}` | "
                f"`isolated_comparison={str(comp.isolated_comparison).lower()}` | "
                f"changed flags: `{', '.join(comp.changed_stage_flags) or 'none'}`"
            )
            lines.append(f"- {comp.attribution_note}")
            lines.append("")
            lines.append("| Layer | Base P | Cand P | Base R | Cand R | Base F1 | Cand F1 | Delta F1 |")
            lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
            for delta in comp.per_type_deltas:
                lines.append(
                    f"| `{delta['layer']}` | {delta['baseline_precision']:.4f} | "
                    f"{delta['candidate_precision']:.4f} | {delta['baseline_recall']:.4f} | "
                    f"{delta['candidate_recall']:.4f} | {delta['baseline_f1']:.4f} | "
                    f"{delta['candidate_f1']:.4f} | {delta['f1_delta']:+.4f} |"
                )
            lines.append("")

    lines.extend(
        [
            "## Downstream Handoff & Evidence Scope",
            "",
            f"Consuming issues for `reference_manifest_id`: `{', '.join(result.consuming_issues)}`.",
            "",
            "| PR | Issue | Harness | Evidence Scope | Real LLM | Pending Action |",
            "|---|---|---|---|---|---|",
        ]
    )
    for entry in result.downstream_handoff:
        lines.append(
            f"| {entry.pr_number} | {entry.issue_number} | {entry.title} | "
            f"`{entry.evidence_scope}` | `{str(entry.real_llm_executed).lower()}` | "
            f"{entry.pending_real_data_action} |"
        )

    lines.extend(["", "## Limitations", ""])
    for note in result.limitations:
        lines.append(f"- {note}")
    lines.append("")

    return "\n".join(lines)
