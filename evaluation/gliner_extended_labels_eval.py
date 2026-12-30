# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for GLiNER extended labels (#672).

Compares eight extraction arms on deterministic synthetic CTI reports to
measure the marginal quality, relational, and cost effect of extending
``GLINER_ENTITY_TYPES`` from the historical 1.1.0 control
(``identity,location``) to the delivered ``main`` default
(``identity,location,infrastructure``, PR #1372 / #977 / ADR-0098), while
keeping Stage 3 LLM, gazetteer, and spaCy controls constant.

This module is pure standard library and executes **zero** live model
downloads, **zero** local or remote LLM calls, and **zero** GLiNER/CyNER
inference.  Every generated report explicitly sets
``live_models_executed=False``, ``real_llm_executed=False``, and
``source="synthetic_offline_fixture"`` (or ``"custom_json_offline_fixture"``
when loaded via ``--input``) so offline fixture numbers are never confused
with live benchmarks on real corpora.

Candidate model arms (``attack-vector/SecureModernBERT-NER`` and
``cisco-ai/SecureBERT2.0-NER``) remain explicitly marked
``status="not_measured"`` with a license and weight-pinning checklist unless
precomputed predictions are supplied via ``--input``.
"""
from __future__ import annotations

import json
import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-gliner-extended-labels-eval/1"
ISSUE_ID = "#672"
DEFAULT_SOURCE = "synthetic_offline_fixture"
CUSTOM_SOURCE = "custom_json_offline_fixture"
DEFAULT_SEED = 672
DEFAULT_OVERLAP_IOU_THRESHOLD = 0.5
MAX_INPUT_BYTES = 50 * 1024 * 1024

# Read-only mirrors of .env.example and pipeline/stage2e_gliner.py / stage2d_cyner.py
DEFAULT_GLINER_MODEL = "urchade/gliner_large-v2.1"
DEFAULT_GLINER_THRESHOLD = 0.40
DEFAULT_GLINER_CHUNK_TOKENS = 320
DEFAULT_GLINER_OVERLAP_TOKENS = 64
DEFAULT_ENTITY_TYPES_MAIN = "identity,location,infrastructure"
HISTORICAL_ENTITY_TYPES_V110 = "identity,location"
CYNER_DEFAULT_ENABLED = False
CYNER_MODEL_ID = "PranavaKailash/CyNER-2.0-DeBERTa-v3-base"
CANDIDATE_SECURE_MODERNBERT_ID = "attack-vector/SecureModernBERT-NER"
CANDIDATE_SECUREBERT2_ID = "cisco-ai/SecureBERT2.0-NER"

TARGET_ENTITY_TYPES: tuple[str, ...] = ("identity", "location", "infrastructure")
ALLOWED_SPLITS: tuple[str, ...] = ("train", "dev", "internal")
ALLOWED_STATUSES: tuple[str, ...] = ("measured", "not_measured", "not_alignable")

ARM_GLINER_OFF = "gliner_off"
ARM_CYNER_CONTROL = "cyner_control"
ARM_GLINER_V110 = "gliner_v110_identity_location"
ARM_GLINER_DEFAULT_EXTENDED = "gliner_default_extended"
ARM_CANDIDATE_MODERNBERT = "candidate_secure_modernbert_ner"
ARM_CANDIDATE_SECUREBERT2 = "candidate_securebert2_ner"
ARM_GLINER_PLUS_CYNER = "gliner_plus_cyner_combo"
ARM_LLM_ONLY_CONTROL = "llm_only_control"

ARM_NAMES: tuple[str, ...] = (
    ARM_GLINER_OFF,
    ARM_CYNER_CONTROL,
    ARM_GLINER_V110,
    ARM_GLINER_DEFAULT_EXTENDED,
    ARM_CANDIDATE_MODERNBERT,
    ARM_CANDIDATE_SECUREBERT2,
    ARM_GLINER_PLUS_CYNER,
    ARM_LLM_ONLY_CONTROL,
)

ARM_DESCRIPTIONS: dict[str, str] = {
    ARM_GLINER_OFF: "No specialized NER (GLiNER off, CyNER off); constant spaCy/gazetteer control.",
    ARM_CYNER_CONTROL: (
        "ADR-0099 historical witness (CyNER on, GLiNER off); Stage 2d ships no native "
        "identity/location/infrastructure labels so target types are marked not_alignable."
    ),
    ARM_GLINER_V110: "Historical 1.1.0 control (GLINER_ENTITY_TYPES=identity,location; CyNER off).",
    ARM_GLINER_DEFAULT_EXTENDED: (
        "Delivered main default (GLINER_ENTITY_TYPES=identity,location,infrastructure; "
        "CyNER off, PR #1372 / #977 / ADR-0098)."
    ),
    ARM_CANDIDATE_MODERNBERT: (
        "Candidate cyber NER (attack-vector/SecureModernBERT-NER); not_measured unless "
        "precomputed predictions are supplied via --input."
    ),
    ARM_CANDIDATE_SECUREBERT2: (
        "Candidate cyber NER (cisco-ai/SecureBERT2.0-NER); not_measured unless "
        "precomputed predictions are supplied via --input."
    ),
    ARM_GLINER_PLUS_CYNER: (
        "Optional synthetic combo arm (GLINER_ENTITY_TYPES=identity,location,infrastructure "
        "plus CYNER_ENABLED=true)."
    ),
    ARM_LLM_ONLY_CONTROL: (
        "Citation-conditioned Stage 3 LLM witness (GLiNER off, CyNER off)."
    ),
}

ARM_ALIGNABLE_TYPES: dict[str, tuple[str, ...]] = {
    ARM_GLINER_OFF: TARGET_ENTITY_TYPES,
    ARM_CYNER_CONTROL: (),
    ARM_GLINER_V110: TARGET_ENTITY_TYPES,
    ARM_GLINER_DEFAULT_EXTENDED: TARGET_ENTITY_TYPES,
    ARM_CANDIDATE_MODERNBERT: ("identity", "location"),
    ARM_CANDIDATE_SECUREBERT2: TARGET_ENTITY_TYPES,
    ARM_GLINER_PLUS_CYNER: TARGET_ENTITY_TYPES,
    ARM_LLM_ONLY_CONTROL: TARGET_ENTITY_TYPES,
}

# Pre-registered acceptance/comparison gates (evaluated offline without tuning).
CRITERION_INFRA_RECALL_GAIN = "infra_strict_f1_lift_positive"
CRITERION_NO_BASE_REGRESSION = "identity_location_non_regressing"
CRITERION_NEGATIVE_FP_BOUNDED = "negative_case_fp_bounded"
CRITERION_MULTI_CAMPAIGN_PARITY = "multi_campaign_representation_complete"
CRITERION_CONSTANT_CONTROL = "single_factor_control_constant"
CRITERION_ORDER_INVARIANCE = "report_order_invariant"
CRITERION_OFFLINE_HONESTY = "offline_honesty_flags_present"
CRITERION_CANDIDATES_UNFABRICATED = "unmeasured_candidates_explicit"

DEFAULT_MAX_NEGATIVE_FP_DELTA = 1

CONSTANT_CONTROL_SNAPSHOT: dict[str, Any] = {
    "llm_control": "constant_offline_witness",
    "gazetteer_control": "constant_offline_witness",
    "spacy_control": "constant_offline_witness",
    "ner_precision_filters": True,
    "threshold_calibration_enabled": False,
    "entity_overrides_enabled": False,
}

DEFAULT_ARM_CONFIG_SNAPSHOTS: dict[str, dict[str, Any]] = {
    ARM_GLINER_OFF: {
        **CONSTANT_CONTROL_SNAPSHOT,
        "gliner_enabled": False,
        "gliner_model": DEFAULT_GLINER_MODEL,
        "gliner_entity_types": "",
        "gliner_threshold": DEFAULT_GLINER_THRESHOLD,
        "cyner_enabled": False,
        "cyner_model": CYNER_MODEL_ID,
    },
    ARM_CYNER_CONTROL: {
        **CONSTANT_CONTROL_SNAPSHOT,
        "gliner_enabled": False,
        "gliner_model": DEFAULT_GLINER_MODEL,
        "gliner_entity_types": "",
        "gliner_threshold": DEFAULT_GLINER_THRESHOLD,
        "cyner_enabled": True,
        "cyner_model": CYNER_MODEL_ID,
    },
    ARM_GLINER_V110: {
        **CONSTANT_CONTROL_SNAPSHOT,
        "gliner_enabled": True,
        "gliner_model": DEFAULT_GLINER_MODEL,
        "gliner_entity_types": HISTORICAL_ENTITY_TYPES_V110,
        "gliner_threshold": DEFAULT_GLINER_THRESHOLD,
        "gliner_chunk_tokens": DEFAULT_GLINER_CHUNK_TOKENS,
        "gliner_overlap_tokens": DEFAULT_GLINER_OVERLAP_TOKENS,
        "cyner_enabled": False,
        "cyner_model": CYNER_MODEL_ID,
    },
    ARM_GLINER_DEFAULT_EXTENDED: {
        **CONSTANT_CONTROL_SNAPSHOT,
        "gliner_enabled": True,
        "gliner_model": DEFAULT_GLINER_MODEL,
        "gliner_entity_types": DEFAULT_ENTITY_TYPES_MAIN,
        "gliner_threshold": DEFAULT_GLINER_THRESHOLD,
        "gliner_chunk_tokens": DEFAULT_GLINER_CHUNK_TOKENS,
        "gliner_overlap_tokens": DEFAULT_GLINER_OVERLAP_TOKENS,
        "cyner_enabled": False,
        "cyner_model": CYNER_MODEL_ID,
    },
    ARM_CANDIDATE_MODERNBERT: {
        **CONSTANT_CONTROL_SNAPSHOT,
        "gliner_enabled": False,
        "candidate_model": CANDIDATE_SECURE_MODERNBERT_ID,
        "cyner_enabled": False,
        "cyner_model": CYNER_MODEL_ID,
    },
    ARM_CANDIDATE_SECUREBERT2: {
        **CONSTANT_CONTROL_SNAPSHOT,
        "gliner_enabled": False,
        "candidate_model": CANDIDATE_SECUREBERT2_ID,
        "cyner_enabled": False,
        "cyner_model": CYNER_MODEL_ID,
    },
    ARM_GLINER_PLUS_CYNER: {
        **CONSTANT_CONTROL_SNAPSHOT,
        "gliner_enabled": True,
        "gliner_model": DEFAULT_GLINER_MODEL,
        "gliner_entity_types": DEFAULT_ENTITY_TYPES_MAIN,
        "gliner_threshold": DEFAULT_GLINER_THRESHOLD,
        "gliner_chunk_tokens": DEFAULT_GLINER_CHUNK_TOKENS,
        "gliner_overlap_tokens": DEFAULT_GLINER_OVERLAP_TOKENS,
        "cyner_enabled": True,
        "cyner_model": CYNER_MODEL_ID,
    },
    ARM_LLM_ONLY_CONTROL: {
        **CONSTANT_CONTROL_SNAPSHOT,
        "gliner_enabled": False,
        "cyner_enabled": False,
        "llm_control": "citation_conditioned_witness",
    },
}

CANDIDATE_CHECKLISTS: dict[str, tuple[dict[str, str], ...]] = {
    ARM_CANDIDATE_MODERNBERT: (
        {
            "item": "license_review",
            "status": "pending",
            "detail": (
                "Confirm MIT license compatibility (per docs/eval/ner-swap-2026-11.md) "
                "and record license text digest prior to bundling."
            ),
        },
        {
            "item": "weight_pinning",
            "status": "pending",
            "detail": (
                "Pin exact Hugging Face commit SHA for attack-vector/SecureModernBERT-NER "
                "and require safetensors weights only (no pickle)."
            ),
        },
        {
            "item": "label_alignment",
            "status": "pending",
            "detail": (
                "Map SECTOR->identity and LOC->location; confirm infrastructure remains "
                "unaligned or handled by a separate source."
            ),
        },
        {
            "item": "split_discipline",
            "status": "pending",
            "detail": "Tune confidence threshold and aggregation only on train split (ADR-0060).",
        },
        {
            "item": "offline_packaging_and_cost",
            "status": "pending",
            "detail": (
                "Measure CPU/GPU latency and peak RSS in an isolated run; verify offline "
                "cache completeness without network access."
            ),
        },
    ),
    ARM_CANDIDATE_SECUREBERT2: (
        {
            "item": "license_review",
            "status": "pending",
            "detail": (
                "Verify upstream license and redistribution terms for "
                "cisco-ai/SecureBERT2.0-NER before downloading weights."
            ),
        },
        {
            "item": "weight_pinning",
            "status": "pending",
            "detail": (
                "Pin exact Hugging Face commit SHA for cisco-ai/SecureBERT2.0-NER "
                "and require safetensors weights only."
            ),
        },
        {
            "item": "label_alignment",
            "status": "pending",
            "detail": (
                "Audit model card label taxonomy against identity, location, and "
                "infrastructure before scoring."
            ),
        },
        {
            "item": "split_discipline",
            "status": "pending",
            "detail": "Fit thresholds only on train split; keep dev and internal untouched.",
        },
        {
            "item": "offline_packaging_and_cost",
            "status": "pending",
            "detail": (
                "Measure CPU/GPU ms/report, peak RSS MB/report, and offline bootstrap size."
            ),
        },
    ),
}


@dataclass(frozen=True)
class SpanAnnotation:
    """Single character-offset entity span for gold, negative, or predicted sets."""

    entity_type: str
    text: str
    start: int
    end: int
    campaign_id: str | None = None
    source: str = "gold"
    cluster_key: str | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the span annotation to a JSON-compatible dictionary."""
        return {
            "entity_type": self.entity_type,
            "text": self.text,
            "start": self.start,
            "end": self.end,
            "campaign_id": self.campaign_id,
            "source": self.source,
            "cluster_key": self.cluster_key,
            "note": self.note,
        }


@dataclass(frozen=True)
class RelationAnnotation:
    """Directed typed relationship triple used to evaluate relational TP/FP deltas."""

    relation_type: str
    source_text: str
    target_text: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the relation annotation to a JSON-compatible dictionary."""
        return {
            "relation_type": self.relation_type,
            "source_text": self.source_text,
            "target_text": self.target_text,
        }


@dataclass(frozen=True)
class ArmPredictionBundle:
    """Offline output bundle for a single arm on a single report."""

    status: str = "measured"
    status_reason: str = "fixture_provided"
    alignable_types: tuple[str, ...] = TARGET_ENTITY_TYPES
    predictions: tuple[SpanAnnotation, ...] = ()
    predicted_relations: tuple[RelationAnnotation, ...] = ()
    lost_at_dedup_count: int = 0
    erroneous_merge_count: int = 0
    latency_ms: float = 0.0
    peak_memory_mb: float = 0.0
    cost_proxy: float = 1.0
    device_note: str = "cpu_synthetic_proxy"
    out_of_scope_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the arm prediction bundle to a JSON-compatible dictionary."""
        return {
            "status": self.status,
            "status_reason": self.status_reason,
            "alignable_types": list(self.alignable_types),
            "predictions": [item.to_dict() for item in self.predictions],
            "predicted_relations": [rel.to_dict() for rel in self.predicted_relations],
            "lost_at_dedup_count": self.lost_at_dedup_count,
            "erroneous_merge_count": self.erroneous_merge_count,
            "latency_ms": self.latency_ms,
            "peak_memory_mb": self.peak_memory_mb,
            "cost_proxy": self.cost_proxy,
            "device_note": self.device_note,
            "out_of_scope_counts": dict(sorted(self.out_of_scope_counts.items())),
        }


@dataclass(frozen=True)
class SyntheticReportFixture:
    """Deterministic report fixture shared across all evaluation arms."""

    report_id: str
    split: str
    text: str
    campaign_ids: tuple[str, ...]
    annotated_types: tuple[str, ...]
    gold_spans: tuple[SpanAnnotation, ...]
    negative_spans: tuple[SpanAnnotation, ...]
    gold_relations: tuple[RelationAnnotation, ...]
    arm_outputs: dict[str, ArmPredictionBundle]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report fixture to a JSON-compatible dictionary."""
        return {
            "report_id": self.report_id,
            "split": self.split,
            "text": self.text,
            "campaign_ids": list(self.campaign_ids),
            "annotated_types": list(self.annotated_types),
            "gold_spans": [item.to_dict() for item in self.gold_spans],
            "negative_spans": [item.to_dict() for item in self.negative_spans],
            "gold_relations": [rel.to_dict() for rel in self.gold_relations],
            "arm_outputs": {
                arm: bundle.to_dict() for arm, bundle in self.arm_outputs.items()
            },
        }


@dataclass(frozen=True)
class TypeMetricRow:
    """Per-entity-type strict and tolerant evaluation summary for one arm."""

    entity_type: str
    status: str
    status_reason: str
    gold_count: int
    pred_count: int
    strict_tp: int
    strict_fp: int
    strict_fn: int
    strict_precision: float | None
    strict_recall: float | None
    strict_f1: float | None
    tolerant_tp: int
    tolerant_fp: int
    tolerant_fn: int
    tolerant_precision: float | None
    tolerant_recall: float | None
    tolerant_f1: float | None
    negative_case_count: int
    negative_case_fp: int
    multi_campaign_expected: int
    multi_campaign_represented: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the per-type metric row to a JSON-compatible dictionary."""
        return {
            "entity_type": self.entity_type,
            "status": self.status,
            "status_reason": self.status_reason,
            "gold_count": self.gold_count,
            "pred_count": self.pred_count,
            "strict_tp": self.strict_tp,
            "strict_fp": self.strict_fp,
            "strict_fn": self.strict_fn,
            "strict_precision": _round_opt(self.strict_precision),
            "strict_recall": _round_opt(self.strict_recall),
            "strict_f1": _round_opt(self.strict_f1),
            "tolerant_tp": self.tolerant_tp,
            "tolerant_fp": self.tolerant_fp,
            "tolerant_fn": self.tolerant_fn,
            "tolerant_precision": _round_opt(self.tolerant_precision),
            "tolerant_recall": _round_opt(self.tolerant_recall),
            "tolerant_f1": _round_opt(self.tolerant_f1),
            "negative_case_count": self.negative_case_count,
            "negative_case_fp": self.negative_case_fp,
            "multi_campaign_expected": self.multi_campaign_expected,
            "multi_campaign_represented": self.multi_campaign_represented,
        }


@dataclass(frozen=True)
class RelationDeltaSummary:
    """Relational TP/FP/FN summary and deltas relative to the 1.1.0 control."""

    gold_relation_count: int
    pred_relation_count: int
    tp: int
    fp: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None
    delta_tp_vs_v110: int | None
    delta_fp_vs_v110: int | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the relation delta summary to a JSON-compatible dictionary."""
        return {
            "gold_relation_count": self.gold_relation_count,
            "pred_relation_count": self.pred_relation_count,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": _round_opt(self.precision),
            "recall": _round_opt(self.recall),
            "f1": _round_opt(self.f1),
            "delta_tp_vs_v110": self.delta_tp_vs_v110,
            "delta_fp_vs_v110": self.delta_fp_vs_v110,
        }


@dataclass(frozen=True)
class ArmReport:
    """Aggregated quality, dedup, relational, and cost summary for one arm."""

    arm_name: str
    description: str
    config_snapshot: dict[str, Any]
    status: str
    status_reason: str
    alignable_types: tuple[str, ...]
    per_type: dict[str, TypeMetricRow]
    macro_strict_f1: float | None
    macro_tolerant_f1: float | None
    micro_strict_f1: float | None
    micro_tolerant_f1: float | None
    lost_mentions_at_dedup: int
    erroneous_merges: int
    relations: RelationDeltaSummary
    latency_ms_per_report: float | None
    peak_memory_mb_per_report: float | None
    cost_proxy_per_report: float | None
    device_note: str
    out_of_scope_counts: dict[str, int]
    checklist: tuple[dict[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the arm report to a JSON-compatible dictionary."""
        return {
            "arm_name": self.arm_name,
            "description": self.description,
            "config_snapshot": dict(self.config_snapshot),
            "status": self.status,
            "status_reason": self.status_reason,
            "alignable_types": list(self.alignable_types),
            "per_type": {k: v.to_dict() for k, v in self.per_type.items()},
            "macro_strict_f1": _round_opt(self.macro_strict_f1),
            "macro_tolerant_f1": _round_opt(self.macro_tolerant_f1),
            "micro_strict_f1": _round_opt(self.micro_strict_f1),
            "micro_tolerant_f1": _round_opt(self.micro_tolerant_f1),
            "lost_mentions_at_dedup": self.lost_mentions_at_dedup,
            "erroneous_merges": self.erroneous_merges,
            "relations": self.relations.to_dict(),
            "latency_ms_per_report": _round_opt(self.latency_ms_per_report, 2),
            "peak_memory_mb_per_report": _round_opt(self.peak_memory_mb_per_report, 2),
            "cost_proxy_per_report": _round_opt(self.cost_proxy_per_report, 4),
            "device_note": self.device_note,
            "out_of_scope_counts": dict(sorted(self.out_of_scope_counts.items())),
            "checklist": [dict(item) for item in self.checklist],
        }


@dataclass(frozen=True)
class InfrastructureMarginalIsolation:
    """Isolated delta between identity,location and identity,location,infrastructure."""

    control_arm: str
    extended_arm: str
    status: str
    status_reason: str
    infrastructure_delta_tp: int | None
    infrastructure_delta_fp: int | None
    infrastructure_delta_fn: int | None
    infrastructure_delta_strict_f1: float | None
    infrastructure_delta_tolerant_f1: float | None
    identity_delta_strict_f1: float | None
    location_delta_strict_f1: float | None
    relation_delta_tp: int | None
    relation_delta_fp: int | None
    latency_delta_ms_per_report: float | None
    memory_delta_mb_per_report: float | None
    cost_delta_proxy_per_report: float | None
    constant_control_verified: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize the marginal isolation summary to a JSON-compatible dictionary."""
        return {
            "control_arm": self.control_arm,
            "extended_arm": self.extended_arm,
            "status": self.status,
            "status_reason": self.status_reason,
            "infrastructure_delta_tp": self.infrastructure_delta_tp,
            "infrastructure_delta_fp": self.infrastructure_delta_fp,
            "infrastructure_delta_fn": self.infrastructure_delta_fn,
            "infrastructure_delta_strict_f1": _round_opt(self.infrastructure_delta_strict_f1),
            "infrastructure_delta_tolerant_f1": _round_opt(self.infrastructure_delta_tolerant_f1),
            "identity_delta_strict_f1": _round_opt(self.identity_delta_strict_f1),
            "location_delta_strict_f1": _round_opt(self.location_delta_strict_f1),
            "relation_delta_tp": self.relation_delta_tp,
            "relation_delta_fp": self.relation_delta_fp,
            "latency_delta_ms_per_report": _round_opt(self.latency_delta_ms_per_report, 2),
            "memory_delta_mb_per_report": _round_opt(self.memory_delta_mb_per_report, 2),
            "cost_delta_proxy_per_report": _round_opt(self.cost_delta_proxy_per_report, 4),
            "constant_control_verified": self.constant_control_verified,
        }


@dataclass(frozen=True)
class CriterionCheck:
    """Outcome of a single pre-registered evaluation comparison criterion."""

    criterion_id: str
    description: str
    status: str
    observed: str
    threshold: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the criterion check to a JSON-compatible dictionary."""
        return {
            "criterion_id": self.criterion_id,
            "description": self.description,
            "status": self.status,
            "observed": self.observed,
            "threshold": self.threshold,
        }


@dataclass(frozen=True)
class OrderInvarianceResult:
    """Check verifying metrics do not depend on input report ordering."""

    seed: int
    checked: bool
    invariant: bool
    max_metric_diff: float
    checked_arms: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the order-invariance result to a JSON-compatible dictionary."""
        return {
            "seed": self.seed,
            "checked": self.checked,
            "invariant": self.invariant,
            "max_metric_diff": self.max_metric_diff,
            "checked_arms": list(self.checked_arms),
        }


@dataclass(frozen=True)
class EvaluationReport:
    """Top-level report emitted by the #672 offline evaluation harness."""

    schema_version: str
    issue: str
    source: str
    live_models_executed: bool
    real_llm_executed: bool
    seed: int
    overlap_iou_threshold: float
    report_count: int
    annotated_type_coverage: dict[str, int]
    provenance: dict[str, Any]
    arms: dict[str, ArmReport]
    infrastructure_marginal: InfrastructureMarginalIsolation
    criteria_checks: tuple[CriterionCheck, ...]
    order_invariance: OrderInvarianceResult
    warnings: tuple[str, ...]
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full evaluation report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "issue": self.issue,
            "source": self.source,
            "live_models_executed": self.live_models_executed,
            "real_llm_executed": self.real_llm_executed,
            "seed": self.seed,
            "overlap_iou_threshold": self.overlap_iou_threshold,
            "report_count": self.report_count,
            "annotated_type_coverage": dict(self.annotated_type_coverage),
            "provenance": dict(self.provenance),
            "arms": {arm: report.to_dict() for arm, report in self.arms.items()},
            "infrastructure_marginal": self.infrastructure_marginal.to_dict(),
            "criteria_checks": [item.to_dict() for item in self.criteria_checks],
            "order_invariance": self.order_invariance.to_dict(),
            "warnings": list(self.warnings),
            "notes": list(self.notes),
        }


def _round_opt(value: float | None, digits: int = 4) -> float | None:
    if value is None:
        return None
    return round(float(value), digits)


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return precision, recall, f1


def span_iou(first: SpanAnnotation, second: SpanAnnotation) -> float:
    """Compute character-offset intersection-over-union (IoU) for two spans."""
    if first.end <= first.start or second.end <= second.start:
        return 0.0
    overlap = max(0, min(first.end, second.end) - max(first.start, second.start))
    if overlap == 0:
        return 0.0
    union = max(first.end, second.end) - min(first.start, second.start)
    return overlap / union if union > 0 else 0.0


def _match_strict(
    gold: Sequence[SpanAnnotation],
    preds: Sequence[SpanAnnotation],
) -> tuple[int, int, int, set[int]]:
    """One-to-one exact (entity_type, start, end) matching in deterministic order."""
    available: dict[tuple[str, int, int], list[int]] = {}
    for idx, span in enumerate(gold):
        available.setdefault((span.entity_type, span.start, span.end), []).append(idx)
    matched_gold: set[int] = set()
    tp = 0
    fp = 0
    for pred in sorted(preds, key=lambda s: (s.entity_type, s.start, s.end, s.text.lower())):
        key = (pred.entity_type, pred.start, pred.end)
        bucket = available.get(key)
        if bucket:
            matched_gold.add(bucket.pop(0))
            tp += 1
        else:
            fp += 1
    fn = len(gold) - len(matched_gold)
    return tp, fp, fn, matched_gold


def _match_tolerant(
    gold: Sequence[SpanAnnotation],
    preds: Sequence[SpanAnnotation],
    iou_threshold: float,
) -> tuple[int, int, int, set[int]]:
    """One-to-one best-IoU matching requiring same entity_type and IoU >= threshold."""
    candidates: list[tuple[float, int, int, int, int]] = []
    for p_idx, pred in enumerate(preds):
        for g_idx, target in enumerate(gold):
            if pred.entity_type != target.entity_type:
                continue
            score = span_iou(pred, target)
            if score >= iou_threshold:
                candidates.append((score, pred.start, pred.end, g_idx, p_idx))
    candidates.sort(key=lambda item: (-item[0], item[1], item[2], item[3], item[4]))
    matched_gold: set[int] = set()
    matched_pred: set[int] = set()
    for _, _, _, g_idx, p_idx in candidates:
        if g_idx in matched_gold or p_idx in matched_pred:
            continue
        matched_gold.add(g_idx)
        matched_pred.add(p_idx)
    tp = len(matched_gold)
    fp = len(preds) - len(matched_pred)
    fn = len(gold) - len(matched_gold)
    return tp, fp, fn, matched_gold


def _normalize_relation(rel: RelationAnnotation) -> tuple[str, str, str]:
    return (
        rel.relation_type.strip().lower(),
        rel.source_text.strip().lower(),
        rel.target_text.strip().lower(),
    )


def _span_from_text(
    text: str,
    substring: str,
    entity_type: str,
    *,
    campaign_id: str | None = None,
    source: str = "gold",
    cluster_key: str | None = None,
    note: str = "",
    occurrence: int = 0,
) -> SpanAnnotation:
    """Locate ``substring`` inside ``text`` to construct a validated span offset."""
    search_from = 0
    found = -1
    for _ in range(occurrence + 1):
        found = text.find(substring, search_from)
        if found < 0:
            raise ValueError(
                f"Substring {substring!r} (occurrence {occurrence}) not found in fixture text"
            )
        search_from = found + 1
    return SpanAnnotation(
        entity_type=entity_type,
        text=substring,
        start=found,
        end=found + len(substring),
        campaign_id=campaign_id,
        source=source,
        cluster_key=cluster_key,
        note=note,
    )


def _build_report_fixture(
    report_id: str,
    split: str,
    text: str,
    campaign_ids: tuple[str, ...],
    gold_specs: Sequence[tuple[str, str, str | None]],
    negative_specs: Sequence[tuple[str, str, str]],
    gold_relations: Sequence[RelationAnnotation],
    extra_arm_overrides: Mapping[str, dict[str, Any]],
) -> SyntheticReportFixture:
    """Build one synthetic report fixture sharing common baseline spans across arms."""
    gold_spans = tuple(
        _span_from_text(text, sub, etype, campaign_id=cid, source="gold")
        for etype, sub, cid in gold_specs
    )
    negative_spans = tuple(
        _span_from_text(text, sub, etype, source="negative", note=reason)
        for etype, sub, reason in negative_specs
    )

    arm_outputs: dict[str, ArmPredictionBundle] = {}
    for arm_name in ARM_NAMES:
        spec = extra_arm_overrides[arm_name]
        pred_items = tuple(spec.get("predictions", ()))
        arm_outputs[arm_name] = ArmPredictionBundle(
            status=spec.get("status", "measured"),
            status_reason=spec.get("status_reason", "synthetic_offline_fixture"),
            alignable_types=tuple(spec.get("alignable_types", ARM_ALIGNABLE_TYPES[arm_name])),
            predictions=pred_items,
            predicted_relations=tuple(spec.get("predicted_relations", ())),
            lost_at_dedup_count=int(spec.get("lost_at_dedup_count", 0)),
            erroneous_merge_count=int(spec.get("erroneous_merge_count", 0)),
            latency_ms=float(spec.get("latency_ms", 0.0)),
            peak_memory_mb=float(spec.get("peak_memory_mb", 0.0)),
            cost_proxy=float(spec.get("cost_proxy", 1.0)),
            device_note=str(spec.get("device_note", "cpu_synthetic_proxy")),
            out_of_scope_counts=dict(spec.get("out_of_scope_counts", {})),
        )

    return SyntheticReportFixture(
        report_id=report_id,
        split=split,
        text=text,
        campaign_ids=campaign_ids,
        annotated_types=TARGET_ENTITY_TYPES,
        gold_spans=gold_spans,
        negative_spans=negative_spans,
        gold_relations=tuple(gold_relations),
        arm_outputs=arm_outputs,
    )


def build_synthetic_reports() -> list[SyntheticReportFixture]:
    """Return six deterministic synthetic CTI reports covering all #672 checks.

    Reports span single-campaign and multi-campaign scenarios (#1366/#977),
    negative cases (cited vendors, negated targets, generic prose), boundary
    shifts separating strict vs tolerant IoU >= 0.5 matching, dedup losses,
    erroneous merges, and typed infrastructure relationships.
    """
    reports: list[SyntheticReportFixture] = []

    # Report 1 — multi-campaign (train)
    t1 = (
        "Report from Acme Threat Research tracks two operations: Operation Cedar "
        "targeted financial services and healthcare sector organizations in Germany "
        "and Poland using staging VPS 198.51.100.42 and a relay cluster. "
        "Operation Pine did not target retail banks in France; it reused the "
        "bulletproof proxy network for beacons."
    )
    r1_id_g = _span_from_text(t1, "financial services", "identity", campaign_id="cedar")
    r1_id_h = _span_from_text(t1, "healthcare sector", "identity", campaign_id="cedar")
    r1_loc_de = _span_from_text(t1, "Germany", "location", campaign_id="cedar")
    r1_loc_pl = _span_from_text(t1, "Poland", "location", campaign_id="cedar")
    r1_inf_vps = _span_from_text(t1, "staging VPS 198.51.100.42", "infrastructure", campaign_id="cedar")
    r1_inf_relay = _span_from_text(t1, "relay cluster", "infrastructure", campaign_id="cedar")
    r1_inf_proxy = _span_from_text(t1, "bulletproof proxy network", "infrastructure", campaign_id="pine")
    r1_inf_vps_shift = _span_from_text(t1, "VPS 198.51.100.42", "infrastructure", campaign_id="cedar", source="gliner")
    r1_neg_vendor = _span_from_text(t1, "Acme Threat Research", "identity", source="negative")
    r1_neg_retail = _span_from_text(t1, "retail banks", "identity", source="negative")
    r1_base_rels = (
        RelationAnnotation("targets", "Operation Cedar", "financial services"),
        RelationAnnotation("targets", "Operation Cedar", "healthcare sector"),
        RelationAnnotation("located-at", "Operation Cedar", "Germany"),
    )
    r1_infra_rels = (
        RelationAnnotation("beacons-to", "Operation Cedar", "staging VPS 198.51.100.42"),
        RelationAnnotation("consists-of", "relay cluster", "staging VPS 198.51.100.42"),
        RelationAnnotation("exfiltrates-to", "Operation Pine", "bulletproof proxy network"),
    )
    reports.append(
        _build_report_fixture(
            "syn-672-01",
            "train",
            t1,
            ("cedar", "pine"),
            (
                ("identity", "financial services", "cedar"),
                ("identity", "healthcare sector", "cedar"),
                ("location", "Germany", "cedar"),
                ("location", "Poland", "cedar"),
                ("infrastructure", "staging VPS 198.51.100.42", "cedar"),
                ("infrastructure", "relay cluster", "cedar"),
                ("infrastructure", "bulletproof proxy network", "pine"),
            ),
            (
                ("identity", "Acme Threat Research", "report_author_vendor"),
                ("identity", "retail banks", "negated_target"),
            ),
            r1_base_rels + r1_infra_rels,
            {
                ARM_GLINER_OFF: {
                    "predictions": (r1_loc_de,),
                    "predicted_relations": (RelationAnnotation("located-at", "Operation Cedar", "Germany"),),
                    "latency_ms": 180.0,
                    "peak_memory_mb": 680.0,
                    "cost_proxy": 1.00,
                },
                ARM_CYNER_CONTROL: {
                    "predictions": (),
                    "predicted_relations": (),
                    "latency_ms": 620.0,
                    "peak_memory_mb": 2650.0,
                    "cost_proxy": 1.18,
                    "out_of_scope_counts": {"malware": 4, "threat_actor": 2},
                },
                ARM_GLINER_V110: {
                    "predictions": (r1_id_g, r1_id_h, r1_loc_de, r1_loc_pl, r1_neg_vendor),
                    "predicted_relations": r1_base_rels,
                    "latency_ms": 940.0,
                    "peak_memory_mb": 3420.0,
                    "cost_proxy": 1.32,
                },
                ARM_GLINER_DEFAULT_EXTENDED: {
                    "predictions": (
                        r1_id_g, r1_id_h, r1_loc_de, r1_loc_pl, r1_neg_vendor,
                        r1_inf_vps_shift, r1_inf_relay, r1_inf_proxy,
                    ),
                    "predicted_relations": r1_base_rels + r1_infra_rels,
                    "lost_at_dedup_count": 0,
                    "erroneous_merge_count": 0,
                    "latency_ms": 1030.0,
                    "peak_memory_mb": 3490.0,
                    "cost_proxy": 1.36,
                },
                ARM_CANDIDATE_MODERNBERT: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_CANDIDATE_SECUREBERT2: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_GLINER_PLUS_CYNER: {
                    "predictions": (
                        r1_id_g, r1_id_h, r1_loc_de, r1_loc_pl, r1_neg_vendor, r1_neg_retail,
                        r1_inf_vps_shift, r1_inf_relay, r1_inf_proxy,
                    ),
                    "predicted_relations": r1_base_rels + r1_infra_rels + (
                        RelationAnnotation("targets", "Operation Pine", "retail banks"),
                    ),
                    "lost_at_dedup_count": 1,
                    "erroneous_merge_count": 1,
                    "latency_ms": 1480.0,
                    "peak_memory_mb": 5460.0,
                    "cost_proxy": 1.54,
                    "out_of_scope_counts": {"malware": 4, "threat_actor": 2},
                },
                ARM_LLM_ONLY_CONTROL: {
                    "predictions": (r1_id_g, r1_loc_de, r1_inf_vps),
                    "predicted_relations": (
                        RelationAnnotation("targets", "Operation Cedar", "financial services"),
                        RelationAnnotation("located-at", "Operation Cedar", "Germany"),
                        RelationAnnotation("beacons-to", "Operation Cedar", "staging VPS 198.51.100.42"),
                    ),
                    "latency_ms": 1240.0,
                    "peak_memory_mb": 920.0,
                    "cost_proxy": 1.65,
                },
            },
        )
    )

    # Report 2 — single campaign with cloud prose negative (dev)
    t2 = (
        "Defenders observed the group targeting energy grid operators in Japan "
        "via a C2 redirector pool and a compromised jump host. Generic cloud services "
        "and reference domain example.org were mentioned only in hardening advice."
    )
    r2_id_en = _span_from_text(t2, "energy grid operators", "identity", campaign_id="amber_grid")
    r2_loc_jp = _span_from_text(t2, "Japan", "location", campaign_id="amber_grid")
    r2_inf_c2 = _span_from_text(t2, "C2 redirector pool", "infrastructure", campaign_id="amber_grid")
    r2_inf_jump = _span_from_text(t2, "compromised jump host", "infrastructure", campaign_id="amber_grid")
    r2_neg_cloud = _span_from_text(t2, "cloud services", "infrastructure", source="negative")
    r2_neg_ref = _span_from_text(t2, "example.org", "infrastructure", source="negative")
    r2_base_rels = (
        RelationAnnotation("targets", "amber_grid", "energy grid operators"),
        RelationAnnotation("located-at", "amber_grid", "Japan"),
    )
    r2_infra_rels = (
        RelationAnnotation("beacons-to", "amber_grid", "C2 redirector pool"),
        RelationAnnotation("consists-of", "C2 redirector pool", "compromised jump host"),
    )
    reports.append(
        _build_report_fixture(
            "syn-672-02",
            "dev",
            t2,
            ("amber_grid",),
            (
                ("identity", "energy grid operators", "amber_grid"),
                ("location", "Japan", "amber_grid"),
                ("infrastructure", "C2 redirector pool", "amber_grid"),
                ("infrastructure", "compromised jump host", "amber_grid"),
            ),
            (
                ("infrastructure", "cloud services", "generic_prose"),
                ("infrastructure", "example.org", "reference_domain"),
            ),
            r2_base_rels + r2_infra_rels,
            {
                ARM_GLINER_OFF: {
                    "predictions": (r2_loc_jp,),
                    "predicted_relations": (RelationAnnotation("located-at", "amber_grid", "Japan"),),
                    "latency_ms": 170.0,
                    "peak_memory_mb": 670.0,
                    "cost_proxy": 1.00,
                },
                ARM_CYNER_CONTROL: {
                    "predictions": (),
                    "latency_ms": 590.0,
                    "peak_memory_mb": 2610.0,
                    "cost_proxy": 1.18,
                    "out_of_scope_counts": {"malware": 3, "threat_actor": 1},
                },
                ARM_GLINER_V110: {
                    "predictions": (r2_id_en, r2_loc_jp),
                    "predicted_relations": r2_base_rels,
                    "latency_ms": 910.0,
                    "peak_memory_mb": 3410.0,
                    "cost_proxy": 1.32,
                },
                ARM_GLINER_DEFAULT_EXTENDED: {
                    "predictions": (r2_id_en, r2_loc_jp, r2_inf_c2, r2_inf_jump, r2_neg_cloud),
                    "predicted_relations": r2_base_rels + r2_infra_rels + (
                        RelationAnnotation("exfiltrates-to", "amber_grid", "cloud services"),
                    ),
                    "lost_at_dedup_count": 0,
                    "erroneous_merge_count": 0,
                    "latency_ms": 995.0,
                    "peak_memory_mb": 3480.0,
                    "cost_proxy": 1.36,
                },
                ARM_CANDIDATE_MODERNBERT: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_CANDIDATE_SECUREBERT2: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_GLINER_PLUS_CYNER: {
                    "predictions": (r2_id_en, r2_loc_jp, r2_inf_c2, r2_inf_jump, r2_neg_cloud, r2_neg_ref),
                    "predicted_relations": r2_base_rels + r2_infra_rels + (
                        RelationAnnotation("exfiltrates-to", "amber_grid", "cloud services"),
                    ),
                    "lost_at_dedup_count": 0,
                    "erroneous_merge_count": 1,
                    "latency_ms": 1440.0,
                    "peak_memory_mb": 5420.0,
                    "cost_proxy": 1.54,
                    "out_of_scope_counts": {"malware": 3, "threat_actor": 1},
                },
                ARM_LLM_ONLY_CONTROL: {
                    "predictions": (r2_id_en, r2_loc_jp, r2_inf_c2),
                    "predicted_relations": r2_base_rels + (
                        RelationAnnotation("beacons-to", "amber_grid", "C2 redirector pool"),
                    ),
                    "latency_ms": 1190.0,
                    "peak_memory_mb": 910.0,
                    "cost_proxy": 1.65,
                },
            },
        )
    )

    # Report 3 — multi-campaign with dedup loss (dev)
    t3 = (
        "Campaign Harbor hit maritime logistics in the Netherlands using a "
        "dedicated VPN gateway and reverse proxy tier. Separately, Campaign Slate "
        "probed defense contractors in Belgium through a disposable staging bucket. "
        "Normal network traffic alerts were excluded."
    )
    r3_id_mar = _span_from_text(t3, "maritime logistics", "identity", campaign_id="harbor")
    r3_id_def = _span_from_text(t3, "defense contractors", "identity", campaign_id="slate")
    r3_loc_nl = _span_from_text(t3, "Netherlands", "location", campaign_id="harbor")
    r3_loc_be = _span_from_text(t3, "Belgium", "location", campaign_id="slate")
    r3_inf_vpn = _span_from_text(t3, "dedicated VPN gateway", "infrastructure", campaign_id="harbor")
    r3_inf_bkt = _span_from_text(t3, "disposable staging bucket", "infrastructure", campaign_id="slate")
    r3_neg_nt = _span_from_text(t3, "network traffic", "infrastructure", source="negative")
    r3_base_rels = (
        RelationAnnotation("targets", "Campaign Harbor", "maritime logistics"),
        RelationAnnotation("targets", "Campaign Slate", "defense contractors"),
        RelationAnnotation("located-at", "Campaign Harbor", "Netherlands"),
        RelationAnnotation("located-at", "Campaign Slate", "Belgium"),
    )
    r3_infra_rels = (
        RelationAnnotation("beacons-to", "Campaign Harbor", "dedicated VPN gateway"),
        RelationAnnotation("exfiltrates-to", "Campaign Slate", "disposable staging bucket"),
    )
    reports.append(
        _build_report_fixture(
            "syn-672-03",
            "dev",
            t3,
            ("harbor", "slate"),
            (
                ("identity", "maritime logistics", "harbor"),
                ("identity", "defense contractors", "slate"),
                ("location", "Netherlands", "harbor"),
                ("location", "Belgium", "slate"),
                ("infrastructure", "dedicated VPN gateway", "harbor"),
                ("infrastructure", "reverse proxy tier", "harbor"),
                ("infrastructure", "disposable staging bucket", "slate"),
            ),
            (("infrastructure", "network traffic", "generic_prose"),),
            r3_base_rels + r3_infra_rels,
            {
                ARM_GLINER_OFF: {
                    "predictions": (r3_loc_nl, r3_loc_be),
                    "predicted_relations": (
                        RelationAnnotation("located-at", "Campaign Harbor", "Netherlands"),
                        RelationAnnotation("located-at", "Campaign Slate", "Belgium"),
                    ),
                    "latency_ms": 175.0,
                    "peak_memory_mb": 675.0,
                    "cost_proxy": 1.00,
                },
                ARM_CYNER_CONTROL: {
                    "predictions": (),
                    "latency_ms": 605.0,
                    "peak_memory_mb": 2630.0,
                    "cost_proxy": 1.18,
                    "out_of_scope_counts": {"malware": 5, "threat_actor": 2},
                },
                ARM_GLINER_V110: {
                    "predictions": (r3_id_mar, r3_id_def, r3_loc_nl, r3_loc_be),
                    "predicted_relations": r3_base_rels,
                    "latency_ms": 935.0,
                    "peak_memory_mb": 3430.0,
                    "cost_proxy": 1.32,
                },
                ARM_GLINER_DEFAULT_EXTENDED: {
                    "predictions": (
                        r3_id_mar, r3_id_def, r3_loc_nl, r3_loc_be,
                        r3_inf_vpn, r3_inf_bkt,
                    ),
                    "predicted_relations": r3_base_rels + r3_infra_rels,
                    "lost_at_dedup_count": 1,
                    "erroneous_merge_count": 0,
                    "latency_ms": 1020.0,
                    "peak_memory_mb": 3500.0,
                    "cost_proxy": 1.36,
                },
                ARM_CANDIDATE_MODERNBERT: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_CANDIDATE_SECUREBERT2: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_GLINER_PLUS_CYNER: {
                    "predictions": (
                        r3_id_mar, r3_id_def, r3_loc_nl, r3_loc_be,
                        r3_inf_vpn, r3_inf_bkt, r3_neg_nt,
                    ),
                    "predicted_relations": r3_base_rels + r3_infra_rels,
                    "lost_at_dedup_count": 1,
                    "erroneous_merge_count": 1,
                    "latency_ms": 1465.0,
                    "peak_memory_mb": 5440.0,
                    "cost_proxy": 1.54,
                    "out_of_scope_counts": {"malware": 5, "threat_actor": 2},
                },
                ARM_LLM_ONLY_CONTROL: {
                    "predictions": (r3_id_mar, r3_loc_nl, r3_loc_be, r3_inf_vpn),
                    "predicted_relations": (
                        RelationAnnotation("targets", "Campaign Harbor", "maritime logistics"),
                        RelationAnnotation("located-at", "Campaign Harbor", "Netherlands"),
                        RelationAnnotation("located-at", "Campaign Slate", "Belgium"),
                        RelationAnnotation("beacons-to", "Campaign Harbor", "dedicated VPN gateway"),
                    ),
                    "latency_ms": 1225.0,
                    "peak_memory_mb": 930.0,
                    "cost_proxy": 1.65,
                },
            },
        )
    )

    # Report 4 — telecom / boundary-shifted infra (dev)
    t4 = (
        "Telecom carriers in Spain experienced intrusion activity routed through "
        "a compromised mail relay and an anonymizing exit node pool. "
        "Analysts at BlueRidge Labs did not report impacts to education ministries."
    )
    r4_id_tel = _span_from_text(t4, "Telecom carriers", "identity", campaign_id="meridian")
    r4_loc_es = _span_from_text(t4, "Spain", "location", campaign_id="meridian")
    r4_inf_mail = _span_from_text(t4, "compromised mail relay", "infrastructure", campaign_id="meridian")
    r4_inf_exit = _span_from_text(t4, "anonymizing exit node pool", "infrastructure", campaign_id="meridian")
    r4_inf_exit_shift = _span_from_text(t4, "exit node pool", "infrastructure", campaign_id="meridian", source="gliner")
    r4_neg_lab = _span_from_text(t4, "BlueRidge Labs", "identity", source="negative")
    r4_base_rels = (
        RelationAnnotation("targets", "meridian", "Telecom carriers"),
        RelationAnnotation("located-at", "meridian", "Spain"),
    )
    r4_infra_rels = (
        RelationAnnotation("beacons-to", "meridian", "compromised mail relay"),
        RelationAnnotation("consists-of", "anonymizing exit node pool", "compromised mail relay"),
    )
    reports.append(
        _build_report_fixture(
            "syn-672-04",
            "dev",
            t4,
            ("meridian",),
            (
                ("identity", "Telecom carriers", "meridian"),
                ("location", "Spain", "meridian"),
                ("infrastructure", "compromised mail relay", "meridian"),
                ("infrastructure", "anonymizing exit node pool", "meridian"),
            ),
            (
                ("identity", "BlueRidge Labs", "report_author_vendor"),
                ("identity", "education ministries", "negated_target"),
            ),
            r4_base_rels + r4_infra_rels,
            {
                ARM_GLINER_OFF: {
                    "predictions": (r4_loc_es,),
                    "predicted_relations": (RelationAnnotation("located-at", "meridian", "Spain"),),
                    "latency_ms": 165.0,
                    "peak_memory_mb": 665.0,
                    "cost_proxy": 1.00,
                },
                ARM_CYNER_CONTROL: {
                    "predictions": (),
                    "latency_ms": 585.0,
                    "peak_memory_mb": 2600.0,
                    "cost_proxy": 1.18,
                    "out_of_scope_counts": {"malware": 2, "threat_actor": 1},
                },
                ARM_GLINER_V110: {
                    "predictions": (r4_id_tel, r4_loc_es),
                    "predicted_relations": r4_base_rels,
                    "latency_ms": 900.0,
                    "peak_memory_mb": 3400.0,
                    "cost_proxy": 1.32,
                },
                ARM_GLINER_DEFAULT_EXTENDED: {
                    "predictions": (r4_id_tel, r4_loc_es, r4_inf_mail, r4_inf_exit_shift),
                    "predicted_relations": r4_base_rels + (
                        RelationAnnotation("beacons-to", "meridian", "compromised mail relay"),
                    ),
                    "lost_at_dedup_count": 0,
                    "erroneous_merge_count": 1,
                    "latency_ms": 985.0,
                    "peak_memory_mb": 3470.0,
                    "cost_proxy": 1.36,
                },
                ARM_CANDIDATE_MODERNBERT: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_CANDIDATE_SECUREBERT2: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_GLINER_PLUS_CYNER: {
                    "predictions": (r4_id_tel, r4_loc_es, r4_inf_mail, r4_inf_exit_shift, r4_neg_lab),
                    "predicted_relations": r4_base_rels + (
                        RelationAnnotation("beacons-to", "meridian", "compromised mail relay"),
                    ),
                    "lost_at_dedup_count": 0,
                    "erroneous_merge_count": 1,
                    "latency_ms": 1430.0,
                    "peak_memory_mb": 5410.0,
                    "cost_proxy": 1.54,
                    "out_of_scope_counts": {"malware": 2, "threat_actor": 1},
                },
                ARM_LLM_ONLY_CONTROL: {
                    "predictions": (r4_id_tel, r4_loc_es, r4_inf_mail, r4_inf_exit),
                    "predicted_relations": r4_base_rels + r4_infra_rels,
                    "latency_ms": 1180.0,
                    "peak_memory_mb": 905.0,
                    "cost_proxy": 1.65,
                },
            },
        )
    )

    # Report 5 — internal holdout synthetic check (never tuned on)
    t5 = (
        "Municipal utilities in Canada reported exfiltration to a rented bulletproof "
        "host and a DNS tunneling resolver. Vendor guidance noted standard email "
        "gateways should be patched."
    )
    r5_id_util = _span_from_text(t5, "Municipal utilities", "identity", campaign_id="frostline")
    r5_loc_ca = _span_from_text(t5, "Canada", "location", campaign_id="frostline")
    r5_inf_host = _span_from_text(t5, "rented bulletproof host", "infrastructure", campaign_id="frostline")
    r5_inf_dns = _span_from_text(t5, "DNS tunneling resolver", "infrastructure", campaign_id="frostline")
    r5_neg_mail = _span_from_text(t5, "email gateways", "infrastructure", source="negative")
    r5_base_rels = (
        RelationAnnotation("targets", "frostline", "Municipal utilities"),
        RelationAnnotation("located-at", "frostline", "Canada"),
    )
    r5_infra_rels = (
        RelationAnnotation("exfiltrates-to", "frostline", "rented bulletproof host"),
        RelationAnnotation("beacons-to", "frostline", "DNS tunneling resolver"),
    )
    reports.append(
        _build_report_fixture(
            "syn-672-05",
            "internal",
            t5,
            ("frostline",),
            (
                ("identity", "Municipal utilities", "frostline"),
                ("location", "Canada", "frostline"),
                ("infrastructure", "rented bulletproof host", "frostline"),
                ("infrastructure", "DNS tunneling resolver", "frostline"),
            ),
            (("infrastructure", "email gateways", "hardening_recommendation"),),
            r5_base_rels + r5_infra_rels,
            {
                ARM_GLINER_OFF: {
                    "predictions": (r5_loc_ca,),
                    "predicted_relations": (RelationAnnotation("located-at", "frostline", "Canada"),),
                    "latency_ms": 160.0,
                    "peak_memory_mb": 660.0,
                    "cost_proxy": 1.00,
                },
                ARM_CYNER_CONTROL: {
                    "predictions": (),
                    "latency_ms": 575.0,
                    "peak_memory_mb": 2590.0,
                    "cost_proxy": 1.18,
                    "out_of_scope_counts": {"malware": 3, "threat_actor": 0},
                },
                ARM_GLINER_V110: {
                    "predictions": (r5_id_util, r5_loc_ca),
                    "predicted_relations": r5_base_rels,
                    "latency_ms": 895.0,
                    "peak_memory_mb": 3395.0,
                    "cost_proxy": 1.32,
                },
                ARM_GLINER_DEFAULT_EXTENDED: {
                    "predictions": (r5_id_util, r5_loc_ca, r5_inf_host, r5_inf_dns),
                    "predicted_relations": r5_base_rels + r5_infra_rels,
                    "lost_at_dedup_count": 0,
                    "erroneous_merge_count": 0,
                    "latency_ms": 975.0,
                    "peak_memory_mb": 3465.0,
                    "cost_proxy": 1.36,
                },
                ARM_CANDIDATE_MODERNBERT: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_CANDIDATE_SECUREBERT2: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_GLINER_PLUS_CYNER: {
                    "predictions": (r5_id_util, r5_loc_ca, r5_inf_host, r5_inf_dns, r5_neg_mail),
                    "predicted_relations": r5_base_rels + r5_infra_rels,
                    "lost_at_dedup_count": 0,
                    "erroneous_merge_count": 0,
                    "latency_ms": 1410.0,
                    "peak_memory_mb": 5400.0,
                    "cost_proxy": 1.54,
                    "out_of_scope_counts": {"malware": 3, "threat_actor": 0},
                },
                ARM_LLM_ONLY_CONTROL: {
                    "predictions": (r5_id_util, r5_loc_ca, r5_inf_host),
                    "predicted_relations": r5_base_rels + (
                        RelationAnnotation("exfiltrates-to", "frostline", "rented bulletproof host"),
                    ),
                    "latency_ms": 1170.0,
                    "peak_memory_mb": 900.0,
                    "cost_proxy": 1.65,
                },
            },
        )
    )

    # Report 6 — negative-heavy advisory (internal)
    t6 = (
        "This quarterly briefing reviews aerospace suppliers in Italy and warns "
        "against hypothetical attacks on public transit agencies. No confirmed "
        "infrastructure indicators were attributed; reference wiki.example was cited."
    )
    r6_id_aero = _span_from_text(t6, "aerospace suppliers", "identity", campaign_id="briefing_q4")
    r6_loc_it = _span_from_text(t6, "Italy", "location", campaign_id="briefing_q4")
    r6_neg_transit = _span_from_text(t6, "public transit agencies", "identity", source="negative")
    r6_neg_wiki = _span_from_text(t6, "wiki.example", "infrastructure", source="negative")
    r6_base_rels = (
        RelationAnnotation("targets", "briefing_q4", "aerospace suppliers"),
        RelationAnnotation("located-at", "briefing_q4", "Italy"),
    )
    reports.append(
        _build_report_fixture(
            "syn-672-06",
            "internal",
            t6,
            ("briefing_q4",),
            (
                ("identity", "aerospace suppliers", "briefing_q4"),
                ("location", "Italy", "briefing_q4"),
            ),
            (
                ("identity", "public transit agencies", "hypothetical_target"),
                ("infrastructure", "wiki.example", "reference_domain"),
            ),
            r6_base_rels,
            {
                ARM_GLINER_OFF: {
                    "predictions": (r6_loc_it,),
                    "predicted_relations": (RelationAnnotation("located-at", "briefing_q4", "Italy"),),
                    "latency_ms": 155.0,
                    "peak_memory_mb": 655.0,
                    "cost_proxy": 1.00,
                },
                ARM_CYNER_CONTROL: {
                    "predictions": (),
                    "latency_ms": 570.0,
                    "peak_memory_mb": 2580.0,
                    "cost_proxy": 1.18,
                    "out_of_scope_counts": {"malware": 1, "threat_actor": 1},
                },
                ARM_GLINER_V110: {
                    "predictions": (r6_id_aero, r6_loc_it),
                    "predicted_relations": r6_base_rels,
                    "latency_ms": 885.0,
                    "peak_memory_mb": 3390.0,
                    "cost_proxy": 1.32,
                },
                ARM_GLINER_DEFAULT_EXTENDED: {
                    "predictions": (r6_id_aero, r6_loc_it),
                    "predicted_relations": r6_base_rels,
                    "lost_at_dedup_count": 0,
                    "erroneous_merge_count": 0,
                    "latency_ms": 965.0,
                    "peak_memory_mb": 3460.0,
                    "cost_proxy": 1.36,
                },
                ARM_CANDIDATE_MODERNBERT: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_CANDIDATE_SECUREBERT2: {
                    "status": "not_measured",
                    "status_reason": "real_weights_not_executed_offline",
                    "device_note": "not_executed_offline",
                },
                ARM_GLINER_PLUS_CYNER: {
                    "predictions": (r6_id_aero, r6_loc_it, r6_neg_transit, r6_neg_wiki),
                    "predicted_relations": r6_base_rels,
                    "lost_at_dedup_count": 0,
                    "erroneous_merge_count": 0,
                    "latency_ms": 1395.0,
                    "peak_memory_mb": 5390.0,
                    "cost_proxy": 1.54,
                    "out_of_scope_counts": {"malware": 1, "threat_actor": 1},
                },
                ARM_LLM_ONLY_CONTROL: {
                    "predictions": (r6_id_aero, r6_loc_it),
                    "predicted_relations": r6_base_rels,
                    "latency_ms": 1150.0,
                    "peak_memory_mb": 895.0,
                    "cost_proxy": 1.65,
                },
            },
        )
    )

    return reports


def _parse_span(raw: Any, label: str) -> SpanAnnotation:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{label} must be an object")
    etype = str(raw.get("entity_type", "")).strip()
    if etype not in TARGET_ENTITY_TYPES:
        raise ValueError(f"{label}.entity_type must be one of {TARGET_ENTITY_TYPES}, got {etype!r}")
    text = raw.get("text")
    start = raw.get("start")
    end = raw.get("end")
    if not isinstance(text, str) or not text:
        raise ValueError(f"{label}.text must be a non-empty string")
    if isinstance(start, bool) or not isinstance(start, int) or isinstance(end, bool) or not isinstance(end, int):
        raise ValueError(f"{label}.start and end must be integers")
    if start < 0 or end <= start:
        raise ValueError(f"{label} has invalid offsets start={start}, end={end}")
    cid = raw.get("campaign_id")
    if cid is not None and not isinstance(cid, str):
        raise ValueError(f"{label}.campaign_id must be a string or null")
    ckey = raw.get("cluster_key")
    if ckey is not None and not isinstance(ckey, str):
        raise ValueError(f"{label}.cluster_key must be a string or null")
    return SpanAnnotation(
        entity_type=etype,
        text=text,
        start=start,
        end=end,
        campaign_id=cid,
        source=str(raw.get("source", "gold")),
        cluster_key=ckey,
        note=str(raw.get("note", "")),
    )


def _parse_relation(raw: Any, label: str) -> RelationAnnotation:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{label} must be an object")
    rtype = raw.get("relation_type")
    src = raw.get("source_text")
    tgt = raw.get("target_text")
    if not all(isinstance(v, str) and v.strip() for v in (rtype, src, tgt)):
        raise ValueError(f"{label} requires non-empty relation_type, source_text, target_text")
    return RelationAnnotation(
        relation_type=str(rtype),
        source_text=str(src),
        target_text=str(tgt),
    )


def _parse_arm_bundle(raw: Any, arm_name: str, label: str) -> ArmPredictionBundle:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{label} must be an object")
    status = str(raw.get("status", "measured"))
    if status not in ("measured", "not_measured"):
        raise ValueError(f"{label}.status must be 'measured' or 'not_measured', got {status!r}")
    align_raw = raw.get("alignable_types", list(ARM_ALIGNABLE_TYPES[arm_name]))
    if not isinstance(align_raw, list) or not all(isinstance(t, str) and t in TARGET_ENTITY_TYPES for t in align_raw):
        raise ValueError(f"{label}.alignable_types must be a list of target entity types")
    preds_raw = raw.get("predictions", [])
    if not isinstance(preds_raw, list):
        raise ValueError(f"{label}.predictions must be a list")
    rels_raw = raw.get("predicted_relations", [])
    if not isinstance(rels_raw, list):
        raise ValueError(f"{label}.predicted_relations must be a list")
    oos_raw = raw.get("out_of_scope_counts", {})
    if not isinstance(oos_raw, Mapping):
        raise ValueError(f"{label}.out_of_scope_counts must be an object")
    oos: dict[str, int] = {}
    for k, v in oos_raw.items():
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ValueError(f"{label}.out_of_scope_counts[{k!r}] must be a non-negative integer")
        oos[str(k)] = v
    lost = raw.get("lost_at_dedup_count", 0)
    merged = raw.get("erroneous_merge_count", 0)
    if isinstance(lost, bool) or not isinstance(lost, int) or lost < 0:
        raise ValueError(f"{label}.lost_at_dedup_count must be a non-negative integer")
    if isinstance(merged, bool) or not isinstance(merged, int) or merged < 0:
        raise ValueError(f"{label}.erroneous_merge_count must be a non-negative integer")
    latency = float(raw.get("latency_ms", 0.0))
    mem = float(raw.get("peak_memory_mb", 0.0))
    cost = float(raw.get("cost_proxy", 1.0))
    if any(not math.isfinite(x) or x < 0.0 for x in (latency, mem, cost)):
        raise ValueError(f"{label} latency_ms, peak_memory_mb, and cost_proxy must be finite >= 0")
    return ArmPredictionBundle(
        status=status,
        status_reason=str(raw.get("status_reason", "custom_input")),
        alignable_types=tuple(align_raw),
        predictions=tuple(_parse_span(item, f"{label}.predictions[{i}]") for i, item in enumerate(preds_raw)),
        predicted_relations=tuple(
            _parse_relation(r, f"{label}.predicted_relations[{i}]")
            for i, r in enumerate(rels_raw)
        ),
        lost_at_dedup_count=lost,
        erroneous_merge_count=merged,
        latency_ms=latency,
        peak_memory_mb=mem,
        cost_proxy=cost,
        device_note=str(raw.get("device_note", "custom_input_unspecified")),
        out_of_scope_counts=oos,
    )


def load_report_fixtures(path: Path) -> list[SyntheticReportFixture]:
    """Load and validate custom offline report fixtures from a JSON file."""
    if not path.is_file():
        raise ValueError(f"Input file does not exist: {path}")
    size = path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} bytes: {size}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Invalid JSON input file {path}: {exc}") from exc

    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, Mapping) and isinstance(payload.get("reports"), list):
        items = payload["reports"]
    else:
        raise ValueError("JSON input must be a list of reports or {'reports': [...]}")

    if not items:
        raise ValueError("JSON input contains zero reports")

    reports: list[SyntheticReportFixture] = []
    seen_ids: set[str] = set()
    for idx, raw in enumerate(items):
        label = f"reports[{idx}]"
        if not isinstance(raw, Mapping):
            raise ValueError(f"{label} must be an object")
        report_id = raw.get("report_id")
        if not isinstance(report_id, str) or not report_id.strip():
            raise ValueError(f"{label}.report_id must be a non-empty string")
        if report_id in seen_ids:
            raise ValueError(f"Duplicate report_id: {report_id!r}")
        seen_ids.add(report_id)
        split = str(raw.get("split", "dev"))
        if split not in ALLOWED_SPLITS:
            raise ValueError(f"{label}.split must be one of {ALLOWED_SPLITS}, got {split!r}")
        text = raw.get("text", "")
        if not isinstance(text, str):
            raise ValueError(f"{label}.text must be a string")
        cids_raw = raw.get("campaign_ids", [])
        if not isinstance(cids_raw, list) or not all(isinstance(c, str) for c in cids_raw):
            raise ValueError(f"{label}.campaign_ids must be a list of strings")
        ann_raw = raw.get("annotated_types", list(TARGET_ENTITY_TYPES))
        if not isinstance(ann_raw, list) or not all(isinstance(t, str) and t in TARGET_ENTITY_TYPES for t in ann_raw):
            raise ValueError(f"{label}.annotated_types must contain only {TARGET_ENTITY_TYPES}")
        gold_raw = raw.get("gold_spans", [])
        neg_raw = raw.get("negative_spans", [])
        rel_raw = raw.get("gold_relations", [])
        arms_raw = raw.get("arm_outputs", {})
        if not isinstance(gold_raw, list) or not isinstance(neg_raw, list) or not isinstance(rel_raw, list):
            raise ValueError(f"{label} gold_spans, negative_spans, and gold_relations must be lists")
        if not isinstance(arms_raw, Mapping):
            raise ValueError(f"{label}.arm_outputs must be an object")
        parsed_arms: dict[str, ArmPredictionBundle] = {}
        for arm_name in ARM_NAMES:
            if arm_name in arms_raw:
                parsed_arms[arm_name] = _parse_arm_bundle(
                    arms_raw[arm_name], arm_name, f"{label}.arm_outputs.{arm_name}"
                )
            else:
                parsed_arms[arm_name] = ArmPredictionBundle(
                    status="not_measured",
                    status_reason="missing_in_custom_input",
                    alignable_types=ARM_ALIGNABLE_TYPES[arm_name],
                    device_note="not_supplied",
                )
        reports.append(
            SyntheticReportFixture(
                report_id=report_id,
                split=split,
                text=text,
                campaign_ids=tuple(cids_raw),
                annotated_types=tuple(ann_raw),
                gold_spans=tuple(_parse_span(s, f"{label}.gold_spans[{i}]") for i, s in enumerate(gold_raw)),
                negative_spans=tuple(_parse_span(s, f"{label}.negative_spans[{i}]") for i, s in enumerate(neg_raw)),
                gold_relations=tuple(_parse_relation(r, f"{label}.gold_relations[{i}]") for i, r in enumerate(rel_raw)),
                arm_outputs=parsed_arms,
            )
        )
    return reports


def _evaluate_arm(
    arm_name: str,
    reports: Sequence[SyntheticReportFixture],
    overlap_iou_threshold: float,
    annotated_coverage: Mapping[str, int],
    v110_rel_counts: tuple[int, int] | None,
) -> ArmReport:
    """Compute per-type, dedup, relational, and cost summaries for one arm."""
    bundles = [rep.arm_outputs[arm_name] for rep in reports]
    measured_bundles = [b for b in bundles if b.status == "measured"]
    config = dict(DEFAULT_ARM_CONFIG_SNAPSHOTS[arm_name])
    checklist = CANDIDATE_CHECKLISTS.get(arm_name, ())

    if not measured_bundles:
        reason = bundles[0].status_reason if bundles else "no_reports"
        alignable = bundles[0].alignable_types if bundles else ARM_ALIGNABLE_TYPES[arm_name]
        per_type = {
            etype: TypeMetricRow(
                entity_type=etype,
                status="not_measured",
                status_reason=reason,
                gold_count=0,
                pred_count=0,
                strict_tp=0,
                strict_fp=0,
                strict_fn=0,
                strict_precision=None,
                strict_recall=None,
                strict_f1=None,
                tolerant_tp=0,
                tolerant_fp=0,
                tolerant_fn=0,
                tolerant_precision=None,
                tolerant_recall=None,
                tolerant_f1=None,
                negative_case_count=0,
                negative_case_fp=0,
                multi_campaign_expected=0,
                multi_campaign_represented=0,
            )
            for etype in TARGET_ENTITY_TYPES
        }
        return ArmReport(
            arm_name=arm_name,
            description=ARM_DESCRIPTIONS[arm_name],
            config_snapshot=config,
            status="not_measured",
            status_reason=reason,
            alignable_types=alignable,
            per_type=per_type,
            macro_strict_f1=None,
            macro_tolerant_f1=None,
            micro_strict_f1=None,
            micro_tolerant_f1=None,
            lost_mentions_at_dedup=0,
            erroneous_merges=0,
            relations=RelationDeltaSummary(
                gold_relation_count=sum(len(r.gold_relations) for r in reports),
                pred_relation_count=0,
                tp=0,
                fp=0,
                fn=0,
                precision=None,
                recall=None,
                f1=None,
                delta_tp_vs_v110=None,
                delta_fp_vs_v110=None,
            ),
            latency_ms_per_report=None,
            peak_memory_mb_per_report=None,
            cost_proxy_per_report=None,
            device_note="not_executed_offline",
            out_of_scope_counts={},
            checklist=checklist,
        )

    alignable_set = set(measured_bundles[0].alignable_types)
    per_type_rows: dict[str, TypeMetricRow] = {}
    total_s_tp = total_s_fp = total_s_fn = 0
    total_t_tp = total_t_fp = total_t_fn = 0
    measured_s_f1s: list[float] = []
    measured_t_f1s: list[float] = []

    for etype in TARGET_ENTITY_TYPES:
        if annotated_coverage.get(etype, 0) == 0:
            per_type_rows[etype] = TypeMetricRow(
                entity_type=etype,
                status="not_measured",
                status_reason="no_gold_annotations_for_type",
                gold_count=0,
                pred_count=0,
                strict_tp=0,
                strict_fp=0,
                strict_fn=0,
                strict_precision=None,
                strict_recall=None,
                strict_f1=None,
                tolerant_tp=0,
                tolerant_fp=0,
                tolerant_fn=0,
                tolerant_precision=None,
                tolerant_recall=None,
                tolerant_f1=None,
                negative_case_count=0,
                negative_case_fp=0,
                multi_campaign_expected=0,
                multi_campaign_represented=0,
            )
            continue

        if etype not in alignable_set:
            per_type_rows[etype] = TypeMetricRow(
                entity_type=etype,
                status="not_alignable",
                status_reason=f"{arm_name}_exposes_no_native_{etype}_label",
                gold_count=sum(
                    1 for r in reports if etype in r.annotated_types for g in r.gold_spans if g.entity_type == etype
                ),
                pred_count=0,
                strict_tp=0,
                strict_fp=0,
                strict_fn=0,
                strict_precision=None,
                strict_recall=None,
                strict_f1=None,
                tolerant_tp=0,
                tolerant_fp=0,
                tolerant_fn=0,
                tolerant_precision=None,
                tolerant_recall=None,
                tolerant_f1=None,
                negative_case_count=sum(
                    1 for r in reports if etype in r.annotated_types for n in r.negative_spans if n.entity_type == etype
                ),
                negative_case_fp=0,
                multi_campaign_expected=0,
                multi_campaign_represented=0,
            )
            continue

        g_total = p_total = 0
        s_tp = s_fp = s_fn = 0
        t_tp = t_fp = t_fn = 0
        neg_total = neg_fp = 0
        mc_expected = mc_represented = 0

        for rep in reports:
            if etype not in rep.annotated_types:
                continue
            bundle = rep.arm_outputs[arm_name]
            if bundle.status != "measured":
                continue
            g_spans = [s for s in rep.gold_spans if s.entity_type == etype]
            p_spans = [s for s in bundle.predictions if s.entity_type == etype]
            n_spans = [s for s in rep.negative_spans if s.entity_type == etype]
            g_total += len(g_spans)
            p_total += len(p_spans)
            neg_total += len(n_spans)

            rs_tp, rs_fp, rs_fn, s_matched = _match_strict(g_spans, p_spans)
            rt_tp, rt_fp, rt_fn, _ = _match_tolerant(g_spans, p_spans, overlap_iou_threshold)
            s_tp += rs_tp
            s_fp += rs_fp
            s_fn += rs_fn
            t_tp += rt_tp
            t_fp += rt_fp
            t_fn += rt_fn

            for n_span in n_spans:
                if any(span_iou(pred, n_span) > 0.0 for pred in p_spans):
                    neg_fp += 1

            if len(rep.campaign_ids) >= 2:
                expected_cids = {g.campaign_id for g in g_spans if g.campaign_id}
                represented_cids = {
                    g_spans[idx].campaign_id for idx in s_matched if g_spans[idx].campaign_id
                }
                mc_expected += len(expected_cids)
                mc_represented += len(represented_cids)

        sp, sr, sf1 = _prf(s_tp, s_fp, s_fn)
        tp_p, tp_r, tf1 = _prf(t_tp, t_fp, t_fn)
        total_s_tp += s_tp
        total_s_fp += s_fp
        total_s_fn += s_fn
        total_t_tp += t_tp
        total_t_fp += t_fp
        total_t_fn += t_fn
        measured_s_f1s.append(sf1)
        measured_t_f1s.append(tf1)

        per_type_rows[etype] = TypeMetricRow(
            entity_type=etype,
            status="measured",
            status_reason="evaluated",
            gold_count=g_total,
            pred_count=p_total,
            strict_tp=s_tp,
            strict_fp=s_fp,
            strict_fn=s_fn,
            strict_precision=sp,
            strict_recall=sr,
            strict_f1=sf1,
            tolerant_tp=t_tp,
            tolerant_fp=t_fp,
            tolerant_fn=t_fn,
            tolerant_precision=tp_p,
            tolerant_recall=tp_r,
            tolerant_f1=tf1,
            negative_case_count=neg_total,
            negative_case_fp=neg_fp,
            multi_campaign_expected=mc_expected,
            multi_campaign_represented=mc_represented,
        )

    rel_gold_total = rel_pred_total = rel_tp = rel_fp = rel_fn = 0
    for rep in reports:
        bundle = rep.arm_outputs[arm_name]
        if bundle.status != "measured":
            continue
        gold_set = {_normalize_relation(r) for r in rep.gold_relations}
        pred_set = {_normalize_relation(r) for r in bundle.predicted_relations}
        rel_gold_total += len(gold_set)
        rel_pred_total += len(pred_set)
        matched = len(gold_set & pred_set)
        rel_tp += matched
        rel_fp += len(pred_set - gold_set)
        rel_fn += len(gold_set - pred_set)
    rel_p, rel_r, rel_f1 = _prf(rel_tp, rel_fp, rel_fn)
    delta_tp = rel_tp - v110_rel_counts[0] if v110_rel_counts is not None else None
    delta_fp = rel_fp - v110_rel_counts[1] if v110_rel_counts is not None else None

    oos_agg: dict[str, int] = {}
    for bundle in measured_bundles:
        for key, value in bundle.out_of_scope_counts.items():
            oos_agg[key] = oos_agg.get(key, 0) + value

    macro_s = sum(measured_s_f1s) / len(measured_s_f1s) if measured_s_f1s else None
    macro_t = sum(measured_t_f1s) / len(measured_t_f1s) if measured_t_f1s else None
    micro_s = _prf(total_s_tp, total_s_fp, total_s_fn)[2] if measured_s_f1s else None
    micro_t = _prf(total_t_tp, total_t_fp, total_t_fn)[2] if measured_t_f1s else None

    return ArmReport(
        arm_name=arm_name,
        description=ARM_DESCRIPTIONS[arm_name],
        config_snapshot=config,
        status="measured",
        status_reason="evaluated",
        alignable_types=tuple(sorted(alignable_set)),
        per_type=per_type_rows,
        macro_strict_f1=macro_s,
        macro_tolerant_f1=macro_t,
        micro_strict_f1=micro_s,
        micro_tolerant_f1=micro_t,
        lost_mentions_at_dedup=sum(b.lost_at_dedup_count for b in measured_bundles),
        erroneous_merges=sum(b.erroneous_merge_count for b in measured_bundles),
        relations=RelationDeltaSummary(
            gold_relation_count=rel_gold_total,
            pred_relation_count=rel_pred_total,
            tp=rel_tp,
            fp=rel_fp,
            fn=rel_fn,
            precision=rel_p,
            recall=rel_r,
            f1=rel_f1,
            delta_tp_vs_v110=delta_tp,
            delta_fp_vs_v110=delta_fp,
        ),
        latency_ms_per_report=sum(b.latency_ms for b in measured_bundles) / len(measured_bundles),
        peak_memory_mb_per_report=max(b.peak_memory_mb for b in measured_bundles),
        cost_proxy_per_report=sum(b.cost_proxy for b in measured_bundles) / len(measured_bundles),
        device_note=measured_bundles[0].device_note,
        out_of_scope_counts=oos_agg,
        checklist=checklist,
    )


def _compute_marginal_isolation(
    arms: Mapping[str, ArmReport],
) -> InfrastructureMarginalIsolation:
    """Isolate the marginal contribution of ``infrastructure`` over 1.1.0 control."""
    ctrl = arms[ARM_GLINER_V110]
    ext = arms[ARM_GLINER_DEFAULT_EXTENDED]
    constant_ok = all(
        ctrl.config_snapshot.get(key) == ext.config_snapshot.get(key)
        for key in CONSTANT_CONTROL_SNAPSHOT
    )
    if ctrl.status != "measured" or ext.status != "measured":
        return InfrastructureMarginalIsolation(
            control_arm=ARM_GLINER_V110,
            extended_arm=ARM_GLINER_DEFAULT_EXTENDED,
            status="not_measured",
            status_reason="control_or_extended_arm_not_measured",
            infrastructure_delta_tp=None,
            infrastructure_delta_fp=None,
            infrastructure_delta_fn=None,
            infrastructure_delta_strict_f1=None,
            infrastructure_delta_tolerant_f1=None,
            identity_delta_strict_f1=None,
            location_delta_strict_f1=None,
            relation_delta_tp=None,
            relation_delta_fp=None,
            latency_delta_ms_per_report=None,
            memory_delta_mb_per_report=None,
            cost_delta_proxy_per_report=None,
            constant_control_verified=constant_ok,
        )

    c_inf = ctrl.per_type["infrastructure"]
    e_inf = ext.per_type["infrastructure"]
    if c_inf.status != "measured" or e_inf.status != "measured":
        return InfrastructureMarginalIsolation(
            control_arm=ARM_GLINER_V110,
            extended_arm=ARM_GLINER_DEFAULT_EXTENDED,
            status="not_measured",
            status_reason=e_inf.status_reason,
            infrastructure_delta_tp=None,
            infrastructure_delta_fp=None,
            infrastructure_delta_fn=None,
            infrastructure_delta_strict_f1=None,
            infrastructure_delta_tolerant_f1=None,
            identity_delta_strict_f1=_delta_opt(
                ext.per_type["identity"].strict_f1, ctrl.per_type["identity"].strict_f1
            ),
            location_delta_strict_f1=_delta_opt(
                ext.per_type["location"].strict_f1, ctrl.per_type["location"].strict_f1
            ),
            relation_delta_tp=ext.relations.tp - ctrl.relations.tp,
            relation_delta_fp=ext.relations.fp - ctrl.relations.fp,
            latency_delta_ms_per_report=_delta_opt(
                ext.latency_ms_per_report, ctrl.latency_ms_per_report
            ),
            memory_delta_mb_per_report=_delta_opt(
                ext.peak_memory_mb_per_report, ctrl.peak_memory_mb_per_report
            ),
            cost_delta_proxy_per_report=_delta_opt(
                ext.cost_proxy_per_report, ctrl.cost_proxy_per_report
            ),
            constant_control_verified=constant_ok,
        )

    return InfrastructureMarginalIsolation(
        control_arm=ARM_GLINER_V110,
        extended_arm=ARM_GLINER_DEFAULT_EXTENDED,
        status="measured",
        status_reason="single_factor_infrastructure_isolated",
        infrastructure_delta_tp=e_inf.strict_tp - c_inf.strict_tp,
        infrastructure_delta_fp=e_inf.strict_fp - c_inf.strict_fp,
        infrastructure_delta_fn=e_inf.strict_fn - c_inf.strict_fn,
        infrastructure_delta_strict_f1=_delta_opt(e_inf.strict_f1, c_inf.strict_f1),
        infrastructure_delta_tolerant_f1=_delta_opt(e_inf.tolerant_f1, c_inf.tolerant_f1),
        identity_delta_strict_f1=_delta_opt(
            ext.per_type["identity"].strict_f1, ctrl.per_type["identity"].strict_f1
        ),
        location_delta_strict_f1=_delta_opt(
            ext.per_type["location"].strict_f1, ctrl.per_type["location"].strict_f1
        ),
        relation_delta_tp=ext.relations.tp - ctrl.relations.tp,
        relation_delta_fp=ext.relations.fp - ctrl.relations.fp,
        latency_delta_ms_per_report=_delta_opt(
            ext.latency_ms_per_report, ctrl.latency_ms_per_report
        ),
        memory_delta_mb_per_report=_delta_opt(
            ext.peak_memory_mb_per_report, ctrl.peak_memory_mb_per_report
        ),
        cost_delta_proxy_per_report=_delta_opt(
            ext.cost_proxy_per_report, ctrl.cost_proxy_per_report
        ),
        constant_control_verified=constant_ok,
    )


def _delta_opt(after: float | None, before: float | None) -> float | None:
    if after is None or before is None:
        return None
    return after - before


def _evaluate_criteria(
    arms: Mapping[str, ArmReport],
    marginal: InfrastructureMarginalIsolation,
    order_inv: OrderInvarianceResult,
    live_models_executed: bool,
    real_llm_executed: bool,
) -> tuple[CriterionCheck, ...]:
    """Evaluate pre-registered comparison criteria without altering scores."""
    ext = arms[ARM_GLINER_DEFAULT_EXTENDED]
    ctrl = arms[ARM_GLINER_V110]

    checks: list[CriterionCheck] = []
    if marginal.infrastructure_delta_strict_f1 is None:
        checks.append(
            CriterionCheck(
                CRITERION_INFRA_RECALL_GAIN,
                "Adding infrastructure yields positive strict F1 lift over 1.1.0 control.",
                "not_measured",
                "not_measured",
                "> 0.0",
            )
        )
    else:
        checks.append(
            CriterionCheck(
                CRITERION_INFRA_RECALL_GAIN,
                "Adding infrastructure yields positive strict F1 lift over 1.1.0 control.",
                "pass" if marginal.infrastructure_delta_strict_f1 > 0.0 else "fail",
                f"{marginal.infrastructure_delta_strict_f1:+.4f}",
                "> 0.0",
            )
        )

    if marginal.identity_delta_strict_f1 is None or marginal.location_delta_strict_f1 is None:
        checks.append(
            CriterionCheck(
                CRITERION_NO_BASE_REGRESSION,
                "identity and location strict F1 do not regress when infrastructure is added.",
                "not_measured",
                "not_measured",
                "delta >= 0.0 for both",
            )
        )
    else:
        ok = marginal.identity_delta_strict_f1 >= 0.0 and marginal.location_delta_strict_f1 >= 0.0
        checks.append(
            CriterionCheck(
                CRITERION_NO_BASE_REGRESSION,
                "identity and location strict F1 do not regress when infrastructure is added.",
                "pass" if ok else "fail",
                (
                    f"identity={marginal.identity_delta_strict_f1:+.4f}, "
                    f"location={marginal.location_delta_strict_f1:+.4f}"
                ),
                "delta >= 0.0 for both",
            )
        )

    if ext.status == "measured" and ctrl.status == "measured":
        ext_neg = sum(row.negative_case_fp for row in ext.per_type.values())
        ctrl_neg = sum(row.negative_case_fp for row in ctrl.per_type.values())
        delta_neg = ext_neg - ctrl_neg
        checks.append(
            CriterionCheck(
                CRITERION_NEGATIVE_FP_BOUNDED,
                "Added negative-case false positives stay within pre-registered ceiling.",
                "pass" if delta_neg <= DEFAULT_MAX_NEGATIVE_FP_DELTA else "fail",
                f"{delta_neg:+d} ({ext_neg} vs {ctrl_neg})",
                f"<= +{DEFAULT_MAX_NEGATIVE_FP_DELTA}",
            )
        )
    else:
        checks.append(
            CriterionCheck(
                CRITERION_NEGATIVE_FP_BOUNDED,
                "Added negative-case false positives stay within pre-registered ceiling.",
                "not_measured",
                "not_measured",
                f"<= +{DEFAULT_MAX_NEGATIVE_FP_DELTA}",
            )
        )

    mc_exp = sum(row.multi_campaign_expected for row in ext.per_type.values() if row.status == "measured")
    mc_rep = sum(row.multi_campaign_represented for row in ext.per_type.values() if row.status == "measured")
    if mc_exp == 0:
        checks.append(
            CriterionCheck(
                CRITERION_MULTI_CAMPAIGN_PARITY,
                "Multi-campaign reports preserve distinct campaign entity representation (#1366/#977).",
                "not_measured",
                "0 expected",
                "represented == expected",
            )
        )
    else:
        checks.append(
            CriterionCheck(
                CRITERION_MULTI_CAMPAIGN_PARITY,
                "Multi-campaign reports preserve distinct campaign entity representation (#1366/#977).",
                "pass" if mc_rep == mc_exp else "fail",
                f"{mc_rep}/{mc_exp}",
                "represented == expected",
            )
        )

    checks.append(
        CriterionCheck(
            CRITERION_CONSTANT_CONTROL,
            "LLM, gazetteer, and spaCy controls stay constant between control and extended arms.",
            "pass" if marginal.constant_control_verified else "fail",
            str(marginal.constant_control_verified),
            "True",
        )
    )
    checks.append(
        CriterionCheck(
            CRITERION_ORDER_INVARIANCE,
            "Shuffling report order with fixed seed produces identical metrics.",
            "pass" if order_inv.invariant else "fail",
            f"max_diff={order_inv.max_metric_diff:.2e}",
            "<= 1e-12",
        )
    )
    checks.append(
        CriterionCheck(
            CRITERION_OFFLINE_HONESTY,
            "Offline harness reports live_models_executed=False and real_llm_executed=False.",
            "pass" if (not live_models_executed and not real_llm_executed) else "fail",
            f"live_models={live_models_executed}, real_llm={real_llm_executed}",
            "False, False",
        )
    )
    cand_ok = all(
        arms[name].status in ("not_measured", "measured")
        for name in (ARM_CANDIDATE_MODERNBERT, ARM_CANDIDATE_SECUREBERT2)
    )
    checks.append(
        CriterionCheck(
            CRITERION_CANDIDATES_UNFABRICATED,
            "Unrun candidate models are explicitly marked not_measured with checklists.",
            "pass" if cand_ok else "fail",
            (
                f"modernbert={arms[ARM_CANDIDATE_MODERNBERT].status}, "
                f"securebert2={arms[ARM_CANDIDATE_SECUREBERT2].status}"
            ),
            "not_measured unless supplied via --input",
        )
    )
    return tuple(checks)


def _compute_arms(
    reports: Sequence[SyntheticReportFixture],
    overlap_iou_threshold: float,
    annotated_coverage: Mapping[str, int],
) -> dict[str, ArmReport]:
    # Compute v1.1.0 control first to anchor relational TP/FP deltas cleanly.
    v110 = _evaluate_arm(ARM_GLINER_V110, reports, overlap_iou_threshold, annotated_coverage, None)
    v110_rel = (v110.relations.tp, v110.relations.fp) if v110.status == "measured" else None
    out: dict[str, ArmReport] = {}
    for arm_name in ARM_NAMES:
        out[arm_name] = _evaluate_arm(
            arm_name, reports, overlap_iou_threshold, annotated_coverage, v110_rel
        )
    return out


def _max_arm_metric_diff(
    left: Mapping[str, ArmReport],
    right: Mapping[str, ArmReport],
) -> float:
    max_diff = 0.0
    for arm_name in ARM_NAMES:
        la = left[arm_name]
        ra = right[arm_name]
        for field_val in (
            (la.macro_strict_f1, ra.macro_strict_f1),
            (la.macro_tolerant_f1, ra.macro_tolerant_f1),
            (la.micro_strict_f1, ra.micro_strict_f1),
            (la.micro_tolerant_f1, ra.micro_tolerant_f1),
            (la.latency_ms_per_report, ra.latency_ms_per_report),
            (la.peak_memory_mb_per_report, ra.peak_memory_mb_per_report),
            (la.cost_proxy_per_report, ra.cost_proxy_per_report),
        ):
            if field_val[0] is not None and field_val[1] is not None:
                max_diff = max(max_diff, abs(field_val[0] - field_val[1]))
        for etype in TARGET_ENTITY_TYPES:
            lt = la.per_type[etype]
            rt = ra.per_type[etype]
            if lt.strict_f1 is not None and rt.strict_f1 is not None:
                max_diff = max(max_diff, abs(lt.strict_f1 - rt.strict_f1))
            if lt.tolerant_f1 is not None and rt.tolerant_f1 is not None:
                max_diff = max(max_diff, abs(lt.tolerant_f1 - rt.tolerant_f1))
    return max_diff


def evaluate_gliner_extended_labels(
    reports: Sequence[SyntheticReportFixture] | None = None,
    *,
    seed: int = DEFAULT_SEED,
    overlap_iou_threshold: float = DEFAULT_OVERLAP_IOU_THRESHOLD,
    source: str = DEFAULT_SOURCE,
) -> EvaluationReport:
    """Run the standalone #672 offline comparison across all eight arms."""
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError(f"seed must be an integer, got {seed!r}")
    if (
        isinstance(overlap_iou_threshold, bool)
        or not isinstance(overlap_iou_threshold, (int, float))
        or not math.isfinite(overlap_iou_threshold)
        or not (0.0 < float(overlap_iou_threshold) <= 1.0)
    ):
        raise ValueError(
            f"overlap_iou_threshold must be in (0.0, 1.0], got {overlap_iou_threshold!r}"
        )

    dataset = list(reports) if reports is not None else build_synthetic_reports()
    if not dataset:
        raise ValueError("Evaluation requires at least one report fixture")

    annotated_coverage = {
        etype: sum(1 for rep in dataset if etype in rep.annotated_types)
        for etype in TARGET_ENTITY_TYPES
    }
    arms = _compute_arms(dataset, float(overlap_iou_threshold), annotated_coverage)

    # Order-invariance check using explicitly seeded PRNG (non-cryptographic).
    shuffled = list(dataset)
    rng = random.Random(seed)  # noqa: S311
    rng.shuffle(shuffled)
    shuffled_arms = _compute_arms(shuffled, float(overlap_iou_threshold), annotated_coverage)
    max_diff = _max_arm_metric_diff(arms, shuffled_arms)
    order_inv = OrderInvarianceResult(
        seed=seed,
        checked=True,
        invariant=max_diff <= 1e-12,
        max_metric_diff=max_diff,
        checked_arms=ARM_NAMES,
    )

    marginal = _compute_marginal_isolation(arms)
    live_models_executed = False
    real_llm_executed = False
    criteria = _evaluate_criteria(
        arms, marginal, order_inv, live_models_executed, real_llm_executed
    )

    warnings: list[str] = [
        "Offline fixture run only: no live GLiNER, CyNER, candidate NER, or LLM inference executed."
    ]
    for etype, count in annotated_coverage.items():
        if count == 0:
            warnings.append(
                f"Entity type {etype!r} has zero annotated reports; reported as not_measured (#933)."
            )

    provenance = {
        "command_template": (
            f"python scripts/eval_gliner_extended_labels.py --seed {seed} "
            f"--overlap-iou {float(overlap_iou_threshold):.2f}"
        ),
        "default_entity_types_main": DEFAULT_ENTITY_TYPES_MAIN,
        "historical_entity_types_v110": HISTORICAL_ENTITY_TYPES_V110,
        "gliner_model": DEFAULT_GLINER_MODEL,
        "gliner_threshold": DEFAULT_GLINER_THRESHOLD,
        "gliner_chunk_tokens": DEFAULT_GLINER_CHUNK_TOKENS,
        "gliner_overlap_tokens": DEFAULT_GLINER_OVERLAP_TOKENS,
        "cyner_default_enabled": CYNER_DEFAULT_ENABLED,
        "cyner_model": CYNER_MODEL_ID,
        "candidate_models": [CANDIDATE_SECURE_MODERNBERT_ID, CANDIDATE_SECUREBERT2_ID],
        "overlap_iou_threshold": float(overlap_iou_threshold),
        "overlap_threshold_policy": "fixed_pre_read",
        "splits_present": sorted({rep.split for rep in dataset}),
    }

    notes = (
        "Constant control verified across gliner_v110_identity_location and "
        "gliner_default_extended (one factor varied: infrastructure label).",
        "ADR-0099 keeps CyNER off by default; Stage 2d skips Organization and exposes "
        "no native identity, location, or infrastructure labels.",
        "Candidate models remain status=not_measured with checklists unless precomputed "
        "predictions are provided via --input.",
        "Tolerant matching uses fixed pre-read IoU >= overlap_iou_threshold; strict "
        "matching requires exact character offsets and identical entity_type.",
    )

    return EvaluationReport(
        schema_version=SCHEMA_VERSION,
        issue=ISSUE_ID,
        source=source,
        live_models_executed=live_models_executed,
        real_llm_executed=real_llm_executed,
        seed=seed,
        overlap_iou_threshold=float(overlap_iou_threshold),
        report_count=len(dataset),
        annotated_type_coverage=annotated_coverage,
        provenance=provenance,
        arms=arms,
        infrastructure_marginal=marginal,
        criteria_checks=criteria,
        order_invariance=order_inv,
        warnings=tuple(warnings),
        notes=notes,
    )


def _fmt_opt(value: float | None, digits: int = 4) -> str:
    return "not_measured" if value is None else f"{value:.{digits}f}"


def _fmt_signed_opt(value: float | None, digits: int = 4) -> str:
    return "not_measured" if value is None else f"{value:+.{digits}f}"


def render_markdown_report(report: EvaluationReport) -> str:
    """Render the #672 evaluation report as readable Markdown tables."""
    lines: list[str] = [
        "# GLiNER Extended Labels Offline Evaluation (#672)",
        "",
        f"- **Schema**: `{report.schema_version}`",
        f"- **Source**: `{report.source}`",
        f"- **live_models_executed**: `{report.live_models_executed}`",
        f"- **real_llm_executed**: `{report.real_llm_executed}`",
        f"- **Reports**: {report.report_count} "
        f"(seed `{report.seed}`, overlap IoU >= `{report.overlap_iou_threshold:.2f}`)",
        f"- **Annotated type coverage**: {report.annotated_type_coverage}",
        "",
        "## Arm Comparison Summary",
        "",
        "| Arm | Status | Macro Strict F1 | Macro Tol. F1 | Micro Strict F1 "
        "| Dedup Lost | Err. Merges | Rel TP/FP | Latency ms | Peak MB | Cost Proxy |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: |",
    ]
    for arm_name in ARM_NAMES:
        arm = report.arms[arm_name]
        rel_str = (
            f"{arm.relations.tp}/{arm.relations.fp}"
            if arm.status == "measured"
            else "not_measured"
        )
        lines.append(
            f"| `{arm_name}` | `{arm.status}` | {_fmt_opt(arm.macro_strict_f1)} | "
            f"{_fmt_opt(arm.macro_tolerant_f1)} | {_fmt_opt(arm.micro_strict_f1)} | "
            f"{arm.lost_mentions_at_dedup} | {arm.erroneous_merges} | {rel_str} | "
            f"{_fmt_opt(arm.latency_ms_per_report, 1)} | {_fmt_opt(arm.peak_memory_mb_per_report, 1)} | "
            f"{_fmt_opt(arm.cost_proxy_per_report, 2)} |"
        )

    lines.extend([
        "",
        "## Marginal Isolation: `infrastructure` (`gliner_v110_identity_location` -> `gliner_default_extended`)",
        "",
        f"- **Status**: `{report.infrastructure_marginal.status}` ({report.infrastructure_marginal.status_reason})",
        f"- **Constant control verified**: `{report.infrastructure_marginal.constant_control_verified}`",
        f"- **infrastructure TP / FP / FN delta**: "
        f"`{report.infrastructure_marginal.infrastructure_delta_tp}` / "
        f"`{report.infrastructure_marginal.infrastructure_delta_fp}` / "
        f"`{report.infrastructure_marginal.infrastructure_delta_fn}`",
        "- **infrastructure strict F1 delta**: "
        f"`{_fmt_signed_opt(report.infrastructure_marginal.infrastructure_delta_strict_f1)}`",
        "- **infrastructure tolerant F1 delta**: "
        f"`{_fmt_signed_opt(report.infrastructure_marginal.infrastructure_delta_tolerant_f1)}`",
        f"- **identity / location strict F1 delta**: "
        f"`{_fmt_signed_opt(report.infrastructure_marginal.identity_delta_strict_f1)}` / "
        f"`{_fmt_signed_opt(report.infrastructure_marginal.location_delta_strict_f1)}`",
        f"- **Relation TP / FP delta**: "
        f"`{report.infrastructure_marginal.relation_delta_tp}` / "
        f"`{report.infrastructure_marginal.relation_delta_fp}`",
        f"- **Latency / Memory / Cost delta per report**: "
        f"`{_fmt_signed_opt(report.infrastructure_marginal.latency_delta_ms_per_report, 1)} ms` / "
        f"`{_fmt_signed_opt(report.infrastructure_marginal.memory_delta_mb_per_report, 1)} MB` / "
        f"`{_fmt_signed_opt(report.infrastructure_marginal.cost_delta_proxy_per_report, 2)}`",
        "",
        "## Per-Type Metrics (Strict vs Tolerant Overlap)",
        "",
        "| Arm | Type | Status | Gold | Pred | Strict TP/FP/FN | Strict F1 "
        "| Tol. TP/FP/FN | Tol. F1 | Neg FP | Multi-Camp |",
        "| --- | --- | --- | ---: | ---: | --- | ---: | --- | ---: | --- | --- |",
    ])
    for arm_name in ARM_NAMES:
        arm = report.arms[arm_name]
        for etype in TARGET_ENTITY_TYPES:
            row = arm.per_type[etype]
            if row.status != "measured":
                lines.append(
                    f"| `{arm_name}` | `{etype}` | `{row.status}` | {row.gold_count} | {row.pred_count} | "
                    f"- | - | - | - | - | - |"
                )
            else:
                lines.append(
                    f"| `{arm_name}` | `{etype}` | `{row.status}` | {row.gold_count} | {row.pred_count} | "
                    f"{row.strict_tp}/{row.strict_fp}/{row.strict_fn} | {_fmt_opt(row.strict_f1)} | "
                    f"{row.tolerant_tp}/{row.tolerant_fp}/{row.tolerant_fn} | {_fmt_opt(row.tolerant_f1)} | "
                    f"{row.negative_case_fp}/{row.negative_case_count} | "
                    f"{row.multi_campaign_represented}/{row.multi_campaign_expected} |"
                )

    lines.extend([
        "",
        "## Pre-Registered Criteria Checks",
        "",
        "| Criterion | Status | Observed | Threshold |",
        "| --- | --- | --- | --- |",
    ])
    for check in report.criteria_checks:
        lines.append(
            f"| `{check.criterion_id}` | `{check.status}` | {check.observed} | {check.threshold} |"
        )

    lines.extend([
        "",
        "## Order Invariance",
        "",
        f"- **Checked**: `{report.order_invariance.checked}` | **Invariant**: `{report.order_invariance.invariant}` | "
        f"**Max diff**: `{report.order_invariance.max_metric_diff:.2e}` (seed `{report.order_invariance.seed}`)",
        "",
    ])
    return "\n".join(lines)
