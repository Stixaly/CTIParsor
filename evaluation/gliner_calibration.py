# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone GLiNER per-label calibration and windowing evaluation harness (#671).

Mirrors the active thresholds, windowing parameters, label mapping, and
post-prediction filters of ``pipeline/stage2e_gliner.py`` read-only (no heavy
model import, no changes to pipeline defaults) so offline calibration runs can:

1. Record the active ``GLINER_ENTITY_TYPES`` setting alongside both the
   ``main`` default (``identity,location,infrastructure``, ADR-0098 / #977) and
   the 1.1.0 reference setting (``identity,location``).
2. Enforce strict one-prediction-one-mention matching before calibration,
   covering nested mentions, acronyms, homonyms, empty labels, batch outputs,
   disabled-filter equivalence, and cross-window overlap deduplication (#1711).
3. Compare legacy character chunking against token windowing (#1245 / #1341)
   separately from threshold calibration and separately from Stage-3 / STIX
   bundle fusion (``gliner_only`` vs ``stix_bundle``).
4. Produce per-label precision-recall curves before and after normalization,
   support counts (including zero-support labels), Wilson confidence intervals,
   and explicit ``no_defensible_threshold`` handoffs for #672.
5. Enforce ADR-0060 split discipline: thresholds are learned only on ``train``,
   evaluated on ``dev``, and never fitted on the ``internal`` holdout.

Pure standard library; no real LLM or GLiNER inference is executed here.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-gliner-calibration/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
HANDOFF_ISSUE = "#672"
MAX_INPUT_BYTES = 50 * 1024 * 1024

DEFAULT_MIN_SUPPORT = 5
WILSON_Z_95 = 1.959963984540054

# ADR-0060 split names
FIT_SPLIT = "train"
EVAL_SPLIT = "dev"
HOLDOUT_SPLIT = "internal"
ALLOWED_SPLITS: tuple[str, ...] = (FIT_SPLIT, EVAL_SPLIT, HOLDOUT_SPLIT)

ALLOWED_WINDOW_MODES: tuple[str, ...] = ("char", "token")
ALLOWED_FUSION_SCOPES: tuple[str, ...] = ("gliner_only", "stix_bundle")

# Read-only mirror of pipeline/stage2e_gliner.py constants (verified by tests)
STAGE2E_MODEL_ID = "urchade/gliner_large-v2.1"
STAGE2E_DEFAULT_THRESHOLD = 0.40
STAGE2E_DEFAULT_ENABLED = True
DEFAULT_ENTITY_TYPES_MAIN = "identity,location,infrastructure"
LEGACY_ENTITY_TYPES_1_1_0 = "identity,location"
STAGE2E_CHUNK_CHARS = 1600
STAGE2E_OVERLAP_CHARS = 200
STAGE2E_MIN_CHUNK_CHARS = STAGE2E_CHUNK_CHARS // 4
STAGE2E_CHUNK_TOKENS = 320
STAGE2E_OVERLAP_TOKENS = 64
STAGE2E_MODEL_TOKEN_LIMIT = 384
STAGE2E_UNREAD_WARN_RATIO = 0.05
STAGE2E_BATCH_SIZE = 4
STAGE2E_MIN_VALUE_LENGTH = 3
STAGE2E_NUMERIC_VERSION_PATTERN = r"\d[\d.\-]*\d?"
STAGE2E_FLAT_NER = True
STAGE2E_MULTI_LABEL = False
STAGE2E_HIGH_PRECISION_SOURCES: tuple[str, ...] = ("gazetteer", "cyner", "ioc")
STAGE2E_HIGH_PRECISION_TYPES: tuple[str, ...] = ("malware", "threat_actor")

STAGE2E_LABEL_MAP: dict[str, str] = {
    "malware family": "malware",
    "threat actor group": "threat_actor",
    "targeted sector": "identity",
    "targeted country": "location",
    "attack campaign": "campaign",
    "attack infrastructure": "infrastructure",
}

STAGE2E_POST_FILTERS: tuple[str, ...] = (
    "unknown_label_drop",
    "min_length_3",
    "per_type_score_cutoff",
    "bare_version_numeric_reject",
    "case_insensitive_type_dedup",
    "deny_list_override",
)

_NUMERIC_VERSION_RE = re.compile(STAGE2E_NUMERIC_VERSION_PATTERN)
_WHITESPACE_RE = re.compile(r"\s+")
_DEFAULT_THRESHOLD_GRID: tuple[float, ...] = (0.0, 0.25, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90, 1.0)


def normalize_text(text: str) -> str:
    """Return stripped, whitespace-collapsed, lowercased mention text."""
    return _WHITESPACE_RE.sub(" ", text.strip()).lower()


def parse_entity_types(raw: str | None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Parse ``GLINER_ENTITY_TYPES`` into ``(accepted, unknown)`` entity type tuples.

    Mirrors ``pipeline/stage2e_gliner.py:_labels_for`` normalization rules:
    comma-separated tokens are stripped, lowercased, and hyphens become
    underscores. Unknown names are returned separately instead of raising.
    """
    known = set(STAGE2E_LABEL_MAP.values())
    wanted = {
        token.strip().lower().replace("-", "_")
        for token in (raw or "").split(",")
        if token.strip()
    }
    accepted = tuple(
        etype for etype in STAGE2E_LABEL_MAP.values() if etype in wanted
    )
    unknown = tuple(sorted(wanted - known))
    return accepted, unknown


def _labels_for_entity_types(accepted_types: Sequence[str]) -> tuple[str, ...]:
    """Return natural-language GLiNER labels matching *accepted_types* in map order."""
    wanted = set(accepted_types)
    return tuple(label for label, etype in STAGE2E_LABEL_MAP.items() if etype in wanted)


def _require_finite(value: float, name: str) -> float:
    """Validate that *value* is a finite float."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number, got {type(value).__name__}")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{name} must be finite, got {value}")
    return result


def _require_non_negative_optional_float(value: float | None, name: str) -> float | None:
    """Validate an optional non-negative float, preserving ``None`` vs ``0.0``."""
    if value is None:
        return None
    result = _require_finite(value, name)
    if result < 0.0:
        raise ValueError(f"{name} must be >= 0 or None, got {value}")
    return result


def _require_non_negative_optional_int(value: int | None, name: str) -> int | None:
    """Validate an optional non-negative integer, preserving ``None`` vs ``0``."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int or None, got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be >= 0 or None, got {value}")
    return value


def _validate_split(split: str, name: str = "split") -> str:
    """Validate that *split* is one of ``train``, ``dev``, or ``internal``."""
    if split not in ALLOWED_SPLITS:
        raise ValueError(f"{name} must be one of {ALLOWED_SPLITS}, got {split!r}")
    return split


def _validate_split_policy(fit_split: str, eval_split: str) -> None:
    """Enforce ADR-0060 split discipline for threshold fitting and evaluation.

    Thresholds may only be learned on ``train``, never on ``internal`` holdout,
    and evaluation must use a different split than fitting.
    """
    _validate_split(fit_split, "fit_split")
    _validate_split(eval_split, "eval_split")
    if fit_split == HOLDOUT_SPLIT:
        raise ValueError(
            "ADR-0060 violation: cannot fit calibration thresholds on 'internal' holdout split."
        )
    if fit_split != FIT_SPLIT:
        raise ValueError(
            f"ADR-0060 violation: thresholds may only be learned on {FIT_SPLIT!r}, "
            f"got {fit_split!r}."
        )
    if eval_split == fit_split:
        raise ValueError(
            f"ADR-0060 violation: eval_split ({eval_split!r}) must differ from "
            f"fit_split ({fit_split!r})."
        )


@dataclass(frozen=True)
class Stage2eInventory:
    """Read-only inventory of ``pipeline/stage2e_gliner.py`` thresholds and filters."""

    model_id: str
    default_threshold: float
    default_enabled: bool
    default_entity_types_main: str
    legacy_entity_types_1_1_0: str
    active_entity_types: str
    accepted_entity_types: tuple[str, ...]
    unknown_entity_types: tuple[str, ...]
    active_labels: tuple[str, ...]
    label_map: tuple[tuple[str, str], ...]
    chunk_chars: int
    overlap_chars: int
    min_chunk_chars: int
    chunk_tokens: int
    overlap_tokens: int
    model_token_limit: int
    unread_warn_ratio: float
    batch_size: int
    min_value_length: int
    numeric_version_pattern: str
    flat_ner: bool
    multi_label: bool
    high_precision_sources: tuple[str, ...]
    high_precision_types: tuple[str, ...]
    post_filters: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the Stage-2e inventory to a JSON-compatible dictionary."""
        return {
            "model_id": self.model_id,
            "default_threshold": self.default_threshold,
            "default_enabled": self.default_enabled,
            "default_entity_types_main": self.default_entity_types_main,
            "legacy_entity_types_1_1_0": self.legacy_entity_types_1_1_0,
            "active_entity_types": self.active_entity_types,
            "accepted_entity_types": list(self.accepted_entity_types),
            "unknown_entity_types": list(self.unknown_entity_types),
            "active_labels": list(self.active_labels),
            "label_map": dict(self.label_map),
            "chunk_chars": self.chunk_chars,
            "overlap_chars": self.overlap_chars,
            "min_chunk_chars": self.min_chunk_chars,
            "chunk_tokens": self.chunk_tokens,
            "overlap_tokens": self.overlap_tokens,
            "model_token_limit": self.model_token_limit,
            "unread_warn_ratio": self.unread_warn_ratio,
            "batch_size": self.batch_size,
            "min_value_length": self.min_value_length,
            "numeric_version_pattern": self.numeric_version_pattern,
            "flat_ner": self.flat_ner,
            "multi_label": self.multi_label,
            "high_precision_sources": list(self.high_precision_sources),
            "high_precision_types": list(self.high_precision_types),
            "post_filters": list(self.post_filters),
        }


def inventory_stage2e_settings(
    active_entity_types: str = DEFAULT_ENTITY_TYPES_MAIN,
) -> Stage2eInventory:
    """Build a read-only inventory of Stage-2e GLiNER defaults for *active_entity_types*."""
    accepted, unknown = parse_entity_types(active_entity_types)
    return Stage2eInventory(
        model_id=STAGE2E_MODEL_ID,
        default_threshold=STAGE2E_DEFAULT_THRESHOLD,
        default_enabled=STAGE2E_DEFAULT_ENABLED,
        default_entity_types_main=DEFAULT_ENTITY_TYPES_MAIN,
        legacy_entity_types_1_1_0=LEGACY_ENTITY_TYPES_1_1_0,
        active_entity_types=active_entity_types,
        accepted_entity_types=accepted,
        unknown_entity_types=unknown,
        active_labels=_labels_for_entity_types(accepted),
        label_map=tuple(STAGE2E_LABEL_MAP.items()),
        chunk_chars=STAGE2E_CHUNK_CHARS,
        overlap_chars=STAGE2E_OVERLAP_CHARS,
        min_chunk_chars=STAGE2E_MIN_CHUNK_CHARS,
        chunk_tokens=STAGE2E_CHUNK_TOKENS,
        overlap_tokens=STAGE2E_OVERLAP_TOKENS,
        model_token_limit=STAGE2E_MODEL_TOKEN_LIMIT,
        unread_warn_ratio=STAGE2E_UNREAD_WARN_RATIO,
        batch_size=STAGE2E_BATCH_SIZE,
        min_value_length=STAGE2E_MIN_VALUE_LENGTH,
        numeric_version_pattern=STAGE2E_NUMERIC_VERSION_PATTERN,
        flat_ner=STAGE2E_FLAT_NER,
        multi_label=STAGE2E_MULTI_LABEL,
        high_precision_sources=STAGE2E_HIGH_PRECISION_SOURCES,
        high_precision_types=STAGE2E_HIGH_PRECISION_TYPES,
        post_filters=STAGE2E_POST_FILTERS,
    )


@dataclass(frozen=True)
class GoldMention:
    """One annotated gold mention with document coordinates and split metadata."""

    doc_id: str
    label: str
    text: str
    start: int
    end: int
    split: str = EVAL_SPLIT
    case_tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Validate gold mention fields and span bounds."""
        _validate_split(self.split, "gold.split")
        if not self.doc_id.strip():
            raise ValueError("gold.doc_id must be non-empty")
        if not self.text.strip():
            raise ValueError("gold.text must be non-empty")
        if isinstance(self.start, bool) or isinstance(self.end, bool):
            raise ValueError("gold span offsets must be integers")
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"invalid gold span ({self.start}, {self.end})")

    @property
    def normalized_text(self) -> str:
        """Normalized gold mention text for case- and whitespace-insensitive matching."""
        return normalize_text(self.text)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the gold mention to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "label": self.label,
            "text": self.text,
            "start": self.start,
            "end": self.end,
            "split": self.split,
            "case_tags": list(self.case_tags),
        }


@dataclass(frozen=True)
class RawPrediction:
    """One raw prediction emitted from a window/batch before normalization."""

    doc_id: str
    label: str
    text: str
    score: float
    start: int | None
    end: int | None
    window_id: str = "w0"
    window_mode: str = "token"
    split: str = EVAL_SPLIT
    fusion_scope: str = "gliner_only"
    batch_id: str = "b0"
    source: str = "gliner"

    def __post_init__(self) -> None:
        """Validate prediction score, split, window mode, fusion scope, and offsets."""
        _validate_split(self.split, "prediction.split")
        if self.window_mode not in ALLOWED_WINDOW_MODES:
            raise ValueError(
                f"prediction.window_mode must be one of {ALLOWED_WINDOW_MODES}, "
                f"got {self.window_mode!r}"
            )
        if self.fusion_scope not in ALLOWED_FUSION_SCOPES:
            raise ValueError(
                f"prediction.fusion_scope must be one of {ALLOWED_FUSION_SCOPES}, "
                f"got {self.fusion_scope!r}"
            )
        score = _require_finite(self.score, "prediction.score")
        if score < 0.0 or score > 1.0:
            raise ValueError(f"prediction.score must be in [0, 1], got {score}")
        if (self.start is None) != (self.end is None):
            raise ValueError("prediction.start and prediction.end must both be int or both None")
        if self.start is not None and self.end is not None:
            if (
                isinstance(self.start, bool)
                or isinstance(self.end, bool)
                or not isinstance(self.start, int)
                or not isinstance(self.end, int)
            ):
                raise ValueError("prediction span offsets must be integers or None")
            if self.start < 0 or self.end <= self.start:
                raise ValueError(f"invalid prediction span ({self.start}, {self.end})")

    @property
    def normalized_text(self) -> str:
        """Normalized prediction text for matching and deduplication."""
        return normalize_text(self.text)

    @property
    def normalized_label(self) -> str:
        """Stripped, lowercased label name (empty string preserved explicitly)."""
        return self.label.strip().lower()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the raw prediction to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "label": self.label,
            "text": self.text,
            "score": round(float(self.score), 6),
            "start": self.start,
            "end": self.end,
            "window_id": self.window_id,
            "window_mode": self.window_mode,
            "split": self.split,
            "fusion_scope": self.fusion_scope,
            "batch_id": self.batch_id,
            "source": self.source,
        }


@dataclass(frozen=True)
class FilterConfig:
    """Toggleable post-prediction filters mirroring Stage 2e."""

    enable_min_length: bool = True
    min_length: int = STAGE2E_MIN_VALUE_LENGTH
    enable_numeric_filter: bool = True
    enable_label_allowlist: bool = True
    allowed_labels: tuple[str, ...] = tuple(STAGE2E_LABEL_MAP.keys())
    enable_deny_list: bool = False
    denied_values: tuple[str, ...] = ()
    dedup_cross_window: bool = True

    @classmethod
    def disabled(cls) -> FilterConfig:
        """Return a configuration with every post-prediction filter disabled."""
        return cls(
            enable_min_length=False,
            min_length=0,
            enable_numeric_filter=False,
            enable_label_allowlist=False,
            allowed_labels=(),
            enable_deny_list=False,
            denied_values=(),
            dedup_cross_window=False,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the filter configuration to a JSON-compatible dictionary."""
        return {
            "enable_min_length": self.enable_min_length,
            "min_length": self.min_length,
            "enable_numeric_filter": self.enable_numeric_filter,
            "enable_label_allowlist": self.enable_label_allowlist,
            "allowed_labels": list(self.allowed_labels),
            "enable_deny_list": self.enable_deny_list,
            "denied_values": list(self.denied_values),
            "dedup_cross_window": self.dedup_cross_window,
        }


@dataclass(frozen=True)
class NormalizedPrediction:
    """A prediction after optional filtering and cross-window overlap deduplication."""

    doc_id: str
    label: str
    text: str
    normalized_text: str
    score: float
    start: int | None
    end: int | None
    window_mode: str
    split: str
    fusion_scope: str
    window_ids: tuple[str, ...]
    batch_ids: tuple[str, ...]
    raw_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the normalized prediction to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "label": self.label,
            "text": self.text,
            "normalized_text": self.normalized_text,
            "score": round(float(self.score), 6),
            "start": self.start,
            "end": self.end,
            "window_mode": self.window_mode,
            "split": self.split,
            "fusion_scope": self.fusion_scope,
            "window_ids": list(self.window_ids),
            "batch_ids": list(self.batch_ids),
            "raw_count": self.raw_count,
        }


@dataclass(frozen=True)
class MatchPair:
    """One outcome of strict one-prediction-one-mention matching."""

    doc_id: str
    label: str
    pred_index: int | None
    gold_index: int | None
    pred_text: str | None
    gold_text: str | None
    score: float | None
    start: int | None
    end: int | None
    match_kind: str
    case_tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the match pair to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "label": self.label,
            "pred_index": self.pred_index,
            "gold_index": self.gold_index,
            "pred_text": self.pred_text,
            "gold_text": self.gold_text,
            "score": round(float(self.score), 6) if self.score is not None else None,
            "start": self.start,
            "end": self.end,
            "match_kind": self.match_kind,
            "case_tags": list(self.case_tags),
        }


@dataclass(frozen=True)
class PRPoint:
    """Precision, recall, and F1 measured at a single score threshold."""

    threshold: float
    tp: int
    fp: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the PR curve point to a JSON-compatible dictionary."""
        return {
            "threshold": round(float(self.threshold), 4),
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": round(self.precision, 4) if self.precision is not None else None,
            "recall": round(self.recall, 4) if self.recall is not None else None,
            "f1": round(self.f1, 4) if self.f1 is not None else None,
        }


@dataclass(frozen=True)
class ConfidenceInterval:
    """Binomial confidence interval (Wilson score by default)."""

    lower: float | None
    upper: float | None
    confidence_level: float = 0.95
    method: str = "wilson"

    def to_dict(self) -> dict[str, Any]:
        """Serialize the confidence interval to a JSON-compatible dictionary."""
        return {
            "lower": round(self.lower, 4) if self.lower is not None else None,
            "upper": round(self.upper, 4) if self.upper is not None else None,
            "confidence_level": self.confidence_level,
            "method": self.method,
        }


@dataclass(frozen=True)
class ThresholdFit:
    """Per-label threshold selection outcome under ADR-0060 split discipline."""

    label: str
    fit_split: str
    eval_split: str
    support_positive: int
    min_support: int
    learned_threshold: float | None
    train_f1: float | None
    no_defensible_threshold: bool
    insufficient_support_reason: str | None
    precision_ci: ConfidenceInterval
    recall_ci: ConfidenceInterval
    handoff_issue: str = HANDOFF_ISSUE

    def to_dict(self) -> dict[str, Any]:
        """Serialize the threshold fit result to a JSON-compatible dictionary."""
        return {
            "label": self.label,
            "fit_split": self.fit_split,
            "eval_split": self.eval_split,
            "support_positive": self.support_positive,
            "min_support": self.min_support,
            "learned_threshold": (
                round(self.learned_threshold, 4) if self.learned_threshold is not None else None
            ),
            "train_f1": round(self.train_f1, 4) if self.train_f1 is not None else None,
            "no_defensible_threshold": self.no_defensible_threshold,
            "insufficient_support_reason": self.insufficient_support_reason,
            "precision_ci": self.precision_ci.to_dict(),
            "recall_ci": self.recall_ci.to_dict(),
            "handoff_issue": self.handoff_issue,
        }


@dataclass(frozen=True)
class RunTelemetry:
    """Optional runtime measurements distinguishing ``None`` (unavailable) from ``0``."""

    window_mode: str
    fusion_scope: str
    split: str
    latency_ms: float | None = None
    peak_memory_mib: float | None = None
    unread_ratio: float | None = None
    truncated_chunks: int | None = None

    def __post_init__(self) -> None:
        """Validate telemetry dimensions and non-negative numeric fields."""
        _validate_split(self.split, "telemetry.split")
        if self.window_mode not in ALLOWED_WINDOW_MODES:
            raise ValueError(
                f"telemetry.window_mode must be one of {ALLOWED_WINDOW_MODES}, "
                f"got {self.window_mode!r}"
            )
        if self.fusion_scope not in ALLOWED_FUSION_SCOPES:
            raise ValueError(
                f"telemetry.fusion_scope must be one of {ALLOWED_FUSION_SCOPES}, "
                f"got {self.fusion_scope!r}"
            )
        _require_non_negative_optional_float(self.latency_ms, "telemetry.latency_ms")
        _require_non_negative_optional_float(self.peak_memory_mib, "telemetry.peak_memory_mib")
        unread = _require_non_negative_optional_float(self.unread_ratio, "telemetry.unread_ratio")
        if unread is not None and unread > 1.0:
            raise ValueError(f"telemetry.unread_ratio must be in [0, 1] or None, got {unread}")
        _require_non_negative_optional_int(self.truncated_chunks, "telemetry.truncated_chunks")

    def to_dict(self) -> dict[str, Any]:
        """Serialize run telemetry to a JSON-compatible dictionary."""
        return {
            "window_mode": self.window_mode,
            "fusion_scope": self.fusion_scope,
            "split": self.split,
            "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
            "peak_memory_mib": (
                round(self.peak_memory_mib, 2) if self.peak_memory_mib is not None else None
            ),
            "unread_ratio": round(self.unread_ratio, 4) if self.unread_ratio is not None else None,
            "truncated_chunks": self.truncated_chunks,
        }


@dataclass(frozen=True)
class WindowingComparisonRow:
    """Isolated comparison row for windowing mode and fusion scope at a fixed threshold."""

    window_mode: str
    fusion_scope: str
    split: str
    threshold: float
    raw_predictions: int
    deduped_predictions: int
    cross_window_duplicates_removed: int
    tp: int
    fp: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None
    latency_ms: float | None
    peak_memory_mib: float | None
    unread_ratio: float | None
    truncated_chunks: int | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the windowing comparison row to a JSON-compatible dictionary."""
        return {
            "window_mode": self.window_mode,
            "fusion_scope": self.fusion_scope,
            "split": self.split,
            "threshold": round(float(self.threshold), 4),
            "raw_predictions": self.raw_predictions,
            "deduped_predictions": self.deduped_predictions,
            "cross_window_duplicates_removed": self.cross_window_duplicates_removed,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": round(self.precision, 4) if self.precision is not None else None,
            "recall": round(self.recall, 4) if self.recall is not None else None,
            "f1": round(self.f1, 4) if self.f1 is not None else None,
            "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
            "peak_memory_mib": (
                round(self.peak_memory_mib, 2) if self.peak_memory_mib is not None else None
            ),
            "unread_ratio": round(self.unread_ratio, 4) if self.unread_ratio is not None else None,
            "truncated_chunks": self.truncated_chunks,
        }


@dataclass(frozen=True)
class LabelCalibrationSummary:
    """Per-label calibration report including before/after PR curves and #672 handoff."""

    label: str
    entity_type: str | None
    active_in_config: bool
    support_train: int
    support_dev: int
    support_internal: int
    predictions_raw: int
    predictions_normalized: int
    cross_window_dedup_dropped: int
    pr_curve_before_norm: tuple[PRPoint, ...]
    pr_curve_after_norm: tuple[PRPoint, ...]
    threshold_fit: ThresholdFit
    dev_metrics_at_default: PRPoint | None
    dev_metrics_at_threshold: PRPoint | None
    internal_holdout_evaluated: bool
    internal_metrics_at_threshold: PRPoint | None
    case_breakdown: tuple[tuple[str, int, int], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the per-label calibration summary to a JSON-compatible dictionary."""
        return {
            "label": self.label,
            "entity_type": self.entity_type,
            "active_in_config": self.active_in_config,
            "support_train": self.support_train,
            "support_dev": self.support_dev,
            "support_internal": self.support_internal,
            "predictions_raw": self.predictions_raw,
            "predictions_normalized": self.predictions_normalized,
            "cross_window_dedup_dropped": self.cross_window_dedup_dropped,
            "pr_curve_before_norm": [pt.to_dict() for pt in self.pr_curve_before_norm],
            "pr_curve_after_norm": [pt.to_dict() for pt in self.pr_curve_after_norm],
            "threshold_fit": self.threshold_fit.to_dict(),
            "dev_metrics_at_default": (
                self.dev_metrics_at_default.to_dict()
                if self.dev_metrics_at_default is not None
                else None
            ),
            "dev_metrics_at_threshold": (
                self.dev_metrics_at_threshold.to_dict()
                if self.dev_metrics_at_threshold is not None
                else None
            ),
            "internal_holdout_evaluated": self.internal_holdout_evaluated,
            "internal_metrics_at_threshold": (
                self.internal_metrics_at_threshold.to_dict()
                if self.internal_metrics_at_threshold is not None
                else None
            ),
            "case_breakdown": [
                {"case_tag": tag, "gold_count": gold_n, "matched_at_default": hit_n}
                for tag, gold_n, hit_n in self.case_breakdown
            ],
        }


@dataclass(frozen=True)
class GlinerCalibrationInput:
    """Input bundle for the GLiNER per-label calibration and windowing harness."""

    gold_mentions: tuple[GoldMention, ...]
    predictions: tuple[RawPrediction, ...]
    telemetry: tuple[RunTelemetry, ...] = ()
    source: str = EVALUATION_SOURCE
    real_llm_executed: bool = False
    real_gliner_executed: bool = False
    active_entity_types: str = DEFAULT_ENTITY_TYPES_MAIN
    reference_entity_types: str = LEGACY_ENTITY_TYPES_1_1_0
    min_support: int = DEFAULT_MIN_SUPPORT
    fit_split: str = FIT_SPLIT
    eval_split: str = EVAL_SPLIT
    extra_labels: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Validate minimum support and ADR-0060 split settings on input construction."""
        if isinstance(self.min_support, bool) or not isinstance(self.min_support, int):
            raise ValueError("min_support must be an integer")
        if self.min_support < 1:
            raise ValueError(f"min_support must be >= 1, got {self.min_support}")
        _validate_split_policy(self.fit_split, self.eval_split)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the calibration input bundle to a JSON-compatible dictionary."""
        return {
            "schema_version": SCHEMA_VERSION,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "real_gliner_executed": self.real_gliner_executed,
            "active_entity_types": self.active_entity_types,
            "reference_entity_types": self.reference_entity_types,
            "min_support": self.min_support,
            "fit_split": self.fit_split,
            "eval_split": self.eval_split,
            "extra_labels": list(self.extra_labels),
            "gold_mentions": [item.to_dict() for item in self.gold_mentions],
            "predictions": [item.to_dict() for item in self.predictions],
            "telemetry": [item.to_dict() for item in self.telemetry],
        }


@dataclass(frozen=True)
class GlinerCalibrationResult:
    """Complete output report produced by ``evaluate_gliner_calibration``."""

    schema_version: str
    source: str
    real_llm_executed: bool
    real_gliner_executed: bool
    inventory: Stage2eInventory
    reference_inventory: Stage2eInventory
    fit_split: str
    eval_split: str
    holdout_split: str
    calibration_window_mode: str
    calibration_fusion_scope: str
    filter_config: FilterConfig
    filter_drop_counts: tuple[tuple[str, int], ...]
    empty_label_count: int
    disabled_filter_check: tuple[tuple[str, int | bool], ...]
    cross_window_overlap_dedup: tuple[tuple[str, int], ...]
    per_label: tuple[LabelCalibrationSummary, ...]
    windowing_comparison: tuple[WindowingComparisonRow, ...]
    handoff_672_labels: tuple[str, ...]
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full calibration report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "real_gliner_executed": self.real_gliner_executed,
            "inventory": self.inventory.to_dict(),
            "reference_inventory": self.reference_inventory.to_dict(),
            "fit_split": self.fit_split,
            "eval_split": self.eval_split,
            "holdout_split": self.holdout_split,
            "calibration_window_mode": self.calibration_window_mode,
            "calibration_fusion_scope": self.calibration_fusion_scope,
            "filter_config": self.filter_config.to_dict(),
            "filter_drop_counts": dict(self.filter_drop_counts),
            "empty_label_count": self.empty_label_count,
            "disabled_filter_check": dict(self.disabled_filter_check),
            "cross_window_overlap_dedup": dict(self.cross_window_overlap_dedup),
            "per_label": [item.to_dict() for item in self.per_label],
            "windowing_comparison": [row.to_dict() for row in self.windowing_comparison],
            "handoff_672_labels": list(self.handoff_672_labels),
            "notes": list(self.notes),
        }


def wilson_interval(
    successes: int,
    total: int,
    z: float = WILSON_Z_95,
) -> ConfidenceInterval:
    """Compute the Wilson score confidence interval for ``successes / total``.

    Returns ``lower=None, upper=None`` when ``total <= 0``.
    """
    if total <= 0:
        return ConfidenceInterval(lower=None, upper=None, confidence_level=0.95, method="wilson")
    p = max(0.0, min(1.0, successes / total))
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return ConfidenceInterval(
        lower=max(0.0, center - margin),
        upper=min(1.0, center + margin),
        confidence_level=0.95,
        method="wilson",
    )


def apply_filters(
    predictions: Sequence[RawPrediction],
    filter_config: FilterConfig,
) -> tuple[list[RawPrediction], dict[str, int]]:
    """Apply configured Stage-2e post-prediction filters without deduplication.

    When every filter toggle in *filter_config* is disabled, all predictions are
    returned unchanged in their original order with zero drops.
    """
    allowed = {label.strip().lower() for label in filter_config.allowed_labels}
    denied = {normalize_text(val) for val in filter_config.denied_values}
    drops: dict[str, int] = {
        "empty_label": 0,
        "empty_text": 0,
        "disallowed_label": 0,
        "min_length": 0,
        "numeric_version": 0,
        "deny_list": 0,
    }
    kept: list[RawPrediction] = []
    for pred in predictions:
        norm_label = pred.normalized_label
        norm_text = pred.normalized_text
        if filter_config.enable_label_allowlist:
            if not norm_label:
                drops["empty_label"] += 1
                continue
            if norm_label not in allowed:
                drops["disallowed_label"] += 1
                continue
        if filter_config.enable_min_length:
            stripped = pred.text.strip()
            if not stripped:
                drops["empty_text"] += 1
                continue
            if len(stripped) < filter_config.min_length:
                drops["min_length"] += 1
                continue
        if filter_config.enable_numeric_filter and _NUMERIC_VERSION_RE.fullmatch(pred.text.strip()):
            drops["numeric_version"] += 1
            continue
        if filter_config.enable_deny_list and norm_text in denied:
            drops["deny_list"] += 1
            continue
        kept.append(pred)
    return kept, drops


def _spans_overlap(a_start: int | None, a_end: int | None, b_start: int | None, b_end: int | None) -> bool:
    """Return True when two integer spans strictly overlap."""
    if a_start is None or a_end is None or b_start is None or b_end is None:
        return False
    return a_start < b_end and b_start < a_end


def deduplicate_cross_window(
    predictions: Sequence[RawPrediction],
    *,
    enabled: bool = True,
) -> tuple[list[NormalizedPrediction], int]:
    """Collapse cross-window duplicate predictions for the same mention (#1711).

    Nested mentions (different normalized text or different label) and homonyms
    (same text at non-overlapping document offsets) are always preserved as
    distinct predictions. Only predictions sharing
    ``(doc_id, split, window_mode, fusion_scope, normalized_label, normalized_text)``
    with overlapping offsets (or both unmapped without offsets) are merged,
    keeping the highest score.
    """
    if not enabled:
        items = [
            NormalizedPrediction(
                doc_id=pred.doc_id,
                label=pred.normalized_label,
                text=pred.text.strip(),
                normalized_text=pred.normalized_text,
                score=float(pred.score),
                start=pred.start,
                end=pred.end,
                window_mode=pred.window_mode,
                split=pred.split,
                fusion_scope=pred.fusion_scope,
                window_ids=(pred.window_id,),
                batch_ids=(pred.batch_id,),
                raw_count=1,
            )
            for pred in predictions
        ]
        return items, 0

    buckets: dict[tuple[str, str, str, str, str, str], list[list[RawPrediction]]] = {}
    for pred in predictions:
        key = (
            pred.doc_id,
            pred.split,
            pred.window_mode,
            pred.fusion_scope,
            pred.normalized_label,
            pred.normalized_text,
        )
        clusters = buckets.setdefault(key, [])
        placed = False
        for cluster in clusters:
            if pred.start is None and all(p.start is None for p in cluster):
                cluster.append(pred)
                placed = True
                break
            if pred.start is not None and any(
                _spans_overlap(pred.start, pred.end, p.start, p.end) for p in cluster
            ):
                cluster.append(pred)
                placed = True
                break
        if not placed:
            clusters.append([pred])

    deduped: list[NormalizedPrediction] = []
    duplicates_removed = 0
    for key in sorted(buckets):
        for cluster in buckets[key]:
            # Prefer highest score, then deterministic shortest span / earliest offset.
            best = min(
                cluster,
                key=lambda p: (
                    -float(p.score),
                    (p.end - p.start) if (p.start is not None and p.end is not None) else 10**9,
                    p.start if p.start is not None else 10**9,
                    p.end if p.end is not None else 10**9,
                    p.window_id,
                    p.batch_id,
                ),
            )
            duplicates_removed += len(cluster) - 1
            deduped.append(
                NormalizedPrediction(
                    doc_id=best.doc_id,
                    label=best.normalized_label,
                    text=best.text.strip(),
                    normalized_text=best.normalized_text,
                    score=float(best.score),
                    start=best.start,
                    end=best.end,
                    window_mode=best.window_mode,
                    split=best.split,
                    fusion_scope=best.fusion_scope,
                    window_ids=tuple(sorted({p.window_id for p in cluster})),
                    batch_ids=tuple(sorted({p.batch_id for p in cluster})),
                    raw_count=len(cluster),
                )
            )
    deduped.sort(
        key=lambda p: (
            p.doc_id,
            p.label,
            -p.score,
            p.start if p.start is not None else 10**9,
            p.end if p.end is not None else 10**9,
            p.normalized_text,
        )
    )
    return deduped, duplicates_removed


def match_one_to_one(
    gold: Sequence[GoldMention],
    predictions: Sequence[NormalizedPrediction],
) -> list[MatchPair]:
    """Perform strict one-prediction-one-mention matching before calibration.

    Each gold mention matches at most one prediction sharing the same
    ``(doc_id, normalized_label, start, end, normalized_text)``. Nested spans,
    acronyms, and homonyms at distinct offsets never collide. Predictions are
    visited in descending score order so the strongest prediction claims a gold
    mention and any leftover duplicate counts as an unmatched false positive.
    """
    gold_by_key: dict[tuple[str, str, int, int, str], list[int]] = {}
    for idx, mention in enumerate(gold):
        key = (
            mention.doc_id,
            mention.label.strip().lower(),
            mention.start,
            mention.end,
            mention.normalized_text,
        )
        gold_by_key.setdefault(key, []).append(idx)

    ordered_preds = sorted(
        enumerate(predictions),
        key=lambda item: (
            -item[1].score,
            item[1].doc_id,
            item[1].label,
            item[1].start if item[1].start is not None else 10**9,
            item[1].end if item[1].end is not None else 10**9,
            item[1].normalized_text,
            item[0],
        ),
    )

    matched_gold: set[int] = set()
    pairs: list[MatchPair] = []
    for pred_idx, pred in ordered_preds:
        matched_idx: int | None = None
        if pred.start is not None and pred.end is not None:
            key = (pred.doc_id, pred.label, pred.start, pred.end, pred.normalized_text)
            for candidate_idx in gold_by_key.get(key, ()):
                if candidate_idx not in matched_gold:
                    matched_idx = candidate_idx
                    matched_gold.add(candidate_idx)
                    break
        if matched_idx is not None:
            g = gold[matched_idx]
            pairs.append(
                MatchPair(
                    doc_id=pred.doc_id,
                    label=pred.label,
                    pred_index=pred_idx,
                    gold_index=matched_idx,
                    pred_text=pred.text,
                    gold_text=g.text,
                    score=pred.score,
                    start=pred.start,
                    end=pred.end,
                    match_kind="exact",
                    case_tags=g.case_tags,
                )
            )
        else:
            pairs.append(
                MatchPair(
                    doc_id=pred.doc_id,
                    label=pred.label,
                    pred_index=pred_idx,
                    gold_index=None,
                    pred_text=pred.text,
                    gold_text=None,
                    score=pred.score,
                    start=pred.start,
                    end=pred.end,
                    match_kind="unmatched_pred",
                )
            )

    for gold_idx, mention in enumerate(gold):
        if gold_idx not in matched_gold:
            pairs.append(
                MatchPair(
                    doc_id=mention.doc_id,
                    label=mention.label.strip().lower(),
                    pred_index=None,
                    gold_index=gold_idx,
                    pred_text=None,
                    gold_text=mention.text,
                    score=None,
                    start=mention.start,
                    end=mention.end,
                    match_kind="unmatched_gold",
                    case_tags=mention.case_tags,
                )
            )
    return pairs


def _metrics_at_threshold(matches: Sequence[MatchPair], gold_total: int, threshold: float) -> PRPoint:
    """Compute TP/FP/FN/P/R/F1 for *matches* keeping predictions with ``score >= threshold``."""
    tp = 0
    fp = 0
    for pair in matches:
        if pair.score is None or pair.score < threshold:
            continue
        if pair.match_kind == "exact":
            tp += 1
        elif pair.match_kind == "unmatched_pred":
            fp += 1
    fn = max(0, gold_total - tp)
    precision: float | None = tp / (tp + fp) if (tp + fp) > 0 else None
    recall: float | None = tp / gold_total if gold_total > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1: float | None = 2.0 * precision * recall / (precision + recall)
    elif gold_total > 0:
        f1 = 0.0
    else:
        f1 = None
    return PRPoint(
        threshold=round(float(threshold), 4),
        tp=tp,
        fp=fp,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
    )


def compute_pr_curve(
    matches: Sequence[MatchPair],
    gold_total: int,
    thresholds: Sequence[float] | None = None,
) -> tuple[PRPoint, ...]:
    """Compute precision-recall points over a deterministic threshold grid."""
    if thresholds is None:
        score_vals = {
            round(float(pair.score), 4)
            for pair in matches
            if pair.score is not None
        }
        grid = sorted(set(_DEFAULT_THRESHOLD_GRID) | score_vals)
    else:
        grid = sorted({round(_require_finite(t, "threshold"), 4) for t in thresholds})
    return tuple(_metrics_at_threshold(matches, gold_total, t) for t in grid)


def fit_threshold_adr0060(
    label: str,
    train_matches: Sequence[MatchPair],
    support_train: int,
    *,
    fit_split: str = FIT_SPLIT,
    eval_split: str = EVAL_SPLIT,
    min_support: int = DEFAULT_MIN_SUPPORT,
) -> ThresholdFit:
    """Learn one label threshold on ``train`` or flag ``no_defensible_threshold``.

    Raises ``ValueError`` if *fit_split* violates ADR-0060 (for example trying
    to fit on ``internal`` holdout or on ``dev``).
    """
    _validate_split_policy(fit_split, eval_split)
    if support_train < min_support:
        reason = (
            "zero_support_in_train"
            if support_train == 0
            else f"support_below_minimum:{support_train}<{min_support}"
        )
        return ThresholdFit(
            label=label,
            fit_split=fit_split,
            eval_split=eval_split,
            support_positive=support_train,
            min_support=min_support,
            learned_threshold=None,
            train_f1=None,
            no_defensible_threshold=True,
            insufficient_support_reason=reason,
            precision_ci=wilson_interval(0, 0),
            recall_ci=wilson_interval(0, support_train),
            handoff_issue=HANDOFF_ISSUE,
        )

    curve = compute_pr_curve(train_matches, support_train)
    best = max(
        curve,
        key=lambda pt: (
            pt.f1 if pt.f1 is not None else -1.0,
            pt.precision if pt.precision is not None else -1.0,
            pt.threshold,
        ),
    )
    return ThresholdFit(
        label=label,
        fit_split=fit_split,
        eval_split=eval_split,
        support_positive=support_train,
        min_support=min_support,
        learned_threshold=best.threshold,
        train_f1=best.f1,
        no_defensible_threshold=False,
        insufficient_support_reason=None,
        precision_ci=wilson_interval(best.tp, best.tp + best.fp),
        recall_ci=wilson_interval(best.tp, support_train),
        handoff_issue=HANDOFF_ISSUE,
    )


def _case_breakdown(
    gold: Sequence[GoldMention],
    matches: Sequence[MatchPair],
    threshold: float,
) -> tuple[tuple[str, int, int], ...]:
    """Count gold mentions and matched hits at *threshold* by case tag."""
    totals: dict[str, int] = {}
    hits: dict[str, int] = {}
    for mention in gold:
        for tag in mention.case_tags:
            totals[tag] = totals.get(tag, 0) + 1
    for pair in matches:
        if pair.match_kind == "exact" and pair.score is not None and pair.score >= threshold:
            for tag in pair.case_tags:
                hits[tag] = hits.get(tag, 0) + 1
    return tuple((tag, totals[tag], hits.get(tag, 0)) for tag in sorted(totals))


def evaluate_gliner_calibration(
    data: GlinerCalibrationInput,
    *,
    filter_config: FilterConfig | None = None,
    calibration_window_mode: str = "token",
    calibration_fusion_scope: str = "gliner_only",
    evaluate_internal: bool = False,
) -> GlinerCalibrationResult:
    """Run the complete offline GLiNER calibration and windowing evaluation."""
    _validate_split_policy(data.fit_split, data.eval_split)
    if calibration_window_mode not in ALLOWED_WINDOW_MODES:
        raise ValueError(
            f"calibration_window_mode must be one of {ALLOWED_WINDOW_MODES}, "
            f"got {calibration_window_mode!r}"
        )
    if calibration_fusion_scope not in ALLOWED_FUSION_SCOPES:
        raise ValueError(
            f"calibration_fusion_scope must be one of {ALLOWED_FUSION_SCOPES}, "
            f"got {calibration_fusion_scope!r}"
        )

    effective_filters = filter_config if filter_config is not None else FilterConfig()
    inventory = inventory_stage2e_settings(data.active_entity_types)
    reference_inventory = inventory_stage2e_settings(data.reference_entity_types)

    empty_label_count = sum(1 for p in data.predictions if not p.normalized_label)

    # Check disabled-filter equivalence on the raw input slice.
    disabled_kept, disabled_drops = apply_filters(data.predictions, FilterConfig.disabled())
    disabled_check: tuple[tuple[str, int | bool], ...] = (
        ("input_count", len(data.predictions)),
        ("output_count", len(disabled_kept)),
        ("dropped_count", sum(disabled_drops.values())),
        ("exact_preservation", len(disabled_kept) == len(data.predictions)),
    )

    filtered_all, filter_drop_map = apply_filters(data.predictions, effective_filters)
    deduped_all, total_dedup_removed = deduplicate_cross_window(
        filtered_all,
        enabled=effective_filters.dedup_cross_window,
    )

    # Pre-normalization predictions (no filters, no dedup) kept separate to show PR shift.
    raw_as_norm, _ = deduplicate_cross_window(data.predictions, enabled=False)

    # Label universe: configured Stage-2e labels + labels observed in gold/preds/extra.
    labels_ordered: list[str] = []
    seen_labels: set[str] = set()
    for candidate in (
        *STAGE2E_LABEL_MAP.keys(),
        *(m.label.strip().lower() for m in data.gold_mentions),
        *(p.normalized_label for p in data.predictions if p.normalized_label),
        *(lbl.strip().lower() for lbl in data.extra_labels if lbl.strip()),
    ):
        if candidate not in seen_labels:
            seen_labels.add(candidate)
            labels_ordered.append(candidate)

    per_label: list[LabelCalibrationSummary] = []
    handoff_labels: list[str] = []
    active_label_set = set(inventory.active_labels)

    for label in labels_ordered:
        gold_train = [g for g in data.gold_mentions if g.label.strip().lower() == label and g.split == data.fit_split]
        gold_dev = [g for g in data.gold_mentions if g.label.strip().lower() == label and g.split == data.eval_split]
        gold_internal = [g for g in data.gold_mentions if g.label.strip().lower() == label and g.split == HOLDOUT_SPLIT]

        raw_train = [
            p for p in raw_as_norm
            if p.label == label
            and p.split == data.fit_split
            and p.window_mode == calibration_window_mode
            and p.fusion_scope == calibration_fusion_scope
        ]
        norm_train = [
            p for p in deduped_all
            if p.label == label
            and p.split == data.fit_split
            and p.window_mode == calibration_window_mode
            and p.fusion_scope == calibration_fusion_scope
        ]
        raw_dev = [
            p for p in raw_as_norm
            if p.label == label
            and p.split == data.eval_split
            and p.window_mode == calibration_window_mode
            and p.fusion_scope == calibration_fusion_scope
        ]
        norm_dev = [
            p for p in deduped_all
            if p.label == label
            and p.split == data.eval_split
            and p.window_mode == calibration_window_mode
            and p.fusion_scope == calibration_fusion_scope
        ]

        train_matches_norm = match_one_to_one(gold_train, norm_train)
        dev_matches_raw = match_one_to_one(gold_dev, raw_dev)
        dev_matches_norm = match_one_to_one(gold_dev, norm_dev)

        fit = fit_threshold_adr0060(
            label,
            train_matches_norm,
            len(gold_train),
            fit_split=data.fit_split,
            eval_split=data.eval_split,
            min_support=data.min_support,
        )
        if fit.no_defensible_threshold:
            handoff_labels.append(label)

        pr_before = compute_pr_curve(dev_matches_raw, len(gold_dev))
        pr_after = compute_pr_curve(dev_matches_norm, len(gold_dev))
        dev_at_default = _metrics_at_threshold(dev_matches_norm, len(gold_dev), STAGE2E_DEFAULT_THRESHOLD)
        dev_at_learned = (
            _metrics_at_threshold(dev_matches_norm, len(gold_dev), fit.learned_threshold)
            if fit.learned_threshold is not None
            else None
        )

        internal_evaluated = False
        internal_metrics: PRPoint | None = None
        if evaluate_internal and fit.learned_threshold is not None:
            norm_internal = [
                p for p in deduped_all
                if p.label == label
                and p.split == HOLDOUT_SPLIT
                and p.window_mode == calibration_window_mode
                and p.fusion_scope == calibration_fusion_scope
            ]
            internal_matches = match_one_to_one(gold_internal, norm_internal)
            internal_metrics = _metrics_at_threshold(
                internal_matches,
                len(gold_internal),
                fit.learned_threshold,
            )
            internal_evaluated = True

        dedup_dropped_label = sum(
            max(0, p.raw_count - 1)
            for p in (*norm_train, *norm_dev)
        )
        per_label.append(
            LabelCalibrationSummary(
                label=label,
                entity_type=STAGE2E_LABEL_MAP.get(label),
                active_in_config=label in active_label_set,
                support_train=len(gold_train),
                support_dev=len(gold_dev),
                support_internal=len(gold_internal),
                predictions_raw=len(raw_train) + len(raw_dev),
                predictions_normalized=len(norm_train) + len(norm_dev),
                cross_window_dedup_dropped=dedup_dropped_label,
                pr_curve_before_norm=pr_before,
                pr_curve_after_norm=pr_after,
                threshold_fit=fit,
                dev_metrics_at_default=dev_at_default,
                dev_metrics_at_threshold=dev_at_learned,
                internal_holdout_evaluated=internal_evaluated,
                internal_metrics_at_threshold=internal_metrics,
                case_breakdown=_case_breakdown(gold_dev, dev_matches_norm, STAGE2E_DEFAULT_THRESHOLD),
            )
        )

    # Windowing & fusion-scope isolation table at fixed Stage-2e default threshold.
    telemetry_by_key = {
        (t.window_mode, t.fusion_scope, t.split): t for t in data.telemetry
    }
    combos = sorted({(p.window_mode, p.fusion_scope, p.split) for p in data.predictions})
    windowing_rows: list[WindowingComparisonRow] = []
    for window_mode, fusion_scope, split in combos:
        raw_slice = [
            p for p in filtered_all
            if p.window_mode == window_mode and p.fusion_scope == fusion_scope and p.split == split
        ]
        norm_slice = [
            p for p in deduped_all
            if p.window_mode == window_mode and p.fusion_scope == fusion_scope and p.split == split
        ]
        gold_slice = [g for g in data.gold_mentions if g.split == split]
        matches = match_one_to_one(gold_slice, norm_slice)
        pt = _metrics_at_threshold(matches, len(gold_slice), STAGE2E_DEFAULT_THRESHOLD)
        tel = telemetry_by_key.get((window_mode, fusion_scope, split))
        windowing_rows.append(
            WindowingComparisonRow(
                window_mode=window_mode,
                fusion_scope=fusion_scope,
                split=split,
                threshold=STAGE2E_DEFAULT_THRESHOLD,
                raw_predictions=len(raw_slice),
                deduped_predictions=len(norm_slice),
                cross_window_duplicates_removed=len(raw_slice) - len(norm_slice),
                tp=pt.tp,
                fp=pt.fp,
                fn=pt.fn,
                precision=pt.precision,
                recall=pt.recall,
                f1=pt.f1,
                latency_ms=tel.latency_ms if tel is not None else None,
                peak_memory_mib=tel.peak_memory_mib if tel is not None else None,
                unread_ratio=tel.unread_ratio if tel is not None else None,
                truncated_chunks=tel.truncated_chunks if tel is not None else None,
            )
        )

    notes = (
        "Thresholds are learned strictly on 'train', evaluated on 'dev', "
        "and never fitted on 'internal' (ADR-0060).",
        "Windowing (char vs token, #1245/#1341) and fusion scope (gliner_only vs stix_bundle) "
        "are reported at fixed default threshold 0.40 separately from threshold calibration.",
        "Cross-window overlapping spans with matching (doc_id, label, normalized_text) collapse "
        "to one mention (#1711); nested spans and homonyms at distinct offsets stay separate.",
        "Telemetry values render None as N/A (unavailable) separately from measured zero (0).",
        "No pipeline/stage2e_gliner.py default was changed by this harness.",
    )
    return GlinerCalibrationResult(
        schema_version=SCHEMA_VERSION,
        source=data.source,
        real_llm_executed=data.real_llm_executed,
        real_gliner_executed=data.real_gliner_executed,
        inventory=inventory,
        reference_inventory=reference_inventory,
        fit_split=data.fit_split,
        eval_split=data.eval_split,
        holdout_split=HOLDOUT_SPLIT,
        calibration_window_mode=calibration_window_mode,
        calibration_fusion_scope=calibration_fusion_scope,
        filter_config=effective_filters,
        filter_drop_counts=tuple(sorted(filter_drop_map.items())),
        empty_label_count=empty_label_count,
        disabled_filter_check=disabled_check,
        cross_window_overlap_dedup=(
            ("filtered_predictions", len(filtered_all)),
            ("deduplicated_predictions", len(deduped_all)),
            ("duplicates_removed", total_dedup_removed),
        ),
        per_label=tuple(per_label),
        windowing_comparison=tuple(windowing_rows),
        handoff_672_labels=tuple(handoff_labels),
        notes=notes,
    )


def build_synthetic_gliner_fixtures() -> GlinerCalibrationInput:
    """Build deterministic offline synthetic fixtures for GLiNER calibration (#671).

    Covers ``identity``, ``location``, ``infrastructure`` (sparse support), and
    ``attack campaign`` (zero support), plus nested mentions, acronyms, homonyms,
    cross-window overlaps (#1711), an empty label, multiple batches, char vs
    token windowing, ``gliner_only`` vs ``stix_bundle`` fusion scopes, and
    ``train``/``dev``/``internal`` splits.
    """
    gold = (
        # train — targeted sector (6 mentions >= min_support=5)
        GoldMention("tr1", "targeted sector", "financial sector", 0, 16, "train"),
        GoldMention("tr1", "targeted sector", "healthcare sector", 30, 47, "train"),
        GoldMention("tr2", "targeted sector", "energy sector", 0, 13, "train"),
        GoldMention("tr2", "targeted sector", "ECB", 20, 23, "train", ("acronym",)),
        GoldMention("tr3", "targeted sector", "telecom sector", 0, 14, "train"),
        GoldMention("tr3", "targeted sector", "defense sector", 20, 34, "train"),
        # train — targeted country (6 mentions >= min_support=5)
        GoldMention("tr1", "targeted country", "France", 60, 66, "train"),
        GoldMention("tr1", "targeted country", "Germany", 70, 77, "train"),
        GoldMention("tr2", "targeted country", "USA", 40, 43, "train", ("acronym",)),
        GoldMention("tr2", "targeted country", "Poland", 50, 56, "train"),
        GoldMention("tr3", "targeted country", "Japan", 45, 50, "train"),
        GoldMention("tr3", "targeted country", "Canada", 60, 66, "train"),
        # train — attack infrastructure (2 mentions < min_support=5 -> handoff #672)
        GoldMention("tr1", "attack infrastructure", "staging proxy", 90, 103, "train"),
        GoldMention("tr2", "attack infrastructure", "botnet C2", 70, 79, "train"),
        # dev — targeted sector (nested, acronym, homonym, cross-window)
        GoldMention("dv1", "targeted sector", "Central Bank of Freedonia", 0, 25, "dev", ("nested",)),
        GoldMention("dv1", "targeted sector", "ECB", 30, 33, "dev", ("acronym",)),
        GoldMention("dv1", "targeted sector", "Delta", 50, 55, "dev", ("homonym",)),
        GoldMention("dv1", "targeted sector", "energy sector", 80, 93, "dev", ("cross_window",)),
        GoldMention("dv2", "targeted sector", "defense sector", 0, 14, "dev"),
        # dev — targeted country (nested inside bank name + standalone + acronym)
        GoldMention("dv1", "targeted country", "Freedonia", 16, 25, "dev", ("nested",)),
        GoldMention("dv1", "targeted country", "France", 100, 106, "dev"),
        GoldMention("dv2", "targeted country", "USA", 25, 28, "dev", ("acronym",)),
        GoldMention("dv2", "targeted country", "Germany", 40, 47, "dev"),
        # dev — attack infrastructure
        GoldMention("dv1", "attack infrastructure", "European Energy Grid", 120, 140, "dev", ("nested",)),
        GoldMention("dv2", "attack infrastructure", "VPN gateway", 60, 71, "dev"),
        # internal holdout (never used to fit thresholds!)
        GoldMention("in1", "targeted sector", "banking sector", 0, 14, "internal"),
        GoldMention("in1", "targeted country", "Spain", 20, 25, "internal"),
    )

    def _rp(
        doc_id: str,
        label: str,
        text: str,
        score: float,
        start: int,
        end: int,
        window_id: str = "w0",
        window_mode: str = "token",
        split: str = "dev",
        fusion_scope: str = "gliner_only",
        batch_id: str = "b0",
        source: str = "gliner",
    ) -> RawPrediction:
        return RawPrediction(
            doc_id, label, text, score, start, end, window_id, window_mode,
            split, fusion_scope, batch_id, source,
        )

    preds = (
        # ── train (token, gliner_only) ──
        _rp("tr1", "targeted sector", "financial sector", 0.88, 0, 16, "w0", "token", "train"),
        _rp("tr1", "targeted sector", "healthcare sector", 0.76, 30, 47, "w0", "token", "train"),
        _rp("tr2", "targeted sector", "energy sector", 0.72, 0, 13, "w0", "token", "train"),
        _rp("tr2", "targeted sector", "ECB", 0.65, 20, 23, "w0", "token", "train"),
        _rp("tr3", "targeted sector", "telecom sector", 0.68, 0, 14, "w0", "token", "train", batch_id="b1"),
        _rp("tr3", "targeted sector", "defense sector", 0.61, 20, 34, "w0", "token", "train", batch_id="b1"),
        _rp("tr1", "targeted sector", "generic report", 0.42, 110, 124, "w0", "token", "train"),
        _rp("tr3", "targeted sector", "threat brief", 0.35, 90, 102, "w0", "token", "train", batch_id="b1"),
        _rp("tr1", "targeted country", "France", 0.92, 60, 66, "w0", "token", "train"),
        _rp("tr1", "targeted country", "Germany", 0.84, 70, 77, "w0", "token", "train"),
        _rp("tr2", "targeted country", "USA", 0.78, 40, 43, "w0", "token", "train"),
        _rp("tr2", "targeted country", "Poland", 0.71, 50, 56, "w0", "token", "train"),
        _rp("tr3", "targeted country", "Japan", 0.66, 45, 50, "w0", "token", "train", batch_id="b1"),
        _rp("tr3", "targeted country", "Canada", 0.54, 60, 66, "w0", "token", "train", batch_id="b1"),
        _rp("tr2", "targeted country", "Atlantis", 0.45, 110, 118, "w0", "token", "train"),
        _rp("tr1", "attack infrastructure", "staging proxy", 0.81, 90, 103, "w0", "token", "train"),
        _rp("tr2", "attack infrastructure", "botnet C2", 0.58, 70, 79, "w0", "token", "train"),
        # ── dev (token, gliner_only) ──
        _rp("dv1", "targeted sector", "Central Bank of Freedonia", 0.87, 0, 25),
        _rp("dv1", "targeted sector", "ECB", 0.74, 30, 33),
        _rp("dv1", "targeted sector", "Delta", 0.79, 50, 55),
        # Homonym at distinct non-overlapping offset (must NOT be collapsed with 50..55!)
        _rp("dv1", "targeted sector", "Delta", 0.49, 150, 155, "w1", batch_id="b1"),
        # Cross-window overlapping duplicate of "energy sector" (80..93) -> MUST collapse (#1711)!
        _rp("dv1", "targeted sector", "energy sector", 0.82, 80, 93, "w0"),
        _rp("dv1", "targeted sector", "energy sector", 0.77, 80, 93, "w1", batch_id="b1"),
        _rp("dv2", "targeted sector", "defense sector", 0.63, 0, 14, "w0", batch_id="b1"),
        _rp("dv2", "targeted sector", "monthly summary", 0.41, 90, 105, "w0", batch_id="b1"),
        # Nested country inside "Central Bank of Freedonia"
        _rp("dv1", "targeted country", "Freedonia", 0.83, 16, 25),
        _rp("dv1", "targeted country", "France", 0.90, 100, 106, "w0"),
        _rp("dv1", "targeted country", "France", 0.86, 100, 106, "w1", batch_id="b1"),
        _rp("dv2", "targeted country", "USA", 0.73, 25, 28, "w0", batch_id="b1"),
        _rp("dv2", "targeted country", "Germany", 0.44, 40, 47, "w0", batch_id="b1"),
        _rp("dv1", "attack infrastructure", "European Energy Grid", 0.78, 120, 140, "w1", batch_id="b1"),
        _rp("dv2", "attack infrastructure", "VPN gateway", 0.69, 60, 71, "w0", batch_id="b1"),
        # Edge-case filter & empty-label records
        _rp("dv1", "", "orphan span", 0.55, 160, 171, "w1", batch_id="b1"),
        _rp("dv1", "targeted country", "EU", 0.75, 175, 177, "w1", batch_id="b1"),
        _rp("dv2", "attack infrastructure", "1.2.3", 0.62, 80, 85, "w0", batch_id="b1"),
        # ── dev (char, gliner_only) — legacy char chunking drops a truncated span ──
        _rp("dv1", "targeted sector", "Central Bank of Freedonia", 0.85, 0, 25, window_mode="char"),
        _rp("dv1", "targeted sector", "ECB", 0.70, 30, 33, window_mode="char"),
        _rp("dv1", "targeted sector", "Delta", 0.76, 50, 55, window_mode="char"),
        _rp("dv1", "targeted country", "France", 0.89, 100, 106, window_mode="char"),
        _rp("dv2", "targeted country", "USA", 0.69, 25, 28, window_mode="char", batch_id="b1"),
        _rp("dv2", "attack infrastructure", "VPN gateway", 0.64, 60, 71, window_mode="char", batch_id="b1"),
        # ── dev (token, stix_bundle) — fusion scope kept isolated from gliner_only ──
        _rp("dv1", "targeted sector", "Central Bank of Freedonia", 0.87, 0, 25,
            fusion_scope="stix_bundle", source="stix_bundle"),
        _rp("dv1", "targeted sector", "ECB", 0.74, 30, 33,
            fusion_scope="stix_bundle", source="stix_bundle"),
        _rp("dv1", "targeted sector", "energy sector", 0.82, 80, 93,
            fusion_scope="stix_bundle", source="stix_bundle"),
        _rp("dv1", "targeted country", "Freedonia", 0.83, 16, 25,
            fusion_scope="stix_bundle", source="stix_bundle"),
        _rp("dv1", "targeted country", "France", 0.90, 100, 106,
            fusion_scope="stix_bundle", source="stix_bundle"),
        _rp("dv2", "targeted country", "USA", 0.73, 25, 28,
            fusion_scope="stix_bundle", batch_id="b1", source="stix_bundle"),
        _rp("dv1", "attack infrastructure", "European Energy Grid", 0.78, 120, 140,
            "w1", fusion_scope="stix_bundle", batch_id="b1", source="stix_bundle"),
        _rp("dv2", "attack infrastructure", "VPN gateway", 0.69, 60, 71,
            fusion_scope="stix_bundle", batch_id="b1", source="stix_bundle"),
        # ── internal holdout (scored only when evaluate_internal=True, never fitted) ──
        _rp("in1", "targeted sector", "banking sector", 0.81, 0, 14, split="internal"),
        _rp("in1", "targeted country", "Spain", 0.88, 20, 25, split="internal"),
    )

    telemetry = (
        RunTelemetry(
            "token", "gliner_only", "dev",
            latency_ms=142.5, peak_memory_mib=None, unread_ratio=0.0, truncated_chunks=0,
        ),
        RunTelemetry(
            "char", "gliner_only", "dev",
            latency_ms=118.0, peak_memory_mib=296.0, unread_ratio=0.14, truncated_chunks=2,
        ),
        RunTelemetry(
            "token", "stix_bundle", "dev",
            latency_ms=165.0, peak_memory_mib=324.0, unread_ratio=0.0, truncated_chunks=0,
        ),
    )

    return GlinerCalibrationInput(
        gold_mentions=gold,
        predictions=preds,
        telemetry=telemetry,
        source=EVALUATION_SOURCE,
        real_llm_executed=False,
        real_gliner_executed=False,
        active_entity_types=DEFAULT_ENTITY_TYPES_MAIN,
        reference_entity_types=LEGACY_ENTITY_TYPES_1_1_0,
        min_support=DEFAULT_MIN_SUPPORT,
        fit_split=FIT_SPLIT,
        eval_split=EVAL_SPLIT,
        extra_labels=("attack campaign",),
    )


def _require_mapping(obj: Any, name: str) -> dict[str, Any]:
    """Validate that *obj* is a JSON object (dict)."""
    if not isinstance(obj, dict):
        raise ValueError(f"{name} must be a JSON object, got {type(obj).__name__}")
    return obj


def _require_list(obj: Any, name: str) -> list[Any]:
    """Validate that *obj* is a JSON array (list)."""
    if not isinstance(obj, list):
        raise ValueError(f"{name} must be a JSON array, got {type(obj).__name__}")
    return obj


def load_gliner_eval_input(path: str | Path) -> GlinerCalibrationInput:
    """Load and validate a ``GlinerCalibrationInput`` JSON file."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"input file does not exist: {file_path}")
    size = file_path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds {MAX_INPUT_BYTES} bytes ({size})")
    try:
        payload = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {file_path}: {exc}") from exc

    root = _require_mapping(payload, "root")
    gold_raw = _require_list(root.get("gold_mentions"), "gold_mentions")
    preds_raw = _require_list(root.get("predictions"), "predictions")
    telemetry_raw = _require_list(root.get("telemetry", []), "telemetry")

    gold = tuple(
        GoldMention(
            doc_id=str(item["doc_id"]),
            label=str(item["label"]),
            text=str(item["text"]),
            start=int(item["start"]),
            end=int(item["end"]),
            split=str(item.get("split", EVAL_SPLIT)),
            case_tags=tuple(str(t) for t in item.get("case_tags", ())),
        )
        for item in (_require_mapping(x, "gold_mentions[]") for x in gold_raw)
    )
    preds = tuple(
        RawPrediction(
            doc_id=str(item["doc_id"]),
            label=str(item["label"]),
            text=str(item["text"]),
            score=float(item["score"]),
            start=item.get("start"),
            end=item.get("end"),
            window_id=str(item.get("window_id", "w0")),
            window_mode=str(item.get("window_mode", "token")),
            split=str(item.get("split", EVAL_SPLIT)),
            fusion_scope=str(item.get("fusion_scope", "gliner_only")),
            batch_id=str(item.get("batch_id", "b0")),
            source=str(item.get("source", "gliner")),
        )
        for item in (_require_mapping(x, "predictions[]") for x in preds_raw)
    )
    telemetry = tuple(
        RunTelemetry(
            window_mode=str(item["window_mode"]),
            fusion_scope=str(item["fusion_scope"]),
            split=str(item["split"]),
            latency_ms=item.get("latency_ms"),
            peak_memory_mib=item.get("peak_memory_mib"),
            unread_ratio=item.get("unread_ratio"),
            truncated_chunks=item.get("truncated_chunks"),
        )
        for item in (_require_mapping(x, "telemetry[]") for x in telemetry_raw)
    )

    return GlinerCalibrationInput(
        gold_mentions=gold,
        predictions=preds,
        telemetry=telemetry,
        source=str(root.get("source", file_path.name)),
        real_llm_executed=bool(root.get("real_llm_executed", False)),
        real_gliner_executed=bool(root.get("real_gliner_executed", False)),
        active_entity_types=str(root.get("active_entity_types", DEFAULT_ENTITY_TYPES_MAIN)),
        reference_entity_types=str(root.get("reference_entity_types", LEGACY_ENTITY_TYPES_1_1_0)),
        min_support=int(root.get("min_support", DEFAULT_MIN_SUPPORT)),
        fit_split=str(root.get("fit_split", FIT_SPLIT)),
        eval_split=str(root.get("eval_split", EVAL_SPLIT)),
        extra_labels=tuple(str(x) for x in root.get("extra_labels", ())),
    )


def _fmt_num(value: float | None, digits: int = 4) -> str:
    """Format an optional float preserving ``None`` as ``N/A``."""
    return "N/A" if value is None else f"{value:.{digits}f}"


def _fmt_int(value: int | None) -> str:
    """Format an optional int preserving ``None`` as ``N/A`` and ``0`` as ``0``."""
    return "N/A" if value is None else str(value)


def _fmt_ci(ci: ConfidenceInterval) -> str:
    """Format a confidence interval compactly for Markdown tables."""
    if ci.lower is None or ci.upper is None:
        return "N/A"
    return f"[{ci.lower:.4f}, {ci.upper:.4f}]"


def render_markdown_report(result: GlinerCalibrationResult) -> str:
    """Render a human-readable Markdown report for a calibration evaluation."""
    dedup = dict(result.cross_window_overlap_dedup)
    disabled = dict(result.disabled_filter_check)
    lines = [
        f"Schema: `{result.schema_version}` | Source: `{result.source}` | "
        f"`real_llm_executed={result.real_llm_executed}` | "
        f"`real_gliner_executed={result.real_gliner_executed}`",
        "",
        "> Caveat: No pipeline defaults were modified. Thresholds are learned only on "
        f"`{result.fit_split}`, evaluated on `{result.eval_split}`, and never fitted on "
        f"`{result.holdout_split}` (ADR-0060).",
        "",
        "## Stage-2e Configuration Inventory",
        "",
        f"- Model ID: `{result.inventory.model_id}`",
        f"- Default threshold: `{result.inventory.default_threshold:.2f}`",
        f"- Active `GLINER_ENTITY_TYPES`: `{result.inventory.active_entity_types}` "
        f"(active labels: {', '.join(f'`{lbl}`' for lbl in result.inventory.active_labels) or 'none'})",
        f"- 1.1.0 reference `GLINER_ENTITY_TYPES`: `{result.reference_inventory.active_entity_types}`",
        f"- Windowing defaults: tokens `{result.inventory.chunk_tokens}` / "
        f"overlap `{result.inventory.overlap_tokens}` (limit `{result.inventory.model_token_limit}`); "
        f"fallback chars `{result.inventory.chunk_chars}` / overlap `{result.inventory.overlap_chars}`",
        f"- Empty labels observed: `{result.empty_label_count}`",
        f"- Cross-window dedup (#1711): `{dedup.get('duplicates_removed', 0)}` duplicates collapsed "
        f"(`{dedup.get('filtered_predictions', 0)}` -> `{dedup.get('deduplicated_predictions', 0)}`)",
        f"- Disabled-filter equivalence: `exact_preservation={disabled.get('exact_preservation')}` "
        f"(`{disabled.get('input_count')}` -> `{disabled.get('output_count')}`)",
        "",
        "## Per-Label Calibration and #672 Handoff",
        "",
        "| Label | Type | Active | Train | Dev | Holdout | Dedup | Threshold | Dev P | Dev R | "
        "Dev F1 | Train Recall 95% CI | Status |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|",
    ]
    for item in result.per_label:
        fit = item.threshold_fit
        dev_pt = item.dev_metrics_at_threshold or item.dev_metrics_at_default
        status = (
            f"`no_defensible_threshold` -> {fit.handoff_issue} ({fit.insufficient_support_reason})"
            if fit.no_defensible_threshold
            else "defensible"
        )
        lines.append(
            f"| `{item.label}` | `{item.entity_type or 'unknown'}` | "
            f"{'yes' if item.active_in_config else 'no'} | "
            f"{item.support_train} | {item.support_dev} | {item.support_internal} | "
            f"{item.cross_window_dedup_dropped} | "
            f"{_fmt_num(fit.learned_threshold, 2)} | "
            f"{_fmt_num(dev_pt.precision if dev_pt else None)} | "
            f"{_fmt_num(dev_pt.recall if dev_pt else None)} | "
            f"{_fmt_num(dev_pt.f1 if dev_pt else None)} | "
            f"{_fmt_ci(fit.recall_ci)} | {status} |"
        )

    lines.extend(
        [
            "",
            "## Windowing and Fusion-Scope Comparison (Fixed Threshold 0.40)",
            "",
            "| Window | Scope | Split | Raw | Deduped | Dup Removed | TP/FP/FN | P | R | F1 | "
            "Latency (ms) | Mem (MiB) | Unread | Truncated |",
            "|---|---|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for row in result.windowing_comparison:
        lines.append(
            f"| `{row.window_mode}` | `{row.fusion_scope}` | `{row.split}` | "
            f"{row.raw_predictions} | {row.deduped_predictions} | "
            f"{row.cross_window_duplicates_removed} | "
            f"{row.tp}/{row.fp}/{row.fn} | "
            f"{_fmt_num(row.precision)} | {_fmt_num(row.recall)} | {_fmt_num(row.f1)} | "
            f"{_fmt_num(row.latency_ms, 1)} | {_fmt_num(row.peak_memory_mib, 1)} | "
            f"{_fmt_num(row.unread_ratio, 4)} | {_fmt_int(row.truncated_chunks)} |"
        )

    if result.handoff_672_labels:
        lines.extend(
            [
                "",
                "## #672 Handoff Labels (`no_defensible_threshold`)",
                "",
                *[f"- `{label}`" for label in result.handoff_672_labels],
            ]
        )

    lines.extend(["", "## Notes", ""])
    lines.extend(f"- {note}" for note in result.notes)
    return "\n".join(lines) + "\n"
