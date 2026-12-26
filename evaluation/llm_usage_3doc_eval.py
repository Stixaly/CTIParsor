# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Per-usage LLM cost accounting and ``3doc`` net-contribution harness (#1410).

This module is pure stdlib and operates offline on either:

* the bundled synthetic fixture dataset returned by
  :func:`build_synthetic_usage_fixtures` (``real_llm_executed=False``), or
* a JSON usage/evaluation payload loaded via :func:`load_usage_eval_input`.

Design invariants:

* **Bounded usage taxonomy and privacy.**  Call records and counter dimensions
  are restricted to the bounded categories (``chunk_extract``, ``verify_3d``,
  ``ttp_select_3f``, ``doc_pass_3doc``, ``batch_overflow_1408``,
  ``failed_chunk_retry_1511``) and an explicit allowlist of non-sensitive
  dimension keys.  Raw CTI text, prompts, responses, quotes, and secret-like
  fields or values are rejected with ``ValueError``.
* **Wall-clock union vs cumulative concurrency duration.**  Within each report,
  ``wall_elapsed_s`` is computed as the union of overlapping ``[start_s, end_s]``
  intervals, never by summing concurrent call durations.  The sum of individual
  durations is tracked separately as ``cumulative_call_s``.  Across reports,
  report-relative wall durations are summed per report so separate report clocks
  are not erroneously merged.
* **Explicit ``None`` vs ``0`` semantics.**  Missing or unrecorded metrics stay
  ``None`` (unavailable) everywhere and are counted in ``unavailable_counts``
  and ``has_unavailable_metrics``.  Explicit ``0`` / ``0.0`` values remain
  measured zeros.  This resolves the 1.1.0 ambiguity where unrecorded ``3d`` and
  ``3f`` durations appeared as ``0``.
* **Isolated extra-scope costs.**  Calls in ``batch_overflow_1408`` (#1408) and
  ``failed_chunk_retry_1511`` (#1511) are rolled up both inside ``total`` and
  separately under ``isolated_total`` so ``core_total`` enables equal-scope
  comparisons in ``#1458``.
* **Controlled 3-arm ``3doc`` evaluation.**  Compares ``chunks_only``,
  ``chunks_plus_3doc_current``, and ``chunks_plus_3doc_cross_chunk_targeted``
  at constant model, seed, and options fingerprint.  Cost per additional correct
  relation returns ``None`` with status ``"not_measurable"`` whenever
  ``net_correct_delta <= 0`` or the cost delta is unavailable.
* **No custom top-level exception classes.**  Validation errors raise standard
  ``ValueError``.
"""
from __future__ import annotations

import json
import math
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-llm-usage-3doc-eval/1"
EVALUATOR_VERSION = "llm_usage_3doc_eval/1.0"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-llm-usage-3doc-v1"
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_INPUT = "json_input"

CORE_USAGE_CATEGORIES: tuple[str, ...] = (
    "chunk_extract",
    "verify_3d",
    "ttp_select_3f",
    "doc_pass_3doc",
)
ISOLATED_USAGE_CATEGORIES: tuple[str, ...] = (
    "batch_overflow_1408",
    "failed_chunk_retry_1511",
)
USAGE_CATEGORIES: tuple[str, ...] = CORE_USAGE_CATEGORIES + ISOLATED_USAGE_CATEGORIES
_USAGE_SET: frozenset[str] = frozenset(USAGE_CATEGORIES)
_ISOLATED_SET: frozenset[str] = frozenset(ISOLATED_USAGE_CATEGORIES)

# Outcome taxonomy aligned with #1403 pass reporting.
PASS_OUTCOME_STATUSES: tuple[str, ...] = (
    "ok",
    "degraded",
    "failed",
    "skipped",
    "not_recorded",
)
_STATUS_SET: frozenset[str] = frozenset(PASS_OUTCOME_STATUSES)

THREE_DOC_ARMS: tuple[str, ...] = (
    "chunks_only",
    "chunks_plus_3doc_current",
    "chunks_plus_3doc_cross_chunk_targeted",
)
_THREE_DOC_BASELINE = "chunks_only"

ALLOWED_DIMENSION_KEYS: frozenset[str] = frozenset(
    {
        "usage",
        "scope",
        "provider",
        "model",
        "status",
        "retry_reason",
        "split",
        "arm",
    }
)

ALLOWED_CALL_KEYS: frozenset[str] = frozenset(
    {
        "report_id",
        "usage",
        "logical_call_id",
        "attempt",
        "status",
        "provider_call",
        "is_retry",
        "is_resume",
        "start_s",
        "end_s",
        "duration_s",
        "wait_s",
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "provider",
        "model",
        "retry_reason",
        "dimensions",
    }
)

ALLOWED_ARM_KEYS: frozenset[str] = frozenset(
    {
        "arm",
        "model",
        "seed",
        "options_fingerprint",
        "correct_relations_total",
        "correct_relations_added",
        "correct_relations_lost",
        "false_positives",
        "duplicates",
        "expected_relations",
        "tokens",
        "wall_elapsed_s",
        "cumulative_call_s",
    }
)

ALLOWED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "source",
        "dataset_version",
        "real_llm_executed",
        "calls",
        "three_doc_arms",
        "limitations",
    }
)

_MAX_DIMENSION_VALUE_LEN = 96
_BOUNDED_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+-]*$")
_SECRET_VALUE_RE = re.compile(
    r"(?:bearer\s+\S+|sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|api[_-]?key\s*[=:])",
    re.IGNORECASE,
)

UNAVAILABLE_METRIC_KEYS: tuple[str, ...] = (
    "wait_s",
    "duration_s",
    "interval",
    "input_tokens",
    "output_tokens",
    "total_tokens",
)

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Offline accounting and evaluation harness only: no live LLM calls or pipeline runs are executed here.",
    "Synthetic baseline fixtures validate accounting, concurrency, None-vs-0, and 3doc math (real_llm_executed=False).",
    "Application defaults, prompts, and extraction thresholds are unchanged (defaults_modified=False).",
    "Report-relative intervals are unioned within each report; cross-report wall times are summed per report clock.",
)


def _is_real_int(value: Any) -> bool:
    """Return True if value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_real_number(value: Any) -> bool:
    """Return True if value is a finite int or float and not a bool."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _require_bounded_str(value: Any, field: str, *, allow_empty: bool = False) -> str:
    """Validate that value is a bounded non-secret identifier string."""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string.")
    cleaned = value.strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise ValueError(f"{field} must not be empty.")
    if len(cleaned) > _MAX_DIMENSION_VALUE_LEN:
        raise ValueError(
            f"{field} exceeds maximum bounded length of {_MAX_DIMENSION_VALUE_LEN} characters."
        )
    if any(ch in cleaned for ch in ("\n", "\r", "\t")):
        raise ValueError(f"{field} must not contain control or multiline characters.")
    if _SECRET_VALUE_RE.search(cleaned):
        raise ValueError(f"{field} contains a disallowed secret-like pattern.")
    if not _BOUNDED_IDENTIFIER_RE.match(cleaned):
        raise ValueError(
            f"{field} contains disallowed characters; expected bounded identifier format."
        )
    return cleaned


def _optional_nonneg_int(value: Any, field: str) -> int | None:
    """Validate an optional non-negative integer while preserving None vs 0."""
    if value is None:
        return None
    if not _is_real_int(value):
        raise ValueError(f"{field} must be an integer or None.")
    result = int(value)
    if result < 0:
        raise ValueError(f"{field} must be >= 0.")
    return result


def _optional_nonneg_float(value: Any, field: str) -> float | None:
    """Validate an optional non-negative finite float while preserving None vs 0.0."""
    if value is None:
        return None
    if not _is_real_number(value):
        raise ValueError(f"{field} must be a finite number or None.")
    result = float(value)
    if result < 0.0:
        raise ValueError(f"{field} must be >= 0.0.")
    return round(result, 6)


def _require_nonneg_int(value: Any, field: str) -> int:
    """Validate a required non-negative integer (rejects None and bool)."""
    if not _is_real_int(value):
        raise ValueError(f"{field} must be an integer.")
    result = int(value)
    if result < 0:
        raise ValueError(f"{field} must be >= 0.")
    return result


def _require_bool(value: Any, field: str) -> bool:
    """Validate a strict boolean field."""
    if not isinstance(value, bool):
        raise ValueError(f"{field} must be a boolean.")
    return value


def _round_opt(value: float | None) -> float | None:
    """Round an optional float to 6 decimals while preserving None."""
    return None if value is None else round(value, 6)


def validate_bounded_dimensions(
    dimensions: Mapping[str, Any] | None,
) -> tuple[tuple[str, str], ...]:
    """Validate counter dimensions against the bounded non-sensitive allowlist.

    Rejects unknown keys (including free-text, prompt, response, CTI content,
    or secret keys), multiline strings, overly long values, and secret-like
    patterns.  Returns a sorted immutable tuple of ``(key, value)`` pairs.
    """
    if dimensions is None:
        return ()
    if not isinstance(dimensions, Mapping):
        raise ValueError("dimensions must be a mapping.")
    validated: list[tuple[str, str]] = []
    for raw_key, raw_value in dimensions.items():
        if not isinstance(raw_key, str):
            raise ValueError("dimension keys must be strings.")
        key = raw_key.strip()
        if key not in ALLOWED_DIMENSION_KEYS:
            raise ValueError(
                f"Disallowed dimension key {raw_key!r}; allowed keys: "
                f"{', '.join(sorted(ALLOWED_DIMENSION_KEYS))}."
            )
        val = _require_bounded_str(raw_value, f"dimensions[{key!r}]")
        if key == "usage" and val not in _USAGE_SET:
            raise ValueError(f"Unknown usage dimension {val!r}.")
        if key == "status" and val not in _STATUS_SET:
            raise ValueError(f"Unknown status dimension {val!r}.")
        if key == "scope" and val not in {"core", "isolated"}:
            raise ValueError(f"Unknown scope dimension {val!r}.")
        if key == "arm" and val not in THREE_DOC_ARMS:
            raise ValueError(f"Unknown arm dimension {val!r}.")
        validated.append((key, val))
    return tuple(sorted(validated))


def merge_interval_duration_s(intervals: Sequence[tuple[float, float]]) -> float:
    """Return the total duration covered by the union of ``[start_s, end_s]`` intervals.

    Overlapping or touching intervals are merged so concurrent calls are never
    double-counted.  Returns ``0.0`` for an empty sequence.
    """
    if not intervals:
        return 0.0
    ordered = sorted(intervals, key=lambda pair: (pair[0], pair[1]))
    cur_start, cur_end = ordered[0]
    if cur_end < cur_start:
        raise ValueError("Interval end_s must be >= start_s.")
    total = 0.0
    for start, end in ordered[1:]:
        if end < start:
            raise ValueError("Interval end_s must be >= start_s.")
        if start <= cur_end:
            if end > cur_end:
                cur_end = end
        else:
            total += cur_end - cur_start
            cur_start, cur_end = start, end
    total += cur_end - cur_start
    return round(total, 6)


def _sum_optional_ints(values: Sequence[int | None]) -> tuple[int | None, int]:
    """Sum measured integers while counting ``None`` values without coercing to 0."""
    if not values:
        return 0, 0
    measured = [v for v in values if v is not None]
    unavailable = len(values) - len(measured)
    if not measured:
        return None, unavailable
    return sum(measured), unavailable


def _sum_optional_floats(values: Sequence[float | None]) -> tuple[float | None, int]:
    """Sum measured floats while counting ``None`` values without coercing to 0.0."""
    if not values:
        return 0.0, 0
    measured = [v for v in values if v is not None]
    unavailable = len(values) - len(measured)
    if not measured:
        return None, unavailable
    return round(sum(measured), 6), unavailable


def _derive_outcome_status(
    statuses: Sequence[str],
    *,
    has_unavailable_metrics: bool,
) -> str:
    """Derive a #1403-compatible rollup status from individual call statuses."""
    if not statuses:
        return "not_recorded"
    status_set = set(statuses)
    if status_set == {"not_recorded"}:
        return "not_recorded"
    if status_set == {"skipped"}:
        return "skipped"
    if status_set == {"failed"}:
        return "failed"
    if "failed" in status_set or "degraded" in status_set or "not_recorded" in status_set:
        return "degraded"
    if has_unavailable_metrics:
        return "degraded"
    return "ok"


@dataclass(frozen=True)
class CallRecord:
    """Immutable per-attempt LLM call record with bounded dimensions."""

    report_id: str
    usage: str
    logical_call_id: str
    attempt: int
    status: str
    provider_call: bool
    is_retry: bool
    is_resume: bool
    start_s: float | None
    end_s: float | None
    duration_s: float | None
    wait_s: float | None
    input_tokens: int | None
    output_tokens: int | None
    total_tokens: int | None
    provider: str = "unknown"
    model: str = "unknown"
    retry_reason: str | None = None
    dimensions: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        """Validate bounds, interval consistency, token arithmetic, and privacy."""
        _require_bounded_str(self.report_id, "report_id")
        if self.usage not in _USAGE_SET:
            raise ValueError(
                f"Unknown usage {self.usage!r}; allowed: {', '.join(USAGE_CATEGORIES)}."
            )
        _require_bounded_str(self.logical_call_id, "logical_call_id")
        if not _is_real_int(self.attempt) or self.attempt < 1:
            raise ValueError("attempt must be an integer >= 1.")
        if self.status not in _STATUS_SET:
            raise ValueError(
                f"Unknown status {self.status!r}; allowed: {', '.join(PASS_OUTCOME_STATUSES)}."
            )
        _require_bool(self.provider_call, "provider_call")
        _require_bool(self.is_retry, "is_retry")
        _require_bool(self.is_resume, "is_resume")
        if self.start_s is not None and (not _is_real_number(self.start_s) or self.start_s < 0.0):
            raise ValueError("start_s must be a non-negative finite number or None.")
        if self.end_s is not None and (not _is_real_number(self.end_s) or self.end_s < 0.0):
            raise ValueError("end_s must be a non-negative finite number or None.")
        if (self.start_s is None) != (self.end_s is None):
            raise ValueError("start_s and end_s must both be provided or both be None.")
        if self.start_s is not None and self.end_s is not None and self.end_s < self.start_s:
            raise ValueError("end_s must be >= start_s.")
        if self.duration_s is not None and (
            not _is_real_number(self.duration_s) or self.duration_s < 0.0
        ):
            raise ValueError("duration_s must be a non-negative finite number or None.")
        if self.wait_s is not None and (not _is_real_number(self.wait_s) or self.wait_s < 0.0):
            raise ValueError("wait_s must be a non-negative finite number or None.")
        for name, val in (
            ("input_tokens", self.input_tokens),
            ("output_tokens", self.output_tokens),
            ("total_tokens", self.total_tokens),
        ):
            if val is not None and (not _is_real_int(val) or val < 0):
                raise ValueError(f"{name} must be a non-negative integer or None.")
        _require_bounded_str(self.provider, "provider")
        _require_bounded_str(self.model, "model")
        if self.retry_reason is not None:
            _require_bounded_str(self.retry_reason, "retry_reason")
        validate_bounded_dimensions(dict(self.dimensions))

    @property
    def isolation_scope(self) -> str:
        """Return ``'isolated'`` for #1408/#1511 calls, else ``'core'``."""
        return "isolated" if self.usage in _ISOLATED_SET else "core"

    def to_dict(self) -> dict[str, Any]:
        """Serialize this call record to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "usage": self.usage,
            "scope": self.isolation_scope,
            "logical_call_id": self.logical_call_id,
            "attempt": self.attempt,
            "status": self.status,
            "provider_call": self.provider_call,
            "is_retry": self.is_retry,
            "is_resume": self.is_resume,
            "start_s": self.start_s,
            "end_s": self.end_s,
            "duration_s": self.duration_s,
            "wait_s": self.wait_s,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "provider": self.provider,
            "model": self.model,
            "retry_reason": self.retry_reason,
            "dimensions": dict(self.dimensions),
        }


@dataclass(frozen=True)
class UsageRollup:
    """Immutable rollup of call counts, concurrency durations, tokens, and availability."""

    label: str
    scope: str
    logical_calls: int
    provider_calls: int
    retries: int
    failures: int
    resumes: int
    wait_s: float | None
    wall_elapsed_s: float | None
    cumulative_call_s: float | None
    input_tokens: int | None
    output_tokens: int | None
    total_tokens: int | None
    outcome_status: str
    status_counts: tuple[tuple[str, int], ...]
    unavailable_counts: tuple[tuple[str, int], ...]
    has_unavailable_metrics: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this rollup to a JSON-safe dictionary."""
        return {
            "label": self.label,
            "scope": self.scope,
            "logical_calls": self.logical_calls,
            "provider_calls": self.provider_calls,
            "retries": self.retries,
            "failures": self.failures,
            "resumes": self.resumes,
            "wait_s": self.wait_s,
            "wall_elapsed_s": self.wall_elapsed_s,
            "cumulative_call_s": self.cumulative_call_s,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "outcome_status": self.outcome_status,
            "status_counts": dict(self.status_counts),
            "unavailable_counts": dict(self.unavailable_counts),
            "has_unavailable_metrics": self.has_unavailable_metrics,
        }


@dataclass(frozen=True)
class ReportRollup:
    """Per-report accounting rollup separating core and isolated extra-scope costs."""

    report_id: str
    by_usage: tuple[UsageRollup, ...]
    core_total: UsageRollup
    isolated_total: UsageRollup
    total: UsageRollup

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-report rollup to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "by_usage": [entry.to_dict() for entry in self.by_usage],
            "core_total": self.core_total.to_dict(),
            "isolated_total": self.isolated_total.to_dict(),
            "total": self.total.to_dict(),
        }


@dataclass(frozen=True)
class ThreeDocArmMetrics:
    """Post-merge quality and cost metrics for one arm of the 3-arm ``3doc`` evaluation."""

    arm: str
    model: str
    seed: int
    options_fingerprint: str
    correct_relations_total: int
    correct_relations_added: int
    correct_relations_lost: int
    net_correct_delta: int
    false_positives: int
    duplicates: int
    expected_relations: int
    recall: float | None
    tokens: int | None
    delta_tokens: int | None
    wall_elapsed_s: float | None
    delta_wall_elapsed_s: float | None
    cumulative_call_s: float | None
    delta_cumulative_call_s: float | None
    tokens_per_added_correct: float | None
    tokens_per_added_correct_status: str
    seconds_per_added_correct: float | None
    seconds_per_added_correct_status: str
    cumulative_seconds_per_added_correct: float | None
    cumulative_seconds_per_added_correct_status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this arm's metrics to a JSON-safe dictionary."""
        return {
            "arm": self.arm,
            "model": self.model,
            "seed": self.seed,
            "options_fingerprint": self.options_fingerprint,
            "correct_relations_total": self.correct_relations_total,
            "correct_relations_added": self.correct_relations_added,
            "correct_relations_lost": self.correct_relations_lost,
            "net_correct_delta": self.net_correct_delta,
            "false_positives": self.false_positives,
            "duplicates": self.duplicates,
            "expected_relations": self.expected_relations,
            "recall": self.recall,
            "tokens": self.tokens,
            "delta_tokens": self.delta_tokens,
            "wall_elapsed_s": self.wall_elapsed_s,
            "delta_wall_elapsed_s": self.delta_wall_elapsed_s,
            "cumulative_call_s": self.cumulative_call_s,
            "delta_cumulative_call_s": self.delta_cumulative_call_s,
            "tokens_per_added_correct": self.tokens_per_added_correct,
            "tokens_per_added_correct_status": self.tokens_per_added_correct_status,
            "seconds_per_added_correct": self.seconds_per_added_correct,
            "seconds_per_added_correct_status": self.seconds_per_added_correct_status,
            "cumulative_seconds_per_added_correct": self.cumulative_seconds_per_added_correct,
            "cumulative_seconds_per_added_correct_status": self.cumulative_seconds_per_added_correct_status,
        }


@dataclass(frozen=True)
class ThreeDocComparison:
    """Controlled 3-arm ``3doc`` net-contribution comparison at constant settings."""

    baseline_arm: str
    model: str
    seed: int
    options_fingerprint: str
    constant_conditions_verified: bool
    arms: tuple[ThreeDocArmMetrics, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the 3-arm ``3doc`` comparison to a JSON-safe dictionary."""
        return {
            "baseline_arm": self.baseline_arm,
            "model": self.model,
            "seed": self.seed,
            "options_fingerprint": self.options_fingerprint,
            "constant_conditions_verified": self.constant_conditions_verified,
            "arms": [arm.to_dict() for arm in self.arms],
        }


@dataclass(frozen=True)
class UsageEvalResult:
    """Complete result of a per-usage LLM accounting and ``3doc`` evaluation run."""

    schema_version: str
    evaluator_version: str
    source: str
    dataset_version: str
    real_llm_executed: bool
    defaults_modified: bool
    reports: tuple[ReportRollup, ...]
    by_usage: tuple[UsageRollup, ...]
    core_total: UsageRollup
    isolated_total: UsageRollup
    total: UsageRollup
    three_doc_comparison: ThreeDocComparison | None
    unavailable_summary: tuple[tuple[str, int], ...]
    limitations: tuple[str, ...]

    def to_consumer_counters(self) -> dict[str, Any]:
        """Export bounded counter payloads compatible with #1435, #1458, and #705.

        * ``settings_recommender_1458`` provides flat ``dict[str, int | None]``
          mappings preserving explicit ``0`` vs ``None`` for drop-in use by
          ``evaluation.settings_recommender``.
        * ``inference_bench_1435`` separates equal-scope ``core`` totals from
          ``isolated`` (#1408 / #1511) totals.
        * ``observability_705`` provides bounded label-safe counters with no
          CTI text, prompts, or secrets.
        """
        usage_map = {entry.label: entry for entry in self.by_usage}
        call_counts_all: dict[str, int | None] = {}
        call_counts_core: dict[str, int | None] = {}
        for category in USAGE_CATEGORIES:
            entry = usage_map.get(category)
            count_val: int | None
            if entry is None:
                count_val = 0
            elif entry.outcome_status == "not_recorded":
                count_val = None
            else:
                count_val = entry.provider_calls
            call_counts_all[category] = count_val
            if category in CORE_USAGE_CATEGORIES:
                call_counts_core[category] = count_val

        call_counts_all["core_provider_calls"] = self.core_total.provider_calls
        call_counts_all["isolated_provider_calls"] = self.isolated_total.provider_calls
        call_counts_all["retries"] = self.total.retries
        call_counts_all["failures"] = self.total.failures
        call_counts_all["resumes"] = self.total.resumes

        call_counts_core["core_provider_calls"] = self.core_total.provider_calls
        call_counts_core["retries"] = self.core_total.retries
        call_counts_core["failures"] = self.core_total.failures
        call_counts_core["resumes"] = self.core_total.resumes

        observability_counters: list[dict[str, Any]] = []
        for entry in self.by_usage:
            labels = {
                "usage": entry.label,
                "scope": entry.scope,
                "status": entry.outcome_status,
            }
            observability_counters.append(
                {
                    "metric": "ctiparsor_llm_usage_calls_total",
                    "labels": labels,
                    "logical_calls": entry.logical_calls,
                    "provider_calls": entry.provider_calls,
                    "retries": entry.retries,
                    "failures": entry.failures,
                    "resumes": entry.resumes,
                    "input_tokens": entry.input_tokens,
                    "output_tokens": entry.output_tokens,
                    "total_tokens": entry.total_tokens,
                    "wait_s": entry.wait_s,
                    "wall_elapsed_s": entry.wall_elapsed_s,
                    "cumulative_call_s": entry.cumulative_call_s,
                    "has_unavailable_metrics": entry.has_unavailable_metrics,
                }
            )

        return {
            "schema_version": self.schema_version,
            "inference_bench_1435": {
                "core": {
                    "logical_calls": self.core_total.logical_calls,
                    "provider_calls": self.core_total.provider_calls,
                    "retries": self.core_total.retries,
                    "failures": self.core_total.failures,
                    "resumes": self.core_total.resumes,
                    "wait_s": self.core_total.wait_s,
                    "wall_elapsed_s": self.core_total.wall_elapsed_s,
                    "cumulative_call_s": self.core_total.cumulative_call_s,
                    "input_tokens": self.core_total.input_tokens,
                    "output_tokens": self.core_total.output_tokens,
                    "total_tokens": self.core_total.total_tokens,
                    "has_unavailable_metrics": self.core_total.has_unavailable_metrics,
                },
                "isolated": {
                    "logical_calls": self.isolated_total.logical_calls,
                    "provider_calls": self.isolated_total.provider_calls,
                    "retries": self.isolated_total.retries,
                    "failures": self.isolated_total.failures,
                    "resumes": self.isolated_total.resumes,
                    "wait_s": self.isolated_total.wait_s,
                    "wall_elapsed_s": self.isolated_total.wall_elapsed_s,
                    "cumulative_call_s": self.isolated_total.cumulative_call_s,
                    "input_tokens": self.isolated_total.input_tokens,
                    "output_tokens": self.isolated_total.output_tokens,
                    "total_tokens": self.isolated_total.total_tokens,
                    "has_unavailable_metrics": self.isolated_total.has_unavailable_metrics,
                },
                "total": {
                    "logical_calls": self.total.logical_calls,
                    "provider_calls": self.total.provider_calls,
                    "retries": self.total.retries,
                    "failures": self.total.failures,
                    "resumes": self.total.resumes,
                    "wait_s": self.total.wait_s,
                    "wall_elapsed_s": self.total.wall_elapsed_s,
                    "cumulative_call_s": self.total.cumulative_call_s,
                    "input_tokens": self.total.input_tokens,
                    "output_tokens": self.total.output_tokens,
                    "total_tokens": self.total.total_tokens,
                    "has_unavailable_metrics": self.total.has_unavailable_metrics,
                },
            },
            "settings_recommender_1458": {
                "call_counts": call_counts_all,
                "core_only_call_counts": call_counts_core,
                "unavailable_summary": dict(self.unavailable_summary),
                "has_unavailable_metrics": self.total.has_unavailable_metrics,
            },
            "observability_705": {
                "bounded_label_keys": ["usage", "scope", "status"],
                "counters": observability_counters,
            },
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation result to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "source": self.source,
            "dataset_version": self.dataset_version,
            "real_llm_executed": self.real_llm_executed,
            "defaults_modified": self.defaults_modified,
            "reports": [report.to_dict() for report in self.reports],
            "by_usage": [entry.to_dict() for entry in self.by_usage],
            "core_total": self.core_total.to_dict(),
            "isolated_total": self.isolated_total.to_dict(),
            "total": self.total.to_dict(),
            "three_doc_comparison": (
                self.three_doc_comparison.to_dict()
                if self.three_doc_comparison is not None
                else None
            ),
            "unavailable_summary": dict(self.unavailable_summary),
            "consumer_counters": self.to_consumer_counters(),
            "limitations": list(self.limitations),
        }


def validate_call_record_mapping(raw: Mapping[str, Any]) -> CallRecord:
    """Parse and validate a raw call-record mapping into a :class:`CallRecord`."""
    if not isinstance(raw, Mapping):
        raise ValueError("Each call record must be a JSON object.")
    unexpected = sorted(set(raw.keys()) - ALLOWED_CALL_KEYS)
    if unexpected:
        raise ValueError(
            f"Disallowed key(s) in call record: {', '.join(repr(k) for k in unexpected)}."
        )

    report_id = _require_bounded_str(raw.get("report_id"), "report_id")
    usage = _require_bounded_str(raw.get("usage"), "usage")
    logical_call_id = _require_bounded_str(raw.get("logical_call_id"), "logical_call_id")
    attempt = raw.get("attempt", 1)
    if not _is_real_int(attempt) or attempt < 1:
        raise ValueError("attempt must be an integer >= 1.")
    status = _require_bounded_str(raw.get("status"), "status")
    provider_call = _require_bool(raw.get("provider_call", status not in {"skipped", "not_recorded"}), "provider_call")
    is_retry = _require_bool(raw.get("is_retry", attempt > 1), "is_retry")
    is_resume = _require_bool(raw.get("is_resume", False), "is_resume")

    start_s = _optional_nonneg_float(raw.get("start_s"), "start_s")
    end_s = _optional_nonneg_float(raw.get("end_s"), "end_s")
    if (start_s is None) != (end_s is None):
        raise ValueError("start_s and end_s must both be provided or both be None.")
    if start_s is not None and end_s is not None and end_s < start_s:
        raise ValueError("end_s must be >= start_s.")

    explicit_duration = _optional_nonneg_float(raw.get("duration_s"), "duration_s")
    if explicit_duration is not None:
        duration_s: float | None = explicit_duration
    elif start_s is not None and end_s is not None:
        duration_s = round(end_s - start_s, 6)
    else:
        duration_s = None

    wait_s = _optional_nonneg_float(raw.get("wait_s"), "wait_s")
    input_tokens = _optional_nonneg_int(raw.get("input_tokens"), "input_tokens")
    output_tokens = _optional_nonneg_int(raw.get("output_tokens"), "output_tokens")
    explicit_total_tokens = _optional_nonneg_int(raw.get("total_tokens"), "total_tokens")
    if explicit_total_tokens is not None:
        total_tokens: int | None = explicit_total_tokens
    elif input_tokens is not None and output_tokens is not None:
        total_tokens = input_tokens + output_tokens
    else:
        total_tokens = None

    provider = _require_bounded_str(raw.get("provider", "unknown"), "provider")
    model = _require_bounded_str(raw.get("model", "unknown"), "model")
    raw_retry_reason = raw.get("retry_reason")
    retry_reason = (
        None
        if raw_retry_reason is None
        else _require_bounded_str(raw_retry_reason, "retry_reason")
    )
    dimensions = validate_bounded_dimensions(raw.get("dimensions"))

    return CallRecord(
        report_id=report_id,
        usage=usage,
        logical_call_id=logical_call_id,
        attempt=attempt,
        status=status,
        provider_call=provider_call,
        is_retry=is_retry,
        is_resume=is_resume,
        start_s=start_s,
        end_s=end_s,
        duration_s=duration_s,
        wait_s=wait_s,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=total_tokens,
        provider=provider,
        model=model,
        retry_reason=retry_reason,
        dimensions=dimensions,
    )


def rollup_calls(
    calls: Sequence[CallRecord],
    *,
    label: str,
    scope: str = "all",
) -> UsageRollup:
    """Reconcile a sequence of :class:`CallRecord` entries into a :class:`UsageRollup`.

    Concurrent call intervals are unioned within each ``report_id`` so
    ``wall_elapsed_s`` never double-counts overlapping calls, while
    ``cumulative_call_s`` sums individual call durations.  ``None`` values are
    counted explicitly in ``unavailable_counts`` and never coerced to zero.
    """
    logical_ids = {(c.report_id, c.usage, c.logical_call_id) for c in calls}
    provider_calls = sum(1 for c in calls if c.provider_call)
    retries = sum(1 for c in calls if c.is_retry)
    failures = sum(1 for c in calls if c.status == "failed")
    resumes = sum(1 for c in calls if c.is_resume)

    wait_s, wait_unavail = _sum_optional_floats([c.wait_s for c in calls])
    cumulative_call_s, dur_unavail = _sum_optional_floats([c.duration_s for c in calls])
    input_tokens, in_unavail = _sum_optional_ints([c.input_tokens for c in calls])
    output_tokens, out_unavail = _sum_optional_ints([c.output_tokens for c in calls])
    total_tokens, tot_unavail = _sum_optional_ints([c.total_tokens for c in calls])

    # Union intervals per report so separate report-relative clocks are never merged.
    by_report_intervals: dict[str, list[tuple[float, float]]] = defaultdict(list)
    by_report_zero_only: set[str] = set()
    interval_unavail = 0
    for call in calls:
        if call.start_s is not None and call.end_s is not None:
            by_report_intervals[call.report_id].append((call.start_s, call.end_s))
        elif call.duration_s == 0.0 and not call.provider_call:
            by_report_zero_only.add(call.report_id)
        else:
            interval_unavail += 1

    if not calls:
        wall_elapsed_s: float | None = 0.0
    elif by_report_intervals:
        report_walls = [
            merge_interval_duration_s(intervals)
            for intervals in by_report_intervals.values()
        ]
        wall_elapsed_s = round(sum(report_walls), 6)
    elif by_report_zero_only and interval_unavail == 0:
        wall_elapsed_s = 0.0
    else:
        wall_elapsed_s = None

    status_counter: dict[str, int] = defaultdict(int)
    for call in calls:
        status_counter[call.status] += 1
    status_counts = tuple(sorted(status_counter.items()))

    unavailable_counts = (
        ("wait_s", wait_unavail),
        ("duration_s", dur_unavail),
        ("interval", interval_unavail),
        ("input_tokens", in_unavail),
        ("output_tokens", out_unavail),
        ("total_tokens", tot_unavail),
    )
    has_unavailable = any(count > 0 for _, count in unavailable_counts)
    outcome_status = _derive_outcome_status(
        [c.status for c in calls],
        has_unavailable_metrics=has_unavailable,
    )

    return UsageRollup(
        label=label,
        scope=scope,
        logical_calls=len(logical_ids),
        provider_calls=provider_calls,
        retries=retries,
        failures=failures,
        resumes=resumes,
        wait_s=wait_s,
        wall_elapsed_s=wall_elapsed_s,
        cumulative_call_s=cumulative_call_s,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=total_tokens,
        outcome_status=outcome_status,
        status_counts=status_counts,
        unavailable_counts=unavailable_counts,
        has_unavailable_metrics=has_unavailable,
    )


def reconcile_usage_records(
    calls: Sequence[CallRecord],
) -> tuple[
    tuple[ReportRollup, ...],
    tuple[UsageRollup, ...],
    UsageRollup,
    UsageRollup,
    UsageRollup,
]:
    """Reconcile call records into per-report, per-usage, core, isolated, and total rollups."""
    by_report: dict[str, list[CallRecord]] = defaultdict(list)
    by_usage_map: dict[str, list[CallRecord]] = defaultdict(list)
    core_calls: list[CallRecord] = []
    isolated_calls: list[CallRecord] = []

    for call in calls:
        by_report[call.report_id].append(call)
        by_usage_map[call.usage].append(call)
        if call.isolation_scope == "isolated":
            isolated_calls.append(call)
        else:
            core_calls.append(call)

    report_rollups: list[ReportRollup] = []
    for report_id in sorted(by_report):
        rep_calls = by_report[report_id]
        rep_by_usage: list[UsageRollup] = []
        for category in USAGE_CATEGORIES:
            cat_calls = [c for c in rep_calls if c.usage == category]
            if cat_calls:
                scope = "isolated" if category in _ISOLATED_SET else "core"
                rep_by_usage.append(rollup_calls(cat_calls, label=category, scope=scope))
        rep_core = [c for c in rep_calls if c.isolation_scope == "core"]
        rep_iso = [c for c in rep_calls if c.isolation_scope == "isolated"]
        report_rollups.append(
            ReportRollup(
                report_id=report_id,
                by_usage=tuple(rep_by_usage),
                core_total=rollup_calls(rep_core, label="core_total", scope="core"),
                isolated_total=rollup_calls(rep_iso, label="isolated_total", scope="isolated"),
                total=rollup_calls(rep_calls, label="total", scope="all"),
            )
        )

    usage_rollups: list[UsageRollup] = []
    for category in USAGE_CATEGORIES:
        usage_calls = by_usage_map.get(category)
        if usage_calls:
            scope = "isolated" if category in _ISOLATED_SET else "core"
            usage_rollups.append(rollup_calls(usage_calls, label=category, scope=scope))

    core_total = rollup_calls(core_calls, label="core_total", scope="core")
    isolated_total = rollup_calls(isolated_calls, label="isolated_total", scope="isolated")
    total = rollup_calls(calls, label="total", scope="all")
    return tuple(report_rollups), tuple(usage_rollups), core_total, isolated_total, total


def _cost_per_added_correct(
    delta_cost: int | float | None,
    net_correct_delta: int,
) -> tuple[float | None, str]:
    """Compute cost per net added correct relation, returning ``not_measurable`` if <= 0."""
    if net_correct_delta <= 0 or delta_cost is None:
        return None, "not_measurable"
    return round(float(delta_cost) / float(net_correct_delta), 4), "measured"


def evaluate_three_doc_arms(
    raw_arms: Sequence[Mapping[str, Any]],
) -> ThreeDocComparison:
    """Validate and compare the 3 controlled ``3doc`` arms at constant settings."""
    if not isinstance(raw_arms, Sequence) or isinstance(raw_arms, (str, bytes)):
        raise ValueError("three_doc_arms must be a list of objects.")

    parsed: dict[str, dict[str, Any]] = {}
    for entry in raw_arms:
        if not isinstance(entry, Mapping):
            raise ValueError("Each entry in three_doc_arms must be an object.")
        unexpected = sorted(set(entry.keys()) - ALLOWED_ARM_KEYS)
        if unexpected:
            raise ValueError(
                f"Disallowed key(s) in three_doc_arms entry: "
                f"{', '.join(repr(k) for k in unexpected)}."
            )
        arm_name = _require_bounded_str(entry.get("arm"), "three_doc_arms.arm")
        if arm_name not in THREE_DOC_ARMS:
            raise ValueError(
                f"Unknown 3doc arm {arm_name!r}; expected one of {', '.join(THREE_DOC_ARMS)}."
            )
        if arm_name in parsed:
            raise ValueError(f"Duplicate 3doc arm {arm_name!r}.")
        model = _require_bounded_str(entry.get("model"), "three_doc_arms.model")
        seed = _require_nonneg_int(entry.get("seed"), "three_doc_arms.seed")
        options_fp = _require_bounded_str(
            entry.get("options_fingerprint"),
            "three_doc_arms.options_fingerprint",
        )
        correct_total = _require_nonneg_int(
            entry.get("correct_relations_total"),
            f"{arm_name}.correct_relations_total",
        )
        added = _require_nonneg_int(
            entry.get("correct_relations_added", 0),
            f"{arm_name}.correct_relations_added",
        )
        lost = _require_nonneg_int(
            entry.get("correct_relations_lost", 0),
            f"{arm_name}.correct_relations_lost",
        )
        false_positives = _require_nonneg_int(
            entry.get("false_positives"),
            f"{arm_name}.false_positives",
        )
        duplicates = _require_nonneg_int(
            entry.get("duplicates"),
            f"{arm_name}.duplicates",
        )
        expected = _require_nonneg_int(
            entry.get("expected_relations"),
            f"{arm_name}.expected_relations",
        )
        tokens = _optional_nonneg_int(entry.get("tokens"), f"{arm_name}.tokens")
        wall_s = _optional_nonneg_float(
            entry.get("wall_elapsed_s"),
            f"{arm_name}.wall_elapsed_s",
        )
        cum_s = _optional_nonneg_float(
            entry.get("cumulative_call_s"),
            f"{arm_name}.cumulative_call_s",
        )
        parsed[arm_name] = {
            "arm": arm_name,
            "model": model,
            "seed": seed,
            "options_fingerprint": options_fp,
            "correct_relations_total": correct_total,
            "correct_relations_added": added,
            "correct_relations_lost": lost,
            "false_positives": false_positives,
            "duplicates": duplicates,
            "expected_relations": expected,
            "tokens": tokens,
            "wall_elapsed_s": wall_s,
            "cumulative_call_s": cum_s,
        }

    missing = [arm for arm in THREE_DOC_ARMS if arm not in parsed]
    if missing:
        raise ValueError(
            f"three_doc_arms is missing required arm(s): {', '.join(missing)}."
        )

    base = parsed[_THREE_DOC_BASELINE]
    for arm_name in THREE_DOC_ARMS:
        cur = parsed[arm_name]
        if (
            cur["model"] != base["model"]
            or cur["seed"] != base["seed"]
            or cur["options_fingerprint"] != base["options_fingerprint"]
        ):
            raise ValueError(
                f"3doc arm {arm_name!r} violates constant model/seed/options discipline "
                f"relative to {_THREE_DOC_BASELINE!r}."
            )

    metrics_list: list[ThreeDocArmMetrics] = []
    for arm_name in THREE_DOC_ARMS:
        cur = parsed[arm_name]
        added = cur["correct_relations_added"]
        lost = cur["correct_relations_lost"]
        net_delta = added - lost
        if arm_name != _THREE_DOC_BASELINE and (
            base["correct_relations_total"] + net_delta != cur["correct_relations_total"]
        ):
            raise ValueError(
                f"3doc arm {arm_name!r} counts do not reconcile: "
                f"baseline ({base['correct_relations_total']}) + added ({added}) - lost ({lost}) "
                f"!= total ({cur['correct_relations_total']})."
            )
        recall = (
            round(cur["correct_relations_total"] / cur["expected_relations"], 6)
            if cur["expected_relations"] > 0
            else None
        )
        delta_tokens = (
            None
            if (cur["tokens"] is None or base["tokens"] is None)
            else cur["tokens"] - base["tokens"]
        )
        delta_wall = (
            None
            if (cur["wall_elapsed_s"] is None or base["wall_elapsed_s"] is None)
            else round(cur["wall_elapsed_s"] - base["wall_elapsed_s"], 6)
        )
        delta_cum = (
            None
            if (cur["cumulative_call_s"] is None or base["cumulative_call_s"] is None)
            else round(cur["cumulative_call_s"] - base["cumulative_call_s"], 6)
        )

        tok_per_add, tok_status = _cost_per_added_correct(delta_tokens, net_delta)
        sec_per_add, sec_status = _cost_per_added_correct(delta_wall, net_delta)
        cum_per_add, cum_status = _cost_per_added_correct(delta_cum, net_delta)

        metrics_list.append(
            ThreeDocArmMetrics(
                arm=arm_name,
                model=cur["model"],
                seed=cur["seed"],
                options_fingerprint=cur["options_fingerprint"],
                correct_relations_total=cur["correct_relations_total"],
                correct_relations_added=added,
                correct_relations_lost=lost,
                net_correct_delta=net_delta,
                false_positives=cur["false_positives"],
                duplicates=cur["duplicates"],
                expected_relations=cur["expected_relations"],
                recall=recall,
                tokens=cur["tokens"],
                delta_tokens=delta_tokens,
                wall_elapsed_s=cur["wall_elapsed_s"],
                delta_wall_elapsed_s=delta_wall,
                cumulative_call_s=cur["cumulative_call_s"],
                delta_cumulative_call_s=delta_cum,
                tokens_per_added_correct=tok_per_add,
                tokens_per_added_correct_status=tok_status,
                seconds_per_added_correct=sec_per_add,
                seconds_per_added_correct_status=sec_status,
                cumulative_seconds_per_added_correct=cum_per_add,
                cumulative_seconds_per_added_correct_status=cum_status,
            )
        )

    return ThreeDocComparison(
        baseline_arm=_THREE_DOC_BASELINE,
        model=base["model"],
        seed=base["seed"],
        options_fingerprint=base["options_fingerprint"],
        constant_conditions_verified=True,
        arms=tuple(metrics_list),
    )


def build_synthetic_usage_fixtures() -> dict[str, Any]:
    """Return offline synthetic fixtures demonstrating all #1410 invariants.

    ``real_llm_executed`` is always ``False``.  The dataset includes:

    * overlapping concurrent calls (union wall time < cumulative call time),
    * retries, checkpoint resume, and partial failure,
    * an unavailable ``verify_3d`` record (``None``) contrasted against a
      measured-zero ``ttp_select_3f`` record (``0`` / ``0.0``),
    * isolated ``batch_overflow_1408`` (#1408) and
      ``failed_chunk_retry_1511`` (#1511) calls, and
    * a 3-arm ``3doc`` comparison where ``chunks_plus_3doc_current`` has
      ``net_correct_delta == 0`` (``not_measurable``) and
      ``chunks_plus_3doc_cross_chunk_targeted`` has a positive net gain.
    """
    return {
        "schema_version": SCHEMA_VERSION,
        "source": EVALUATION_SOURCE_SYNTHETIC,
        "dataset_version": DEFAULT_SYNTHETIC_DATASET_VERSION,
        "real_llm_executed": False,
        "calls": [
            {
                "report_id": "rep-001",
                "usage": "chunk_extract",
                "logical_call_id": "chunk-1",
                "attempt": 1,
                "status": "ok",
                "provider_call": True,
                "is_retry": False,
                "is_resume": False,
                "start_s": 0.0,
                "end_s": 4.0,
                "wait_s": 0.1,
                "input_tokens": 900,
                "output_tokens": 220,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
            {
                "report_id": "rep-001",
                "usage": "chunk_extract",
                "logical_call_id": "chunk-2",
                "attempt": 1,
                "status": "failed",
                "provider_call": True,
                "is_retry": False,
                "is_resume": False,
                "start_s": 1.0,
                "end_s": 5.0,
                "wait_s": 0.2,
                "input_tokens": 880,
                "output_tokens": 0,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
                "retry_reason": "timeout",
            },
            {
                "report_id": "rep-001",
                "usage": "chunk_extract",
                "logical_call_id": "chunk-2",
                "attempt": 2,
                "status": "ok",
                "provider_call": True,
                "is_retry": True,
                "is_resume": False,
                "start_s": 5.5,
                "end_s": 8.5,
                "wait_s": 0.5,
                "input_tokens": 880,
                "output_tokens": 210,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
                "retry_reason": "timeout",
            },
            {
                "report_id": "rep-001",
                "usage": "chunk_extract",
                "logical_call_id": "chunk-3",
                "attempt": 1,
                "status": "ok",
                "provider_call": False,
                "is_retry": False,
                "is_resume": True,
                "duration_s": 0.0,
                "wait_s": 0.0,
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
            {
                "report_id": "rep-001",
                "usage": "verify_3d",
                "logical_call_id": "verify-1",
                "attempt": 1,
                "status": "not_recorded",
                "provider_call": True,
                "is_retry": False,
                "is_resume": False,
                "start_s": None,
                "end_s": None,
                "duration_s": None,
                "wait_s": None,
                "input_tokens": None,
                "output_tokens": None,
                "total_tokens": None,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
            {
                "report_id": "rep-001",
                "usage": "ttp_select_3f",
                "logical_call_id": "ttp-1",
                "attempt": 1,
                "status": "skipped",
                "provider_call": False,
                "is_retry": False,
                "is_resume": False,
                "duration_s": 0.0,
                "wait_s": 0.0,
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
            {
                "report_id": "rep-001",
                "usage": "doc_pass_3doc",
                "logical_call_id": "doc-1",
                "attempt": 1,
                "status": "degraded",
                "provider_call": True,
                "is_retry": False,
                "is_resume": False,
                "start_s": 9.0,
                "end_s": 12.0,
                "wait_s": 0.1,
                "input_tokens": 1800,
                "output_tokens": 310,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
            {
                "report_id": "rep-001",
                "usage": "batch_overflow_1408",
                "logical_call_id": "overflow-1",
                "attempt": 1,
                "status": "ok",
                "provider_call": True,
                "is_retry": False,
                "is_resume": False,
                "start_s": 12.0,
                "end_s": 14.5,
                "wait_s": 0.1,
                "input_tokens": 600,
                "output_tokens": 150,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
            {
                "report_id": "rep-001",
                "usage": "failed_chunk_retry_1511",
                "logical_call_id": "retry-1511-1",
                "attempt": 1,
                "status": "ok",
                "provider_call": True,
                "is_retry": True,
                "is_resume": False,
                "start_s": 14.5,
                "end_s": 16.0,
                "wait_s": 0.3,
                "input_tokens": 420,
                "output_tokens": 90,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
                "retry_reason": "empty_output",
            },
            {
                "report_id": "rep-002",
                "usage": "chunk_extract",
                "logical_call_id": "chunk-1",
                "attempt": 1,
                "status": "ok",
                "provider_call": True,
                "is_retry": False,
                "is_resume": False,
                "start_s": 0.0,
                "end_s": 3.0,
                "wait_s": 0.0,
                "input_tokens": 750,
                "output_tokens": 180,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
            {
                "report_id": "rep-002",
                "usage": "verify_3d",
                "logical_call_id": "verify-1",
                "attempt": 1,
                "status": "ok",
                "provider_call": True,
                "is_retry": False,
                "is_resume": False,
                "start_s": 3.0,
                "end_s": 4.5,
                "wait_s": 0.1,
                "input_tokens": 400,
                "output_tokens": 110,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
            {
                "report_id": "rep-002",
                "usage": "ttp_select_3f",
                "logical_call_id": "ttp-1",
                "attempt": 1,
                "status": "ok",
                "provider_call": True,
                "is_retry": False,
                "is_resume": False,
                "start_s": 3.5,
                "end_s": 5.5,
                "wait_s": 0.1,
                "input_tokens": 520,
                "output_tokens": 130,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
            {
                "report_id": "rep-002",
                "usage": "doc_pass_3doc",
                "logical_call_id": "doc-1",
                "attempt": 1,
                "status": "ok",
                "provider_call": True,
                "is_retry": False,
                "is_resume": False,
                "start_s": 5.5,
                "end_s": 7.5,
                "wait_s": 0.0,
                "input_tokens": 1200,
                "output_tokens": 240,
                "provider": "vllm",
                "model": "synthetic-qwen-local",
            },
        ],
        "three_doc_arms": [
            {
                "arm": "chunks_only",
                "model": "synthetic-qwen-local",
                "seed": 42,
                "options_fingerprint": "temp:0.0/schema:json/max_out:2048",
                "correct_relations_total": 20,
                "correct_relations_added": 0,
                "correct_relations_lost": 0,
                "false_positives": 3,
                "duplicates": 1,
                "expected_relations": 30,
                "tokens": 12000,
                "wall_elapsed_s": 18.0,
                "cumulative_call_s": 26.0,
            },
            {
                "arm": "chunks_plus_3doc_current",
                "model": "synthetic-qwen-local",
                "seed": 42,
                "options_fingerprint": "temp:0.0/schema:json/max_out:2048",
                "correct_relations_total": 20,
                "correct_relations_added": 1,
                "correct_relations_lost": 1,
                "false_positives": 6,
                "duplicates": 3,
                "expected_relations": 30,
                "tokens": 17500,
                "wall_elapsed_s": 25.5,
                "cumulative_call_s": 33.5,
            },
            {
                "arm": "chunks_plus_3doc_cross_chunk_targeted",
                "model": "synthetic-qwen-local",
                "seed": 42,
                "options_fingerprint": "temp:0.0/schema:json/max_out:2048",
                "correct_relations_total": 24,
                "correct_relations_added": 4,
                "correct_relations_lost": 0,
                "false_positives": 4,
                "duplicates": 1,
                "expected_relations": 30,
                "tokens": 15200,
                "wall_elapsed_s": 22.0,
                "cumulative_call_s": 30.0,
            },
        ],
    }


def load_usage_eval_input(path: str | Path) -> dict[str, Any]:
    """Load and parse a JSON usage/3doc evaluation input file."""
    input_path = Path(path)
    raw = json.loads(input_path.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError("Input JSON payload must be an object.")
    return dict(raw)


def evaluate_usage_and_3doc(payload: Mapping[str, Any] | None = None) -> UsageEvalResult:
    """Evaluate per-usage LLM accounting and optional 3-arm ``3doc`` comparison."""
    data: Mapping[str, Any] = build_synthetic_usage_fixtures() if payload is None else payload
    if not isinstance(data, Mapping):
        raise ValueError("Evaluation payload must be a mapping.")
    unexpected = sorted(set(data.keys()) - ALLOWED_PAYLOAD_KEYS)
    if unexpected:
        raise ValueError(
            f"Disallowed top-level payload key(s): {', '.join(repr(k) for k in unexpected)}."
        )

    raw_calls = data.get("calls")
    if not isinstance(raw_calls, Sequence) or isinstance(raw_calls, (str, bytes)):
        raise ValueError("payload['calls'] must be a list of call record objects.")
    calls = tuple(validate_call_record_mapping(item) for item in raw_calls)

    reports, by_usage, core_total, isolated_total, total = reconcile_usage_records(calls)

    raw_arms = data.get("three_doc_arms")
    three_doc: ThreeDocComparison | None = None
    if raw_arms is not None:
        three_doc = evaluate_three_doc_arms(raw_arms)

    raw_source = data.get("source")
    source = (
        EVALUATION_SOURCE_SYNTHETIC
        if payload is None
        else (
            _require_bounded_str(raw_source, "source")
            if raw_source is not None
            else EVALUATION_SOURCE_INPUT
        )
    )
    raw_version = data.get("dataset_version")
    dataset_version = (
        _require_bounded_str(raw_version, "dataset_version")
        if raw_version is not None
        else (DEFAULT_SYNTHETIC_DATASET_VERSION if payload is None else "external-input")
    )
    real_llm_executed = _require_bool(
        data.get("real_llm_executed", False),
        "real_llm_executed",
    )

    raw_limits = data.get("limitations")
    if raw_limits is None:
        limitations = DEFAULT_LIMITATIONS
    elif isinstance(raw_limits, Sequence) and not isinstance(raw_limits, (str, bytes)):
        limitations = tuple(str(item) for item in raw_limits)
    else:
        raise ValueError("limitations must be a list of strings.")

    return UsageEvalResult(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        source=source,
        dataset_version=dataset_version,
        real_llm_executed=real_llm_executed,
        defaults_modified=False,
        reports=reports,
        by_usage=by_usage,
        core_total=core_total,
        isolated_total=isolated_total,
        total=total,
        three_doc_comparison=three_doc,
        unavailable_summary=total.unavailable_counts,
        limitations=limitations,
    )


def run_usage_eval(input_path: str | Path | None = None) -> UsageEvalResult:
    """Run the accounting and ``3doc`` harness from synthetic fixtures or a JSON path."""
    if input_path is None:
        return evaluate_usage_and_3doc(None)
    return evaluate_usage_and_3doc(load_usage_eval_input(input_path))


def _fmt_num(value: int | float | None, *, unit: str = "") -> str:
    """Format a numeric metric preserving ``None`` as ``unavailable`` and ``0`` as ``0``."""
    if value is None:
        return "unavailable"
    if isinstance(value, float):
        text = f"{value:.4g}"
    else:
        text = str(value)
    return f"{text}{unit}"


def render_markdown_report(result: UsageEvalResult) -> str:
    """Render a :class:`UsageEvalResult` as a human-readable Markdown report."""
    lines: list[str] = [
        "# Per-Usage LLM Cost Accounting and 3doc Evaluation (#1410)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Evaluator:** `{result.evaluator_version}`",
        f"- **Source:** `{result.source}` (`{result.dataset_version}`)",
        f"- **Real LLM executed:** `{str(result.real_llm_executed).lower()}`",
        f"- **Defaults modified:** `{str(result.defaults_modified).lower()}`",
        "",
        "## Per-Usage Rollup",
        "",
        (
            "| Usage | Scope | Status | Logical | Provider | Retries | Failures | "
            "Resumes | Wait (s) | Wall (s) | Cumulative (s) | Input tok | Output tok | "
            "Total tok | Unavailable |"
        ),
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for entry in (*result.by_usage, result.core_total, result.isolated_total, result.total):
        unavail_total = sum(count for _, count in entry.unavailable_counts)
        lines.append(
            f"| `{entry.label}` | `{entry.scope}` | `{entry.outcome_status}` | "
            f"{entry.logical_calls} | {entry.provider_calls} | {entry.retries} | "
            f"{entry.failures} | {entry.resumes} | {_fmt_num(entry.wait_s)} | "
            f"{_fmt_num(entry.wall_elapsed_s)} | {_fmt_num(entry.cumulative_call_s)} | "
            f"{_fmt_num(entry.input_tokens)} | {_fmt_num(entry.output_tokens)} | "
            f"{_fmt_num(entry.total_tokens)} | {unavail_total} |"
        )

    lines.extend(
        [
            "",
            "## Unavailable Metric Counts (Never Coerced to Zero)",
            "",
            "| Metric | Unavailable observations |",
            "|---|---:|",
        ]
    )
    for key, count in result.unavailable_summary:
        lines.append(f"| `{key}` | {count} |")

    if result.three_doc_comparison is not None:
        comp = result.three_doc_comparison
        lines.extend(
            [
                "",
                "## Controlled 3-Arm 3doc Net Contribution",
                "",
                (
                    f"Constant conditions verified: `{str(comp.constant_conditions_verified).lower()}` "
                    f"(model=`{comp.model}`, seed=`{comp.seed}`, "
                    f"options=`{comp.options_fingerprint}`)."
                ),
                "",
                (
                    "| Arm | Total | Added | Lost | Net delta | FP | Duplicates | Recall | "
                    "Tokens | Δ Tokens | Wall (s) | Δ Wall (s) | Tok / added | Sec / added |"
                ),
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for arm in comp.arms:
            tok_add = (
                "not_measurable"
                if arm.tokens_per_added_correct_status != "measured"
                else _fmt_num(arm.tokens_per_added_correct)
            )
            sec_add = (
                "not_measurable"
                if arm.seconds_per_added_correct_status != "measured"
                else _fmt_num(arm.seconds_per_added_correct)
            )
            lines.append(
                f"| `{arm.arm}` | {arm.correct_relations_total} | "
                f"{arm.correct_relations_added} | {arm.correct_relations_lost} | "
                f"{arm.net_correct_delta} | {arm.false_positives} | {arm.duplicates} | "
                f"{_fmt_num(arm.recall)} | {_fmt_num(arm.tokens)} | "
                f"{_fmt_num(arm.delta_tokens)} | {_fmt_num(arm.wall_elapsed_s)} | "
                f"{_fmt_num(arm.delta_wall_elapsed_s)} | {tok_add} | {sec_add} |"
            )

    lines.extend(["", "## Limitations", ""])
    for note in result.limitations:
        lines.append(f"- {note}")

    return "\n".join(lines) + "\n"
