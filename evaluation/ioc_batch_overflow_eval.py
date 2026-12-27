# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone evaluation harness for IoC cap-30 overflow batching (#1408).

Compares three controlled arms at constant configuration without modifying
``pipeline/*``, ``api/*``, or live defaults:

1. ``baseline_cap_30`` — enforces the legacy 30-value input cap and records
   every excess observable under ``input_cap_30_omitted``.
2. ``layout_evidence_1144`` — isolates deterministic row and header links
   supported by ``#1144`` across the full observable list before adding any
   LLM batch calls.
3. ``bounded_overflow_batches`` — keeps all ``#1144`` layout-isolated links
   and runs canonical, budget-bounded complementary batches strictly for
   remaining unresolved observables, preserving per-batch provenance and
   evidence.

Design invariants:

- **No batch-co-occurrence-only links.** Sharing a batch with a threat never
  emits an ``indicates`` relation without explicit ``row``, ``header``, or
  ``quote`` evidence.
- **Observable role guard.** Observables marked ``benign``, ``victim``, or
  ``neutralized`` are excluded from malicious ``indicates`` links.
- **Bounded cost and unanswered batches.** Per-report call, token, and timeout
  budgets (``max_calls``, ``max_tokens``, ``timeout_budget_s``) refuse excess
  batches explicitly; unanswered batches and omitted observables are tracked
  without silent drops.
- **Separation from ``#1148`` output truncation.** Input cap-30 omissions
  (``input_cap_30_omitted``) and Stage-3 output cut-offs
  (``output_cutoff_1148``) are counted in disjoint fields and never
  double-counted.
- **Permutation invariance (``#1393``).** Evaluates relation-set stability
  across multiple observable orderings (``original``, ``reversed``, and
  deterministic shuffled orderings).
- **``#1410`` consumer counters.** Exports bounded, privacy-safe isolated
  usage records with ``usage="batch_overflow_1408"``.

Pure standard library; no real LLM calls are executed by this module.
"""
from __future__ import annotations

import json
import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-ioc-batch-overflow-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"

INPUT_CAP_30 = 30
DEFAULT_BATCH_SIZE = 15
DEFAULT_MAX_CALLS = 6
DEFAULT_MAX_TOKENS = 12000
DEFAULT_TIMEOUT_BUDGET_S = 60.0
DEFAULT_PER_BATCH_TIMEOUT_S = 12.0
DEFAULT_PERMUTATION_SEED = 1408
DEFAULT_TOKENS_PER_ITEM_IN = 120
DEFAULT_TOKENS_OVERHEAD_PER_BATCH = 200
DEFAULT_TOKENS_PER_ITEM_OUT = 45
MAX_INPUT_BYTES = 50 * 1024 * 1024

ARM_BASELINE_CAP_30 = "baseline_cap_30"
ARM_LAYOUT_EVIDENCE_1144 = "layout_evidence_1144"
ARM_BOUNDED_OVERFLOW_BATCHES = "bounded_overflow_batches"
ARMS: tuple[str, ...] = (
    ARM_BASELINE_CAP_30,
    ARM_LAYOUT_EVIDENCE_1144,
    ARM_BOUNDED_OVERFLOW_BATCHES,
)

ROLE_MALICIOUS = "malicious"
ROLE_BENIGN = "benign"
ROLE_VICTIM = "victim"
ROLE_NEUTRALIZED = "neutralized"
ROLE_UNKNOWN = "unknown"
OBSERVABLE_ROLES: tuple[str, ...] = (
    ROLE_MALICIOUS,
    ROLE_BENIGN,
    ROLE_VICTIM,
    ROLE_NEUTRALIZED,
    ROLE_UNKNOWN,
)
_OBSERVABLE_ROLE_SET: frozenset[str] = frozenset(OBSERVABLE_ROLES)
EXCLUDED_MALICIOUS_ROLES: frozenset[str] = frozenset(
    {ROLE_BENIGN, ROLE_VICTIM, ROLE_NEUTRALIZED}
)

IOC_TYPES: tuple[str, ...] = ("ipv4", "domain", "url", "sha256")
_IOC_TYPE_SET: frozenset[str] = frozenset(IOC_TYPES)

EVIDENCE_BASES: tuple[str, ...] = ("row", "header", "quote")
_EVIDENCE_BASIS_SET: frozenset[str] = frozenset(EVIDENCE_BASES)

CUTOFF_CAUSES_1148: tuple[str, ...] = ("response_too_long", "looping_response")
_CUTOFF_CAUSE_SET: frozenset[str] = frozenset(CUTOFF_CAUSES_1148)

CALL_SCOPES: tuple[str, ...] = ("chunk", "document")
_CALL_SCOPE_SET: frozenset[str] = frozenset(CALL_SCOPES)

USAGE_BATCH_OVERFLOW_1408 = "batch_overflow_1408"

REASON_INPUT_CAP_30_OMITTED = "input_cap_30_omitted"
REASON_OUTPUT_CUTOFF_1148 = "output_cutoff_1148"
REASON_BATCH_COOCCURRENCE_ONLY = "batch_cooccurrence_only"
REASON_ROLE_EXCLUDED = "role_excluded"
REASON_NO_EXPLICIT_EVIDENCE = "no_explicit_evidence"
REASON_BUDGET_MAX_CALLS = "budget_max_calls"
REASON_BUDGET_MAX_TOKENS = "budget_max_tokens"
REASON_BUDGET_TIMEOUT = "budget_timeout"
REASON_BATCH_UNANSWERED = "batch_unanswered"

BATCH_STATUS_OK = "ok"
BATCH_STATUS_FAILED = "failed"
BATCH_STATUS_SKIPPED = "skipped"


def _is_real_int(value: Any) -> bool:
    """Return True when value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_real_number(value: Any) -> bool:
    """Return True when value is a finite int/float and not a bool."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _require_nonempty_str(value: Any, field_name: str) -> str:
    """Validate and return a non-empty stripped string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _optional_nonempty_str(value: Any, field_name: str) -> str | None:
    """Validate an optional string, returning None when omitted or None."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string or None.")
    stripped = value.strip()
    return stripped or None


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    """Compute precision, recall, and F1 with explicit None for zero denominators."""
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    elif precision == 0.0 or recall == 0.0:
        f1 = 0.0
    else:
        f1 = None
    return precision, recall, f1


@dataclass(frozen=True)
class OverflowBudget:
    """Per-report call, token, and timeout budgets for overflow batching."""

    input_cap: int = INPUT_CAP_30
    batch_size: int = DEFAULT_BATCH_SIZE
    max_calls: int = DEFAULT_MAX_CALLS
    max_tokens: int = DEFAULT_MAX_TOKENS
    timeout_budget_s: float = DEFAULT_TIMEOUT_BUDGET_S
    per_batch_timeout_s: float = DEFAULT_PER_BATCH_TIMEOUT_S
    tokens_per_item_in: int = DEFAULT_TOKENS_PER_ITEM_IN
    tokens_overhead_per_batch: int = DEFAULT_TOKENS_OVERHEAD_PER_BATCH
    tokens_per_item_out: int = DEFAULT_TOKENS_PER_ITEM_OUT

    def __post_init__(self) -> None:
        """Validate all numeric budget fields and reject invalid values."""
        for name, val in (
            ("input_cap", self.input_cap),
            ("batch_size", self.batch_size),
        ):
            if not _is_real_int(val) or val < 1:
                raise ValueError(f"{name} must be an integer >= 1.")
        for name, val in (
            ("max_calls", self.max_calls),
            ("max_tokens", self.max_tokens),
            ("tokens_per_item_in", self.tokens_per_item_in),
            ("tokens_overhead_per_batch", self.tokens_overhead_per_batch),
            ("tokens_per_item_out", self.tokens_per_item_out),
        ):
            if not _is_real_int(val) or val < 0:
                raise ValueError(f"{name} must be an integer >= 0.")
        for name, fval in (
            ("timeout_budget_s", self.timeout_budget_s),
            ("per_batch_timeout_s", self.per_batch_timeout_s),
        ):
            if not _is_real_number(fval) or float(fval) < 0.0:
                raise ValueError(f"{name} must be a non-negative finite number.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this budget configuration to a JSON-safe dictionary."""
        return {
            "input_cap": self.input_cap,
            "batch_size": self.batch_size,
            "max_calls": self.max_calls,
            "max_tokens": self.max_tokens,
            "timeout_budget_s": self.timeout_budget_s,
            "per_batch_timeout_s": self.per_batch_timeout_s,
            "tokens_per_item_in": self.tokens_per_item_in,
            "tokens_overhead_per_batch": self.tokens_overhead_per_batch,
            "tokens_per_item_out": self.tokens_per_item_out,
        }


@dataclass(frozen=True)
class ObservableRecord:
    """Single IoC observable with optional layout, quote, and role annotations."""

    value: str
    ioc_type: str
    role: str = ROLE_MALICIOUS
    row_threat: str | None = None
    header_threat: str | None = None
    ambiguous_threats: tuple[str, ...] = ()
    evidence_quote: str | None = None
    batch_only_threat: str | None = None
    model_response_threat: str | None = None
    batch_unanswered: bool = False
    expected_threat: str | None = None
    source_line: int | None = None

    def __post_init__(self) -> None:
        """Validate observable fields, role taxonomy, and threat labels."""
        _require_nonempty_str(self.value, "value")
        if self.ioc_type not in _IOC_TYPE_SET:
            raise ValueError(
                f"Unknown ioc_type {self.ioc_type!r}; allowed: {', '.join(IOC_TYPES)}."
            )
        if self.role not in _OBSERVABLE_ROLE_SET:
            raise ValueError(
                f"Unknown role {self.role!r}; allowed: {', '.join(OBSERVABLE_ROLES)}."
            )
        if not isinstance(self.batch_unanswered, bool):
            raise ValueError("batch_unanswered must be a boolean.")
        if self.source_line is not None and (
            not _is_real_int(self.source_line) or self.source_line < 1
        ):
            raise ValueError("source_line must be an integer >= 1 or None.")
        for name, val in (
            ("row_threat", self.row_threat),
            ("header_threat", self.header_threat),
            ("evidence_quote", self.evidence_quote),
            ("batch_only_threat", self.batch_only_threat),
            ("model_response_threat", self.model_response_threat),
            ("expected_threat", self.expected_threat),
        ):
            _optional_nonempty_str(val, name)
        for candidate in self.ambiguous_threats:
            _require_nonempty_str(candidate, "ambiguous_threats[]")

    def canonical_sort_key(self) -> tuple[str, str, str]:
        """Return an order-independent sort key for deterministic batching."""
        return (self.ioc_type, self.value, self.role)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this observable record to a JSON-safe dictionary."""
        return {
            "value": self.value,
            "ioc_type": self.ioc_type,
            "role": self.role,
            "row_threat": self.row_threat,
            "header_threat": self.header_threat,
            "ambiguous_threats": list(self.ambiguous_threats),
            "evidence_quote": self.evidence_quote,
            "batch_only_threat": self.batch_only_threat,
            "model_response_threat": self.model_response_threat,
            "batch_unanswered": self.batch_unanswered,
            "expected_threat": self.expected_threat,
            "source_line": self.source_line,
        }


@dataclass(frozen=True)
class OutputCutoffWitness:
    """Separate witness representing a ``#1148`` Stage-3 output cut-off."""

    call_id: str
    call_scope: str
    cause: str
    note: str = ""

    def __post_init__(self) -> None:
        """Validate ``#1148`` witness identifiers, scope, and cause."""
        _require_nonempty_str(self.call_id, "call_id")
        if self.call_scope not in _CALL_SCOPE_SET:
            raise ValueError(
                f"Unknown call_scope {self.call_scope!r}; allowed: {', '.join(CALL_SCOPES)}."
            )
        if self.cause not in _CUTOFF_CAUSE_SET:
            raise ValueError(
                f"Unknown cause {self.cause!r}; allowed: {', '.join(CUTOFF_CAUSES_1148)}."
            )
        if not isinstance(self.note, str):
            raise ValueError("note must be a string.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ``#1148`` output cut-off witness to a dictionary."""
        return {
            "call_id": self.call_id,
            "call_scope": self.call_scope,
            "cause": self.cause,
            "note": self.note,
            "bucket": REASON_OUTPUT_CUTOFF_1148,
        }


@dataclass(frozen=True)
class OverflowFixtureReport:
    """One synthetic or replayed report for overflow evaluation."""

    report_id: str
    description: str
    observables: tuple[ObservableRecord, ...]
    output_cutoff_witnesses: tuple[OutputCutoffWitness, ...] = ()
    budget: OverflowBudget | None = None
    split: str = "synthetic"

    def __post_init__(self) -> None:
        """Validate report metadata and non-empty observable sequence."""
        _require_nonempty_str(self.report_id, "report_id")
        _require_nonempty_str(self.description, "description")
        _require_nonempty_str(self.split, "split")
        if not self.observables:
            raise ValueError("observables must contain at least one ObservableRecord.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this report fixture to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "description": self.description,
            "split": self.split,
            "observable_count": len(self.observables),
            "observables": [obs.to_dict() for obs in self.observables],
            "output_cutoff_witnesses": [w.to_dict() for w in self.output_cutoff_witnesses],
            "budget": self.budget.to_dict() if self.budget is not None else None,
        }


@dataclass(frozen=True)
class EmittedRelation:
    """One emitted ``indicates`` relation backed by explicit evidence."""

    value: str
    ioc_type: str
    threat: str
    evidence_basis: str
    evidence_text: str
    provenance_arm: str
    batch_id: str | None = None
    source_line: int | None = None

    def __post_init__(self) -> None:
        """Enforce explicit non-empty evidence basis and text."""
        _require_nonempty_str(self.value, "value")
        _require_nonempty_str(self.threat, "threat")
        if self.evidence_basis not in _EVIDENCE_BASIS_SET:
            raise ValueError(
                f"evidence_basis must be one of {EVIDENCE_BASES}, got {self.evidence_basis!r}."
            )
        _require_nonempty_str(self.evidence_text, "evidence_text")
        _require_nonempty_str(self.provenance_arm, "provenance_arm")

    def canonical_key(self) -> tuple[str, str, str]:
        """Return the deduplication key ``(value, ioc_type, threat)``."""
        return (self.value, self.ioc_type, self.threat)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this emitted relation to a JSON-safe dictionary."""
        return {
            "value": self.value,
            "ioc_type": self.ioc_type,
            "threat": self.threat,
            "evidence_basis": self.evidence_basis,
            "evidence_text": self.evidence_text,
            "provenance_arm": self.provenance_arm,
            "batch_id": self.batch_id,
            "source_line": self.source_line,
        }


@dataclass(frozen=True)
class RejectedCandidate:
    """Candidate observable or link rejected or omitted with an explicit reason."""

    value: str
    ioc_type: str
    threat: str | None
    reason: str
    batch_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this rejection record to a JSON-safe dictionary."""
        return {
            "value": self.value,
            "ioc_type": self.ioc_type,
            "threat": self.threat,
            "reason": self.reason,
            "batch_id": self.batch_id,
        }


@dataclass(frozen=True)
class BatchTrace:
    """Provenance and cost trace for one simulated LLM batch call."""

    batch_id: str
    report_id: str
    arm: str
    status: str
    item_values: tuple[str, ...]
    start_s: float
    end_s: float
    duration_s: float
    input_tokens: int
    output_tokens: int
    total_tokens: int
    split: str = "synthetic"
    reason: str | None = None

    def to_usage_call_record_1410(self) -> dict[str, Any]:
        """Export a bounded ``#1410``-compatible call record dictionary."""
        provider_call = self.status in {BATCH_STATUS_OK, BATCH_STATUS_FAILED}
        return {
            "report_id": self.report_id,
            "usage": USAGE_BATCH_OVERFLOW_1408,
            "scope": "isolated",
            "logical_call_id": self.batch_id,
            "attempt": 1,
            "status": self.status,
            "provider_call": provider_call,
            "is_retry": False,
            "is_resume": False,
            "start_s": self.start_s,
            "end_s": self.end_s,
            "duration_s": self.duration_s,
            "wait_s": 0.0,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "provider": "synthetic_offline",
            "model": "none",
            "retry_reason": self.reason,
            "dimensions": {
                "usage": USAGE_BATCH_OVERFLOW_1408,
                "scope": "isolated",
                "arm": self.arm,
                "status": self.status,
                "split": self.split,
            },
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize this batch trace to a JSON-safe dictionary."""
        return {
            "batch_id": self.batch_id,
            "report_id": self.report_id,
            "arm": self.arm,
            "status": self.status,
            "item_count": len(self.item_values),
            "item_values": list(self.item_values),
            "start_s": self.start_s,
            "end_s": self.end_s,
            "duration_s": self.duration_s,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ArmReportResult:
    """Evaluation outcome of one arm on one report."""

    report_id: str
    arm: str
    input_ioc_count: int
    gold_relation_count: int
    emitted_relations: tuple[EmittedRelation, ...]
    rejected_candidates: tuple[RejectedCandidate, ...]
    omitted_iocs: tuple[str, ...]
    input_cap_30_omitted_count: int
    output_cutoff_1148_count: int
    output_cutoff_1148_witnesses: tuple[OutputCutoffWitness, ...]
    batch_traces: tuple[BatchTrace, ...]
    unanswered_batches: tuple[str, ...]
    budget_refused_batches: tuple[str, ...]
    llm_calls_used: int
    tokens_used: int
    elapsed_s: float
    layout_isolated_count: int
    batch_cooccurrence_rejected_count: int
    role_excluded_count: int
    deduplicated_drop_count: int
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float | None
    recall: float | None
    f1: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-report arm result to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "arm": self.arm,
            "input_ioc_count": self.input_ioc_count,
            "gold_relation_count": self.gold_relation_count,
            "emitted_relations": [rel.to_dict() for rel in self.emitted_relations],
            "rejected_candidates": [rej.to_dict() for rej in self.rejected_candidates],
            "omitted_iocs": list(self.omitted_iocs),
            "input_cap_30_omitted_count": self.input_cap_30_omitted_count,
            "output_cutoff_1148_count": self.output_cutoff_1148_count,
            "output_cutoff_1148_witnesses": [
                w.to_dict() for w in self.output_cutoff_1148_witnesses
            ],
            "batch_traces": [bt.to_dict() for bt in self.batch_traces],
            "unanswered_batches": list(self.unanswered_batches),
            "budget_refused_batches": list(self.budget_refused_batches),
            "llm_calls_used": self.llm_calls_used,
            "tokens_used": self.tokens_used,
            "elapsed_s": self.elapsed_s,
            "layout_isolated_count": self.layout_isolated_count,
            "batch_cooccurrence_rejected_count": self.batch_cooccurrence_rejected_count,
            "role_excluded_count": self.role_excluded_count,
            "deduplicated_drop_count": self.deduplicated_drop_count,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class PermutationCheckResult:
    """Relation-set invariance check across multiple observable orderings (#1393)."""

    report_id: str
    arm: str
    ordering_names: tuple[str, ...]
    seed: int
    relation_counts: tuple[int, ...]
    symmetric_difference_count: int
    is_invariant: bool
    differing_orderings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this permutation invariance check to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "arm": self.arm,
            "ordering_names": list(self.ordering_names),
            "seed": self.seed,
            "relation_counts": list(self.relation_counts),
            "symmetric_difference_count": self.symmetric_difference_count,
            "is_invariant": self.is_invariant,
            "differing_orderings": list(self.differing_orderings),
        }


@dataclass(frozen=True)
class ArmAggregateMetrics:
    """Micro-aggregated metrics for one arm across all evaluated reports."""

    arm: str
    report_count: int
    total_input_iocs: int
    total_gold_relations: int
    total_emitted_relations: int
    total_true_positives: int
    total_false_positives: int
    total_false_negatives: int
    micro_precision: float | None
    micro_recall: float | None
    micro_f1: float | None
    total_input_cap_30_omitted: int
    total_output_cutoff_1148: int
    total_unanswered_batches: int
    total_budget_refused_batches: int
    total_llm_calls: int
    total_tokens: int
    total_elapsed_s: float
    total_layout_isolated: int
    total_batch_cooccurrence_rejected: int
    total_role_excluded: int
    total_deduplicated_drops: int
    invariant_report_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize these aggregate arm metrics to a JSON-safe dictionary."""
        return {
            "arm": self.arm,
            "report_count": self.report_count,
            "total_input_iocs": self.total_input_iocs,
            "total_gold_relations": self.total_gold_relations,
            "total_emitted_relations": self.total_emitted_relations,
            "total_true_positives": self.total_true_positives,
            "total_false_positives": self.total_false_positives,
            "total_false_negatives": self.total_false_negatives,
            "micro_precision": self.micro_precision,
            "micro_recall": self.micro_recall,
            "micro_f1": self.micro_f1,
            "total_input_cap_30_omitted": self.total_input_cap_30_omitted,
            "total_output_cutoff_1148": self.total_output_cutoff_1148,
            "total_unanswered_batches": self.total_unanswered_batches,
            "total_budget_refused_batches": self.total_budget_refused_batches,
            "total_llm_calls": self.total_llm_calls,
            "total_tokens": self.total_tokens,
            "total_elapsed_s": self.total_elapsed_s,
            "total_layout_isolated": self.total_layout_isolated,
            "total_batch_cooccurrence_rejected": self.total_batch_cooccurrence_rejected,
            "total_role_excluded": self.total_role_excluded,
            "total_deduplicated_drops": self.total_deduplicated_drops,
            "invariant_report_count": self.invariant_report_count,
        }


@dataclass(frozen=True)
class OverflowEvalResult:
    """Top-level evaluation result across arms, reports, and permutations."""

    schema_version: str
    source: str
    real_llm_executed: bool
    input_cap: int
    permutation_seed: int
    budget: OverflowBudget
    reports: tuple[ArmReportResult, ...]
    aggregates: tuple[ArmAggregateMetrics, ...]
    permutation_checks: tuple[PermutationCheckResult, ...]
    limitations: tuple[str, ...]

    def to_usage_counters_1410(self) -> dict[str, Any]:
        """Export ``#1410``-compatible bounded batch overflow counters.

        All simulated batch calls carry ``usage="batch_overflow_1408"`` and
        ``scope="isolated"`` so ``#1458`` and ``#1435`` keep overflow batching
        strictly separate from core pipeline usage.
        """
        calls: list[dict[str, Any]] = []
        by_arm: dict[str, dict[str, int | float]] = {}
        for report_res in self.reports:
            arm_entry = by_arm.setdefault(
                report_res.arm,
                {
                    "provider_calls": 0,
                    "skipped_budget_calls": 0,
                    "unanswered_batches": 0,
                    "tokens": 0,
                    "elapsed_s": 0.0,
                    "input_cap_30_omitted": 0,
                    "output_cutoff_1148": 0,
                },
            )
            for trace in report_res.batch_traces:
                calls.append(trace.to_usage_call_record_1410())
                if trace.status in {BATCH_STATUS_OK, BATCH_STATUS_FAILED}:
                    arm_entry["provider_calls"] += 1
                elif trace.status == BATCH_STATUS_SKIPPED:
                    arm_entry["skipped_budget_calls"] += 1
                arm_entry["tokens"] += trace.total_tokens
                arm_entry["elapsed_s"] = round(
                    float(arm_entry["elapsed_s"]) + trace.duration_s, 4
                )
            arm_entry["unanswered_batches"] += len(report_res.unanswered_batches)
            arm_entry["input_cap_30_omitted"] += report_res.input_cap_30_omitted_count
            arm_entry["output_cutoff_1148"] += report_res.output_cutoff_1148_count

        return {
            "schema_version": SCHEMA_VERSION,
            "usage": USAGE_BATCH_OVERFLOW_1408,
            "scope": "isolated",
            "real_llm_executed": self.real_llm_executed,
            "by_arm": by_arm,
            "calls": calls,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation result to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "input_cap": self.input_cap,
            "permutation_seed": self.permutation_seed,
            "budget": self.budget.to_dict(),
            "aggregates": [agg.to_dict() for agg in self.aggregates],
            "reports": [rep.to_dict() for rep in self.reports],
            "permutation_checks": [pc.to_dict() for pc in self.permutation_checks],
            "usage_counters_1410": self.to_usage_counters_1410(),
            "limitations": list(self.limitations),
        }


def _gold_relation_keys(observables: Sequence[ObservableRecord]) -> set[tuple[str, str, str]]:
    """Collect deduplicated gold ``indicates`` keys respecting observable roles."""
    keys: set[tuple[str, str, str]] = set()
    for obs in observables:
        if obs.expected_threat is None:
            continue
        if obs.role in EXCLUDED_MALICIOUS_ROLES:
            continue
        keys.add((obs.value, obs.ioc_type, obs.expected_threat))
    return keys


def _try_emit_layout_relation(
    obs: ObservableRecord,
    arm: str,
) -> EmittedRelation | None:
    """Return an ``EmittedRelation`` when ``#1144`` row or header evidence isolates it."""
    if obs.row_threat is not None:
        return EmittedRelation(
            value=obs.value,
            ioc_type=obs.ioc_type,
            threat=obs.row_threat,
            evidence_basis="row",
            evidence_text=f"table_row:{obs.row_threat}",
            provenance_arm=arm,
            batch_id=None,
            source_line=obs.source_line,
        )
    if obs.header_threat is not None:
        return EmittedRelation(
            value=obs.value,
            ioc_type=obs.ioc_type,
            threat=obs.header_threat,
            evidence_basis="header",
            evidence_text=f"section_header:{obs.header_threat}",
            provenance_arm=arm,
            batch_id=None,
            source_line=obs.source_line,
        )
    return None


def _estimate_batch_tokens(item_count: int, budget: OverflowBudget) -> tuple[int, int, int]:
    """Return ``(input_tokens, output_tokens, total_tokens)`` for a batch size."""
    input_tokens = budget.tokens_overhead_per_batch + item_count * budget.tokens_per_item_in
    output_tokens = item_count * budget.tokens_per_item_out
    return input_tokens, output_tokens, input_tokens + output_tokens


def _finalize_arm_report(
    report: OverflowFixtureReport,
    arm: str,
    emitted_raw: list[EmittedRelation],
    rejected: list[RejectedCandidate],
    omitted_iocs: list[str],
    batch_traces: list[BatchTrace],
    unanswered_batches: list[str],
    budget_refused_batches: list[str],
    llm_calls_used: int,
    tokens_used: int,
    elapsed_s: float,
    layout_isolated_count: int,
    batch_cooccurrence_rejected_count: int,
    role_excluded_count: int,
) -> ArmReportResult:
    """Deduplicate relations, score against gold keys, and build ArmReportResult."""
    seen_keys: set[tuple[str, str, str]] = set()
    emitted_dedup: list[EmittedRelation] = []
    dedup_drops = 0
    for rel in emitted_raw:
        key = rel.canonical_key()
        if key in seen_keys:
            dedup_drops += 1
            continue
        seen_keys.add(key)
        emitted_dedup.append(rel)

    emitted_dedup.sort(key=lambda r: (r.ioc_type, r.value, r.threat))
    gold_keys = _gold_relation_keys(report.observables)
    tp = len(seen_keys & gold_keys)
    fp = len(seen_keys - gold_keys)
    fn = len(gold_keys - seen_keys)
    precision, recall, f1 = _compute_prf(tp, fp, fn)

    cap_30_omitted = sum(
        1 for rej in rejected if rej.reason == REASON_INPUT_CAP_30_OMITTED
    )
    cutoff_witnesses = report.output_cutoff_witnesses

    return ArmReportResult(
        report_id=report.report_id,
        arm=arm,
        input_ioc_count=len(report.observables),
        gold_relation_count=len(gold_keys),
        emitted_relations=tuple(emitted_dedup),
        rejected_candidates=tuple(rejected),
        omitted_iocs=tuple(omitted_iocs),
        input_cap_30_omitted_count=cap_30_omitted,
        output_cutoff_1148_count=len(cutoff_witnesses),
        output_cutoff_1148_witnesses=cutoff_witnesses,
        batch_traces=tuple(batch_traces),
        unanswered_batches=tuple(unanswered_batches),
        budget_refused_batches=tuple(budget_refused_batches),
        llm_calls_used=llm_calls_used,
        tokens_used=tokens_used,
        elapsed_s=round(elapsed_s, 4),
        layout_isolated_count=layout_isolated_count,
        batch_cooccurrence_rejected_count=batch_cooccurrence_rejected_count,
        role_excluded_count=role_excluded_count,
        deduplicated_drop_count=dedup_drops,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1=f1,
    )


def evaluate_arm_on_report(
    report: OverflowFixtureReport,
    arm: str,
    budget: OverflowBudget | None = None,
) -> ArmReportResult:
    """Evaluate a single arm on a single report under an explicit budget."""
    if arm not in ARMS:
        raise ValueError(f"Unknown arm {arm!r}; allowed: {', '.join(ARMS)}.")
    eff_budget = report.budget if report.budget is not None else (budget or OverflowBudget())

    emitted_raw: list[EmittedRelation] = []
    rejected: list[RejectedCandidate] = []
    omitted_iocs: list[str] = []
    batch_traces: list[BatchTrace] = []
    unanswered_batches: list[str] = []
    budget_refused_batches: list[str] = []
    llm_calls_used = 0
    tokens_used = 0
    elapsed_s = 0.0
    layout_isolated_count = 0
    batch_cooccurrence_rejected_count = 0
    role_excluded_count = 0

    if arm == ARM_BASELINE_CAP_30:
        cap = eff_budget.input_cap
        included = report.observables[:cap]
        overflow = report.observables[cap:]
        batch_id = f"{report.report_id}:baseline_cap"

        in_tok, out_tok, tot_tok = _estimate_batch_tokens(len(included), eff_budget)
        dur_s = min(eff_budget.per_batch_timeout_s, round(max(1.0, len(included) * 0.25), 4))
        llm_calls_used = 1
        tokens_used = tot_tok
        elapsed_s = dur_s
        batch_traces.append(
            BatchTrace(
                batch_id=batch_id,
                report_id=report.report_id,
                arm=arm,
                status=BATCH_STATUS_OK,
                item_values=tuple(obs.value for obs in included),
                start_s=0.0,
                end_s=dur_s,
                duration_s=dur_s,
                input_tokens=in_tok,
                output_tokens=out_tok,
                total_tokens=tot_tok,
                split=report.split,
            )
        )

        for obs in included:
            if obs.role in EXCLUDED_MALICIOUS_ROLES:
                role_excluded_count += 1
                rejected.append(
                    RejectedCandidate(
                        value=obs.value,
                        ioc_type=obs.ioc_type,
                        threat=obs.row_threat or obs.header_threat or obs.model_response_threat,
                        reason=REASON_ROLE_EXCLUDED,
                        batch_id=batch_id,
                    )
                )
                continue
            layout_rel = _try_emit_layout_relation(obs, arm)
            if layout_rel is not None:
                layout_isolated_count += 1
                emitted_raw.append(layout_rel)
                continue
            if obs.model_response_threat is not None and obs.evidence_quote is not None:
                emitted_raw.append(
                    EmittedRelation(
                        value=obs.value,
                        ioc_type=obs.ioc_type,
                        threat=obs.model_response_threat,
                        evidence_basis="quote",
                        evidence_text=obs.evidence_quote,
                        provenance_arm=arm,
                        batch_id=batch_id,
                        source_line=obs.source_line,
                    )
                )
                continue
            if obs.batch_only_threat is not None or obs.model_response_threat is not None:
                batch_cooccurrence_rejected_count += 1
                rejected.append(
                    RejectedCandidate(
                        value=obs.value,
                        ioc_type=obs.ioc_type,
                        threat=obs.batch_only_threat or obs.model_response_threat,
                        reason=REASON_BATCH_COOCCURRENCE_ONLY,
                        batch_id=batch_id,
                    )
                )
                continue
            rejected.append(
                RejectedCandidate(
                    value=obs.value,
                    ioc_type=obs.ioc_type,
                    threat=None,
                    reason=REASON_NO_EXPLICIT_EVIDENCE,
                    batch_id=batch_id,
                )
            )

        for obs in overflow:
            omitted_iocs.append(obs.value)
            rejected.append(
                RejectedCandidate(
                    value=obs.value,
                    ioc_type=obs.ioc_type,
                    threat=None,
                    reason=REASON_INPUT_CAP_30_OMITTED,
                    batch_id=None,
                )
            )

    elif arm == ARM_LAYOUT_EVIDENCE_1144:
        for obs in sorted(report.observables, key=lambda o: o.canonical_sort_key()):
            if obs.role in EXCLUDED_MALICIOUS_ROLES:
                role_excluded_count += 1
                rejected.append(
                    RejectedCandidate(
                        value=obs.value,
                        ioc_type=obs.ioc_type,
                        threat=obs.row_threat or obs.header_threat or obs.model_response_threat,
                        reason=REASON_ROLE_EXCLUDED,
                        batch_id=None,
                    )
                )
                continue
            layout_rel = _try_emit_layout_relation(obs, arm)
            if layout_rel is not None:
                layout_isolated_count += 1
                emitted_raw.append(layout_rel)
                continue
            if obs.batch_only_threat is not None:
                batch_cooccurrence_rejected_count += 1
                rejected.append(
                    RejectedCandidate(
                        value=obs.value,
                        ioc_type=obs.ioc_type,
                        threat=obs.batch_only_threat,
                        reason=REASON_BATCH_COOCCURRENCE_ONLY,
                        batch_id=None,
                    )
                )
                continue
            rejected.append(
                RejectedCandidate(
                    value=obs.value,
                    ioc_type=obs.ioc_type,
                    threat=obs.model_response_threat,
                    reason=REASON_NO_EXPLICIT_EVIDENCE,
                    batch_id=None,
                )
            )

    else:
        # Phase 1: isolate deterministic #1144 row/header links across canonical order.
        unresolved: list[ObservableRecord] = []
        for obs in sorted(report.observables, key=lambda o: o.canonical_sort_key()):
            if obs.role in EXCLUDED_MALICIOUS_ROLES:
                role_excluded_count += 1
                rejected.append(
                    RejectedCandidate(
                        value=obs.value,
                        ioc_type=obs.ioc_type,
                        threat=obs.row_threat or obs.header_threat or obs.model_response_threat,
                        reason=REASON_ROLE_EXCLUDED,
                        batch_id=None,
                    )
                )
                continue
            layout_rel = _try_emit_layout_relation(obs, arm)
            if layout_rel is not None:
                layout_isolated_count += 1
                emitted_raw.append(layout_rel)
                continue
            unresolved.append(obs)

        # Phase 2: bounded canonical batches strictly for still-unresolved observables.
        # Sort order is already canonical so permutation invariance holds even under budgets.
        batch_size = eff_budget.batch_size
        batches = [
            unresolved[idx : idx + batch_size]
            for idx in range(0, len(unresolved), batch_size)
        ]
        for batch_index, batch in enumerate(batches, start=1):
            batch_id = f"{report.report_id}:overflow_b{batch_index:02d}"
            in_tok, out_tok, tot_tok = _estimate_batch_tokens(len(batch), eff_budget)
            projected_dur = min(
                eff_budget.per_batch_timeout_s,
                round(max(1.0, len(batch) * 0.4), 4),
            )

            refuse_reason: str | None = None
            if llm_calls_used + 1 > eff_budget.max_calls:
                refuse_reason = REASON_BUDGET_MAX_CALLS
            elif tokens_used + tot_tok > eff_budget.max_tokens:
                refuse_reason = REASON_BUDGET_MAX_TOKENS
            elif elapsed_s + eff_budget.per_batch_timeout_s > eff_budget.timeout_budget_s:
                refuse_reason = REASON_BUDGET_TIMEOUT

            if refuse_reason is not None:
                budget_refused_batches.append(batch_id)
                batch_traces.append(
                    BatchTrace(
                        batch_id=batch_id,
                        report_id=report.report_id,
                        arm=arm,
                        status=BATCH_STATUS_SKIPPED,
                        item_values=tuple(obs.value for obs in batch),
                        start_s=round(elapsed_s, 4),
                        end_s=round(elapsed_s, 4),
                        duration_s=0.0,
                        input_tokens=0,
                        output_tokens=0,
                        total_tokens=0,
                        split=report.split,
                        reason=refuse_reason,
                    )
                )
                for obs in batch:
                    omitted_iocs.append(obs.value)
                    rejected.append(
                        RejectedCandidate(
                            value=obs.value,
                            ioc_type=obs.ioc_type,
                            threat=None,
                            reason=refuse_reason,
                            batch_id=batch_id,
                        )
                    )
                continue

            start_s = round(elapsed_s, 4)
            is_unanswered = any(obs.batch_unanswered for obs in batch)
            if is_unanswered:
                dur_s = round(eff_budget.per_batch_timeout_s, 4)
                end_s = round(start_s + dur_s, 4)
                llm_calls_used += 1
                tokens_used += in_tok
                elapsed_s = end_s
                unanswered_batches.append(batch_id)
                batch_traces.append(
                    BatchTrace(
                        batch_id=batch_id,
                        report_id=report.report_id,
                        arm=arm,
                        status=BATCH_STATUS_FAILED,
                        item_values=tuple(obs.value for obs in batch),
                        start_s=start_s,
                        end_s=end_s,
                        duration_s=dur_s,
                        input_tokens=in_tok,
                        output_tokens=0,
                        total_tokens=in_tok,
                        split=report.split,
                        reason=REASON_BATCH_UNANSWERED,
                    )
                )
                for obs in batch:
                    omitted_iocs.append(obs.value)
                    rejected.append(
                        RejectedCandidate(
                            value=obs.value,
                            ioc_type=obs.ioc_type,
                            threat=None,
                            reason=REASON_BATCH_UNANSWERED,
                            batch_id=batch_id,
                        )
                    )
                continue

            end_s = round(start_s + projected_dur, 4)
            llm_calls_used += 1
            tokens_used += tot_tok
            elapsed_s = end_s
            batch_traces.append(
                BatchTrace(
                    batch_id=batch_id,
                    report_id=report.report_id,
                    arm=arm,
                    status=BATCH_STATUS_OK,
                    item_values=tuple(obs.value for obs in batch),
                    start_s=start_s,
                    end_s=end_s,
                    duration_s=projected_dur,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    total_tokens=tot_tok,
                    split=report.split,
                )
            )
            for obs in batch:
                if obs.model_response_threat is not None and obs.evidence_quote is not None:
                    emitted_raw.append(
                        EmittedRelation(
                            value=obs.value,
                            ioc_type=obs.ioc_type,
                            threat=obs.model_response_threat,
                            evidence_basis="quote",
                            evidence_text=obs.evidence_quote,
                            provenance_arm=arm,
                            batch_id=batch_id,
                            source_line=obs.source_line,
                        )
                    )
                    continue
                if obs.batch_only_threat is not None or obs.model_response_threat is not None:
                    batch_cooccurrence_rejected_count += 1
                    rejected.append(
                        RejectedCandidate(
                            value=obs.value,
                            ioc_type=obs.ioc_type,
                            threat=obs.batch_only_threat or obs.model_response_threat,
                            reason=REASON_BATCH_COOCCURRENCE_ONLY,
                            batch_id=batch_id,
                        )
                    )
                    continue
                rejected.append(
                    RejectedCandidate(
                        value=obs.value,
                        ioc_type=obs.ioc_type,
                        threat=None,
                        reason=REASON_NO_EXPLICIT_EVIDENCE,
                        batch_id=batch_id,
                    )
                )

    return _finalize_arm_report(
        report=report,
        arm=arm,
        emitted_raw=emitted_raw,
        rejected=rejected,
        omitted_iocs=omitted_iocs,
        batch_traces=batch_traces,
        unanswered_batches=unanswered_batches,
        budget_refused_batches=budget_refused_batches,
        llm_calls_used=llm_calls_used,
        tokens_used=tokens_used,
        elapsed_s=elapsed_s,
        layout_isolated_count=layout_isolated_count,
        batch_cooccurrence_rejected_count=batch_cooccurrence_rejected_count,
        role_excluded_count=role_excluded_count,
    )


def check_permutation_invariance(
    report: OverflowFixtureReport,
    arm: str,
    budget: OverflowBudget | None = None,
    seed: int = DEFAULT_PERMUTATION_SEED,
) -> PermutationCheckResult:
    """Verify emitted relation-set stability across original, reversed, and shuffled orders."""
    if not _is_real_int(seed):
        raise ValueError("seed must be an integer.")
    rng = random.Random(seed)  # noqa: S311
    obs_list = list(report.observables)
    shuffled_1 = list(obs_list)
    rng.shuffle(shuffled_1)
    shuffled_2 = list(obs_list)
    rng.shuffle(shuffled_2)

    orderings: tuple[tuple[str, tuple[ObservableRecord, ...]], ...] = (
        ("original", tuple(obs_list)),
        ("reversed", tuple(reversed(obs_list))),
        ("shuffled_1", tuple(shuffled_1)),
        ("shuffled_2", tuple(shuffled_2)),
    )
    relation_sets: list[set[tuple[str, str, str]]] = []
    counts: list[int] = []
    for _name, ordered_obs in orderings:
        permuted_report = OverflowFixtureReport(
            report_id=report.report_id,
            description=report.description,
            observables=ordered_obs,
            output_cutoff_witnesses=report.output_cutoff_witnesses,
            budget=report.budget,
            split=report.split,
        )
        res = evaluate_arm_on_report(permuted_report, arm, budget=budget)
        key_set = {rel.canonical_key() for rel in res.emitted_relations}
        relation_sets.append(key_set)
        counts.append(len(key_set))

    ref_set = relation_sets[0]
    union_diff: set[tuple[str, str, str]] = set()
    differing: list[str] = []
    for (name, _), rel_set in zip(orderings[1:], relation_sets[1:], strict=True):
        diff = ref_set ^ rel_set
        if diff:
            differing.append(name)
            union_diff.update(diff)

    return PermutationCheckResult(
        report_id=report.report_id,
        arm=arm,
        ordering_names=tuple(name for name, _ in orderings),
        seed=seed,
        relation_counts=tuple(counts),
        symmetric_difference_count=len(union_diff),
        is_invariant=len(union_diff) == 0,
        differing_orderings=tuple(differing),
    )


def _aggregate_arm(
    arm: str,
    report_results: Sequence[ArmReportResult],
    perm_checks: Sequence[PermutationCheckResult],
) -> ArmAggregateMetrics:
    """Compute micro-averaged metrics across all reports for one arm."""
    tp = sum(r.true_positives for r in report_results)
    fp = sum(r.false_positives for r in report_results)
    fn = sum(r.false_negatives for r in report_results)
    precision, recall, f1 = _compute_prf(tp, fp, fn)
    invariant_count = sum(1 for pc in perm_checks if pc.is_invariant)

    return ArmAggregateMetrics(
        arm=arm,
        report_count=len(report_results),
        total_input_iocs=sum(r.input_ioc_count for r in report_results),
        total_gold_relations=sum(r.gold_relation_count for r in report_results),
        total_emitted_relations=sum(len(r.emitted_relations) for r in report_results),
        total_true_positives=tp,
        total_false_positives=fp,
        total_false_negatives=fn,
        micro_precision=precision,
        micro_recall=recall,
        micro_f1=f1,
        total_input_cap_30_omitted=sum(r.input_cap_30_omitted_count for r in report_results),
        total_output_cutoff_1148=sum(r.output_cutoff_1148_count for r in report_results),
        total_unanswered_batches=sum(len(r.unanswered_batches) for r in report_results),
        total_budget_refused_batches=sum(len(r.budget_refused_batches) for r in report_results),
        total_llm_calls=sum(r.llm_calls_used for r in report_results),
        total_tokens=sum(r.tokens_used for r in report_results),
        total_elapsed_s=round(sum(r.elapsed_s for r in report_results), 4),
        total_layout_isolated=sum(r.layout_isolated_count for r in report_results),
        total_batch_cooccurrence_rejected=sum(
            r.batch_cooccurrence_rejected_count for r in report_results
        ),
        total_role_excluded=sum(r.role_excluded_count for r in report_results),
        total_deduplicated_drops=sum(r.deduplicated_drop_count for r in report_results),
        invariant_report_count=invariant_count,
    )


def evaluate_ioc_batch_overflow(
    fixtures: Sequence[OverflowFixtureReport],
    budget: OverflowBudget | None = None,
    permutation_seed: int = DEFAULT_PERMUTATION_SEED,
    source: str = EVALUATION_SOURCE,
) -> OverflowEvalResult:
    """Run all three evaluation arms and permutation checks across fixtures."""
    if not fixtures:
        raise ValueError("fixtures must contain at least one OverflowFixtureReport.")
    eff_budget = budget or OverflowBudget()

    report_results: list[ArmReportResult] = []
    perm_checks: list[PermutationCheckResult] = []
    for report in fixtures:
        for arm in ARMS:
            report_results.append(evaluate_arm_on_report(report, arm, budget=eff_budget))
            perm_checks.append(
                check_permutation_invariance(
                    report,
                    arm,
                    budget=eff_budget,
                    seed=permutation_seed,
                )
            )

    aggregates: list[ArmAggregateMetrics] = []
    for arm in ARMS:
        arm_reps = [r for r in report_results if r.arm == arm]
        arm_perms = [p for p in perm_checks if p.arm == arm]
        aggregates.append(_aggregate_arm(arm, arm_reps, arm_perms))

    limitations = (
        "Synthetic offline fixtures only (real_llm_executed=False); no live LLM was called.",
        "Token and latency figures are deterministic budget estimates, not provider telemetry.",
        "No live pipeline modules (pipeline/*, api/*) or defaults were modified.",
        "Input cap-30 omissions (input_cap_30_omitted) and #1148 output cut-offs "
        "(output_cutoff_1148) are tracked separately and never double-counted.",
        "Replay on AnnoCTR dev and archived multi-threat internal reports remains pending.",
    )
    return OverflowEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=False,
        input_cap=eff_budget.input_cap,
        permutation_seed=permutation_seed,
        budget=eff_budget,
        reports=tuple(report_results),
        aggregates=tuple(aggregates),
        permutation_checks=tuple(perm_checks),
        limitations=limitations,
    )


def _make_observable_value(index: int) -> tuple[str, str]:
    """Generate a deterministic RFC-safe synthetic multi-type observable."""
    slot = index % 4
    if slot == 0:
        octet3 = (index // 250) % 256
        octet4 = (index % 250) + 1
        return f"198.51.{octet3}.{octet4}", "ipv4"
    if slot == 1:
        return f"node-{index:03d}.example", "domain"
    if slot == 2:
        return f"https://c2-{index:03d}.example/stage/{index}", "url"
    return f"{index:064x}", "sha256"


def _build_fixture_of_size(
    report_id: str,
    description: str,
    size: int,
    *,
    include_unanswered_tail: bool = False,
    cutoff_witnesses: tuple[OutputCutoffWitness, ...] = (),
    budget: OverflowBudget | None = None,
) -> OverflowFixtureReport:
    """Build a synthetic multi-type IoC report with exact size and edge cases."""
    observables: list[ObservableRecord] = []
    for idx in range(1, size + 1):
        value, ioc_type = _make_observable_value(idx)
        threat = "APT-Alpha" if idx % 2 == 1 else "APT-Beta"

        # Deterministic edge cases woven into every size >= 29 fixture:
        if idx == 4:
            # Benign observable must never link to a malicious threat.
            observables.append(
                ObservableRecord(
                    value=value,
                    ioc_type=ioc_type,
                    role=ROLE_BENIGN,
                    row_threat="APT-Alpha",
                    evidence_quote=f"Benign telemetry host {value} excluded from C2.",
                    expected_threat=None,
                    source_line=idx,
                )
            )
            continue
        if idx == 8:
            # Victim infrastructure must never emit a malicious indicates link.
            observables.append(
                ObservableRecord(
                    value=value,
                    ioc_type=ioc_type,
                    role=ROLE_VICTIM,
                    header_threat="APT-Beta",
                    expected_threat=None,
                    source_line=idx,
                )
            )
            continue
        if idx == 12:
            # Neutralized/sinkholed observable excluded from malicious indicates links.
            observables.append(
                ObservableRecord(
                    value=value,
                    ioc_type=ioc_type,
                    role=ROLE_NEUTRALIZED,
                    row_threat="APT-Alpha",
                    expected_threat=None,
                    source_line=idx,
                )
            )
            continue
        if idx == 16:
            # Batch-co-occurrence-only trap: NO row/header/quote evidence.
            observables.append(
                ObservableRecord(
                    value=value,
                    ioc_type=ioc_type,
                    role=ROLE_MALICIOUS,
                    batch_only_threat="APT-Alpha",
                    model_response_threat="APT-Alpha",
                    expected_threat=None,
                    source_line=idx,
                )
            )
            continue
        if idx == 20 or idx > 30 and idx % 5 == 0:
            # Ambiguous row case requiring bounded overflow batch + explicit quote.
            is_unanswered = include_unanswered_tail and idx >= size - 2
            observables.append(
                ObservableRecord(
                    value=value,
                    ioc_type=ioc_type,
                    role=ROLE_MALICIOUS,
                    ambiguous_threats=("APT-Alpha", "APT-Beta"),
                    evidence_quote=f"Beacon confirmed for {value} attributed to {threat}.",
                    model_response_threat=threat,
                    batch_unanswered=is_unanswered,
                    expected_threat=threat,
                    source_line=idx,
                )
            )
            continue
        if idx > 30 and idx % 7 == 0:
            # Post-cap batch-co-occurrence-only trap (must still be rejected).
            observables.append(
                ObservableRecord(
                    value=value,
                    ioc_type=ioc_type,
                    role=ROLE_MALICIOUS,
                    batch_only_threat=threat,
                    expected_threat=None,
                    source_line=idx,
                )
            )
            continue

        # Standard #1144 deterministic row or header evidence.
        if idx % 3 == 0:
            observables.append(
                ObservableRecord(
                    value=value,
                    ioc_type=ioc_type,
                    role=ROLE_MALICIOUS,
                    header_threat=threat,
                    expected_threat=threat,
                    source_line=idx,
                )
            )
        else:
            observables.append(
                ObservableRecord(
                    value=value,
                    ioc_type=ioc_type,
                    role=ROLE_MALICIOUS,
                    row_threat=threat,
                    expected_threat=threat,
                    source_line=idx,
                )
            )

    return OverflowFixtureReport(
        report_id=report_id,
        description=description,
        observables=tuple(observables),
        output_cutoff_witnesses=cutoff_witnesses,
        budget=budget,
        split="synthetic",
    )


def build_synthetic_overflow_fixtures() -> tuple[OverflowFixtureReport, ...]:
    """Build deterministic offline fixtures covering 29, 30, 31, and 90 IoCs."""
    cutoff_31 = (
        OutputCutoffWitness(
            call_id="synth_31:chunk_02",
            call_scope="chunk",
            cause="response_too_long",
            note="Separate #1148 output ceiling witness; never counted as input cap-30 omission.",
        ),
    )
    cutoff_90 = (
        OutputCutoffWitness(
            call_id="synth_90:doc_pass",
            call_scope="document",
            cause="looping_response",
            note="Separate #1148 looping cut-off witness kept disjoint from input_cap_30_omitted.",
        ),
    )
    return (
        _build_fixture_of_size(
            "synth_29",
            "29 multi-type observables (below cap-30 boundary) with role and trap cases.",
            29,
        ),
        _build_fixture_of_size(
            "synth_30",
            "30 multi-type observables (exact cap-30 boundary) with role and trap cases.",
            30,
        ),
        _build_fixture_of_size(
            "synth_31",
            "31 multi-type observables (first overflow past cap-30) plus separate #1148 witness.",
            31,
            cutoff_witnesses=cutoff_31,
        ),
        _build_fixture_of_size(
            "synth_90",
            "90 multi-type observables with ambiguous overflow, unanswered batch, and #1148 witness.",
            90,
            include_unanswered_tail=True,
            cutoff_witnesses=cutoff_90,
            budget=OverflowBudget(
                input_cap=INPUT_CAP_30,
                batch_size=8,
                max_calls=4,
                max_tokens=12000,
                timeout_budget_s=60.0,
                per_batch_timeout_s=12.0,
            ),
        ),
        _build_fixture_of_size(
            "synth_90_tight_budget",
            "90 multi-type observables under tight max_calls=1 budget to verify explicit refusal.",
            90,
            budget=OverflowBudget(
                input_cap=INPUT_CAP_30,
                batch_size=8,
                max_calls=1,
                max_tokens=12000,
                timeout_budget_s=60.0,
                per_batch_timeout_s=12.0,
            ),
        ),
    )


def _parse_budget(raw: Mapping[str, Any]) -> OverflowBudget:
    """Parse and validate a budget mapping from JSON input."""
    allowed = {
        "input_cap",
        "batch_size",
        "max_calls",
        "max_tokens",
        "timeout_budget_s",
        "per_batch_timeout_s",
        "tokens_per_item_in",
        "tokens_overhead_per_batch",
        "tokens_per_item_out",
    }
    unknown = sorted(set(raw.keys()) - allowed)
    if unknown:
        raise ValueError(f"Unknown budget keys: {', '.join(unknown)}.")
    defaults = OverflowBudget()
    return OverflowBudget(
        input_cap=raw.get("input_cap", defaults.input_cap),
        batch_size=raw.get("batch_size", defaults.batch_size),
        max_calls=raw.get("max_calls", defaults.max_calls),
        max_tokens=raw.get("max_tokens", defaults.max_tokens),
        timeout_budget_s=raw.get("timeout_budget_s", defaults.timeout_budget_s),
        per_batch_timeout_s=raw.get("per_batch_timeout_s", defaults.per_batch_timeout_s),
        tokens_per_item_in=raw.get("tokens_per_item_in", defaults.tokens_per_item_in),
        tokens_overhead_per_batch=raw.get(
            "tokens_overhead_per_batch", defaults.tokens_overhead_per_batch
        ),
        tokens_per_item_out=raw.get("tokens_per_item_out", defaults.tokens_per_item_out),
    )


def load_overflow_input(path: Path) -> tuple[tuple[OverflowFixtureReport, ...], OverflowBudget, int]:
    """Load and validate an overflow evaluation JSON input file."""
    if not path.is_file():
        raise ValueError(f"Input file not found: {path}")
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} byte limit.")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON input in {path}: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Input JSON root must be an object.")
    raw_reports = payload.get("reports")
    if not isinstance(raw_reports, list) or not raw_reports:
        raise ValueError("Input JSON must contain a non-empty 'reports' list.")

    raw_budget = payload.get("budget")
    if raw_budget is not None and not isinstance(raw_budget, dict):
        raise ValueError("'budget' must be an object when provided.")
    global_budget = _parse_budget(raw_budget) if raw_budget is not None else OverflowBudget()

    seed = payload.get("permutation_seed", DEFAULT_PERMUTATION_SEED)
    if not _is_real_int(seed):
        raise ValueError("'permutation_seed' must be an integer.")

    reports: list[OverflowFixtureReport] = []
    for idx, item in enumerate(raw_reports):
        if not isinstance(item, dict):
            raise ValueError(f"reports[{idx}] must be an object.")
        raw_obs = item.get("observables")
        if not isinstance(raw_obs, list) or not raw_obs:
            raise ValueError(f"reports[{idx}].observables must be a non-empty list.")
        observables: list[ObservableRecord] = []
        for o_idx, o_raw in enumerate(raw_obs):
            if not isinstance(o_raw, dict):
                raise ValueError(f"reports[{idx}].observables[{o_idx}] must be an object.")
            amb_raw = o_raw.get("ambiguous_threats", [])
            if not isinstance(amb_raw, list):
                raise ValueError(
                    f"reports[{idx}].observables[{o_idx}].ambiguous_threats must be a list."
                )
            observables.append(
                ObservableRecord(
                    value=_require_nonempty_str(
                        o_raw.get("value"), f"reports[{idx}].observables[{o_idx}].value"
                    ),
                    ioc_type=_require_nonempty_str(
                        o_raw.get("ioc_type"), f"reports[{idx}].observables[{o_idx}].ioc_type"
                    ),
                    role=o_raw.get("role", ROLE_MALICIOUS),
                    row_threat=o_raw.get("row_threat"),
                    header_threat=o_raw.get("header_threat"),
                    ambiguous_threats=tuple(amb_raw),
                    evidence_quote=o_raw.get("evidence_quote"),
                    batch_only_threat=o_raw.get("batch_only_threat"),
                    model_response_threat=o_raw.get("model_response_threat"),
                    batch_unanswered=o_raw.get("batch_unanswered", False),
                    expected_threat=o_raw.get("expected_threat"),
                    source_line=o_raw.get("source_line"),
                )
            )
        raw_cutoffs = item.get("output_cutoff_witnesses", [])
        if not isinstance(raw_cutoffs, list):
            raise ValueError(f"reports[{idx}].output_cutoff_witnesses must be a list.")
        cutoffs: list[OutputCutoffWitness] = []
        for c_idx, c_raw in enumerate(raw_cutoffs):
            if not isinstance(c_raw, dict):
                raise ValueError(
                    f"reports[{idx}].output_cutoff_witnesses[{c_idx}] must be an object."
                )
            cutoffs.append(
                OutputCutoffWitness(
                    call_id=_require_nonempty_str(
                        c_raw.get("call_id"),
                        f"reports[{idx}].output_cutoff_witnesses[{c_idx}].call_id",
                    ),
                    call_scope=_require_nonempty_str(
                        c_raw.get("call_scope"),
                        f"reports[{idx}].output_cutoff_witnesses[{c_idx}].call_scope",
                    ),
                    cause=_require_nonempty_str(
                        c_raw.get("cause"),
                        f"reports[{idx}].output_cutoff_witnesses[{c_idx}].cause",
                    ),
                    note=c_raw.get("note", ""),
                )
            )
        rep_budget_raw = item.get("budget")
        if rep_budget_raw is not None and not isinstance(rep_budget_raw, dict):
            raise ValueError(f"reports[{idx}].budget must be an object when provided.")
        rep_budget = _parse_budget(rep_budget_raw) if rep_budget_raw is not None else None
        reports.append(
            OverflowFixtureReport(
                report_id=_require_nonempty_str(item.get("report_id"), f"reports[{idx}].report_id"),
                description=item.get("description", f"Replayed report {idx + 1}"),
                observables=tuple(observables),
                output_cutoff_witnesses=tuple(cutoffs),
                budget=rep_budget,
                split=item.get("split", "replay"),
            )
        )

    return tuple(reports), global_budget, seed


def _fmt_metric(value: float | None) -> str:
    """Format an optional metric value cleanly for Markdown tables."""
    return "n/a" if value is None else f"{value:.4f}"


def render_markdown_report(result: OverflowEvalResult) -> str:
    """Render an evaluation result as a concise Markdown summary report."""
    lines: list[str] = [
        "# IoC Cap-30 Overflow Batching Evaluation Report (#1408)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Source:** `{result.source}`",
        f"- **Real LLM executed:** `{result.real_llm_executed}`",
        f"- **Input cap:** `{result.input_cap}`",
        f"- **Permutation seed:** `{result.permutation_seed}`",
        "",
        "## Aggregate comparison by arm",
        "",
        (
            "| Arm | IoCs | Gold | TP | FP | FN | Precision | Recall | F1 | "
            "Cap-30 omitted | #1148 cut-offs | Unanswered | Budget refused | "
            "Calls | Tokens | Invariant reports |"
        ),
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for agg in result.aggregates:
        lines.append(
            f"| `{agg.arm}` | {agg.total_input_iocs} | {agg.total_gold_relations} | "
            f"{agg.total_true_positives} | {agg.total_false_positives} | "
            f"{agg.total_false_negatives} | {_fmt_metric(agg.micro_precision)} | "
            f"{_fmt_metric(agg.micro_recall)} | {_fmt_metric(agg.micro_f1)} | "
            f"{agg.total_input_cap_30_omitted} | {agg.total_output_cutoff_1148} | "
            f"{agg.total_unanswered_batches} | {agg.total_budget_refused_batches} | "
            f"{agg.total_llm_calls} | {agg.total_tokens} | "
            f"{agg.invariant_report_count}/{agg.report_count} |"
        )

    lines.extend(
        [
            "",
            "## Per-report summary",
            "",
            (
                "| Report | Arm | IoCs | TP/FP/FN | Cap-30 omitted | #1148 cut-offs | "
                "Layout isolated | Co-occ rejected | Role excluded | Unanswered | "
                "Budget refused |"
            ),
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for rep in result.reports:
        lines.append(
            f"| `{rep.report_id}` | `{rep.arm}` | {rep.input_ioc_count} | "
            f"{rep.true_positives}/{rep.false_positives}/{rep.false_negatives} | "
            f"{rep.input_cap_30_omitted_count} | {rep.output_cutoff_1148_count} | "
            f"{rep.layout_isolated_count} | {rep.batch_cooccurrence_rejected_count} | "
            f"{rep.role_excluded_count} | {len(rep.unanswered_batches)} | "
            f"{len(rep.budget_refused_batches)} |"
        )

    lines.extend(
        [
            "",
            "## Permutation invariance (#1393)",
            "",
            "| Report | Arm | Orderings | Counts | Symmetric diff | Invariant |",
            "|---|---|---|---|---:|---|",
        ]
    )
    for pc in result.permutation_checks:
        counts_str = ", ".join(str(c) for c in pc.relation_counts)
        ord_str = ", ".join(pc.ordering_names)
        inv_str = "yes" if pc.is_invariant else "no"
        lines.append(
            f"| `{pc.report_id}` | `{pc.arm}` | {ord_str} | {counts_str} | "
            f"{pc.symmetric_difference_count} | {inv_str} |"
        )

    lines.extend(["", "## Limitations", ""])
    for item in result.limitations:
        lines.append(f"- {item}")

    return "\n".join(lines) + "\n"
