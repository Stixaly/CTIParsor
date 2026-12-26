# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone evaluation harness for Stage-3 LLM truncation and bounded recovery (#1148).

Classifies Stage-3 chunk and whole-document cut-offs (``provider_at_ceiling``)
without modifying ``pipeline/stage3_llm.py``, ``pipeline/llm_stats.py``, or
``pipeline/orchestrator.py``:

- ``response_too_long`` — truncated structured JSON payload (for example, a
  dense IoC or relationship table with unclosed braces/brackets and a
  non-repetitive tail), where a higher output ceiling or splitting can help.
- ``looping_response`` — repetitive n-gram, line, or JSON object loop, where
  retrying with a higher token ceiling wastes budget without fixing the loop.
- ``not_truncated`` — healthy response that stopped before the output ceiling.
- ``skipped_upstream_971`` — chunk skipped upstream by the #971 signal filter,
  kept strictly separate so upstream skips are never double-counted as
  Stage-3 truncation.

On the exact same cut-off corpus, the harness simulates and compares three
recovery strategies under a strict single-level cost bound (at most one retry
depth, bounded by ``worker_job_timeout_s``):

1. ``baseline_no_retry`` — leaves every truncated item as a residual cut-off.
2. ``single_retry_higher_ceiling`` — retries ``response_too_long`` items once
   within the timeout budget and automatically skips ``looping_response`` items.
3. ``split_chunk_half`` — splits truncated items into two bounded sub-calls at
   single-level depth within the timeout budget.

Every cut-off that still remains truncated after bounded recovery emits an
ADR-0110-compatible residual stage-report record under
``stage_report_residual_records``.

Pure standard library; no real LLM calls are executed by this module.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-stage3-truncation-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_WORKER_JOB_TIMEOUT_S = 120.0
DEFAULT_MAX_RETRY_DEPTH = 1
DEFAULT_NGRAM_SIZE = 6
DEFAULT_REPEATED_NGRAM_RATIO_THRESHOLD = 0.40
DEFAULT_REPEATED_LINE_THRESHOLD = 3
DEFAULT_REPEATED_OBJECT_THRESHOLD = 2
MIN_REPEATED_LINE_CHARS = 12
MIN_REPEATED_OBJECT_CHARS = 16
MAX_INPUT_BYTES = 50 * 1024 * 1024

CAUSE_RESPONSE_TOO_LONG = "response_too_long"
CAUSE_LOOPING_RESPONSE = "looping_response"
CAUSE_NOT_TRUNCATED = "not_truncated"
CAUSE_SKIPPED_UPSTREAM_971 = "skipped_upstream_971"

CAUSE_VALUES: tuple[str, ...] = (
    CAUSE_RESPONSE_TOO_LONG,
    CAUSE_LOOPING_RESPONSE,
    CAUSE_NOT_TRUNCATED,
    CAUSE_SKIPPED_UPSTREAM_971,
)

CALL_SCOPES: tuple[str, ...] = ("chunk", "document")

STRATEGY_NAMES: tuple[str, ...] = (
    "baseline_no_retry",
    "single_retry_higher_ceiling",
    "split_chunk_half",
)

ADR0110_BOUND_ID = "llm_provider_at_ceiling"
ADR0110_ENV_VAR = "LLM_MAX_OUTPUT_TOKENS"

_TOKEN_RE = re.compile(r"[A-Za-z0-9_.:/-]+")
_WHITESPACE_RE = re.compile(r"\s+")
_BUDGET_EPSILON = 1e-9


@dataclass(frozen=True)
class RecoveryOutcome:
    """Simulated recovery outcome for one truncated Stage-3 item."""

    entities: int = 0
    relations: int = 0
    iocs: int = 0
    extra_tokens: int = 0
    extra_latency_s: float = 0.0
    resolved: bool = False
    depth: int = 1
    sub_calls: int = 1

    def to_dict(self) -> dict[str, Any]:
        """Serialize the recovery outcome to a JSON-compatible dict."""
        return {
            "entities": self.entities,
            "relations": self.relations,
            "iocs": self.iocs,
            "extra_tokens": self.extra_tokens,
            "extra_latency_s": round(self.extra_latency_s, 3),
            "resolved": self.resolved,
            "depth": self.depth,
            "sub_calls": self.sub_calls,
        }


@dataclass(frozen=True)
class TruncationItem:
    """One Stage-3 chunk or whole-document call record for truncation evaluation."""

    doc_id: str
    item_id: str
    call_scope: str
    response_text: str
    provider_at_ceiling: bool
    skipped_upstream_971: bool = False
    output_tokens_limit: int = 8192
    tokens_used: int = 0
    latency_s: float = 0.0
    retry_outcome: RecoveryOutcome | None = None
    split_outcome: RecoveryOutcome | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the input item metadata to a JSON-compatible dict."""
        return {
            "doc_id": self.doc_id,
            "item_id": self.item_id,
            "call_scope": self.call_scope,
            "provider_at_ceiling": self.provider_at_ceiling,
            "skipped_upstream_971": self.skipped_upstream_971,
            "output_tokens_limit": self.output_tokens_limit,
            "tokens_used": self.tokens_used,
            "latency_s": round(self.latency_s, 3),
            "retry_outcome": self.retry_outcome.to_dict() if self.retry_outcome is not None else None,
            "split_outcome": self.split_outcome.to_dict() if self.split_outcome is not None else None,
            "note": self.note,
        }


@dataclass(frozen=True)
class TruncationClassification:
    """Deterministic cause classification and repetition/structure evidence."""

    cause: str
    reason: str
    at_ceiling: bool
    skipped_upstream_971: bool
    repeated_ngram_ratio: float
    repeated_line_count: int
    repeated_object_count: int
    open_braces: int
    open_brackets: int
    unclosed_string: bool

    @property
    def is_truncated(self) -> bool:
        """Return True when this item is a genuine Stage-3 ceiling cut-off."""
        return self.cause in (CAUSE_RESPONSE_TOO_LONG, CAUSE_LOOPING_RESPONSE)

    @property
    def has_unclosed_structure(self) -> bool:
        """Return True when JSON braces, brackets, or a string remain unclosed."""
        return self.open_braces > 0 or self.open_brackets > 0 or self.unclosed_string

    def to_dict(self) -> dict[str, Any]:
        """Serialize the classification and evidence metrics to a JSON-compatible dict."""
        return {
            "cause": self.cause,
            "reason": self.reason,
            "at_ceiling": self.at_ceiling,
            "skipped_upstream_971": self.skipped_upstream_971,
            "is_truncated": self.is_truncated,
            "repeated_ngram_ratio": round(self.repeated_ngram_ratio, 4),
            "repeated_line_count": self.repeated_line_count,
            "repeated_object_count": self.repeated_object_count,
            "open_braces": self.open_braces,
            "open_brackets": self.open_brackets,
            "unclosed_string": self.unclosed_string,
            "has_unclosed_structure": self.has_unclosed_structure,
        }


@dataclass(frozen=True)
class ClassifiedItemRecord:
    """Input item metadata paired with its deterministic truncation classification."""

    doc_id: str
    item_id: str
    call_scope: str
    classification: TruncationClassification
    output_tokens_limit: int
    tokens_used: int
    latency_s: float
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the classified item record to a JSON-compatible dict."""
        return {
            "doc_id": self.doc_id,
            "item_id": self.item_id,
            "call_scope": self.call_scope,
            "output_tokens_limit": self.output_tokens_limit,
            "tokens_used": self.tokens_used,
            "latency_s": round(self.latency_s, 3),
            "note": self.note,
            "classification": self.classification.to_dict(),
        }


@dataclass(frozen=True)
class StageReportResidualRecord:
    """ADR-0110-compatible stage-report entry for a residual cut-off."""

    stage: str
    status: str
    doc_id: str
    item_id: str
    call_scope: str
    cause: str
    strategy: str
    residual_reason: str
    bound: str
    label: str
    unit: str
    read: int
    total: int
    limit: int
    env: str
    message: str

    def partial_read_dict(self) -> dict[str, Any]:
        """Return the nested ADR-0110 ``partial_reads`` entry dict."""
        return {
            "bound": self.bound,
            "label": self.label,
            "unit": self.unit,
            "read": self.read,
            "total": self.total,
            "limit": self.limit,
            "env": self.env,
            "message": self.message,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the ADR-0110 residual record to a JSON-compatible dict."""
        return {
            "stage": self.stage,
            "status": self.status,
            "doc_id": self.doc_id,
            "item_id": self.item_id,
            "call_scope": self.call_scope,
            "cause": self.cause,
            "strategy": self.strategy,
            "residual_reason": self.residual_reason,
            "partial_reads": [self.partial_read_dict()],
        }


@dataclass(frozen=True)
class StrategyDecisionRecord:
    """Per-item recovery decision trace recorded for one strategy."""

    doc_id: str
    item_id: str
    call_scope: str
    cause: str
    action: str
    resolved: bool
    entities_recovered: int
    relations_recovered: int
    iocs_recovered: int
    extra_calls: int
    extra_tokens: int
    extra_latency_s: float
    residual: bool
    residual_reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the per-item strategy decision to a JSON-compatible dict."""
        return {
            "doc_id": self.doc_id,
            "item_id": self.item_id,
            "call_scope": self.call_scope,
            "cause": self.cause,
            "action": self.action,
            "resolved": self.resolved,
            "entities_recovered": self.entities_recovered,
            "relations_recovered": self.relations_recovered,
            "iocs_recovered": self.iocs_recovered,
            "extra_calls": self.extra_calls,
            "extra_tokens": self.extra_tokens,
            "extra_latency_s": round(self.extra_latency_s, 3),
            "residual": self.residual,
            "residual_reason": self.residual_reason,
        }


@dataclass(frozen=True)
class StrategySummary:
    """Aggregate recovery, cost, budget-refusal, and residual metrics for one strategy."""

    strategy: str
    max_retry_depth: int
    timeout_budget_s: float
    timeout_spent_s: float
    entities_recovered: int
    relations_recovered: int
    iocs_recovered: int
    extra_calls: int
    extra_tokens: int
    extra_latency_s: float
    attempted_recoveries: int
    recovered_items: int
    skipped_as_loop: int
    refused_by_timeout_budget: int
    refused_by_depth_bound: int
    residual_cutoffs: int
    stage_report_residual_records: tuple[StageReportResidualRecord, ...]
    decisions: tuple[StrategyDecisionRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the strategy summary and residual records to a JSON-compatible dict."""
        return {
            "strategy": self.strategy,
            "max_retry_depth": self.max_retry_depth,
            "timeout_budget_s": round(self.timeout_budget_s, 3),
            "timeout_spent_s": round(self.timeout_spent_s, 3),
            "entities_recovered": self.entities_recovered,
            "relations_recovered": self.relations_recovered,
            "iocs_recovered": self.iocs_recovered,
            "extra_calls": self.extra_calls,
            "extra_tokens": self.extra_tokens,
            "extra_latency_s": round(self.extra_latency_s, 3),
            "attempted_recoveries": self.attempted_recoveries,
            "recovered_items": self.recovered_items,
            "skipped_as_loop": self.skipped_as_loop,
            "refused_by_timeout_budget": self.refused_by_timeout_budget,
            "refused_by_depth_bound": self.refused_by_depth_bound,
            "residual_cutoffs": self.residual_cutoffs,
            "stage_report_residual_records": [
                rec.to_dict() for rec in self.stage_report_residual_records
            ],
            "decisions": [dec.to_dict() for dec in self.decisions],
        }


@dataclass(frozen=True)
class EvaluationResult:
    """Complete Stage-3 truncation classification and bounded recovery comparison."""

    schema_version: str
    source: str
    real_llm_executed: bool
    timeout_budget_s: float
    max_retry_depth: int
    total_items: int
    total_chunk_items: int
    total_document_items: int
    not_truncated_count: int
    skipped_upstream_971_count: int
    provider_at_ceiling_count: int
    response_too_long_count: int
    looping_response_count: int
    chunk_cutoffs: int
    document_cutoffs: int
    classifications: tuple[ClassifiedItemRecord, ...]
    strategies: tuple[StrategySummary, ...]
    caveats: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full evaluation result to a JSON-compatible dict."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "timeout_budget_s": round(self.timeout_budget_s, 3),
            "max_retry_depth": self.max_retry_depth,
            "counts": {
                "total_items": self.total_items,
                "total_chunk_items": self.total_chunk_items,
                "total_document_items": self.total_document_items,
                "not_truncated": self.not_truncated_count,
                "skipped_upstream_971": self.skipped_upstream_971_count,
                "provider_at_ceiling": self.provider_at_ceiling_count,
                "response_too_long": self.response_too_long_count,
                "looping_response": self.looping_response_count,
                "chunk_cutoffs": self.chunk_cutoffs,
                "document_cutoffs": self.document_cutoffs,
            },
            "classifications": [rec.to_dict() for rec in self.classifications],
            "strategies": [summary.to_dict() for summary in self.strategies],
            "caveats": list(self.caveats),
        }


def _scan_json_structure(text: str) -> tuple[int, int, bool, int]:
    """Scan JSON delimiters and count repeated closed object bodies.

    Returns ``(open_braces, open_brackets, unclosed_string, repeated_object_count)``.
    String-literal delimiters are ignored so brackets inside prose values do
    not distort structure balance.
    """
    in_string = False
    escape = False
    brace_depth = 0
    bracket_depth = 0
    obj_starts: list[tuple[int, int]] = []
    obj_counts: Counter[str] = Counter()

    for idx, ch in enumerate(text):
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch == "{":
            brace_depth += 1
            if brace_depth in (1, 2):
                obj_starts.append((brace_depth, idx))
        elif ch == "}":
            while obj_starts and obj_starts[-1][0] == brace_depth:
                _, start_idx = obj_starts.pop()
                normalized = _WHITESPACE_RE.sub("", text[start_idx : idx + 1])
                if len(normalized) >= MIN_REPEATED_OBJECT_CHARS:
                    obj_counts[normalized] += 1
            brace_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth -= 1

    repeated_objects = sum(count - 1 for count in obj_counts.values() if count > 1)
    return max(0, brace_depth), max(0, bracket_depth), in_string, repeated_objects


def _repeated_ngram_ratio(text: str, ngram_size: int) -> float:
    """Compute the excess share of repeated word/token n-grams in ``text``."""
    if ngram_size < 1:
        raise ValueError(f"ngram_size must be >= 1, got {ngram_size}")
    tokens = _TOKEN_RE.findall(text.lower())
    total_ngrams = len(tokens) - ngram_size + 1
    if total_ngrams <= 0:
        return 0.0
    counts = Counter(tuple(tokens[i : i + ngram_size]) for i in range(total_ngrams))
    repeated = sum(count - 1 for count in counts.values() if count > 1)
    return repeated / total_ngrams


def _repeated_line_count(text: str) -> int:
    """Count excess duplicate normalized non-empty lines of meaningful length."""
    counts: Counter[str] = Counter()
    for raw_line in text.splitlines():
        normalized = _WHITESPACE_RE.sub(" ", raw_line).strip().lower()
        if len(normalized) >= MIN_REPEATED_LINE_CHARS:
            counts[normalized] += 1
    return sum(count - 1 for count in counts.values() if count > 1)


def classify_truncation_cause(
    text: str,
    *,
    at_ceiling: bool,
    skipped_upstream_971: bool = False,
    ngram_size: int = DEFAULT_NGRAM_SIZE,
    repeated_ngram_ratio_threshold: float = DEFAULT_REPEATED_NGRAM_RATIO_THRESHOLD,
    repeated_line_threshold: int = DEFAULT_REPEATED_LINE_THRESHOLD,
    repeated_object_threshold: int = DEFAULT_REPEATED_OBJECT_THRESHOLD,
) -> TruncationClassification:
    """Classify one Stage-3 response as truncation, loop, healthy, or upstream #971 skip.

    Upstream ``#971`` skipped chunks always return ``skipped_upstream_971`` so
    they are never double-counted as Stage-3 ``provider_at_ceiling`` cut-offs.
    """
    open_braces, open_brackets, unclosed_string, repeated_objects = _scan_json_structure(text)
    ngram_ratio = _repeated_ngram_ratio(text, ngram_size)
    repeated_lines = _repeated_line_count(text)

    if skipped_upstream_971:
        return TruncationClassification(
            cause=CAUSE_SKIPPED_UPSTREAM_971,
            reason="upstream_chunk_signal_filter_skip",
            at_ceiling=False,
            skipped_upstream_971=True,
            repeated_ngram_ratio=ngram_ratio,
            repeated_line_count=repeated_lines,
            repeated_object_count=repeated_objects,
            open_braces=open_braces,
            open_brackets=open_brackets,
            unclosed_string=unclosed_string,
        )

    if not at_ceiling:
        return TruncationClassification(
            cause=CAUSE_NOT_TRUNCATED,
            reason="stopped_before_ceiling",
            at_ceiling=False,
            skipped_upstream_971=False,
            repeated_ngram_ratio=ngram_ratio,
            repeated_line_count=repeated_lines,
            repeated_object_count=repeated_objects,
            open_braces=open_braces,
            open_brackets=open_brackets,
            unclosed_string=unclosed_string,
        )

    loop_reasons: list[str] = []
    if repeated_objects >= repeated_object_threshold:
        loop_reasons.append("repeated_object_loop")
    if repeated_lines >= repeated_line_threshold:
        loop_reasons.append("repeated_line_loop")
    if ngram_ratio >= repeated_ngram_ratio_threshold:
        loop_reasons.append("repeated_ngram_loop")

    if loop_reasons:
        return TruncationClassification(
            cause=CAUSE_LOOPING_RESPONSE,
            reason="+".join(loop_reasons),
            at_ceiling=True,
            skipped_upstream_971=False,
            repeated_ngram_ratio=ngram_ratio,
            repeated_line_count=repeated_lines,
            repeated_object_count=repeated_objects,
            open_braces=open_braces,
            open_brackets=open_brackets,
            unclosed_string=unclosed_string,
        )

    too_long_reason = (
        "unclosed_structured_payload"
        if (open_braces > 0 or open_brackets > 0 or unclosed_string)
        else "ceiling_without_repetition"
    )
    return TruncationClassification(
        cause=CAUSE_RESPONSE_TOO_LONG,
        reason=too_long_reason,
        at_ceiling=True,
        skipped_upstream_971=False,
        repeated_ngram_ratio=ngram_ratio,
        repeated_line_count=repeated_lines,
        repeated_object_count=repeated_objects,
        open_braces=open_braces,
        open_brackets=open_brackets,
        unclosed_string=unclosed_string,
    )


def _make_residual_record(
    item: TruncationItem,
    cause: str,
    strategy: str,
    residual_reason: str,
) -> StageReportResidualRecord:
    """Build an ADR-0110-compatible residual cut-off stage-report record."""
    if item.call_scope == "document":
        stage = "3doc"
        label = "document-level relations (3doc)"
    else:
        stage = "3"
        label = "Stage 3 extraction"
    message = (
        f"{label} ({item.item_id}) read 0 of 1 complete_responses "
        f"({ADR0110_ENV_VAR}={item.output_tokens_limit}; "
        f"cause={cause}, strategy={strategy}, reason={residual_reason})"
    )
    return StageReportResidualRecord(
        stage=stage,
        status="ran",
        doc_id=item.doc_id,
        item_id=item.item_id,
        call_scope=item.call_scope,
        cause=cause,
        strategy=strategy,
        residual_reason=residual_reason,
        bound=ADR0110_BOUND_ID,
        label=label,
        unit="complete_responses",
        read=0,
        total=1,
        limit=item.output_tokens_limit,
        env=ADR0110_ENV_VAR,
        message=message,
    )


def _evaluate_strategy(
    strategy: str,
    items: Sequence[TruncationItem],
    classifications: Sequence[TruncationClassification],
    *,
    timeout_budget_s: float,
    max_retry_depth: int,
) -> StrategySummary:
    """Simulate one bounded recovery strategy across all classified items."""
    timeout_spent_s = 0.0
    entities_recovered = 0
    relations_recovered = 0
    iocs_recovered = 0
    extra_calls = 0
    extra_tokens = 0
    extra_latency_s = 0.0
    attempted_recoveries = 0
    recovered_items = 0
    skipped_as_loop = 0
    refused_by_timeout_budget = 0
    refused_by_depth_bound = 0
    residuals: list[StageReportResidualRecord] = []
    decisions: list[StrategyDecisionRecord] = []

    for item, classification in zip(items, classifications, strict=True):
        if not classification.is_truncated:
            decisions.append(
                StrategyDecisionRecord(
                    doc_id=item.doc_id,
                    item_id=item.item_id,
                    call_scope=item.call_scope,
                    cause=classification.cause,
                    action="none",
                    resolved=True,
                    entities_recovered=0,
                    relations_recovered=0,
                    iocs_recovered=0,
                    extra_calls=0,
                    extra_tokens=0,
                    extra_latency_s=0.0,
                    residual=False,
                    residual_reason="",
                )
            )
            continue

        if strategy == "baseline_no_retry":
            residual_reason = "no_retry_baseline"
            residuals.append(_make_residual_record(item, classification.cause, strategy, residual_reason))
            decisions.append(
                StrategyDecisionRecord(
                    doc_id=item.doc_id,
                    item_id=item.item_id,
                    call_scope=item.call_scope,
                    cause=classification.cause,
                    action="none",
                    resolved=False,
                    entities_recovered=0,
                    relations_recovered=0,
                    iocs_recovered=0,
                    extra_calls=0,
                    extra_tokens=0,
                    extra_latency_s=0.0,
                    residual=True,
                    residual_reason=residual_reason,
                )
            )
            continue

        if strategy == "single_retry_higher_ceiling":
            if classification.cause == CAUSE_LOOPING_RESPONSE:
                skipped_as_loop += 1
                residual_reason = "skipped_as_loop"
                residuals.append(
                    _make_residual_record(item, classification.cause, strategy, residual_reason)
                )
                decisions.append(
                    StrategyDecisionRecord(
                        doc_id=item.doc_id,
                        item_id=item.item_id,
                        call_scope=item.call_scope,
                        cause=classification.cause,
                        action="skipped_as_loop",
                        resolved=False,
                        entities_recovered=0,
                        relations_recovered=0,
                        iocs_recovered=0,
                        extra_calls=0,
                        extra_tokens=0,
                        extra_latency_s=0.0,
                        residual=True,
                        residual_reason=residual_reason,
                    )
                )
                continue
            outcome = item.retry_outcome
            action_name = "retried_higher_ceiling"
            unresolved_reason = "still_at_ceiling_after_retry"
        elif strategy == "split_chunk_half":
            outcome = item.split_outcome
            action_name = "split_chunk_half"
            unresolved_reason = "still_at_ceiling_after_split"
        else:
            raise ValueError(f"unknown recovery strategy: {strategy!r}")

        if outcome is None:
            residual_reason = "no_recovery_simulation"
            residuals.append(_make_residual_record(item, classification.cause, strategy, residual_reason))
            decisions.append(
                StrategyDecisionRecord(
                    doc_id=item.doc_id,
                    item_id=item.item_id,
                    call_scope=item.call_scope,
                    cause=classification.cause,
                    action="none",
                    resolved=False,
                    entities_recovered=0,
                    relations_recovered=0,
                    iocs_recovered=0,
                    extra_calls=0,
                    extra_tokens=0,
                    extra_latency_s=0.0,
                    residual=True,
                    residual_reason=residual_reason,
                )
            )
            continue

        if outcome.depth > max_retry_depth:
            refused_by_depth_bound += 1
            residual_reason = "max_retry_depth_exceeded"
            residuals.append(_make_residual_record(item, classification.cause, strategy, residual_reason))
            decisions.append(
                StrategyDecisionRecord(
                    doc_id=item.doc_id,
                    item_id=item.item_id,
                    call_scope=item.call_scope,
                    cause=classification.cause,
                    action="refused_by_depth_bound",
                    resolved=False,
                    entities_recovered=0,
                    relations_recovered=0,
                    iocs_recovered=0,
                    extra_calls=0,
                    extra_tokens=0,
                    extra_latency_s=0.0,
                    residual=True,
                    residual_reason=residual_reason,
                )
            )
            continue

        if timeout_spent_s + outcome.extra_latency_s > timeout_budget_s + _BUDGET_EPSILON:
            refused_by_timeout_budget += 1
            residual_reason = "timeout_budget_exceeded"
            residuals.append(_make_residual_record(item, classification.cause, strategy, residual_reason))
            decisions.append(
                StrategyDecisionRecord(
                    doc_id=item.doc_id,
                    item_id=item.item_id,
                    call_scope=item.call_scope,
                    cause=classification.cause,
                    action="refused_by_timeout_budget",
                    resolved=False,
                    entities_recovered=0,
                    relations_recovered=0,
                    iocs_recovered=0,
                    extra_calls=0,
                    extra_tokens=0,
                    extra_latency_s=0.0,
                    residual=True,
                    residual_reason=residual_reason,
                )
            )
            continue

        attempted_recoveries += 1
        timeout_spent_s += outcome.extra_latency_s
        extra_calls += outcome.sub_calls
        extra_tokens += outcome.extra_tokens
        extra_latency_s += outcome.extra_latency_s
        entities_recovered += outcome.entities
        relations_recovered += outcome.relations
        iocs_recovered += outcome.iocs

        if outcome.resolved:
            recovered_items += 1
            residual = False
            residual_reason = ""
        else:
            residual = True
            residual_reason = unresolved_reason
            residuals.append(_make_residual_record(item, classification.cause, strategy, residual_reason))

        decisions.append(
            StrategyDecisionRecord(
                doc_id=item.doc_id,
                item_id=item.item_id,
                call_scope=item.call_scope,
                cause=classification.cause,
                action=action_name,
                resolved=outcome.resolved,
                entities_recovered=outcome.entities,
                relations_recovered=outcome.relations,
                iocs_recovered=outcome.iocs,
                extra_calls=outcome.sub_calls,
                extra_tokens=outcome.extra_tokens,
                extra_latency_s=outcome.extra_latency_s,
                residual=residual,
                residual_reason=residual_reason,
            )
        )

    return StrategySummary(
        strategy=strategy,
        max_retry_depth=max_retry_depth,
        timeout_budget_s=timeout_budget_s,
        timeout_spent_s=timeout_spent_s,
        entities_recovered=entities_recovered,
        relations_recovered=relations_recovered,
        iocs_recovered=iocs_recovered,
        extra_calls=extra_calls,
        extra_tokens=extra_tokens,
        extra_latency_s=extra_latency_s,
        attempted_recoveries=attempted_recoveries,
        recovered_items=recovered_items,
        skipped_as_loop=skipped_as_loop,
        refused_by_timeout_budget=refused_by_timeout_budget,
        refused_by_depth_bound=refused_by_depth_bound,
        residual_cutoffs=len(residuals),
        stage_report_residual_records=tuple(residuals),
        decisions=tuple(decisions),
    )


def evaluate_stage3_truncation(
    items: Sequence[TruncationItem],
    *,
    source: str = EVALUATION_SOURCE,
    timeout_budget_s: float = DEFAULT_WORKER_JOB_TIMEOUT_S,
    max_retry_depth: int = DEFAULT_MAX_RETRY_DEPTH,
    real_llm_executed: bool = False,
) -> EvaluationResult:
    """Classify Stage-3 items and compare all three bounded recovery strategies."""
    if not math.isfinite(timeout_budget_s) or timeout_budget_s < 0:
        raise ValueError(f"timeout_budget_s must be finite and >= 0, got {timeout_budget_s}")
    if max_retry_depth < 1 or max_retry_depth > DEFAULT_MAX_RETRY_DEPTH:
        raise ValueError(
            f"max_retry_depth must be between 1 and {DEFAULT_MAX_RETRY_DEPTH}, got {max_retry_depth}"
        )

    for idx, item in enumerate(items):
        if item.call_scope not in CALL_SCOPES:
            raise ValueError(
                f"items[{idx}].call_scope must be one of {CALL_SCOPES}, got {item.call_scope!r}"
            )

    classifications = [
        classify_truncation_cause(
            item.response_text,
            at_ceiling=item.provider_at_ceiling,
            skipped_upstream_971=item.skipped_upstream_971,
        )
        for item in items
    ]
    classified_records = tuple(
        ClassifiedItemRecord(
            doc_id=item.doc_id,
            item_id=item.item_id,
            call_scope=item.call_scope,
            classification=cls,
            output_tokens_limit=item.output_tokens_limit,
            tokens_used=item.tokens_used,
            latency_s=item.latency_s,
            note=item.note,
        )
        for item, cls in zip(items, classifications, strict=True)
    )

    response_too_long_count = sum(1 for c in classifications if c.cause == CAUSE_RESPONSE_TOO_LONG)
    looping_response_count = sum(1 for c in classifications if c.cause == CAUSE_LOOPING_RESPONSE)
    not_truncated_count = sum(1 for c in classifications if c.cause == CAUSE_NOT_TRUNCATED)
    skipped_upstream_971_count = sum(
        1 for c in classifications if c.cause == CAUSE_SKIPPED_UPSTREAM_971
    )
    chunk_cutoffs = sum(
        1
        for item, c in zip(items, classifications, strict=True)
        if item.call_scope == "chunk" and c.is_truncated
    )
    document_cutoffs = sum(
        1
        for item, c in zip(items, classifications, strict=True)
        if item.call_scope == "document" and c.is_truncated
    )

    strategies = tuple(
        _evaluate_strategy(
            strategy,
            items,
            classifications,
            timeout_budget_s=timeout_budget_s,
            max_retry_depth=max_retry_depth,
        )
        for strategy in STRATEGY_NAMES
    )

    caveats = (
        "real_llm_executed is false unless an offline replay export explicitly states true."
        if not real_llm_executed
        else "Evaluated from an imported JSON export declaring real_llm_executed=true.",
        (
            "Recovery outcomes on the bundled fixture are deterministic simulations; "
            "live changes to pipeline/stage3_llm.py and AnnoCTR/internal replay remain pending."
        ),
        (
            "Upstream #971 skipped chunks are counted strictly apart from provider_at_ceiling "
            "cut-offs so skipped chunks are never double-counted as truncation."
        ),
        (
            f"Recovery depth is strictly capped at {max_retry_depth} retry level and "
            f"bounded by timeout_budget_s={timeout_budget_s:.1f}s (worker_job_timeout_s model)."
        ),
    )

    return EvaluationResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=real_llm_executed,
        timeout_budget_s=timeout_budget_s,
        max_retry_depth=max_retry_depth,
        total_items=len(items),
        total_chunk_items=sum(1 for item in items if item.call_scope == "chunk"),
        total_document_items=sum(1 for item in items if item.call_scope == "document"),
        not_truncated_count=not_truncated_count,
        skipped_upstream_971_count=skipped_upstream_971_count,
        provider_at_ceiling_count=response_too_long_count + looping_response_count,
        response_too_long_count=response_too_long_count,
        looping_response_count=looping_response_count,
        chunk_cutoffs=chunk_cutoffs,
        document_cutoffs=document_cutoffs,
        classifications=classified_records,
        strategies=strategies,
        caveats=caveats,
    )


def build_synthetic_truncation_fixtures() -> tuple[TruncationItem, ...]:
    """Return bundled offline synthetic fixtures for Stage-3 truncation evaluation.

    Covers chunk and document passes, a dense IoC table ``response_too_long``,
    a repeated JSON object ``looping_response``, a deliberation n-gram loop
    remaining residual under every strategy, upstream ``#971`` skipped chunks,
    healthy responses, and a ``worker_job_timeout_s`` budget refusal.
    """
    dense_ioc_rows = [
        f'    {{"type": "ipv4-addr", "value": "198.51.100.{idx}", "role": "c2-node-{idx}", '
        f'"note": "beacon observed on port {440 + idx} during phase {idx}"}}'
        for idx in range(1, 10)
    ]
    dense_ioc_truncated = (
        '{\n  "entities": [\n'
        + ",\n".join(dense_ioc_rows)
        + ',\n    {"type": "domain-name", "value": "stage-10.example.invalid", "note": "cut mid'
    )

    repeated_obj = (
        '    {"type": "malware", "name": "SilentBeacon", '
        '"summary": "memory-resident loader contacting remote staging server"}'
    )
    looping_objects_truncated = (
        '{\n  "entities": [\n'
        + ",\n".join([repeated_obj] * 4)
        + ',\n    {"type": "malware", "name": "SilentBeacon", "summary": "memory-resident'
    )

    doc_rel_rows = [
        f'    {{"source": "Actor-{idx}", "verb": "uses", "target": "Tool-{idx}", '
        f'"quote": "segment {idx} describes lateral deployment against host-{idx}.example.invalid"}}'
        for idx in range(1, 8)
    ]
    doc_rel_truncated = (
        '{\n  "relationships": [\n'
        + ",\n".join(doc_rel_rows)
        + ',\n    {"source": "Actor-8", "verb": "targets", "target": "Grid-'
    )

    dense_rel_rows = [
        f'    {{"source": "Intrusion-{idx}", "verb": "communicates-with", '
        f'"target": "203.0.113.{idx}", "quote": "log entry {idx} captured outbound session {100 + idx}"}}'
        for idx in range(1, 9)
    ]
    dense_rel_truncated = (
        '{\n  "relationships": [\n'
        + ",\n".join(dense_rel_rows)
        + ',\n    {"source": "Intrusion-9", "verb": "drops", "target": "stage9.bin", "quote": "truncated'
    )

    repeated_phrase = (
        "Let us verify whether candidate T1498 matches this passage better than T1499. "
    )
    ngram_loop_truncated = (
        '{\n  "selected": [\n'
        '    {"id": "T1059", "reason": "' + (repeated_phrase * 6) + "Let us verify whether"
    )

    return (
        TruncationItem(
            doc_id="doc-alpha",
            item_id="c1-healthy",
            call_scope="chunk",
            response_text='{"entities": [{"type": "ipv4-addr", "value": "192.0.2.10"}], "relationships": []}',
            provider_at_ceiling=False,
            output_tokens_limit=8192,
            tokens_used=420,
            latency_s=6.5,
            note="Healthy completed Stage-3 chunk response.",
        ),
        TruncationItem(
            doc_id="doc-alpha",
            item_id="c2-skipped-971",
            call_scope="chunk",
            response_text="",
            provider_at_ceiling=False,
            skipped_upstream_971=True,
            output_tokens_limit=8192,
            tokens_used=0,
            latency_s=0.0,
            note="Skipped upstream by #971 chunk_has_signals; must not count as truncation.",
        ),
        TruncationItem(
            doc_id="doc-alpha",
            item_id="c3-dense-ioc-table",
            call_scope="chunk",
            response_text=dense_ioc_truncated,
            provider_at_ceiling=True,
            output_tokens_limit=4096,
            tokens_used=4096,
            latency_s=48.0,
            retry_outcome=RecoveryOutcome(
                entities=6,
                relations=8,
                iocs=14,
                extra_tokens=5400,
                extra_latency_s=34.0,
                resolved=True,
                depth=1,
                sub_calls=1,
            ),
            split_outcome=RecoveryOutcome(
                entities=6,
                relations=9,
                iocs=15,
                extra_tokens=4200,
                extra_latency_s=28.0,
                resolved=True,
                depth=1,
                sub_calls=2,
            ),
            note="Dense IoC table truncated mid-object with non-repetitive entries.",
        ),
        TruncationItem(
            doc_id="doc-alpha",
            item_id="c4-looping-json",
            call_scope="chunk",
            response_text=looping_objects_truncated,
            provider_at_ceiling=True,
            output_tokens_limit=4096,
            tokens_used=4096,
            latency_s=52.0,
            retry_outcome=RecoveryOutcome(
                entities=0,
                relations=0,
                iocs=0,
                extra_tokens=8192,
                extra_latency_s=110.0,
                resolved=False,
                depth=1,
                sub_calls=1,
            ),
            split_outcome=RecoveryOutcome(
                entities=3,
                relations=2,
                iocs=2,
                extra_tokens=2600,
                extra_latency_s=22.0,
                resolved=True,
                depth=1,
                sub_calls=2,
            ),
            note="Repeated JSON entity loop; skipped by retry strategy, broken by chunk split.",
        ),
        TruncationItem(
            doc_id="doc-alpha",
            item_id="doc-alpha:3doc",
            call_scope="document",
            response_text=doc_rel_truncated,
            provider_at_ceiling=True,
            output_tokens_limit=8192,
            tokens_used=8192,
            latency_s=74.0,
            retry_outcome=RecoveryOutcome(
                entities=2,
                relations=11,
                iocs=0,
                extra_tokens=6200,
                extra_latency_s=46.0,
                resolved=True,
                depth=1,
                sub_calls=1,
            ),
            split_outcome=RecoveryOutcome(
                entities=2,
                relations=10,
                iocs=0,
                extra_tokens=5100,
                extra_latency_s=41.0,
                resolved=True,
                depth=1,
                sub_calls=2,
            ),
            note="Whole-document 3doc relation table cut off at output ceiling.",
        ),
        TruncationItem(
            doc_id="doc-beta",
            item_id="c5-healthy",
            call_scope="chunk",
            response_text='{"entities": [{"type": "threat-actor", "name": "Silent Heron"}], "relationships": []}',
            provider_at_ceiling=False,
            output_tokens_limit=8192,
            tokens_used=380,
            latency_s=5.8,
            note="Healthy completed Stage-3 chunk response.",
        ),
        TruncationItem(
            doc_id="doc-beta",
            item_id="c6-skipped-971",
            call_scope="chunk",
            response_text="",
            provider_at_ceiling=False,
            skipped_upstream_971=True,
            output_tokens_limit=8192,
            tokens_used=0,
            latency_s=0.0,
            note="Footer noise skipped upstream by #971.",
        ),
        TruncationItem(
            doc_id="doc-beta",
            item_id="c7-dense-rel-timeout",
            call_scope="chunk",
            response_text=dense_rel_truncated,
            provider_at_ceiling=True,
            output_tokens_limit=4096,
            tokens_used=4096,
            latency_s=49.0,
            retry_outcome=RecoveryOutcome(
                entities=4,
                relations=12,
                iocs=4,
                extra_tokens=7800,
                extra_latency_s=58.0,
                resolved=True,
                depth=1,
                sub_calls=1,
            ),
            split_outcome=RecoveryOutcome(
                entities=4,
                relations=12,
                iocs=4,
                extra_tokens=4800,
                extra_latency_s=38.0,
                resolved=True,
                depth=1,
                sub_calls=2,
            ),
            note="Dense relationship table refused when the 120s timeout budget is exhausted.",
        ),
        TruncationItem(
            doc_id="doc-beta",
            item_id="c8-persistent-loop",
            call_scope="chunk",
            response_text=ngram_loop_truncated,
            provider_at_ceiling=True,
            output_tokens_limit=4096,
            tokens_used=4096,
            latency_s=61.0,
            retry_outcome=RecoveryOutcome(
                entities=0,
                relations=0,
                iocs=0,
                extra_tokens=8192,
                extra_latency_s=120.0,
                resolved=False,
                depth=1,
                sub_calls=1,
            ),
            split_outcome=RecoveryOutcome(
                entities=0,
                relations=0,
                iocs=0,
                extra_tokens=3900,
                extra_latency_s=24.0,
                resolved=False,
                depth=1,
                sub_calls=2,
            ),
            note="Persistent deliberation n-gram loop; emits ADR-0110 residual under all strategies.",
        ),
        TruncationItem(
            doc_id="doc-beta",
            item_id="doc-beta:3doc",
            call_scope="document",
            response_text='{"relationships": [{"source": "Silent Heron", "verb": "targets", "target": "Energy"}]}',
            provider_at_ceiling=False,
            output_tokens_limit=8192,
            tokens_used=610,
            latency_s=9.2,
            note="Healthy completed whole-document 3doc pass.",
        ),
    )


def _as_required_str(obj: dict[str, Any], field_name: str, index: int) -> str:
    """Validate and return a required string field from a JSON item object."""
    value = obj.get(field_name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"items[{index}].{field_name} must be a non-empty string")
    return value


def _as_nonneg_int(value: Any, field_label: str) -> int:
    """Validate a non-negative integer field (rejecting booleans)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_label} must be a non-negative integer")
    return value


def _as_nonneg_float(value: Any, field_label: str) -> float:
    """Validate a finite non-negative numeric field (rejecting booleans)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_label} must be a finite non-negative number")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{field_label} must be a finite non-negative number")
    return result


def _parse_outcome(raw: Any, field_label: str) -> RecoveryOutcome | None:
    """Parse an optional simulated recovery outcome object from JSON."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError(f"{field_label} must be an object or null")
    resolved = raw.get("resolved", False)
    if not isinstance(resolved, bool):
        raise ValueError(f"{field_label}.resolved must be a boolean")
    depth = _as_nonneg_int(raw.get("depth", 1), f"{field_label}.depth")
    if depth < 1:
        raise ValueError(f"{field_label}.depth must be >= 1")
    sub_calls = _as_nonneg_int(raw.get("sub_calls", 1), f"{field_label}.sub_calls")
    return RecoveryOutcome(
        entities=_as_nonneg_int(raw.get("entities", 0), f"{field_label}.entities"),
        relations=_as_nonneg_int(raw.get("relations", 0), f"{field_label}.relations"),
        iocs=_as_nonneg_int(raw.get("iocs", 0), f"{field_label}.iocs"),
        extra_tokens=_as_nonneg_int(raw.get("extra_tokens", 0), f"{field_label}.extra_tokens"),
        extra_latency_s=_as_nonneg_float(raw.get("extra_latency_s", 0.0), f"{field_label}.extra_latency_s"),
        resolved=resolved,
        depth=depth,
        sub_calls=sub_calls,
    )


def load_truncation_input(path: Path) -> tuple[tuple[TruncationItem, ...], str, bool]:
    """Load Stage-3 truncation items from a JSON file.

    Accepts either a top-level list of item objects or a JSON object with an
    ``items`` list plus optional ``source`` and ``real_llm_executed`` fields.

    Returns ``(items, source, real_llm_executed)``.
    """
    if not path.is_file():
        raise ValueError(f"input file does not exist: {path.name}")
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds {MAX_INPUT_BYTES} bytes: {path.name}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON input in {path.name}: {exc}") from exc

    source = path.stem
    real_llm_executed = False
    if isinstance(payload, list):
        raw_items = payload
    elif isinstance(payload, dict):
        if "items" not in payload or not isinstance(payload["items"], list):
            raise ValueError("JSON object input must contain an 'items' list")
        raw_items = payload["items"]
        raw_source = payload.get("source")
        if raw_source is not None:
            if not isinstance(raw_source, str) or not raw_source.strip():
                raise ValueError("'source' must be a non-empty string when provided")
            source = raw_source.strip()
        raw_real = payload.get("real_llm_executed", False)
        if not isinstance(raw_real, bool):
            raise ValueError("'real_llm_executed' must be a boolean when provided")
        real_llm_executed = raw_real
    else:
        raise ValueError("JSON input must be a list of items or an object with 'items'")

    records: list[TruncationItem] = []
    for idx, obj in enumerate(raw_items):
        if not isinstance(obj, dict):
            raise ValueError(f"items[{idx}] must be an object")
        doc_id = _as_required_str(obj, "doc_id", idx)
        item_id = _as_required_str(obj, "item_id", idx)
        call_scope = obj.get("call_scope", "chunk")
        if call_scope not in CALL_SCOPES:
            raise ValueError(f"items[{idx}].call_scope must be one of {CALL_SCOPES}")
        response_text = obj.get("response_text", "")
        if not isinstance(response_text, str):
            raise ValueError(f"items[{idx}].response_text must be a string")
        at_ceiling = obj.get("provider_at_ceiling", False)
        if not isinstance(at_ceiling, bool):
            raise ValueError(f"items[{idx}].provider_at_ceiling must be a boolean")
        skipped_971 = obj.get("skipped_upstream_971", False)
        if not isinstance(skipped_971, bool):
            raise ValueError(f"items[{idx}].skipped_upstream_971 must be a boolean")
        note = obj.get("note", "")
        if not isinstance(note, str):
            raise ValueError(f"items[{idx}].note must be a string")
        output_tokens_limit = _as_nonneg_int(
            obj.get("output_tokens_limit", 8192), f"items[{idx}].output_tokens_limit"
        )
        tokens_used = _as_nonneg_int(obj.get("tokens_used", 0), f"items[{idx}].tokens_used")
        latency_s = _as_nonneg_float(obj.get("latency_s", 0.0), f"items[{idx}].latency_s")
        records.append(
            TruncationItem(
                doc_id=doc_id,
                item_id=item_id,
                call_scope=call_scope,
                response_text=response_text,
                provider_at_ceiling=at_ceiling,
                skipped_upstream_971=skipped_971,
                output_tokens_limit=output_tokens_limit,
                tokens_used=tokens_used,
                latency_s=latency_s,
                retry_outcome=_parse_outcome(obj.get("retry_outcome"), f"items[{idx}].retry_outcome"),
                split_outcome=_parse_outcome(obj.get("split_outcome"), f"items[{idx}].split_outcome"),
                note=note,
            )
        )
    return tuple(records), source, real_llm_executed


def _md_cell(value: str) -> str:
    """Escape pipe characters and collapse whitespace for Markdown table cells."""
    return _WHITESPACE_RE.sub(" ", value).replace("|", "\\|").strip()


def render_markdown_report(result: EvaluationResult) -> str:
    """Render an ``EvaluationResult`` as a concise Markdown comparison report."""
    lines: list[str] = [
        "## Stage-3 Truncation Classification & Bounded Recovery (#1148)",
        "",
        f"- **Source:** `{result.source}`",
        f"- **Real LLM executed:** `{str(result.real_llm_executed).lower()}`",
        f"- **Timeout budget (`worker_job_timeout_s`):** `{result.timeout_budget_s:.1f}s`",
        f"- **Max retry depth:** `{result.max_retry_depth}`",
        (
            f"- **Corpus:** `{result.total_items}` items (`{result.total_chunk_items}` chunk, "
            f"`{result.total_document_items}` document) — "
            f"`{result.provider_at_ceiling_count}` `provider_at_ceiling` "
            f"(`{result.response_too_long_count}` `response_too_long`, "
            f"`{result.looping_response_count}` `looping_response`; "
            f"`{result.chunk_cutoffs}` chunk, `{result.document_cutoffs}` document), "
            f"`{result.not_truncated_count}` `not_truncated`, "
            f"`{result.skipped_upstream_971_count}` `skipped_upstream_971`"
        ),
        "",
        "### Item Classifications",
        "",
        (
            "| Doc | Item | Pass | Cause | Reason | N-gram Ratio "
            "| Rep. Lines | Rep. Objects | Open `{`/`[` | Unclosed Str |"
        ),
        "|---|---|---|---|---|--:|--:|--:|---|---|",
    ]
    for rec in result.classifications:
        c = rec.classification
        lines.append(
            f"| `{_md_cell(rec.doc_id)}` | `{_md_cell(rec.item_id)}` | `{rec.call_scope}` "
            f"| `{c.cause}` | `{_md_cell(c.reason)}` | {c.repeated_ngram_ratio:.3f} "
            f"| {c.repeated_line_count} | {c.repeated_object_count} "
            f"| `{c.open_braces}/{c.open_brackets}` | `{str(c.unclosed_string).lower()}` |"
        )

    lines.extend(
        [
            "",
            "### Recovery Strategy Comparison",
            "",
            (
                "| Strategy | Recovered (E/R/IoC) | Extra Calls | Extra Tokens | Extra Latency (s) "
                "| Skipped Loop | Budget Refused | Depth Refused | Residual Cut-offs |"
            ),
            "|---|---|--:|--:|--:|--:|--:|--:|--:|",
        ]
    )
    for s in result.strategies:
        lines.append(
            f"| `{s.strategy}` | {s.entities_recovered}/{s.relations_recovered}/{s.iocs_recovered} "
            f"| {s.extra_calls} | {s.extra_tokens} | {s.extra_latency_s:.1f} "
            f"| {s.skipped_as_loop} | {s.refused_by_timeout_budget} "
            f"| {s.refused_by_depth_bound} | {s.residual_cutoffs} |"
        )

    lines.extend(["", "### ADR-0110 Residual Stage-Report Records", ""])
    for s in result.strategies:
        lines.append(f"#### `{s.strategy}` ({len(s.stage_report_residual_records)} residual)")
        lines.append("")
        if not s.stage_report_residual_records:
            lines.append("No residual cut-offs.")
            lines.append("")
            continue
        lines.append("| Stage | Doc | Item | Cause | Reason | Message |")
        lines.append("|---|---|---|---|---|---|")
        for r in s.stage_report_residual_records:
            lines.append(
                f"| `{r.stage}` | `{_md_cell(r.doc_id)}` | `{_md_cell(r.item_id)}` "
                f"| `{r.cause}` | `{_md_cell(r.residual_reason)}` | {_md_cell(r.message)} |"
            )
        lines.append("")

    lines.append("### Caveats")
    lines.append("")
    for caveat in result.caveats:
        lines.append(f"- {caveat}")
    lines.append("")
    return "\n".join(lines)
