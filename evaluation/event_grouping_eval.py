# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone event-grouping vs enriched-triples evaluation harness (#1725).

This module is pure stdlib and runs offline on either:

* the bundled bilingual (FR/EN) synthetic fixture dataset returned by
  :func:`build_synthetic_event_fixtures` (``real_llm_executed=False``), or
* a frozen intermediate-passage JSON payload loaded via
  :func:`load_event_eval_input`.

Design invariants:

* **Offline only, no live LLM or pipeline execution.**  Synthetic runs are
  tagged ``source="synthetic_offline_fixture"`` and ``real_llm_executed=False``.
  Frozen JSON inputs also default to ``real_llm_executed=False`` unless the
  payload explicitly records otherwise.
* **No fabricated dates.**  Partial temporal intervals store only the precision
  actually present in the source (``year``, ``month``, ``day``, or
  ``unknown``).  ``start_period`` and ``end_period`` are never padded with
  synthetic month/day values.  Strict ordering compares only non-overlapping,
  known intervals; overlapping or unknown pairs are excluded from the
  ``temporal_order_accuracy`` denominator.
* **Explicit projection-loss accounting.**  :func:`project_event_to_links`
  projects only individually justified STIX-style binary links under the
  current contract while logging every lost property (shared-event grouping,
  partial date precision, denied temporal link, non-asserted modality,
  abstention context, unpaired role, or missing per-role quote).
* **Three-arm, boundary-separated, ablated comparison.**  Evaluates
  ``current_triples``, ``enriched_triples_1406``, and ``event_grouped_roles``
  on identical frozen passages, reporting ``oracle_boundaries`` and
  ``predicted_boundaries`` separately alongside ``full``, ``no_coreference``,
  ``no_time``, and ``no_extended_context`` ablations.
* **One-to-one text-anchored matching without mandatory triggers.**  Triple
  arms do not need to emit explicit trigger spans.  Unmatched predictions
  count as false positives and unmatched gold occurrences count as omissions.
* **Explicit zero-denominator handling.**  Every ratio and F1 metric reports
  ``None`` with ``status="not_measurable"`` whenever its denominator is zero.
* **No custom top-level exception classes.**  Validation errors raise standard
  ``ValueError``.
"""
from __future__ import annotations

import calendar
import json
import random
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-event-grouping-eval/1"
EVALUATOR_VERSION = "event_grouping_eval/1.0"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-event-grouping-eval-v1"
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_INPUT = "frozen_passage_input"

ADR_0060_NOTE = (
    "Diagnostics only under ADR-0060: no threshold, prompt, or pipeline default "
    "was tuned or modified on the internal evaluation set."
)

ARMS: tuple[str, ...] = (
    "current_triples",
    "enriched_triples_1406",
    "event_grouped_roles",
)
BOUNDARY_MODES: tuple[str, ...] = (
    "oracle_boundaries",
    "predicted_boundaries",
)
ABLATIONS: tuple[str, ...] = (
    "full",
    "no_coreference",
    "no_time",
    "no_extended_context",
)
ROLE_NAMES: tuple[str, ...] = (
    "actor",
    "target",
    "instrument",
    "malware",
    "campaign",
    "location",
)
DATE_PRECISIONS: tuple[str, ...] = ("year", "month", "day", "unknown")
POLARITIES: tuple[str, ...] = ("affirmed", "denied")
MODALITIES: tuple[str, ...] = ("asserted", "hypothetical", "attributed")
VERDICTS: tuple[str, ...] = ("supported", "abstained", "rejected", "unverified")

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Offline evaluation prototype only: no live LLM calls or pipeline runs are executed.",
    "Synthetic bilingual fixtures validate harness invariants only and do not measure "
    "real-corpus accuracy (real_llm_executed=False).",
    "No new STIX SDO/SRO type is shipped; projection losses are logged against the current "
    "binary relationship contract.",
    "Real annotated corpus evaluation remains pending under #933.",
    ADR_0060_NOTE,
)

_YEAR_RE = re.compile(r"^\d{4}$")
_MONTH_RE = re.compile(r"^\d{4}-(\d{2})$")
_DAY_RE = re.compile(r"^\d{4}-(\d{2})-(\d{2})$")
_TOKEN_RE = re.compile(r"[0-9a-zA-Z\u00C0-\u024F]+")
_ROLE_WEIGHTS: dict[str, float] = {
    "actor": 1.2,
    "target": 1.2,
    "instrument": 1.0,
    "malware": 1.0,
    "campaign": 0.8,
    "location": 0.6,
}


def _norm_text(value: Any) -> str:
    """Normalize text for deterministic matching while preserving accents and case folding."""
    return " ".join(str(value or "").strip().casefold().split())


def _tokenize(text: str) -> frozenset[str]:
    """Extract lowercase word tokens from a passage or anchor string."""
    return frozenset(tok.casefold() for tok in _TOKEN_RE.findall(text or ""))


def _validate_period_for_precision(value: str | None, precision: str, field_name: str) -> str | None:
    """Validate that a partial date string matches its declared precision without padding."""
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    if precision == "unknown":
        raise ValueError(f"{field_name} cannot be set when precision is 'unknown': {cleaned!r}")
    if precision == "year":
        if not _YEAR_RE.match(cleaned):
            raise ValueError(f"{field_name} must match YYYY for year precision: {cleaned!r}")
        return cleaned
    if precision == "month":
        match = _MONTH_RE.match(cleaned)
        if not match:
            raise ValueError(f"{field_name} must match YYYY-MM for month precision: {cleaned!r}")
        month = int(match.group(1))
        if not 1 <= month <= 12:
            raise ValueError(f"Month out of range in {field_name}: {cleaned!r}")
        return cleaned
    if precision == "day":
        match = _DAY_RE.match(cleaned)
        if not match:
            raise ValueError(f"{field_name} must match YYYY-MM-DD for day precision: {cleaned!r}")
        year = int(cleaned[:4])
        month = int(match.group(1))
        day = int(match.group(2))
        if not 1 <= month <= 12:
            raise ValueError(f"Month out of range in {field_name}: {cleaned!r}")
        max_day = calendar.monthrange(year, month)[1]
        if not 1 <= day <= max_day:
            raise ValueError(f"Day out of range in {field_name}: {cleaned!r}")
        return cleaned
    raise ValueError(f"Unsupported temporal precision: {precision!r}")


def _period_bounds(period: str, precision: str) -> tuple[tuple[int, int, int], tuple[int, int, int]]:
    """Return inclusive calendar bounds strictly for internal interval comparison."""
    if precision == "year":
        year = int(period)
        return (year, 1, 1), (year, 12, 31)
    if precision == "month":
        year = int(period[:4])
        month = int(period[5:7])
        last_day = calendar.monthrange(year, month)[1]
        return (year, month, 1), (year, month, last_day)
    if precision == "day":
        year = int(period[:4])
        month = int(period[5:7])
        day = int(period[8:10])
        return (year, month, day), (year, month, day)
    raise ValueError(f"Cannot compute bounds for precision {precision!r}")


def _quantile(sorted_values: Sequence[float], q: float) -> float:
    """Compute a linearly interpolated quantile from a non-empty sorted sequence."""
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = q * (len(sorted_values) - 1)
    low_idx = int(pos)
    high_idx = min(low_idx + 1, len(sorted_values) - 1)
    frac = pos - low_idx
    return sorted_values[low_idx] * (1.0 - frac) + sorted_values[high_idx] * frac


# ── Core immutable dataclasses ───────────────────────────────────────────────


@dataclass(frozen=True)
class PartialDateInterval:
    """Partial temporal interval that never fabricates missing date components."""

    start_period: str | None = None
    end_period: str | None = None
    precision: str = "unknown"

    def __post_init__(self) -> None:
        """Validate temporal precision and period format without padding."""
        precision = str(self.precision or "unknown").strip().casefold()
        if precision not in DATE_PRECISIONS:
            raise ValueError(f"Invalid temporal precision {self.precision!r}; expected one of {DATE_PRECISIONS}.")
        start = _validate_period_for_precision(self.start_period, precision, "start_period")
        end = _validate_period_for_precision(self.end_period, precision, "end_period")
        if start is None and end is not None:
            start = end
        if end is None and start is not None:
            end = start
        if precision != "unknown" and start is None and end is None:
            precision = "unknown"
        if start is not None and end is not None:
            s_low, _ = _period_bounds(start, precision)
            _, e_high = _period_bounds(end, precision)
            if s_low > e_high:
                raise ValueError(f"start_period {start!r} exceeds end_period {end!r}.")
        object.__setattr__(self, "start_period", start)
        object.__setattr__(self, "end_period", end)
        object.__setattr__(self, "precision", precision)

    def interval_bounds(self) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
        """Return internal ``(earliest, latest)`` comparison bounds without mutating stored strings."""
        if self.precision == "unknown" or self.start_period is None or self.end_period is None:
            return None
        low, _ = _period_bounds(self.start_period, self.precision)
        _, high = _period_bounds(self.end_period, self.precision)
        return low, high

    def is_known(self) -> bool:
        """Return whether this interval carries a non-unknown partial date."""
        return self.precision != "unknown" and self.start_period is not None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this partial temporal interval to a JSON-compatible dictionary."""
        return {
            "start_period": self.start_period,
            "end_period": self.end_period,
            "precision": self.precision,
        }


def compare_partial_intervals(left: PartialDateInterval, right: PartialDateInterval) -> str | None:
    """Compare two partial intervals strictly; return ``'before'``, ``'after'``, or ``None``.

    Overlapping intervals or intervals with ``unknown`` precision return ``None``
    so callers never force an unwarranted total ordering.
    """
    left_bounds = left.interval_bounds()
    right_bounds = right.interval_bounds()
    if left_bounds is None or right_bounds is None:
        return None
    left_low, left_high = left_bounds
    right_low, right_high = right_bounds
    if left_high < right_low:
        return "before"
    if right_high < left_low:
        return "after"
    return None


@dataclass(frozen=True)
class EventOccurrence:
    """Local, text-anchored event occurrence for offline evaluation."""

    event_id: str
    trigger: str = ""
    action: str = ""
    actor: str | None = None
    target: str | None = None
    instrument: str | None = None
    malware: str | None = None
    campaign: str | None = None
    location: str | None = None
    start_period: str | None = None
    end_period: str | None = None
    precision: str = "unknown"
    polarity: str = "affirmed"
    modality: str = "asserted"
    source: str = ""
    role_quotes: tuple[tuple[str, str], ...] = ()
    score: float | None = None
    verdict: str = "supported"
    abstention_reason: str = ""
    anchor_text: str = ""
    paragraph_id: str = ""
    requires_coreference: bool = False
    requires_time: bool = False
    requires_extended_context: bool = False
    is_contradiction_member: bool = False
    contradiction_pair_id: str = ""

    def __post_init__(self) -> None:
        """Validate event fields, polarity, modality, verdict, and partial date format."""
        event_id = str(self.event_id).strip()
        if not event_id:
            raise ValueError("EventOccurrence.event_id must be non-empty.")
        polarity = str(self.polarity).strip().casefold()
        if polarity not in POLARITIES:
            raise ValueError(f"Invalid polarity {self.polarity!r}; expected one of {POLARITIES}.")
        modality = str(self.modality).strip().casefold()
        if modality not in MODALITIES:
            raise ValueError(f"Invalid modality {self.modality!r}; expected one of {MODALITIES}.")
        verdict = str(self.verdict).strip().casefold()
        if verdict not in VERDICTS:
            raise ValueError(f"Invalid verdict {self.verdict!r}; expected one of {VERDICTS}.")
        interval = PartialDateInterval(
            start_period=self.start_period,
            end_period=self.end_period,
            precision=self.precision,
        )
        normalized_quotes: list[tuple[str, str]] = []
        for role, quote in self.role_quotes:
            role_key = str(role).strip().casefold()
            quote_text = str(quote).strip()
            if role_key and quote_text:
                normalized_quotes.append((role_key, quote_text))
        object.__setattr__(self, "event_id", event_id)
        object.__setattr__(self, "polarity", polarity)
        object.__setattr__(self, "modality", modality)
        object.__setattr__(self, "verdict", verdict)
        object.__setattr__(self, "start_period", interval.start_period)
        object.__setattr__(self, "end_period", interval.end_period)
        object.__setattr__(self, "precision", interval.precision)
        object.__setattr__(self, "role_quotes", tuple(normalized_quotes))
        for role in ROLE_NAMES:
            raw_val = getattr(self, role)
            cleaned = str(raw_val).strip() if raw_val is not None else ""
            object.__setattr__(self, role, cleaned or None)

    @property
    def temporal(self) -> PartialDateInterval:
        """Return the partial temporal interval for this occurrence."""
        return PartialDateInterval(
            start_period=self.start_period,
            end_period=self.end_period,
            precision=self.precision,
        )

    def roles_dict(self) -> dict[str, str]:
        """Return a dictionary containing only populated optional role values."""
        roles: dict[str, str] = {}
        for role in ROLE_NAMES:
            value = getattr(self, role)
            if value is not None:
                roles[role] = value
        return roles

    def role_quotes_dict(self) -> dict[str, str]:
        """Return per-role evidence quotes as a dictionary."""
        return dict(self.role_quotes)

    def is_abstained(self) -> bool:
        """Return whether this occurrence represents a motivated abstention."""
        return self.verdict == "abstained" or bool(self.abstention_reason.strip())

    def to_dict(self) -> dict[str, Any]:
        """Serialize this event occurrence to a JSON-compatible dictionary."""
        return {
            "event_id": self.event_id,
            "trigger": self.trigger,
            "action": self.action,
            "roles": self.roles_dict(),
            "temporal": self.temporal.to_dict(),
            "polarity": self.polarity,
            "modality": self.modality,
            "source": self.source,
            "role_quotes": self.role_quotes_dict(),
            "score": self.score,
            "verdict": self.verdict,
            "abstention_reason": self.abstention_reason,
            "anchor_text": self.anchor_text,
            "paragraph_id": self.paragraph_id,
            "requires_coreference": self.requires_coreference,
            "requires_time": self.requires_time,
            "requires_extended_context": self.requires_extended_context,
            "is_contradiction_member": self.is_contradiction_member,
            "contradiction_pair_id": self.contradiction_pair_id,
        }


@dataclass(frozen=True)
class ProjectedLink:
    """Single STIX-style binary link justified under the current relationship contract."""

    source_role: str
    source_value: str
    predicate: str
    target_role: str
    target_value: str
    event_id: str
    polarity: str
    modality: str
    evidence_quote: str
    start_period: str | None
    end_period: str | None
    temporal_precision: str

    def semantic_key(self) -> tuple[str, str, str, str, str]:
        """Return the canonical oriented relation key including polarity and modality."""
        return (
            _norm_text(self.source_value),
            _norm_text(self.predicate),
            _norm_text(self.target_value),
            self.polarity,
            self.modality,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this projected link to a JSON-compatible dictionary."""
        return {
            "source_role": self.source_role,
            "source_value": self.source_value,
            "predicate": self.predicate,
            "target_role": self.target_role,
            "target_value": self.target_value,
            "event_id": self.event_id,
            "polarity": self.polarity,
            "modality": self.modality,
            "evidence_quote": self.evidence_quote,
            "temporal": {
                "start_period": self.start_period,
                "end_period": self.end_period,
                "precision": self.temporal_precision,
            },
        }


@dataclass(frozen=True)
class ProjectionLossRecord:
    """Explicit record of information lost when flattening an event into STIX-style links."""

    event_id: str
    loss_type: str
    detail: str
    lost_fields: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this projection-loss record to a JSON-compatible dictionary."""
        return {
            "event_id": self.event_id,
            "loss_type": self.loss_type,
            "detail": self.detail,
            "lost_fields": list(self.lost_fields),
        }


@dataclass(frozen=True)
class ProjectionResult:
    """Output of projecting a single local event occurrence to binary STIX-style links."""

    event_id: str
    links: tuple[ProjectedLink, ...]
    losses: tuple[ProjectionLossRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this projection result to a JSON-compatible dictionary."""
        return {
            "event_id": self.event_id,
            "links": [link.to_dict() for link in self.links],
            "losses": [loss.to_dict() for loss in self.losses],
        }


@dataclass(frozen=True)
class RatioMetric:
    """Explicit ratio metric carrying numerator, denominator, and zero-denominator status."""

    value: float | None
    numerator: int
    denominator: int
    status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ratio metric to a JSON-compatible dictionary."""
        return {
            "value": self.value,
            "numerator": self.numerator,
            "denominator": self.denominator,
            "status": self.status,
        }


@dataclass(frozen=True)
class F1Metric:
    """Precision, recall, and F1 metric with explicit zero-denominator handling."""

    precision: float | None
    recall: float | None
    f1: float | None
    tp: int
    fp: int
    fn: int
    status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this F1 metric to a JSON-compatible dictionary."""
        return {
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "status": self.status,
        }


@dataclass(frozen=True)
class BootstrapCIResult:
    """Deterministic paired family-level bootstrap confidence interval."""

    comparison: str
    metric: str
    n_families: int
    n_resamples: int
    seed: int
    confidence: float
    mean_delta: float | None
    ci_low: float | None
    ci_high: float | None
    status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this bootstrap CI result to a JSON-compatible dictionary."""
        return {
            "comparison": self.comparison,
            "metric": self.metric,
            "n_families": self.n_families,
            "n_resamples": self.n_resamples,
            "seed": self.seed,
            "confidence": self.confidence,
            "mean_delta": self.mean_delta,
            "ci_low": self.ci_low,
            "ci_high": self.ci_high,
            "status": self.status,
        }


@dataclass(frozen=True)
class EventMatchRecord:
    """One-to-one text-anchored match outcome for a single gold or predicted occurrence."""

    doc_id: str
    gold_event_id: str | None
    pred_event_id: str | None
    outcome: str
    match_score: float
    cross_event_misattached_roles: tuple[str, ...]
    complete_event: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this event match record to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "gold_event_id": self.gold_event_id,
            "pred_event_id": self.pred_event_id,
            "outcome": self.outcome,
            "match_score": self.match_score,
            "cross_event_misattached_roles": list(self.cross_event_misattached_roles),
            "complete_event": self.complete_event,
        }


@dataclass(frozen=True)
class SliceEvaluation:
    """Aggregated evaluation metrics for one ``(arm, boundary_mode, ablation)`` slice."""

    arm: str
    boundary_mode: str
    ablation: str
    n_documents: int
    n_gold_events: int
    n_predicted_events: int
    matched_count: int
    unmatched_pred_fp_count: int
    unmatched_gold_fn_count: int
    cross_event_misattachment_rate: RatioMetric
    omission_rate: RatioMetric
    role_tuple_f1: F1Metric
    complete_event_rate: RatioMetric
    temporal_order_accuracy: RatioMetric
    excluded_unorderable_pairs: int
    preserved_contradictions_rate: RatioMetric
    pre_projection_relation_f1: F1Metric
    post_projection_relation_f1: F1Metric
    projection_loss_counts: dict[str, int]
    cross_event_link_count: int
    motivated_abstention_hits: int
    motivated_abstention_gold: int
    matches: tuple[EventMatchRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this slice evaluation summary to a JSON-compatible dictionary."""
        return {
            "arm": self.arm,
            "boundary_mode": self.boundary_mode,
            "ablation": self.ablation,
            "n_documents": self.n_documents,
            "n_gold_events": self.n_gold_events,
            "n_predicted_events": self.n_predicted_events,
            "matched_count": self.matched_count,
            "unmatched_pred_fp_count": self.unmatched_pred_fp_count,
            "unmatched_gold_fn_count": self.unmatched_gold_fn_count,
            "cross_event_misattachment_rate": self.cross_event_misattachment_rate.to_dict(),
            "omission_rate": self.omission_rate.to_dict(),
            "role_tuple_f1": self.role_tuple_f1.to_dict(),
            "complete_event_rate": self.complete_event_rate.to_dict(),
            "temporal_order_accuracy": self.temporal_order_accuracy.to_dict(),
            "excluded_unorderable_pairs": self.excluded_unorderable_pairs,
            "preserved_contradictions_rate": self.preserved_contradictions_rate.to_dict(),
            "pre_projection_relation_f1": self.pre_projection_relation_f1.to_dict(),
            "post_projection_relation_f1": self.post_projection_relation_f1.to_dict(),
            "projection_loss_counts": dict(sorted(self.projection_loss_counts.items())),
            "cross_event_link_count": self.cross_event_link_count,
            "motivated_abstention_hits": self.motivated_abstention_hits,
            "motivated_abstention_gold": self.motivated_abstention_gold,
            "matches": [match.to_dict() for match in self.matches],
        }


@dataclass(frozen=True)
class EventGroupingEvalResult:
    """Complete offline evaluation result comparing three arms, boundaries, and ablations."""

    schema_version: str
    evaluator_version: str
    dataset_version: str
    source: str
    real_llm_executed: bool
    n_documents: int
    n_families: int
    slices: tuple[SliceEvaluation, ...]
    family_bootstrap_cis: tuple[BootstrapCIResult, ...]
    limitations: tuple[str, ...]

    def get_slice(self, arm: str, boundary_mode: str, ablation: str = "full") -> SliceEvaluation:
        """Retrieve a single slice evaluation by ``(arm, boundary_mode, ablation)``."""
        for item in self.slices:
            if item.arm == arm and item.boundary_mode == boundary_mode and item.ablation == ablation:
                return item
        raise ValueError(f"Slice not found: arm={arm!r}, boundary_mode={boundary_mode!r}, ablation={ablation!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full evaluation result to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "dataset_version": self.dataset_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "n_documents": self.n_documents,
            "n_families": self.n_families,
            "slices": [item.to_dict() for item in self.slices],
            "family_bootstrap_cis": [ci.to_dict() for ci in self.family_bootstrap_cis],
            "limitations": list(self.limitations),
        }


# ── Metric helpers ───────────────────────────────────────────────────────────


def make_ratio(numerator: int, denominator: int) -> RatioMetric:
    """Build a :class:`RatioMetric` with explicit zero-denominator handling."""
    if denominator <= 0:
        return RatioMetric(value=None, numerator=numerator, denominator=denominator, status="not_measurable")
    return RatioMetric(
        value=numerator / denominator,
        numerator=numerator,
        denominator=denominator,
        status="ok",
    )


def make_f1(tp: int, fp: int, fn: int) -> F1Metric:
    """Build an :class:`F1Metric` with explicit zero-denominator handling."""
    precision: float | None = tp / (tp + fp) if (tp + fp) > 0 else None
    recall: float | None = tp / (tp + fn) if (tp + fn) > 0 else None
    denom = 2 * tp + fp + fn
    if denom <= 0:
        return F1Metric(
            precision=precision,
            recall=recall,
            f1=None,
            tp=tp,
            fp=fp,
            fn=fn,
            status="not_measurable",
        )
    return F1Metric(
        precision=precision,
        recall=recall,
        f1=(2.0 * tp) / denom,
        tp=tp,
        fp=fp,
        fn=fn,
        status="ok",
    )


def bootstrap_family_ci(
    pairs: Sequence[tuple[str, float, float]],
    *,
    comparison: str,
    metric: str,
    n_resamples: int = 10000,
    seed: int = 13,
    confidence: float = 0.95,
) -> BootstrapCIResult:
    """Compute a deterministic paired family-level bootstrap CI for ``(candidate - baseline)``."""
    if not pairs:
        return BootstrapCIResult(
            comparison=comparison,
            metric=metric,
            n_families=0,
            n_resamples=n_resamples,
            seed=seed,
            confidence=confidence,
            mean_delta=None,
            ci_low=None,
            ci_high=None,
            status="not_measurable",
        )
    if n_resamples <= 0:
        raise ValueError("n_resamples must be positive.")
    if not 0.0 < confidence < 1.0:
        raise ValueError("confidence must be strictly between 0 and 1.")

    deltas = [candidate - baseline for _fam_id, baseline, candidate in pairs]
    n_fam = len(deltas)
    point_mean = sum(deltas) / n_fam

    # Deterministic statistical bootstrap resampling (not cryptographic).
    rng = random.Random(seed)  # noqa: S311
    means: list[float] = []
    for _ in range(n_resamples):
        total = 0.0
        for _idx in range(n_fam):
            total += deltas[rng.randrange(n_fam)]
        means.append(total / n_fam)
    means.sort()
    alpha = 1.0 - confidence
    return BootstrapCIResult(
        comparison=comparison,
        metric=metric,
        n_families=n_fam,
        n_resamples=n_resamples,
        seed=seed,
        confidence=confidence,
        mean_delta=point_mean,
        ci_low=_quantile(means, alpha / 2.0),
        ci_high=_quantile(means, 1.0 - alpha / 2.0),
        status="ok",
    )


# ── Projection helpers and loss logging ──────────────────────────────────────


def _candidate_relation_specs(event: EventOccurrence) -> list[tuple[str, str, str]]:
    """Return oriented STIX-style binary relation specs ``(source_role, predicate, target_role)``."""
    roles = event.roles_dict()
    specs: list[tuple[str, str, str]] = []
    if "actor" in roles and "instrument" in roles:
        specs.append(("actor", "uses", "instrument"))
    if "actor" in roles and "malware" in roles:
        specs.append(("actor", "uses", "malware"))
    if "actor" in roles and "target" in roles:
        specs.append(("actor", "targets", "target"))
    if "actor" in roles and "location" in roles:
        specs.append(("actor", "targets", "location"))
    if "campaign" in roles and "actor" in roles:
        specs.append(("campaign", "attributed-to", "actor"))
    if "campaign" in roles and "instrument" in roles:
        specs.append(("campaign", "uses", "instrument"))
    if "campaign" in roles and "malware" in roles:
        specs.append(("campaign", "uses", "malware"))
    if "campaign" in roles and "target" in roles:
        specs.append(("campaign", "targets", "target"))
    if "campaign" in roles and "location" in roles:
        specs.append(("campaign", "targets", "location"))
    if "malware" in roles and "target" in roles and "actor" not in roles and "campaign" not in roles:
        specs.append(("malware", "targets", "target"))
    return specs


def _semantic_links_pre_projection(event: EventOccurrence) -> list[ProjectedLink]:
    """Extract all event-level semantic binary links before STIX projection filtering."""
    if event.is_abstained():
        return []
    roles = event.roles_dict()
    quotes = event.role_quotes_dict()
    fallback_quote = event.anchor_text
    links: list[ProjectedLink] = []
    for src_role, predicate, tgt_role in _candidate_relation_specs(event):
        quote = " | ".join(q for q in (quotes.get(src_role, ""), quotes.get(tgt_role, "")) if q) or fallback_quote
        links.append(
            ProjectedLink(
                source_role=src_role,
                source_value=roles[src_role],
                predicate=predicate,
                target_role=tgt_role,
                target_value=roles[tgt_role],
                event_id=event.event_id,
                polarity=event.polarity,
                modality=event.modality,
                evidence_quote=quote,
                start_period=event.start_period,
                end_period=event.end_period,
                temporal_precision=event.precision,
            )
        )
    return links


def project_event_to_links(event: EventOccurrence) -> ProjectionResult:
    """Project a local occurrence to individually justified STIX-style binary links.

    Logs explicit :class:`ProjectionLossRecord` entries whenever flattening
    discards event grouping, partial date precision, denied polarity/temporal
    links, non-asserted modality, abstention context, unpaired roles, or
    links lacking per-role quote support.
    """
    losses: list[ProjectionLossRecord] = []
    roles = event.roles_dict()
    quotes = event.role_quotes_dict()

    if event.precision in {"year", "month"}:
        losses.append(
            ProjectionLossRecord(
                event_id=event.event_id,
                loss_type="lost_partial_date_precision",
                detail=(
                    f"Partial {event.precision}-precision interval "
                    f"({event.start_period}..{event.end_period}) cannot be represented "
                    "in flat STIX links without fabricating missing date components."
                ),
                lost_fields=("start_period", "end_period", "precision"),
            )
        )

    if event.is_abstained():
        losses.append(
            ProjectionLossRecord(
                event_id=event.event_id,
                loss_type="lost_abstention_context",
                detail=(
                    f"Motivated abstention ({event.abstention_reason or 'unspecified'}) "
                    "emits zero STIX links and loses the unresolved-role record."
                ),
                lost_fields=("verdict", "abstention_reason", *sorted(roles.keys())),
            )
        )
        return ProjectionResult(event_id=event.event_id, links=(), losses=tuple(losses))

    if event.polarity == "denied":
        loss_type = "lost_denied_temporal_link" if event.temporal.is_known() else "lost_denied_polarity_link"
        losses.append(
            ProjectionLossRecord(
                event_id=event.event_id,
                loss_type=loss_type,
                detail=(
                    "Denied occurrence is withheld from affirmed STIX links to avoid "
                    "encoding a negation as a positive relationship."
                ),
                lost_fields=("polarity", *sorted(roles.keys())),
            )
        )
        return ProjectionResult(event_id=event.event_id, links=(), losses=tuple(losses))

    if event.modality != "asserted":
        losses.append(
            ProjectionLossRecord(
                event_id=event.event_id,
                loss_type="lost_non_asserted_modality",
                detail=(
                    f"Occurrence with modality={event.modality!r} is withheld from "
                    "unqualified STIX binary links."
                ),
                lost_fields=("modality", *sorted(roles.keys())),
            )
        )
        return ProjectionResult(event_id=event.event_id, links=(), losses=tuple(losses))

    links: list[ProjectedLink] = []
    covered_roles: set[str] = set()
    has_any_role_quotes = bool(quotes)

    for src_role, predicate, tgt_role in _candidate_relation_specs(event):
        if has_any_role_quotes and (src_role not in quotes or tgt_role not in quotes):
            missing = tuple(r for r in (src_role, tgt_role) if r not in quotes)
            losses.append(
                ProjectionLossRecord(
                    event_id=event.event_id,
                    loss_type="lost_unjustified_role_link",
                    detail=(
                        f"Link ({src_role} -{predicate}-> {tgt_role}) withheld because "
                        f"role quote(s) are missing for {missing}."
                    ),
                    lost_fields=missing,
                )
            )
            continue
        quote_parts = [quotes[r] for r in (src_role, tgt_role) if r in quotes]
        quote = " | ".join(quote_parts) if quote_parts else event.anchor_text
        links.append(
            ProjectedLink(
                source_role=src_role,
                source_value=roles[src_role],
                predicate=predicate,
                target_role=tgt_role,
                target_value=roles[tgt_role],
                event_id=event.event_id,
                polarity=event.polarity,
                modality=event.modality,
                evidence_quote=quote,
                start_period=event.start_period,
                end_period=event.end_period,
                temporal_precision=event.precision,
            )
        )
        covered_roles.add(src_role)
        covered_roles.add(tgt_role)

    if len(links) >= 2 or (len(links) >= 1 and len(roles) >= 3):
        losses.append(
            ProjectionLossRecord(
                event_id=event.event_id,
                loss_type="lost_shared_event_grouping",
                detail=(
                    f"Flattening {len(links)} binary link(s) across {len(roles)} roles "
                    "discards the shared local event occurrence boundary."
                ),
                lost_fields=("event_id", "trigger", "action"),
            )
        )

    unpaired = sorted(set(roles.keys()) - covered_roles)
    if unpaired:
        losses.append(
            ProjectionLossRecord(
                event_id=event.event_id,
                loss_type="lost_unpaired_role",
                detail=f"Role(s) {tuple(unpaired)} could not be projected into any justified binary link.",
                lost_fields=tuple(unpaired),
            )
        )

    return ProjectionResult(event_id=event.event_id, links=tuple(links), losses=tuple(losses))


# ── One-to-one text-anchored matching ────────────────────────────────────────


def _event_anchor_tokens(event: EventOccurrence) -> frozenset[str]:
    """Collect text-anchor tokens from anchor text and role quotes (triggers optional)."""
    parts = [event.anchor_text, *event.role_quotes_dict().values()]
    tokens: set[str] = set()
    for part in parts:
        tokens.update(_tokenize(part))
    return frozenset(tokens)


def _pair_match_score(gold: EventOccurrence, pred: EventOccurrence) -> float:
    """Score text-anchored compatibility between a gold and predicted occurrence.

    Does NOT require explicit triggers so triple-based arms match fairly.
    Returns ``0.0`` when no text-anchor or role evidence links the pair.
    """
    gold_tokens = _event_anchor_tokens(gold)
    pred_tokens = _event_anchor_tokens(pred)
    anchor_jaccard = 0.0
    if gold_tokens and pred_tokens:
        inter = len(gold_tokens & pred_tokens)
        union = len(gold_tokens | pred_tokens)
        anchor_jaccard = inter / union if union > 0 else 0.0

    gold_roles = {role: _norm_text(val) for role, val in gold.roles_dict().items()}
    pred_roles = {role: _norm_text(val) for role, val in pred.roles_dict().items()}
    shared_role_score = 0.0
    shared_roles = 0
    for role, g_val in gold_roles.items():
        if pred_roles.get(role) == g_val:
            shared_role_score += _ROLE_WEIGHTS.get(role, 0.5)
            shared_roles += 1

    # Require minimum anchor or role evidence before allowing a match.
    same_paragraph = bool(gold.paragraph_id and pred.paragraph_id and gold.paragraph_id == pred.paragraph_id)
    if anchor_jaccard < 0.15 and shared_roles == 0 and not same_paragraph:
        return 0.0
    if anchor_jaccard == 0.0 and shared_roles < 2 and not (same_paragraph and shared_roles >= 1):
        return 0.0

    score = 2.0 * anchor_jaccard + shared_role_score
    if gold.polarity == pred.polarity:
        score += 0.5
    if same_paragraph:
        score += 0.35
    if gold.temporal.is_known() and pred.temporal.is_known():
        if gold.start_period == pred.start_period and gold.end_period == pred.end_period:
            score += 0.5
        elif compare_partial_intervals(gold.temporal, pred.temporal) is None:
            score += 0.2
    if gold.is_abstained() == pred.is_abstained():
        score += 0.2
    if gold.trigger and pred.trigger and _norm_text(gold.trigger) == _norm_text(pred.trigger):
        score += 0.1
    return score


def _hungarian_max_weight(weights: Sequence[Sequence[float]]) -> list[tuple[int, int]]:
    """Solve maximum-weight bipartite matching via exact Hungarian algorithm."""
    n_rows = len(weights)
    n_cols = len(weights[0]) if n_rows > 0 else 0
    if n_rows == 0 or n_cols == 0:
        return []
    dim = max(n_rows, n_cols)
    max_w = max((w for row in weights for w in row), default=0.0)
    cost = [[max_w for _ in range(dim)] for _ in range(dim)]
    for i in range(n_rows):
        for j in range(n_cols):
            cost[i][j] = max_w - max(0.0, weights[i][j])

    u = [0.0] * (dim + 1)
    v = [0.0] * (dim + 1)
    p = [0] * (dim + 1)
    way = [0] * (dim + 1)

    for i in range(1, dim + 1):
        p[0] = i
        j0 = 0
        minv = [float("inf")] * (dim + 1)
        used = [False] * (dim + 1)
        while True:
            used[j0] = True
            i0 = p[j0]
            delta = float("inf")
            j1 = 0
            for j in range(1, dim + 1):
                if not used[j]:
                    cur = cost[i0 - 1][j - 1] - u[i0] - v[j]
                    if cur < minv[j]:
                        minv[j] = cur
                        way[j] = j0
                    if minv[j] < delta:
                        delta = minv[j]
                        j1 = j
            for j in range(dim + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while True:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
            if j0 == 0:
                break

    pairs: list[tuple[int, int]] = []
    for j in range(1, dim + 1):
        i = p[j]
        if 1 <= i <= n_rows and 1 <= j <= n_cols and weights[i - 1][j - 1] > 0.0:
            pairs.append((i - 1, j - 1))
    pairs.sort()
    return pairs


def match_events_one_to_one(
    gold_events: Sequence[EventOccurrence],
    pred_events: Sequence[EventOccurrence],
) -> tuple[list[tuple[int, int, float]], list[int], list[int]]:
    """Perform optimal one-to-one text-anchored matching between gold and predicted events."""
    if not gold_events or not pred_events:
        return [], list(range(len(gold_events))), list(range(len(pred_events)))
    matrix = [[_pair_match_score(g, p) for p in pred_events] for g in gold_events]
    matched_pairs = _hungarian_max_weight(matrix)
    matched_gold = {g_idx for g_idx, _p_idx in matched_pairs}
    matched_pred = {p_idx for _g_idx, p_idx in matched_pairs}
    matches = [(g_idx, p_idx, matrix[g_idx][p_idx]) for g_idx, p_idx in matched_pairs]
    unmatched_gold = [idx for idx in range(len(gold_events)) if idx not in matched_gold]
    unmatched_pred = [idx for idx in range(len(pred_events)) if idx not in matched_pred]
    return matches, unmatched_gold, unmatched_pred


# ── Ablation transforms ──────────────────────────────────────────────────────


def apply_ablation(events: Sequence[EventOccurrence], ablation: str) -> list[EventOccurrence]:
    """Deterministically apply an ablation transform to a sequence of occurrences."""
    if ablation not in ABLATIONS:
        raise ValueError(f"Invalid ablation {ablation!r}; expected one of {ABLATIONS}.")
    if ablation == "full":
        return list(events)
    if ablation == "no_time":
        return [
            EventOccurrence(
                event_id=ev.event_id,
                trigger=ev.trigger,
                action=ev.action,
                actor=ev.actor,
                target=ev.target,
                instrument=ev.instrument,
                malware=ev.malware,
                campaign=ev.campaign,
                location=ev.location,
                start_period=None,
                end_period=None,
                precision="unknown",
                polarity=ev.polarity,
                modality=ev.modality,
                source=ev.source,
                role_quotes=ev.role_quotes,
                score=ev.score,
                verdict=ev.verdict,
                abstention_reason=ev.abstention_reason,
                anchor_text=ev.anchor_text,
                paragraph_id=ev.paragraph_id,
                requires_coreference=ev.requires_coreference,
                requires_time=ev.requires_time,
                requires_extended_context=ev.requires_extended_context,
                is_contradiction_member=ev.is_contradiction_member,
                contradiction_pair_id=ev.contradiction_pair_id,
            )
            for ev in events
        ]
    if ablation == "no_coreference":
        transformed: list[EventOccurrence] = []
        for ev in events:
            if ev.requires_coreference:
                transformed.append(
                    EventOccurrence(
                        event_id=ev.event_id,
                        trigger=ev.trigger,
                        action=ev.action,
                        actor=None,
                        target=ev.target,
                        instrument=ev.instrument,
                        malware=ev.malware,
                        campaign=ev.campaign,
                        location=ev.location,
                        start_period=ev.start_period,
                        end_period=ev.end_period,
                        precision=ev.precision,
                        polarity=ev.polarity,
                        modality=ev.modality,
                        source=ev.source,
                        role_quotes=tuple((r, q) for r, q in ev.role_quotes if r != "actor"),
                        score=ev.score,
                        verdict="abstained",
                        abstention_reason="coreference_ablated",
                        anchor_text=ev.anchor_text,
                        paragraph_id=ev.paragraph_id,
                        requires_coreference=ev.requires_coreference,
                        requires_time=ev.requires_time,
                        requires_extended_context=ev.requires_extended_context,
                        is_contradiction_member=ev.is_contradiction_member,
                        contradiction_pair_id=ev.contradiction_pair_id,
                    )
                )
            else:
                transformed.append(ev)
        return transformed
    # no_extended_context: drop occurrences that depend on extended cross-paragraph context.
    return [ev for ev in events if not ev.requires_extended_context]


# ── Parsing and loading frozen inputs ────────────────────────────────────────


def _parse_event(raw: Mapping[str, Any], default_id: str) -> EventOccurrence:
    """Parse a JSON mapping into a validated :class:`EventOccurrence`."""
    if not isinstance(raw, Mapping):
        raise ValueError("Each event occurrence must be a JSON object.")
    roles_raw = raw.get("roles")
    roles_map = roles_raw if isinstance(roles_raw, Mapping) else {}
    temporal_raw = raw.get("temporal")
    temporal_map = temporal_raw if isinstance(temporal_raw, Mapping) else {}
    quotes_raw = raw.get("role_quotes")
    quote_pairs: list[tuple[str, str]] = []
    if isinstance(quotes_raw, Mapping):
        for k, v in quotes_raw.items():
            quote_pairs.append((str(k), str(v)))
    score_raw = raw.get("score")
    score = float(score_raw) if score_raw is not None else None
    return EventOccurrence(
        event_id=str(raw.get("event_id") or default_id),
        trigger=str(raw.get("trigger", "")),
        action=str(raw.get("action", "")),
        actor=roles_map.get("actor", raw.get("actor")),
        target=roles_map.get("target", raw.get("target")),
        instrument=roles_map.get("instrument", raw.get("instrument")),
        malware=roles_map.get("malware", raw.get("malware")),
        campaign=roles_map.get("campaign", raw.get("campaign")),
        location=roles_map.get("location", raw.get("location")),
        start_period=temporal_map.get("start_period", raw.get("start_period")),
        end_period=temporal_map.get("end_period", raw.get("end_period")),
        precision=str(temporal_map.get("precision", raw.get("precision", "unknown"))),
        polarity=str(raw.get("polarity", "affirmed")),
        modality=str(raw.get("modality", "asserted")),
        source=str(raw.get("source", "")),
        role_quotes=tuple(quote_pairs),
        score=score,
        verdict=str(raw.get("verdict", "supported")),
        abstention_reason=str(raw.get("abstention_reason", "")),
        anchor_text=str(raw.get("anchor_text", "")),
        paragraph_id=str(raw.get("paragraph_id", "")),
        requires_coreference=bool(raw.get("requires_coreference", False)),
        requires_time=bool(raw.get("requires_time", False)),
        requires_extended_context=bool(raw.get("requires_extended_context", False)),
        is_contradiction_member=bool(raw.get("is_contradiction_member", False)),
        contradiction_pair_id=str(raw.get("contradiction_pair_id", "")),
    )


def load_event_eval_input(path: str | Path) -> dict[str, Any]:
    """Load and minimally validate a frozen event-grouping evaluation JSON payload."""
    file_path = Path(path)
    payload = json.loads(file_path.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise ValueError("Evaluation input JSON must be a top-level object.")
    docs = payload.get("documents")
    if not isinstance(docs, Sequence) or isinstance(docs, (str, bytes)) or not docs:
        raise ValueError("Evaluation input JSON must contain a non-empty 'documents' list.")
    return dict(payload)


def _validate_and_parse_documents(
    payload: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Parse raw documents into validated gold and per-(arm, boundary) occurrences."""
    raw_docs = payload.get("documents")
    if not isinstance(raw_docs, Sequence) or isinstance(raw_docs, (str, bytes)) or not raw_docs:
        raise ValueError("Evaluation payload must contain a non-empty 'documents' list.")
    parsed_docs: list[dict[str, Any]] = []
    for doc_idx, raw_doc in enumerate(raw_docs):
        if not isinstance(raw_doc, Mapping):
            raise ValueError(f"Document at index {doc_idx} must be a JSON object.")
        doc_id = str(raw_doc.get("doc_id", "")).strip()
        if not doc_id:
            raise ValueError(f"Document at index {doc_idx} requires a non-empty 'doc_id'.")
        family_id = str(raw_doc.get("family_id", doc_id)).strip() or doc_id
        raw_gold = raw_doc.get("gold_events", [])
        if not isinstance(raw_gold, Sequence) or isinstance(raw_gold, (str, bytes)):
            raise ValueError(f"Document {doc_id!r} field 'gold_events' must be a list.")
        gold_events = [_parse_event(ev, f"{doc_id}-gold-{i}") for i, ev in enumerate(raw_gold)]

        raw_preds = raw_doc.get("predictions", {})
        if not isinstance(raw_preds, Mapping):
            raise ValueError(f"Document {doc_id!r} field 'predictions' must be an object.")
        predictions: dict[str, dict[str, list[EventOccurrence]]] = {}
        for arm in ARMS:
            arm_block = raw_preds.get(arm, {})
            if not isinstance(arm_block, Mapping):
                raise ValueError(f"Document {doc_id!r} predictions[{arm!r}] must be an object.")
            predictions[arm] = {}
            for boundary in BOUNDARY_MODES:
                raw_list = arm_block.get(boundary, [])
                if not isinstance(raw_list, Sequence) or isinstance(raw_list, (str, bytes)):
                    raise ValueError(
                        f"Document {doc_id!r} predictions[{arm!r}][{boundary!r}] must be a list."
                    )
                predictions[arm][boundary] = [
                    _parse_event(ev, f"{doc_id}-{arm}-{boundary}-{i}") for i, ev in enumerate(raw_list)
                ]

        parsed_docs.append(
            {
                "doc_id": doc_id,
                "family_id": family_id,
                "paragraphs": list(raw_doc.get("paragraphs", [])),
                "gold_events": gold_events,
                "predictions": predictions,
            }
        )
    return parsed_docs


# ── Slice scoring ────────────────────────────────────────────────────────────


def _temporal_compatible(gold: PartialDateInterval, pred: PartialDateInterval) -> bool:
    """Return whether predicted temporal interval matches gold without fabricating precision."""
    if not gold.is_known() and not pred.is_known():
        return True
    if not gold.is_known() or not pred.is_known():
        return False
    return (
        gold.precision == pred.precision
        and gold.start_period == pred.start_period
        and gold.end_period == pred.end_period
    )


def _is_complete_event(gold: EventOccurrence, pred: EventOccurrence) -> bool:
    """Check whether a matched prediction reproduces every annotated aspect of gold."""
    if gold.is_abstained():
        return pred.is_abstained() and gold.roles_dict().keys() == pred.roles_dict().keys()
    if pred.is_abstained():
        return False
    gold_roles = {r: _norm_text(v) for r, v in gold.roles_dict().items()}
    pred_roles = {r: _norm_text(v) for r, v in pred.roles_dict().items()}
    return (
        gold_roles == pred_roles
        and gold.polarity == pred.polarity
        and gold.modality == pred.modality
        and _temporal_compatible(gold.temporal, pred.temporal)
    )


def _score_document(
    doc_id: str,
    gold_events: Sequence[EventOccurrence],
    pred_events: Sequence[EventOccurrence],
) -> dict[str, Any]:
    """Score a single document's gold vs predicted event occurrences."""
    matches, unmatched_gold, unmatched_pred = match_events_one_to_one(gold_events, pred_events)
    gold_to_pred = {g_idx: p_idx for g_idx, p_idx, _s in matches}

    # Build role -> set of gold event indices owning that normalized value in this document.
    role_owners: dict[tuple[str, str], set[int]] = {}
    for g_idx, g_ev in enumerate(gold_events):
        for role, val in g_ev.roles_dict().items():
            key = (role, _norm_text(val))
            role_owners.setdefault(key, set()).add(g_idx)

    evaluable_roles = 0
    wrong_event_roles = 0
    cross_event_links = 0
    complete_events = 0
    motivated_abstention_gold = 0
    motivated_abstention_hits = 0

    match_records: list[EventMatchRecord] = []
    for g_idx, p_idx, score in matches:
        g_ev = gold_events[g_idx]
        p_ev = pred_events[p_idx]
        if g_ev.is_abstained():
            motivated_abstention_gold += 1
            if p_ev.is_abstained():
                motivated_abstention_hits += 1

        misattached: list[str] = []
        gold_roles_norm = {r: _norm_text(v) for r, v in g_ev.roles_dict().items()}
        for role, p_val in p_ev.roles_dict().items():
            norm_val = _norm_text(p_val)
            owners = role_owners.get((role, norm_val))
            if owners is not None:
                evaluable_roles += 1
                if g_idx not in owners:
                    wrong_event_roles += 1
                    misattached.append(role)
                    if gold_roles_norm.get(role) != norm_val:
                        cross_event_links += 1

        complete = _is_complete_event(g_ev, p_ev)
        if complete:
            complete_events += 1
        match_records.append(
            EventMatchRecord(
                doc_id=doc_id,
                gold_event_id=g_ev.event_id,
                pred_event_id=p_ev.event_id,
                outcome="matched",
                match_score=score,
                cross_event_misattached_roles=tuple(sorted(misattached)),
                complete_event=complete,
            )
        )

    for g_idx in unmatched_gold:
        g_ev = gold_events[g_idx]
        if g_ev.is_abstained():
            motivated_abstention_gold += 1
        match_records.append(
            EventMatchRecord(
                doc_id=doc_id,
                gold_event_id=g_ev.event_id,
                pred_event_id=None,
                outcome="omission_fn",
                match_score=0.0,
                cross_event_misattached_roles=(),
                complete_event=False,
            )
        )

    for p_idx in unmatched_pred:
        p_ev = pred_events[p_idx]
        match_records.append(
            EventMatchRecord(
                doc_id=doc_id,
                gold_event_id=None,
                pred_event_id=p_ev.event_id,
                outcome="unmatched_fp",
                match_score=0.0,
                cross_event_misattached_roles=(),
                complete_event=False,
            )
        )

    # Role tuple F1: (occurrence_key, role, normalized_value)
    gold_role_tuples: set[tuple[str, str, str]] = set()
    for g_ev in gold_events:
        for role, val in g_ev.roles_dict().items():
            gold_role_tuples.add((g_ev.event_id, role, _norm_text(val)))

    pred_to_gold = {p_idx: gold_events[g_idx].event_id for g_idx, p_idx, _s in matches}
    pred_role_tuples: set[tuple[str, str, str]] = set()
    for p_idx, p_ev in enumerate(pred_events):
        occ_key = pred_to_gold.get(p_idx, f"__unmatched__{p_ev.event_id}")
        for role, val in p_ev.roles_dict().items():
            pred_role_tuples.add((occ_key, role, _norm_text(val)))

    role_tp = len(gold_role_tuples & pred_role_tuples)
    role_fp = len(pred_role_tuples - gold_role_tuples)
    role_fn = len(gold_role_tuples - pred_role_tuples)

    # Temporal ordering accuracy: strictly orderable gold pairs only!
    orderable_pairs = 0
    correct_order_pairs = 0
    excluded_unorderable = 0
    for i in range(len(gold_events)):
        for j in range(i + 1, len(gold_events)):
            gold_rel = compare_partial_intervals(gold_events[i].temporal, gold_events[j].temporal)
            if gold_rel is None:
                excluded_unorderable += 1
                continue
            orderable_pairs += 1
            pi = gold_to_pred.get(i)
            pj = gold_to_pred.get(j)
            if pi is None or pj is None:
                continue
            pred_rel = compare_partial_intervals(pred_events[pi].temporal, pred_events[pj].temporal)
            if pred_rel == gold_rel:
                correct_order_pairs += 1

    # Preserved contradictions (order-invariant via pair_id + polarity + temporal order).
    contra_groups: dict[str, list[int]] = {}
    for g_idx, g_ev in enumerate(gold_events):
        if g_ev.is_contradiction_member and g_ev.contradiction_pair_id:
            contra_groups.setdefault(g_ev.contradiction_pair_id, []).append(g_idx)

    annotated_contradictions = 0
    preserved_contradictions = 0
    for _pair_id, indices in sorted(contra_groups.items()):
        if len(indices) < 2:
            continue
        annotated_contradictions += 1
        all_matched = all(idx in gold_to_pred for idx in indices)
        if not all_matched:
            continue
        polarity_ok = all(pred_events[gold_to_pred[idx]].polarity == gold_events[idx].polarity for idx in indices)
        order_ok = True
        for a_pos in range(len(indices)):
            for b_pos in range(a_pos + 1, len(indices)):
                ga, gb = indices[a_pos], indices[b_pos]
                gold_rel = compare_partial_intervals(gold_events[ga].temporal, gold_events[gb].temporal)
                if gold_rel is not None:
                    pred_rel = compare_partial_intervals(
                        pred_events[gold_to_pred[ga]].temporal,
                        pred_events[gold_to_pred[gb]].temporal,
                    )
                    if pred_rel != gold_rel:
                        order_ok = False
        if polarity_ok and order_ok:
            preserved_contradictions += 1

    # Pre-projection vs post-projection relation F1.
    gold_rel_keys: Counter[tuple[str, str, str, str, str]] = Counter()
    for g_ev in gold_events:
        for link in _semantic_links_pre_projection(g_ev):
            gold_rel_keys[link.semantic_key()] += 1

    pre_pred_keys: Counter[tuple[str, str, str, str, str]] = Counter()
    post_pred_keys: Counter[tuple[str, str, str, str, str]] = Counter()
    loss_counts: Counter[str] = Counter()
    for p_ev in pred_events:
        for link in _semantic_links_pre_projection(p_ev):
            pre_pred_keys[link.semantic_key()] += 1
        proj = project_event_to_links(p_ev)
        for link in proj.links:
            post_pred_keys[link.semantic_key()] += 1
        for loss in proj.losses:
            loss_counts[loss.loss_type] += 1

    pre_tp = sum((gold_rel_keys & pre_pred_keys).values())
    pre_fp = sum((pre_pred_keys - gold_rel_keys).values())
    pre_fn = sum((gold_rel_keys - pre_pred_keys).values())

    post_tp = sum((gold_rel_keys & post_pred_keys).values())
    post_fp = sum((post_pred_keys - gold_rel_keys).values())
    post_fn = sum((gold_rel_keys - post_pred_keys).values())

    return {
        "n_gold": len(gold_events),
        "n_pred": len(pred_events),
        "matched": len(matches),
        "unmatched_fp": len(unmatched_pred),
        "unmatched_fn": len(unmatched_gold),
        "evaluable_roles": evaluable_roles,
        "wrong_event_roles": wrong_event_roles,
        "cross_event_links": cross_event_links,
        "complete_events": complete_events,
        "role_tp": role_tp,
        "role_fp": role_fp,
        "role_fn": role_fn,
        "orderable_pairs": orderable_pairs,
        "correct_order_pairs": correct_order_pairs,
        "excluded_unorderable": excluded_unorderable,
        "annotated_contradictions": annotated_contradictions,
        "preserved_contradictions": preserved_contradictions,
        "pre_tp": pre_tp,
        "pre_fp": pre_fp,
        "pre_fn": pre_fn,
        "post_tp": post_tp,
        "post_fp": post_fp,
        "post_fn": post_fn,
        "loss_counts": loss_counts,
        "motivated_abstention_gold": motivated_abstention_gold,
        "motivated_abstention_hits": motivated_abstention_hits,
        "match_records": match_records,
    }


def _evaluate_slice(
    parsed_docs: Sequence[Mapping[str, Any]],
    arm: str,
    boundary_mode: str,
    ablation: str,
) -> tuple[SliceEvaluation, dict[str, tuple[int, int, int]]]:
    """Evaluate all documents for one ``(arm, boundary_mode, ablation)`` slice."""
    totals: Counter[str] = Counter()
    loss_totals: Counter[str] = Counter()
    all_matches: list[EventMatchRecord] = []
    family_role_counts: dict[str, list[int]] = {}

    for doc in parsed_docs:
        preds = apply_ablation(doc["predictions"][arm][boundary_mode], ablation)
        doc_scores = _score_document(doc["doc_id"], doc["gold_events"], preds)
        for key in (
            "n_gold",
            "n_pred",
            "matched",
            "unmatched_fp",
            "unmatched_fn",
            "evaluable_roles",
            "wrong_event_roles",
            "cross_event_links",
            "complete_events",
            "role_tp",
            "role_fp",
            "role_fn",
            "orderable_pairs",
            "correct_order_pairs",
            "excluded_unorderable",
            "annotated_contradictions",
            "preserved_contradictions",
            "pre_tp",
            "pre_fp",
            "pre_fn",
            "post_tp",
            "post_fp",
            "post_fn",
            "motivated_abstention_gold",
            "motivated_abstention_hits",
        ):
            totals[key] += doc_scores[key]
        loss_totals.update(doc_scores["loss_counts"])
        all_matches.extend(doc_scores["match_records"])

        fam_bucket = family_role_counts.setdefault(doc["family_id"], [0, 0, 0])
        fam_bucket[0] += doc_scores["role_tp"]
        fam_bucket[1] += doc_scores["role_fp"]
        fam_bucket[2] += doc_scores["role_fn"]

    fam_tuples = {fam: (vals[0], vals[1], vals[2]) for fam, vals in family_role_counts.items()}

    slice_eval = SliceEvaluation(
        arm=arm,
        boundary_mode=boundary_mode,
        ablation=ablation,
        n_documents=len(parsed_docs),
        n_gold_events=totals["n_gold"],
        n_predicted_events=totals["n_pred"],
        matched_count=totals["matched"],
        unmatched_pred_fp_count=totals["unmatched_fp"],
        unmatched_gold_fn_count=totals["unmatched_fn"],
        cross_event_misattachment_rate=make_ratio(totals["wrong_event_roles"], totals["evaluable_roles"]),
        omission_rate=make_ratio(totals["unmatched_fn"], totals["n_gold"]),
        role_tuple_f1=make_f1(totals["role_tp"], totals["role_fp"], totals["role_fn"]),
        complete_event_rate=make_ratio(totals["complete_events"], totals["n_gold"]),
        temporal_order_accuracy=make_ratio(totals["correct_order_pairs"], totals["orderable_pairs"]),
        excluded_unorderable_pairs=totals["excluded_unorderable"],
        preserved_contradictions_rate=make_ratio(
            totals["preserved_contradictions"],
            totals["annotated_contradictions"],
        ),
        pre_projection_relation_f1=make_f1(totals["pre_tp"], totals["pre_fp"], totals["pre_fn"]),
        post_projection_relation_f1=make_f1(totals["post_tp"], totals["post_fp"], totals["post_fn"]),
        projection_loss_counts=dict(loss_totals),
        cross_event_link_count=totals["cross_event_links"],
        motivated_abstention_hits=totals["motivated_abstention_hits"],
        motivated_abstention_gold=totals["motivated_abstention_gold"],
        matches=tuple(all_matches),
    )
    return slice_eval, fam_tuples


# ── Synthetic bilingual offline fixtures ─────────────────────────────────────


def build_synthetic_event_fixtures() -> dict[str, Any]:
    """Build bundled bilingual (FR/EN) synthetic fixtures with ``real_llm_executed=False``."""
    return {
        "schema_version": SCHEMA_VERSION,
        "dataset_version": DEFAULT_SYNTHETIC_DATASET_VERSION,
        "source": EVALUATION_SOURCE_SYNTHETIC,
        "real_llm_executed": False,
        "documents": [
            {
                "doc_id": "syn-fr-two-events",
                "family_id": "family-fr-two-events",
                "paragraphs": [
                    {"paragraph_id": "p1", "text": "En mai 2026, A emploie X contre B."},
                    {"paragraph_id": "p2", "text": "En juin 2026, C emploie X contre D."},
                ],
                "gold_events": [
                    {
                        "event_id": "ev-fr-1",
                        "trigger": "emploie",
                        "action": "use",
                        "roles": {"actor": "A", "instrument": "X", "target": "B"},
                        "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                        "polarity": "affirmed",
                        "modality": "asserted",
                        "source": "gold",
                        "role_quotes": {
                            "actor": "A emploie",
                            "instrument": "emploie X",
                            "target": "contre B",
                        },
                        "score": 1.0,
                        "verdict": "supported",
                        "anchor_text": "En mai 2026, A emploie X contre B.",
                        "paragraph_id": "p1",
                        "requires_time": True,
                    },
                    {
                        "event_id": "ev-fr-2",
                        "trigger": "emploie",
                        "action": "use",
                        "roles": {"actor": "C", "instrument": "X", "target": "D"},
                        "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                        "polarity": "affirmed",
                        "modality": "asserted",
                        "source": "gold",
                        "role_quotes": {
                            "actor": "C emploie",
                            "instrument": "emploie X",
                            "target": "contre D",
                        },
                        "score": 1.0,
                        "verdict": "supported",
                        "anchor_text": "En juin 2026, C emploie X contre D.",
                        "paragraph_id": "p2",
                        "requires_time": True,
                    },
                ],
                "predictions": {
                    "current_triples": {
                        "oracle_boundaries": [
                            {
                                "event_id": "ct-fr-1",
                                "roles": {"actor": "A", "instrument": "X", "target": "D"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                            },
                            {
                                "event_id": "ct-fr-2",
                                "roles": {"actor": "C", "instrument": "X", "target": "D"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": "En juin 2026, C emploie X contre D.",
                                "paragraph_id": "p2",
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "ct-fr-p1",
                                "roles": {"actor": "A", "instrument": "X", "target": "D"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": "En mai 2026, A emploie X contre B. C emploie X contre D.",
                                "paragraph_id": "p1",
                            },
                        ],
                    },
                    "enriched_triples_1406": {
                        "oracle_boundaries": [
                            {
                                "event_id": "et-fr-1",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {"actor": "A emploie", "instrument": "emploie X", "target": "contre B"},
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                            {
                                "event_id": "et-fr-2",
                                "roles": {"actor": "C", "instrument": "X", "target": "D"},
                                "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {"actor": "C emploie", "instrument": "emploie X", "target": "contre D"},
                                "anchor_text": "En juin 2026, C emploie X contre D.",
                                "paragraph_id": "p2",
                                "requires_time": True,
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "et-fr-p1",
                                "roles": {"actor": "A", "instrument": "X", "target": "D"},
                                "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {"actor": "A emploie", "instrument": "emploie X", "target": "contre D"},
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                            {
                                "event_id": "et-fr-p2",
                                "roles": {"actor": "C", "instrument": "X", "target": "D"},
                                "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {"actor": "C emploie", "instrument": "emploie X", "target": "contre D"},
                                "anchor_text": "En juin 2026, C emploie X contre D.",
                                "paragraph_id": "p2",
                                "requires_time": True,
                            },
                        ],
                    },
                    "event_grouped_roles": {
                        "oracle_boundaries": [
                            {
                                "event_id": "eg-fr-1",
                                "trigger": "emploie",
                                "action": "use",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {"actor": "A emploie", "instrument": "emploie X", "target": "contre B"},
                                "score": 0.96,
                                "verdict": "supported",
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                            {
                                "event_id": "eg-fr-2",
                                "trigger": "emploie",
                                "action": "use",
                                "roles": {"actor": "C", "instrument": "X", "target": "D"},
                                "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {"actor": "C emploie", "instrument": "emploie X", "target": "contre D"},
                                "score": 0.95,
                                "verdict": "supported",
                                "anchor_text": "En juin 2026, C emploie X contre D.",
                                "paragraph_id": "p2",
                                "requires_time": True,
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "eg-fr-p1",
                                "trigger": "emploie",
                                "action": "use",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {"actor": "A emploie", "instrument": "emploie X", "target": "contre B"},
                                "score": 0.94,
                                "verdict": "supported",
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                            {
                                "event_id": "eg-fr-p2",
                                "trigger": "emploie",
                                "action": "use",
                                "roles": {"actor": "C", "instrument": "X", "target": "D"},
                                "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {"actor": "C emploie", "instrument": "emploie X", "target": "contre D"},
                                "score": 0.93,
                                "verdict": "supported",
                                "anchor_text": "En juin 2026, C emploie X contre D.",
                                "paragraph_id": "p2",
                                "requires_time": True,
                            },
                        ],
                    },
                },
            },
            {
                "doc_id": "syn-fr-ambiguous-coref",
                "family_id": "family-fr-ambiguous-coref",
                "paragraphs": [
                    {"paragraph_id": "p1", "text": "AlphaTeam et BetaGroup observent X."},
                    {"paragraph_id": "p2", "text": "Ils le réutilisent contre BanqueSud."},
                ],
                "gold_events": [
                    {
                        "event_id": "ev-amb-1",
                        "trigger": "réutilisent",
                        "action": "reuse",
                        "roles": {"instrument": "X", "target": "BanqueSud"},
                        "temporal": {"precision": "unknown"},
                        "polarity": "affirmed",
                        "modality": "asserted",
                        "source": "gold",
                        "role_quotes": {"instrument": "le réutilisent", "target": "contre BanqueSud"},
                        "score": 1.0,
                        "verdict": "abstained",
                        "abstention_reason": "ambiguous_collective_antecedent",
                        "anchor_text": "Ils le réutilisent contre BanqueSud.",
                        "paragraph_id": "p2",
                        "requires_coreference": True,
                    },
                ],
                "predictions": {
                    "current_triples": {
                        "oracle_boundaries": [
                            {
                                "event_id": "ct-amb-1",
                                "roles": {"actor": "AlphaTeam", "instrument": "X", "target": "BanqueSud"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": "Ils le réutilisent contre BanqueSud.",
                                "paragraph_id": "p2",
                                "requires_coreference": True,
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "ct-amb-p1",
                                "roles": {"actor": "AlphaTeam", "instrument": "X", "target": "BanqueSud"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": "Ils le réutilisent contre BanqueSud.",
                                "paragraph_id": "p2",
                                "requires_coreference": True,
                            },
                        ],
                    },
                    "enriched_triples_1406": {
                        "oracle_boundaries": [
                            {
                                "event_id": "et-amb-1",
                                "roles": {"actor": "AlphaTeam", "instrument": "X", "target": "BanqueSud"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {"instrument": "le réutilisent", "target": "contre BanqueSud"},
                                "anchor_text": "Ils le réutilisent contre BanqueSud.",
                                "paragraph_id": "p2",
                                "requires_coreference": True,
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "et-amb-p1",
                                "roles": {"actor": "AlphaTeam", "instrument": "X", "target": "BanqueSud"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {"instrument": "le réutilisent", "target": "contre BanqueSud"},
                                "anchor_text": "Ils le réutilisent contre BanqueSud.",
                                "paragraph_id": "p2",
                                "requires_coreference": True,
                            },
                        ],
                    },
                    "event_grouped_roles": {
                        "oracle_boundaries": [
                            {
                                "event_id": "eg-amb-1",
                                "trigger": "réutilisent",
                                "action": "reuse",
                                "roles": {"instrument": "X", "target": "BanqueSud"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {"instrument": "le réutilisent", "target": "contre BanqueSud"},
                                "score": 0.42,
                                "verdict": "abstained",
                                "abstention_reason": "ambiguous_collective_antecedent",
                                "anchor_text": "Ils le réutilisent contre BanqueSud.",
                                "paragraph_id": "p2",
                                "requires_coreference": True,
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "eg-amb-p1",
                                "trigger": "réutilisent",
                                "action": "reuse",
                                "roles": {"instrument": "X", "target": "BanqueSud"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {"instrument": "le réutilisent", "target": "contre BanqueSud"},
                                "score": 0.40,
                                "verdict": "abstained",
                                "abstention_reason": "ambiguous_collective_antecedent",
                                "anchor_text": "Ils le réutilisent contre BanqueSud.",
                                "paragraph_id": "p2",
                                "requires_coreference": True,
                            },
                        ],
                    },
                },
            },
            {
                "doc_id": "syn-fr-contradiction",
                "family_id": "family-fr-contradiction",
                "paragraphs": [
                    {"paragraph_id": "p1", "text": "En mai 2026, A emploie X contre B."},
                    {"paragraph_id": "p2", "text": "En juin 2026, A n'emploie plus X contre B."},
                ],
                "gold_events": [
                    {
                        "event_id": "ev-con-may",
                        "trigger": "emploie",
                        "action": "use",
                        "roles": {"actor": "A", "instrument": "X", "target": "B"},
                        "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                        "polarity": "affirmed",
                        "modality": "asserted",
                        "source": "gold",
                        "role_quotes": {"actor": "A emploie", "instrument": "emploie X", "target": "contre B"},
                        "score": 1.0,
                        "verdict": "supported",
                        "anchor_text": "En mai 2026, A emploie X contre B.",
                        "paragraph_id": "p1",
                        "requires_time": True,
                        "is_contradiction_member": True,
                        "contradiction_pair_id": "pair-a-x-b",
                    },
                    {
                        "event_id": "ev-con-jun",
                        "trigger": "emploie",
                        "action": "use",
                        "roles": {"actor": "A", "instrument": "X", "target": "B"},
                        "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                        "polarity": "denied",
                        "modality": "asserted",
                        "source": "gold",
                        "role_quotes": {
                            "actor": "A n'emploie plus",
                            "instrument": "n'emploie plus X",
                            "target": "contre B",
                        },
                        "score": 1.0,
                        "verdict": "supported",
                        "anchor_text": "En juin 2026, A n'emploie plus X contre B.",
                        "paragraph_id": "p2",
                        "requires_time": True,
                        "requires_extended_context": True,
                        "is_contradiction_member": True,
                        "contradiction_pair_id": "pair-a-x-b",
                    },
                ],
                "predictions": {
                    "current_triples": {
                        "oracle_boundaries": [
                            {
                                "event_id": "ct-con-may",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                            },
                            {
                                "event_id": "ct-con-jun",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": "En juin 2026, A n'emploie plus X contre B.",
                                "paragraph_id": "p2",
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "ct-con-p1",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                            },
                        ],
                    },
                    "enriched_triples_1406": {
                        "oracle_boundaries": [
                            {
                                "event_id": "et-con-may",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {"actor": "A emploie", "instrument": "emploie X", "target": "contre B"},
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                            {
                                "event_id": "et-con-jun",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                                "polarity": "denied",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {
                                    "actor": "A n'emploie plus",
                                    "instrument": "n'emploie plus X",
                                    "target": "contre B",
                                },
                                "anchor_text": "En juin 2026, A n'emploie plus X contre B.",
                                "paragraph_id": "p2",
                                "requires_time": True,
                                "requires_extended_context": True,
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "et-con-p-may",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {"actor": "A emploie", "instrument": "emploie X", "target": "contre B"},
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                            {
                                "event_id": "et-con-p-jun",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                                "polarity": "denied",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {
                                    "actor": "A n'emploie plus",
                                    "instrument": "n'emploie plus X",
                                    "target": "contre B",
                                },
                                "anchor_text": "En juin 2026, A n'emploie plus X contre B.",
                                "paragraph_id": "p2",
                                "requires_time": True,
                                "requires_extended_context": True,
                            },
                        ],
                    },
                    "event_grouped_roles": {
                        "oracle_boundaries": [
                            {
                                "event_id": "eg-con-may",
                                "trigger": "emploie",
                                "action": "use",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {"actor": "A emploie", "instrument": "emploie X", "target": "contre B"},
                                "score": 0.95,
                                "verdict": "supported",
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                            {
                                "event_id": "eg-con-jun",
                                "trigger": "emploie",
                                "action": "use",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                                "polarity": "denied",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {
                                    "actor": "A n'emploie plus",
                                    "instrument": "n'emploie plus X",
                                    "target": "contre B",
                                },
                                "score": 0.94,
                                "verdict": "supported",
                                "anchor_text": "En juin 2026, A n'emploie plus X contre B.",
                                "paragraph_id": "p2",
                                "requires_time": True,
                                "requires_extended_context": True,
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "eg-con-p-may",
                                "trigger": "emploie",
                                "action": "use",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-05", "end_period": "2026-05", "precision": "month"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {"actor": "A emploie", "instrument": "emploie X", "target": "contre B"},
                                "score": 0.94,
                                "verdict": "supported",
                                "anchor_text": "En mai 2026, A emploie X contre B.",
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                            {
                                "event_id": "eg-con-p-jun",
                                "trigger": "emploie",
                                "action": "use",
                                "roles": {"actor": "A", "instrument": "X", "target": "B"},
                                "temporal": {"start_period": "2026-06", "end_period": "2026-06", "precision": "month"},
                                "polarity": "denied",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {
                                    "actor": "A n'emploie plus",
                                    "instrument": "n'emploie plus X",
                                    "target": "contre B",
                                },
                                "score": 0.93,
                                "verdict": "supported",
                                "anchor_text": "En juin 2026, A n'emploie plus X contre B.",
                                "paragraph_id": "p2",
                                "requires_time": True,
                                "requires_extended_context": True,
                            },
                        ],
                    },
                },
            },
            {
                "doc_id": "syn-en-single-event",
                "family_id": "family-en-control",
                "paragraphs": [
                    {
                        "paragraph_id": "p1",
                        "text": (
                            "On 2026-07-14, CobaltGroup deployed LoaderZ against AcmeEnergy "
                            "in France during CampaignNorth."
                        ),
                    },
                ],
                "gold_events": [
                    {
                        "event_id": "ev-en-1",
                        "trigger": "deployed",
                        "action": "use",
                        "roles": {
                            "actor": "CobaltGroup",
                            "malware": "LoaderZ",
                            "target": "AcmeEnergy",
                            "location": "France",
                            "campaign": "CampaignNorth",
                        },
                        "temporal": {"start_period": "2026-07-14", "end_period": "2026-07-14", "precision": "day"},
                        "polarity": "affirmed",
                        "modality": "asserted",
                        "source": "gold",
                        "role_quotes": {
                            "actor": "CobaltGroup deployed",
                            "malware": "deployed LoaderZ",
                            "target": "against AcmeEnergy",
                            "location": "in France",
                            "campaign": "during CampaignNorth",
                        },
                        "score": 1.0,
                        "verdict": "supported",
                        "anchor_text": (
                            "On 2026-07-14, CobaltGroup deployed LoaderZ against AcmeEnergy "
                            "in France during CampaignNorth."
                        ),
                        "paragraph_id": "p1",
                        "requires_time": True,
                    },
                ],
                "predictions": {
                    "current_triples": {
                        "oracle_boundaries": [
                            {
                                "event_id": "ct-en-1",
                                "roles": {"actor": "CobaltGroup", "malware": "LoaderZ", "target": "AcmeEnergy"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": (
                                    "On 2026-07-14, CobaltGroup deployed LoaderZ against AcmeEnergy "
                                    "in France during CampaignNorth."
                                ),
                                "paragraph_id": "p1",
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "ct-en-p1",
                                "roles": {"actor": "CobaltGroup", "malware": "LoaderZ", "target": "AcmeEnergy"},
                                "temporal": {"precision": "unknown"},
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "current_triples",
                                "anchor_text": (
                                    "On 2026-07-14, CobaltGroup deployed LoaderZ against AcmeEnergy "
                                    "in France during CampaignNorth."
                                ),
                                "paragraph_id": "p1",
                            },
                        ],
                    },
                    "enriched_triples_1406": {
                        "oracle_boundaries": [
                            {
                                "event_id": "et-en-1",
                                "roles": {
                                    "actor": "CobaltGroup",
                                    "malware": "LoaderZ",
                                    "target": "AcmeEnergy",
                                    "location": "France",
                                    "campaign": "CampaignNorth",
                                },
                                "temporal": {
                                    "start_period": "2026-07-14",
                                    "end_period": "2026-07-14",
                                    "precision": "day",
                                },
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {
                                    "actor": "CobaltGroup deployed",
                                    "malware": "deployed LoaderZ",
                                    "target": "against AcmeEnergy",
                                    "location": "in France",
                                    "campaign": "during CampaignNorth",
                                },
                                "anchor_text": (
                                    "On 2026-07-14, CobaltGroup deployed LoaderZ against AcmeEnergy "
                                    "in France during CampaignNorth."
                                ),
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "et-en-p1",
                                "roles": {
                                    "actor": "CobaltGroup",
                                    "malware": "LoaderZ",
                                    "target": "AcmeEnergy",
                                    "location": "France",
                                    "campaign": "CampaignNorth",
                                },
                                "temporal": {
                                    "start_period": "2026-07-14",
                                    "end_period": "2026-07-14",
                                    "precision": "day",
                                },
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "enriched_triples_1406",
                                "role_quotes": {
                                    "actor": "CobaltGroup deployed",
                                    "malware": "deployed LoaderZ",
                                    "target": "against AcmeEnergy",
                                    "location": "in France",
                                    "campaign": "during CampaignNorth",
                                },
                                "anchor_text": (
                                    "On 2026-07-14, CobaltGroup deployed LoaderZ against AcmeEnergy "
                                    "in France during CampaignNorth."
                                ),
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                        ],
                    },
                    "event_grouped_roles": {
                        "oracle_boundaries": [
                            {
                                "event_id": "eg-en-1",
                                "trigger": "deployed",
                                "action": "use",
                                "roles": {
                                    "actor": "CobaltGroup",
                                    "malware": "LoaderZ",
                                    "target": "AcmeEnergy",
                                    "location": "France",
                                    "campaign": "CampaignNorth",
                                },
                                "temporal": {
                                    "start_period": "2026-07-14",
                                    "end_period": "2026-07-14",
                                    "precision": "day",
                                },
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {
                                    "actor": "CobaltGroup deployed",
                                    "malware": "deployed LoaderZ",
                                    "target": "against AcmeEnergy",
                                    "location": "in France",
                                    "campaign": "during CampaignNorth",
                                },
                                "score": 0.98,
                                "verdict": "supported",
                                "anchor_text": (
                                    "On 2026-07-14, CobaltGroup deployed LoaderZ against AcmeEnergy "
                                    "in France during CampaignNorth."
                                ),
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                        ],
                        "predicted_boundaries": [
                            {
                                "event_id": "eg-en-p1",
                                "trigger": "deployed",
                                "action": "use",
                                "roles": {
                                    "actor": "CobaltGroup",
                                    "malware": "LoaderZ",
                                    "target": "AcmeEnergy",
                                    "location": "France",
                                    "campaign": "CampaignNorth",
                                },
                                "temporal": {
                                    "start_period": "2026-07-14",
                                    "end_period": "2026-07-14",
                                    "precision": "day",
                                },
                                "polarity": "affirmed",
                                "modality": "asserted",
                                "source": "event_grouped_roles",
                                "role_quotes": {
                                    "actor": "CobaltGroup deployed",
                                    "malware": "deployed LoaderZ",
                                    "target": "against AcmeEnergy",
                                    "location": "in France",
                                    "campaign": "during CampaignNorth",
                                },
                                "score": 0.97,
                                "verdict": "supported",
                                "anchor_text": (
                                    "On 2026-07-14, CobaltGroup deployed LoaderZ against AcmeEnergy "
                                    "in France during CampaignNorth."
                                ),
                                "paragraph_id": "p1",
                                "requires_time": True,
                            },
                        ],
                    },
                },
            },
        ],
        "limitations": list(DEFAULT_LIMITATIONS),
    }


# ── Top-level evaluation entry point & reporting ─────────────────────────────


def _family_f1(counts: tuple[int, int, int]) -> float | None:
    """Compute F1 for a single family's ``(tp, fp, fn)`` tuple."""
    tp, fp, fn = counts
    denom = 2 * tp + fp + fn
    return (2.0 * tp) / denom if denom > 0 else None


def evaluate_event_grouping(
    input_path_or_payload: str | Path | Mapping[str, Any] | None = None,
) -> EventGroupingEvalResult:
    """Run the offline 3-arm event-grouping vs enriched-triples evaluation harness."""
    if input_path_or_payload is None:
        payload: Mapping[str, Any] = build_synthetic_event_fixtures()
        source = EVALUATION_SOURCE_SYNTHETIC
        dataset_version = str(payload.get("dataset_version", DEFAULT_SYNTHETIC_DATASET_VERSION))
        real_llm_executed = False
    elif isinstance(input_path_or_payload, (str, Path)):
        payload = load_event_eval_input(input_path_or_payload)
        source = str(payload.get("source", EVALUATION_SOURCE_INPUT))
        dataset_version = str(payload.get("dataset_version", "custom-frozen-input"))
        real_llm_executed = bool(payload.get("real_llm_executed", False))
    elif isinstance(input_path_or_payload, Mapping):
        payload = input_path_or_payload
        source = str(payload.get("source", EVALUATION_SOURCE_INPUT))
        dataset_version = str(payload.get("dataset_version", "custom-frozen-input"))
        real_llm_executed = bool(payload.get("real_llm_executed", False))
    else:
        raise ValueError("input_path_or_payload must be None, a path, or a mapping.")

    parsed_docs = _validate_and_parse_documents(payload)
    families = sorted({doc["family_id"] for doc in parsed_docs})

    slices: list[SliceEvaluation] = []
    family_f1_by_arm_boundary: dict[tuple[str, str], dict[str, tuple[int, int, int]]] = {}
    for boundary in BOUNDARY_MODES:
        for arm in ARMS:
            for ablation in ABLATIONS:
                slice_eval, fam_counts = _evaluate_slice(parsed_docs, arm, boundary, ablation)
                slices.append(slice_eval)
                if ablation == "full":
                    family_f1_by_arm_boundary[(arm, boundary)] = fam_counts

    cis: list[BootstrapCIResult] = []
    for boundary in BOUNDARY_MODES:
        for base_arm in ("current_triples", "enriched_triples_1406"):
            base_map = family_f1_by_arm_boundary[(base_arm, boundary)]
            cand_map = family_f1_by_arm_boundary[("event_grouped_roles", boundary)]
            pairs: list[tuple[str, float, float]] = []
            for fam in families:
                b_f1 = _family_f1(base_map.get(fam, (0, 0, 0)))
                c_f1 = _family_f1(cand_map.get(fam, (0, 0, 0)))
                if b_f1 is not None and c_f1 is not None:
                    pairs.append((fam, b_f1, c_f1))
            cis.append(
                bootstrap_family_ci(
                    pairs,
                    comparison=f"event_grouped_roles - {base_arm} ({boundary}, full)",
                    metric="role_tuple_f1",
                    n_resamples=10000,
                    seed=13,
                )
            )

    raw_limitations = payload.get("limitations")
    if isinstance(raw_limitations, Sequence) and not isinstance(raw_limitations, (str, bytes)):
        limitations = tuple(str(item) for item in raw_limitations)
    else:
        limitations = DEFAULT_LIMITATIONS

    return EventGroupingEvalResult(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        dataset_version=dataset_version,
        source=source,
        real_llm_executed=real_llm_executed,
        n_documents=len(parsed_docs),
        n_families=len(families),
        slices=tuple(slices),
        family_bootstrap_cis=tuple(cis),
        limitations=limitations,
    )


def _fmt_ratio(value: float | None) -> str:
    """Format an optional ratio in ``[0, 1]`` for Markdown reports."""
    if value is None:
        return "not_measurable"
    return f"{value:.4f}"


def render_markdown_report(result: EventGroupingEvalResult) -> str:
    """Render an event-grouping evaluation result as a concise Markdown report."""
    lines: list[str] = [
        "# Event Grouping vs Enriched Triples Evaluation Report (#1725)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Evaluator:** `{result.evaluator_version}`",
        f"- **Source:** `{result.source}` (`dataset_version={result.dataset_version}`)",
        f"- **Real LLM executed:** `{result.real_llm_executed}`",
        f"- **Documents:** {result.n_documents} across {result.n_families} families",
        "",
    ]

    for boundary in BOUNDARY_MODES:
        lines.extend([
            f"## Full comparison ({boundary})",
            "",
            "| Arm | Misattach | Omission | Role F1 | Complete | Temp Order "
            "| Contradictions | Pre-proj F1 | Post-proj F1 |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for arm in ARMS:
            s = result.get_slice(arm, boundary, "full")
            lines.append(
                f"| `{arm}` | {_fmt_ratio(s.cross_event_misattachment_rate.value)} | "
                f"{_fmt_ratio(s.omission_rate.value)} | {_fmt_ratio(s.role_tuple_f1.f1)} | "
                f"{_fmt_ratio(s.complete_event_rate.value)} | {_fmt_ratio(s.temporal_order_accuracy.value)} | "
                f"{_fmt_ratio(s.preserved_contradictions_rate.value)} | "
                f"{_fmt_ratio(s.pre_projection_relation_f1.f1)} | {_fmt_ratio(s.post_projection_relation_f1.f1)} |"
            )
        lines.append("")

    lines.extend([
        "## Ablations (event_grouped_roles, predicted_boundaries)",
        "",
        "| Ablation | Misattach | Omission | Role F1 | Complete | Temp Order | Contradictions |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for ablation in ABLATIONS:
        s = result.get_slice("event_grouped_roles", "predicted_boundaries", ablation)
        lines.append(
            f"| `{ablation}` | {_fmt_ratio(s.cross_event_misattachment_rate.value)} | "
            f"{_fmt_ratio(s.omission_rate.value)} | {_fmt_ratio(s.role_tuple_f1.f1)} | "
            f"{_fmt_ratio(s.complete_event_rate.value)} | {_fmt_ratio(s.temporal_order_accuracy.value)} | "
            f"{_fmt_ratio(s.preserved_contradictions_rate.value)} |"
        )
    lines.append("")

    lines.extend([
        "## Projection loss counts (full, predicted_boundaries)",
        "",
        "| Arm | Loss type | Count |",
        "| --- | --- | ---: |",
    ])
    for arm in ARMS:
        s = result.get_slice(arm, "predicted_boundaries", "full")
        if not s.projection_loss_counts:
            lines.append(f"| `{arm}` | *(none)* | 0 |")
        else:
            for loss_type, count in sorted(s.projection_loss_counts.items()):
                lines.append(f"| `{arm}` | `{loss_type}` | {count} |")
    lines.append("")

    if result.family_bootstrap_cis:
        lines.extend([
            "## Paired family-level bootstrap CIs",
            "",
            "| Comparison | Families | Mean delta | 95% CI | Status |",
            "| --- | ---: | ---: | --- | --- |",
        ])
        for ci in result.family_bootstrap_cis:
            lines.append(
                f"| `{ci.comparison}` | {ci.n_families} | {_fmt_ratio(ci.mean_delta)} | "
                f"[{_fmt_ratio(ci.ci_low)}, {_fmt_ratio(ci.ci_high)}] | `{ci.status}` |"
            )
        lines.append("")

    lines.extend(["## Limitations", ""])
    for item in result.limitations:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
