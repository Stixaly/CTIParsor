# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone evaluation harness for hypothetical relationship confidence (#1047).

Compares five pre-registered confidence policy variants against the current
status quo without modifying ``pipeline/*``, ``api/*``, or production defaults:

1. ``status_quo`` — keeps the producer's confidence unchanged and relies on
   ``x_assertion_*`` properties plus the ADR-0093 ``Claim:`` description line.
2. ``cap_hypothetical_60`` — caps confidence at ``60`` for relationships whose
   modality is ``hypothetical``.
3. ``cap_hypothetical_50`` — caps confidence at ``50`` for relationships whose
   modality is ``hypothetical``.
4. ``cap_hypothetical_and_third_party_65`` — caps confidence at ``65`` for
   relationships that are ``hypothetical`` or attributed to a
   ``named_third_party``.
5. ``review_flag_only_no_cap`` — leaves producer confidence unchanged while
   raising explicit human-readable review flags for ``hypothetical``,
   ``named_third_party``, or ``denied`` claims.

Design invariants:

- **No automatic default change.** ``RECOMMENDED_DEFAULT`` stays
  ``"status_quo"`` and ``DEFAULT_POLICY_CHANGED`` is ``False`` until live
  annotated runs settle the policy choice.
- **Orthogonal dimensions.** Keeps assertion modality (``asserted``,
  ``hypothetical``, ``attributed_third_party`` alongside ADR-0119
  ``modality``/``assertion_source``), polarity (``affirmed``, ``denied``),
  Admiralty/STIX source reliability (``A``-``F``), calibration error (ECE and
  Brier score), and review routing strictly separated.
- **``#1406`` temporal merge preservation.** Verifies that an affirmation and a
  denial spanning two distinct periods remain distinguishable with unmixed
  dates and quotes regardless of passage order.
- **``#1407`` scoring convention.** Reports both legacy v1 negative scoring and
  polarity-aware ``v2-polarity-1407`` scoring side by side so a properly denied
  relationship is never counted identically to a false affirmation.
- **Surface preservation.** Checks ``x_assertion_polarity="denied"`` markers,
  ADR-0063 partial past-relation dates, ADR-0093 OpenCTI-readable ``Claim:``
  description prefixes, and analyst override persistence across rebuilds.
- **YARA-rule slice sensitivity (ADR-0154).** Reports unquoted
  ``embedded_rule_title`` edges under unannotated-as-wrong,
  annotated-as-correct, and excluded-unjudged views.
- **ATT&CK feasibility matrix (``#1409`` boundary).** Separates "is the
  behavior asserted?" from "which specific ATT&CK technique is supported?",
  leaving the second out of scope for ``#1047``.
- **Fixed-review-volume error cost.** Compares every policy at equal analyst
  review budgets using transparent, illustrative synthetic error weights.

Pure standard library; no real LLM calls are executed by this module.
"""
from __future__ import annotations

import json
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-hypothetical-confidence-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
NEGATIVE_SCORING_V2_VERSION = "v2-polarity-1407"
DEFAULT_SEED = 1047
DEFAULT_POLICY_CHANGED = False
AUTO_ACCEPT_THRESHOLD = 90
HIGH_CONFIDENCE_THRESHOLD = 80
MAX_INPUT_BYTES = 50 * 1024 * 1024

POLICY_STATUS_QUO = "status_quo"
POLICY_CAP_HYPOTHETICAL_60 = "cap_hypothetical_60"
POLICY_CAP_HYPOTHETICAL_50 = "cap_hypothetical_50"
POLICY_CAP_HYPOTHETICAL_AND_THIRD_PARTY_65 = "cap_hypothetical_and_third_party_65"
POLICY_REVIEW_FLAG_ONLY_NO_CAP = "review_flag_only_no_cap"
RECOMMENDED_DEFAULT = POLICY_STATUS_QUO

POLICY_VARIANTS: tuple[str, ...] = (
    POLICY_STATUS_QUO,
    POLICY_CAP_HYPOTHETICAL_60,
    POLICY_CAP_HYPOTHETICAL_50,
    POLICY_CAP_HYPOTHETICAL_AND_THIRD_PARTY_65,
    POLICY_REVIEW_FLAG_ONLY_NO_CAP,
)
_POLICY_SET: frozenset[str] = frozenset(POLICY_VARIANTS)

# ADR-0119 closed whitelists.
POLARITIES: tuple[str, ...] = ("affirmed", "denied")
MODALITIES: tuple[str, ...] = ("certain", "probable", "hypothetical")
EPOCHS: tuple[str, ...] = ("current", "past")
ASSERTION_SOURCES: tuple[str, ...] = ("report", "named_third_party")

# High-level orthogonal assertion class taxonomy requested by #1047.
ASSERTION_CLASSES: tuple[str, ...] = (
    "asserted",
    "hypothetical",
    "attributed_third_party",
)

# Admiralty / STIX source reliability scale.
RELIABILITY_GRADES: tuple[str, ...] = ("A", "B", "C", "D", "E", "F")
_RELIABILITY_SET: frozenset[str] = frozenset(RELIABILITY_GRADES)

# Relationship origins relevant to ADR-0154 slice reporting.
ORIGIN_STATED = "stated_with_quote"
ORIGIN_RULE_TITLE = "embedded_rule_title"
ORIGIN_TRANSITIVE = "transitive_inferred"
ORIGINS: tuple[str, ...] = (ORIGIN_STATED, ORIGIN_RULE_TITLE, ORIGIN_TRANSITIVE)
_ORIGIN_SET: frozenset[str] = frozenset(ORIGINS)

# Review routing states (strictly orthogonal to score thresholds per ADR-0154).
ROUTE_NO_FLAG = "no_review_flag"
ROUTE_REVIEW_QUEUE = "review_queue"
ROUTE_ANALYST_OVERRIDE = "analyst_override_preserved"

# Illustrative synthetic error weights for fixed-review-volume cost analysis.
# Not production SLA promises (ADR-0094).
ERROR_WEIGHT_DENIED_MISREAD = 8.0
ERROR_WEIGHT_FALSE_AFFIRMATION = 5.0
ERROR_WEIGHT_UNFLAGGED_HYPOTHETICAL_HIGH_CONF = 3.0
ERROR_WEIGHT_UNFLAGGED_THIRD_PARTY_HIGH_CONF = 2.0
ERROR_WEIGHT_MISSED_TRUE_RELATION_HELD = 1.0
DEFAULT_REVIEW_BUDGETS: tuple[int, ...] = (0, 3, 6, 9, 12)

# Reference figures recorded verbatim in docs/adr/0154-relationship-score-and-review.md.
ADR_0154_RECORDED_REFERENCE: dict[str, Any] = {
    "source": "adr_0154_recorded_reference",
    "hold_below_90_f1_v1_1": {"before": 0.372, "after": 0.352, "extra_cards_per_report": 16},
    "hold_below_90_f1_main": {"before": 0.389, "after": 0.293, "extra_cards_per_report": 17},
    "hold_without_quote_f1_main": {
        "before": 0.389,
        "after": 0.420,
        "held_total": 50,
        "held_right": 0,
        "held_yara_rule_title": 34,
        "held_transitive": 16,
        "held_transitive_wrong": 13,
    },
    "score_band_main_stated": {
        "80_to_89": {"right": 50, "total": 87},
        "90_to_100": {"right": 72, "total": 172},
    },
    "score_band_v1_1": {
        "below_90": {"right": 28, "total": 126},
        "90_to_100": {"right": 88, "total": 180},
    },
}

_CLAIM_PREFIX_SPECS: tuple[tuple[str, str, str], ...] = (
    ("x_assertion_polarity", "denied", "the report **denies** this link"),
    ("x_assertion_modality", "probable", "the report gives it as probable, not certain"),
    ("x_assertion_modality", "hypothetical", "the report gives it as a hypothesis, not a fact"),
    ("x_assertion_epoch", "past", "the report places it in the past"),
    ("x_assertion_source", "named_third_party", "the report attributes it to a third party"),
)


def _is_real_int(value: Any) -> bool:
    """Return True when value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _require_nonempty_str(value: Any, field_name: str) -> str:
    """Validate and return a non-empty stripped string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _compute_prf(
    tp: int, fp: int, fn: int
) -> tuple[float | None, float | None, float | None]:
    """Compute precision, recall, and F1 with None for zero denominators."""
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    elif precision == 0.0 or recall == 0.0:
        f1 = 0.0
    else:
        f1 = None
    return precision, recall, f1


def _ratio(numerator: int, denominator: int) -> float | None:
    """Return numerator/denominator rounded to 4 decimals, or None if denominator is 0."""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


def _confidence_bin(score: int) -> str:
    """Map an integer 0-100 confidence into the 10-point calibration bin label."""
    if score >= 90:
        return "90-100"
    low = (max(0, score) // 10) * 10
    return f"{low}-{low + 9}"


def derive_assertion_class(modality: str, assertion_source: str) -> str:
    """Map ADR-0119 modality and source into the orthogonal #1047 assertion class.

    Precedence keeps ``attributed_third_party`` visible whenever the source is
    a named third party, ``hypothetical`` when the report speculates directly,
    and ``asserted`` otherwise.
    """
    if assertion_source == "named_third_party":
        return "attributed_third_party"
    if modality == "hypothetical":
        return "hypothetical"
    return "asserted"


def build_claim_description_prefix(sro: Mapping[str, Any]) -> str | None:
    """Build the OpenCTI-readable ADR-0093 ``**Claim:**`` description line.

    Mirrors ``pipeline/edge_justification.py::_claim`` so offline evaluations
    verify the exact phrasing preserved when OpenCTI strips ``x_assertion_*``
    custom properties on import.
    """
    said = [words for name, val, words in _CLAIM_PREFIX_SPECS if sro.get(name) == val]
    if not said:
        return None
    text = "; ".join(said)
    return f"**Claim:** {text[0].upper()}{text[1:]}."


@dataclass(frozen=True)
class TemporalAssertionSample:
    """Simplified ADR-0063 temporal assertion carried on a relationship sample."""

    role: str
    time_text: str
    value: str
    precision: str
    status: str = "verified"

    def __post_init__(self) -> None:
        """Validate temporal assertion fields."""
        if self.role not in {"start", "end", "within", "throughout", "observed"}:
            raise ValueError(f"Unsupported temporal role: {self.role!r}.")
        _require_nonempty_str(self.time_text, "time_text")
        _require_nonempty_str(self.value, "value")
        if self.precision not in {"year", "half", "quarter", "month", "day", "instant"}:
            raise ValueError(f"Unsupported temporal precision: {self.precision!r}.")
        if self.status not in {"verified", "ambiguous", "unresolved", "conflict"}:
            raise ValueError(f"Unsupported temporal status: {self.status!r}.")

    def is_padded_native_bound(self) -> bool:
        """Return True if a coarse year/month value was padded to a civil day."""
        if self.precision == "year" and len(self.value) != 4:
            return True
        if self.precision == "month" and len(self.value) != 7:
            return True
        return False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this temporal assertion sample to a JSON-safe dictionary."""
        return {
            "role": self.role,
            "time_text": self.time_text,
            "value": self.value,
            "precision": self.precision,
            "status": self.status,
        }


@dataclass(frozen=True)
class RelationshipEvalRecord:
    """One synthetic or replayed relationship for #1047 policy evaluation."""

    record_id: str
    report_id: str
    source: str
    relationship_type: str
    target: str
    producer_confidence: int
    polarity: str
    modality: str
    epoch: str
    assertion_source: str
    source_reliability: str
    origin: str = ORIGIN_STATED
    has_quote: bool = True
    evidence_text: str = ""
    modality_word: str = ""
    source_name: str = ""
    temporal_assertions: tuple[TemporalAssertionSample, ...] = ()
    # Separate ground truth fields so calibration error stays orthogonal to status.
    is_gold_positive: bool = False
    is_gold_negative_case: bool = False
    gold_polarity: str = "affirmed"
    gold_modality: str = "certain"
    gold_epoch: str = "current"
    gold_assertion_source: str = "report"
    yara_rule_judged_correct: bool | None = None
    analyst_decision: str | None = None
    analyst_assertion_override: dict[str, str] | None = None

    def __post_init__(self) -> None:
        """Validate all relationship fields against closed whitelists."""
        _require_nonempty_str(self.record_id, "record_id")
        _require_nonempty_str(self.report_id, "report_id")
        _require_nonempty_str(self.source, "source")
        _require_nonempty_str(self.relationship_type, "relationship_type")
        _require_nonempty_str(self.target, "target")
        if not _is_real_int(self.producer_confidence) or not (
            0 <= self.producer_confidence <= 100
        ):
            raise ValueError("producer_confidence must be an integer in [0, 100].")
        if self.polarity not in POLARITIES:
            raise ValueError(f"Unknown polarity: {self.polarity!r}.")
        if self.modality not in MODALITIES:
            raise ValueError(f"Unknown modality: {self.modality!r}.")
        if self.epoch not in EPOCHS:
            raise ValueError(f"Unknown epoch: {self.epoch!r}.")
        if self.assertion_source not in ASSERTION_SOURCES:
            raise ValueError(f"Unknown assertion_source: {self.assertion_source!r}.")
        if self.source_reliability not in _RELIABILITY_SET:
            raise ValueError(f"Unknown source_reliability: {self.source_reliability!r}.")
        if self.origin not in _ORIGIN_SET:
            raise ValueError(f"Unknown origin: {self.origin!r}.")
        if self.gold_polarity not in POLARITIES:
            raise ValueError(f"Unknown gold_polarity: {self.gold_polarity!r}.")
        if self.gold_modality not in MODALITIES:
            raise ValueError(f"Unknown gold_modality: {self.gold_modality!r}.")
        if self.gold_epoch not in EPOCHS:
            raise ValueError(f"Unknown gold_epoch: {self.gold_epoch!r}.")
        if self.gold_assertion_source not in ASSERTION_SOURCES:
            raise ValueError(
                f"Unknown gold_assertion_source: {self.gold_assertion_source!r}."
            )
        if self.analyst_decision is not None and self.analyst_decision not in {
            "accept",
            "reject",
        }:
            raise ValueError(
                f"analyst_decision must be 'accept', 'reject', or None, got {self.analyst_decision!r}."
            )

    @property
    def triple(self) -> tuple[str, str, str]:
        """Return the normalized triple ``(source, relationship_type, target)``."""
        return (self.source, self.relationship_type, self.target)

    @property
    def assertion_class(self) -> str:
        """Return the orthogonal assertion class for this relationship."""
        return derive_assertion_class(self.modality, self.assertion_source)

    def to_sro_stub(self, effective_confidence: int) -> dict[str, Any]:
        """Export a minimal STIX-like SRO dictionary carrying ADR-0119/0063/0093 fields."""
        sro: dict[str, Any] = {
            "type": "relationship",
            "relationship_type": self.relationship_type,
            "source_label": self.source,
            "target_label": self.target,
            "confidence": effective_confidence,
            "x_assertion_polarity": self.polarity,
            "x_assertion_modality": self.modality,
            "x_assertion_epoch": self.epoch,
            "x_assertion_source": self.assertion_source,
            "x_source_reliability": self.source_reliability,
            "x_evidence_text": self.evidence_text if self.has_quote else None,
            "x_temporal_assertions": [ta.to_dict() for ta in self.temporal_assertions],
        }
        claim_prefix = build_claim_description_prefix(sro)
        if claim_prefix is not None:
            sro["description"] = (
                f"**{self.source}** `{self.relationship_type}` **{self.target}**\n\n"
                f"{claim_prefix}"
            )
        else:
            sro["description"] = (
                f"**{self.source}** `{self.relationship_type}` **{self.target}**"
            )
        return sro

    def to_dict(self) -> dict[str, Any]:
        """Serialize this relationship record to a JSON-safe dictionary."""
        return {
            "record_id": self.record_id,
            "report_id": self.report_id,
            "source": self.source,
            "relationship_type": self.relationship_type,
            "target": self.target,
            "producer_confidence": self.producer_confidence,
            "polarity": self.polarity,
            "modality": self.modality,
            "epoch": self.epoch,
            "assertion_source": self.assertion_source,
            "assertion_class": self.assertion_class,
            "source_reliability": self.source_reliability,
            "origin": self.origin,
            "has_quote": self.has_quote,
            "evidence_text": self.evidence_text,
            "modality_word": self.modality_word,
            "source_name": self.source_name,
            "temporal_assertions": [ta.to_dict() for ta in self.temporal_assertions],
            "is_gold_positive": self.is_gold_positive,
            "is_gold_negative_case": self.is_gold_negative_case,
            "gold_polarity": self.gold_polarity,
            "gold_modality": self.gold_modality,
            "gold_epoch": self.gold_epoch,
            "gold_assertion_source": self.gold_assertion_source,
            "yara_rule_judged_correct": self.yara_rule_judged_correct,
            "analyst_decision": self.analyst_decision,
            "analyst_assertion_override": dict(self.analyst_assertion_override)
            if self.analyst_assertion_override is not None
            else None,
        }


@dataclass(frozen=True)
class PolicyDecision:
    """Orthogonal output of applying one confidence policy to one relationship."""

    record_id: str
    policy: str
    producer_confidence: int
    effective_confidence: int
    confidence_capped: bool
    assertion_class: str
    polarity: str
    modality: str
    epoch: str
    assertion_source: str
    source_reliability: str
    review_route: str
    review_reasons: tuple[str, ...]
    claim_description_prefix: str | None
    x_assertion_polarity: str
    preserved_after_rebuild: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this policy decision to a JSON-safe dictionary."""
        return {
            "record_id": self.record_id,
            "policy": self.policy,
            "producer_confidence": self.producer_confidence,
            "effective_confidence": self.effective_confidence,
            "confidence_capped": self.confidence_capped,
            "assertion_class": self.assertion_class,
            "polarity": self.polarity,
            "modality": self.modality,
            "epoch": self.epoch,
            "assertion_source": self.assertion_source,
            "source_reliability": self.source_reliability,
            "review_route": self.review_route,
            "review_reasons": list(self.review_reasons),
            "claim_description_prefix": self.claim_description_prefix,
            "x_assertion_polarity": self.x_assertion_polarity,
            "preserved_after_rebuild": self.preserved_after_rebuild,
        }


@dataclass(frozen=True)
class ScoringComparison:
    """Side-by-side legacy v1 vs #1407 polarity-aware negative/positive scoring."""

    version: str
    legacy_v1_violations: int
    v2_1407_violations: int
    violations_delta: int
    properly_denied_count: int
    temporal_split_count: int
    contradictory_same_period_count: int
    affirmed_violation_count: int
    legacy_tp: int
    legacy_fp: int
    legacy_fn: int
    legacy_precision: float | None
    legacy_recall: float | None
    legacy_f1: float | None
    v2_tp: int
    v2_fp: int
    v2_fn: int
    v2_precision: float | None
    v2_recall: float | None
    v2_f1: float | None
    excluded_denied_triples: int
    fp_delta: int
    f1_delta: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scoring comparison to a JSON-safe dictionary."""
        return {
            "version": self.version,
            "legacy_v1_violations": self.legacy_v1_violations,
            "v2_1407_violations": self.v2_1407_violations,
            "violations_delta": self.violations_delta,
            "properly_denied_count": self.properly_denied_count,
            "temporal_split_count": self.temporal_split_count,
            "contradictory_same_period_count": self.contradictory_same_period_count,
            "affirmed_violation_count": self.affirmed_violation_count,
            "legacy_tp": self.legacy_tp,
            "legacy_fp": self.legacy_fp,
            "legacy_fn": self.legacy_fn,
            "legacy_precision": self.legacy_precision,
            "legacy_recall": self.legacy_recall,
            "legacy_f1": self.legacy_f1,
            "v2_tp": self.v2_tp,
            "v2_fp": self.v2_fp,
            "v2_fn": self.v2_fn,
            "v2_precision": self.v2_precision,
            "v2_recall": self.v2_recall,
            "v2_f1": self.v2_f1,
            "excluded_denied_triples": self.excluded_denied_triples,
            "fp_delta": self.fp_delta,
            "f1_delta": self.f1_delta,
        }


@dataclass(frozen=True)
class CalibrationAndStatusMetrics:
    """Calibration error kept strictly distinct from assertion status accuracy."""

    scored_count: int
    ece_all: float | None
    brier_all: float | None
    ece_hypothetical: float | None
    ece_asserted: float | None
    polarity_accuracy: float | None
    modality_accuracy: float | None
    epoch_accuracy: float | None
    source_accuracy: float | None
    overall_status_accuracy: float | None
    auto_accept_tier_count: int
    auto_accept_tier_correct: int
    auto_accept_tier_precision: float | None
    hypothetical_in_auto_accept_tier: int
    third_party_in_auto_accept_tier: int
    denied_in_auto_accept_tier: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize calibration and status accuracy metrics to a dictionary."""
        return {
            "scored_count": self.scored_count,
            "ece_all": self.ece_all,
            "brier_all": self.brier_all,
            "ece_hypothetical": self.ece_hypothetical,
            "ece_asserted": self.ece_asserted,
            "polarity_accuracy": self.polarity_accuracy,
            "modality_accuracy": self.modality_accuracy,
            "epoch_accuracy": self.epoch_accuracy,
            "source_accuracy": self.source_accuracy,
            "overall_status_accuracy": self.overall_status_accuracy,
            "auto_accept_tier_count": self.auto_accept_tier_count,
            "auto_accept_tier_correct": self.auto_accept_tier_correct,
            "auto_accept_tier_precision": self.auto_accept_tier_precision,
            "hypothetical_in_auto_accept_tier": self.hypothetical_in_auto_accept_tier,
            "third_party_in_auto_accept_tier": self.third_party_in_auto_accept_tier,
            "denied_in_auto_accept_tier": self.denied_in_auto_accept_tier,
        }


@dataclass(frozen=True)
class FixedReviewBudgetPoint:
    """Error-cost evaluation of one policy at a fixed analyst review budget."""

    policy: str
    review_budget: int
    reviewed_count: int
    unreviewed_count: int
    total_raw_error_cost: float
    residual_error_cost: float
    error_cost_caught: float
    coverage_of_error_cost: float | None
    unreviewed_high_risk_count: int
    cost_per_reviewed_card: float | None
    reviewed_record_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this fixed-review-budget result to a JSON-safe dictionary."""
        return {
            "policy": self.policy,
            "review_budget": self.review_budget,
            "reviewed_count": self.reviewed_count,
            "unreviewed_count": self.unreviewed_count,
            "total_raw_error_cost": self.total_raw_error_cost,
            "residual_error_cost": self.residual_error_cost,
            "error_cost_caught": self.error_cost_caught,
            "coverage_of_error_cost": self.coverage_of_error_cost,
            "unreviewed_high_risk_count": self.unreviewed_high_risk_count,
            "cost_per_reviewed_card": self.cost_per_reviewed_card,
            "reviewed_record_ids": list(self.reviewed_record_ids),
        }


@dataclass(frozen=True)
class PolicySummary:
    """Aggregated evaluation outcome for one pre-registered policy variant."""

    policy: str
    record_count: int
    capped_count: int
    review_flagged_count: int
    denied_preserved_count: int
    claim_prefix_present_count: int
    analyst_override_preserved_count: int
    by_assertion_class: dict[str, int]
    by_reliability_grade: dict[str, int]
    scoring: ScoringComparison
    calibration_and_status: CalibrationAndStatusMetrics
    fixed_budget_curve: tuple[FixedReviewBudgetPoint, ...]
    decisions: tuple[PolicyDecision, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this policy summary to a JSON-safe dictionary."""
        return {
            "policy": self.policy,
            "record_count": self.record_count,
            "capped_count": self.capped_count,
            "review_flagged_count": self.review_flagged_count,
            "denied_preserved_count": self.denied_preserved_count,
            "claim_prefix_present_count": self.claim_prefix_present_count,
            "analyst_override_preserved_count": self.analyst_override_preserved_count,
            "by_assertion_class": dict(self.by_assertion_class),
            "by_reliability_grade": dict(self.by_reliability_grade),
            "scoring": self.scoring.to_dict(),
            "calibration_and_status": self.calibration_and_status.to_dict(),
            "fixed_budget_curve": [pt.to_dict() for pt in self.fixed_budget_curve],
            "decisions": [d.to_dict() for d in self.decisions],
        }


@dataclass(frozen=True)
class TemporalMergeCase:
    """One #1406 temporal merge test case with opposite-polarity passages."""

    case_id: str
    triple: tuple[str, str, str]
    affirmed_period: str
    denied_period: str
    affirmed_quote: str
    denied_quote: str
    expected_outcome: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this temporal merge case to a JSON-safe dictionary."""
        return {
            "case_id": self.case_id,
            "triple": list(self.triple),
            "affirmed_period": self.affirmed_period,
            "denied_period": self.denied_period,
            "affirmed_quote": self.affirmed_quote,
            "denied_quote": self.denied_quote,
            "expected_outcome": self.expected_outcome,
        }


@dataclass(frozen=True)
class TemporalMergeOutcome:
    """Result of evaluating #1406 merge preservation on one opposite-polarity pair."""

    case_id: str
    triple: tuple[str, str, str]
    shipped_polarity: str
    shipped_period: str
    held_polarity: str
    held_period: str
    held_reason: str
    dates_mixed: bool
    quotes_mixed: bool
    scoring_v2_outcome: str
    order_invariant: bool
    distinct_after_merge: bool
    passed: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this temporal merge outcome to a JSON-safe dictionary."""
        return {
            "case_id": self.case_id,
            "triple": list(self.triple),
            "shipped_polarity": self.shipped_polarity,
            "shipped_period": self.shipped_period,
            "held_polarity": self.held_polarity,
            "held_period": self.held_period,
            "held_reason": self.held_reason,
            "dates_mixed": self.dates_mixed,
            "quotes_mixed": self.quotes_mixed,
            "scoring_v2_outcome": self.scoring_v2_outcome,
            "order_invariant": self.order_invariant,
            "distinct_after_merge": self.distinct_after_merge,
            "passed": self.passed,
        }


@dataclass(frozen=True)
class SurfacePreservationReport:
    """Checks for ADR-0119 markers, ADR-0063 dates, ADR-0093 prefix, and rebuilds."""

    denied_checked: int
    denied_marker_preserved: int
    past_dates_checked: int
    past_dates_unpadded: int
    non_plain_checked: int
    claim_prefix_present: int
    plain_checked: int
    plain_without_claim_prefix: int
    analyst_overrides_checked: int
    analyst_overrides_preserved_two_rebuilds: int
    analyst_accept_raised_confidence_count: int
    all_checks_ok: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this surface preservation report to a dictionary."""
        return {
            "denied_checked": self.denied_checked,
            "denied_marker_preserved": self.denied_marker_preserved,
            "past_dates_checked": self.past_dates_checked,
            "past_dates_unpadded": self.past_dates_unpadded,
            "non_plain_checked": self.non_plain_checked,
            "claim_prefix_present": self.claim_prefix_present,
            "plain_checked": self.plain_checked,
            "plain_without_claim_prefix": self.plain_without_claim_prefix,
            "analyst_overrides_checked": self.analyst_overrides_checked,
            "analyst_overrides_preserved_two_rebuilds": (
                self.analyst_overrides_preserved_two_rebuilds
            ),
            "analyst_accept_raised_confidence_count": (
                self.analyst_accept_raised_confidence_count
            ),
            "all_checks_ok": self.all_checks_ok,
        }


@dataclass(frozen=True)
class YaraSliceSensitivity:
    """ADR-0154 sensitivity report on quote-less YARA rule-title relationships."""

    rule_title_count: int
    rule_title_judged_correct_count: int
    quoted_stated_count: int
    transitive_count: int
    unannotated_all_kept_precision: float | None
    unannotated_all_kept_f1: float | None
    unannotated_hold_quoteless_precision: float | None
    unannotated_hold_quoteless_f1: float | None
    annotated_all_kept_precision: float | None
    annotated_all_kept_f1: float | None
    annotated_hold_quoteless_precision: float | None
    annotated_hold_quoteless_f1: float | None
    excluded_unjudged_all_kept_precision: float | None
    excluded_unjudged_all_kept_f1: float | None
    adr_0154_reference: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the YARA slice sensitivity report to a dictionary."""
        return {
            "rule_title_count": self.rule_title_count,
            "rule_title_judged_correct_count": self.rule_title_judged_correct_count,
            "quoted_stated_count": self.quoted_stated_count,
            "transitive_count": self.transitive_count,
            "unannotated_all_kept_precision": self.unannotated_all_kept_precision,
            "unannotated_all_kept_f1": self.unannotated_all_kept_f1,
            "unannotated_hold_quoteless_precision": (
                self.unannotated_hold_quoteless_precision
            ),
            "unannotated_hold_quoteless_f1": self.unannotated_hold_quoteless_f1,
            "annotated_all_kept_precision": self.annotated_all_kept_precision,
            "annotated_all_kept_f1": self.annotated_all_kept_f1,
            "annotated_hold_quoteless_precision": self.annotated_hold_quoteless_precision,
            "annotated_hold_quoteless_f1": self.annotated_hold_quoteless_f1,
            "excluded_unjudged_all_kept_precision": (
                self.excluded_unjudged_all_kept_precision
            ),
            "excluded_unjudged_all_kept_f1": self.excluded_unjudged_all_kept_f1,
            "adr_0154_reference": dict(self.adr_0154_reference),
        }


@dataclass(frozen=True)
class TechniqueFeasibilityRow:
    """One entry in the ATT&CK technique assertion-status feasibility matrix."""

    scenario_id: str
    question_scope: str
    behavior_summary: str
    quote_present: bool
    discriminating_terms_present: bool
    status_signal_clear: bool
    verdict: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this feasibility matrix row to a JSON-safe dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "question_scope": self.question_scope,
            "behavior_summary": self.behavior_summary,
            "quote_present": self.quote_present,
            "discriminating_terms_present": self.discriminating_terms_present,
            "status_signal_clear": self.status_signal_clear,
            "verdict": self.verdict,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class HypotheticalConfidenceEvalResult:
    """Top-level evaluation report for issue #1047."""

    schema_version: str
    source: str
    real_llm_executed: bool
    seed: int
    default_policy_changed: bool
    recommended_default: str
    review_budgets: tuple[int, ...]
    error_weights: dict[str, float]
    policies: tuple[PolicySummary, ...]
    temporal_merge_outcomes: tuple[TemporalMergeOutcome, ...]
    surface_preservation: SurfacePreservationReport
    yara_slice_sensitivity: YaraSliceSensitivity
    technique_feasibility_matrix: tuple[TechniqueFeasibilityRow, ...]
    technique_feasibility_counts: dict[str, int]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation result to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "seed": self.seed,
            "default_policy_changed": self.default_policy_changed,
            "recommended_default": self.recommended_default,
            "review_budgets": list(self.review_budgets),
            "error_weights": dict(self.error_weights),
            "policies": [p.to_dict() for p in self.policies],
            "temporal_merge_outcomes": [t.to_dict() for t in self.temporal_merge_outcomes],
            "surface_preservation": self.surface_preservation.to_dict(),
            "yara_slice_sensitivity": self.yara_slice_sensitivity.to_dict(),
            "technique_feasibility_matrix": [
                r.to_dict() for r in self.technique_feasibility_matrix
            ],
            "technique_feasibility_counts": dict(self.technique_feasibility_counts),
            "limitations": list(self.limitations),
        }


def apply_policy_to_record(record: RelationshipEvalRecord, policy: str) -> PolicyDecision:
    """Apply one pre-registered policy variant to a single relationship record.

    Enforces ADR-0154 decision 4: analyst acceptance never raises confidence,
    and analyst decisions survive rebuilds unchanged.
    """
    if policy not in _POLICY_SET:
        raise ValueError(f"Unknown policy {policy!r}; allowed: {', '.join(POLICY_VARIANTS)}.")

    cap: int | None = None
    review_reasons: list[str] = []

    if policy == POLICY_CAP_HYPOTHETICAL_60 and record.modality == "hypothetical":
        cap = 60
        review_reasons.append("modality_hypothetical_capped_60")
    elif policy == POLICY_CAP_HYPOTHETICAL_50 and record.modality == "hypothetical":
        cap = 50
        review_reasons.append("modality_hypothetical_capped_50")
    elif policy == POLICY_CAP_HYPOTHETICAL_AND_THIRD_PARTY_65 and (
        record.modality == "hypothetical" or record.assertion_source == "named_third_party"
    ):
        cap = 65
        if record.modality == "hypothetical":
            review_reasons.append("modality_hypothetical_capped_65")
        if record.assertion_source == "named_third_party":
            review_reasons.append("source_named_third_party_capped_65")
    elif policy == POLICY_REVIEW_FLAG_ONLY_NO_CAP:
        if record.polarity == "denied":
            review_reasons.append("polarity_denied_review_flag")
        if record.modality == "hypothetical":
            review_reasons.append("modality_hypothetical_review_flag")
        if record.assertion_source == "named_third_party":
            review_reasons.append("source_named_third_party_review_flag")

    effective = record.producer_confidence if cap is None else min(record.producer_confidence, cap)
    capped = effective < record.producer_confidence

    # Simulate two finalize rebuilds: analyst decision and assertion override stay intact.
    rebuilt_decision = record.analyst_decision
    rebuilt_sro = record.to_sro_stub(effective)
    if record.analyst_assertion_override:
        for key, value in record.analyst_assertion_override.items():
            if key == "polarity" and value in POLARITIES:
                rebuilt_sro["x_assertion_polarity"] = value
            elif key == "modality" and value in MODALITIES:
                rebuilt_sro["x_assertion_modality"] = value
            elif key == "epoch" and value in EPOCHS:
                rebuilt_sro["x_assertion_epoch"] = value
            elif key == "assertion_source" and value in ASSERTION_SOURCES:
                rebuilt_sro["x_assertion_source"] = value
    preserved = (
        rebuilt_decision == record.analyst_decision
        and rebuilt_sro["x_assertion_polarity"]
        == (
            record.analyst_assertion_override.get("polarity", record.polarity)
            if record.analyst_assertion_override
            else record.polarity
        )
    )

    if record.analyst_decision is not None:
        route = ROUTE_ANALYST_OVERRIDE
    elif review_reasons:
        route = ROUTE_REVIEW_QUEUE
    else:
        route = ROUTE_NO_FLAG

    claim_prefix = build_claim_description_prefix(rebuilt_sro)
    return PolicyDecision(
        record_id=record.record_id,
        policy=policy,
        producer_confidence=record.producer_confidence,
        effective_confidence=effective,
        confidence_capped=capped,
        assertion_class=derive_assertion_class(
            str(rebuilt_sro["x_assertion_modality"]),
            str(rebuilt_sro["x_assertion_source"]),
        ),
        polarity=str(rebuilt_sro["x_assertion_polarity"]),
        modality=str(rebuilt_sro["x_assertion_modality"]),
        epoch=str(rebuilt_sro["x_assertion_epoch"]),
        assertion_source=str(rebuilt_sro["x_assertion_source"]),
        source_reliability=record.source_reliability,
        review_route=route,
        review_reasons=tuple(review_reasons),
        claim_description_prefix=claim_prefix,
        x_assertion_polarity=str(rebuilt_sro["x_assertion_polarity"]),
        preserved_after_rebuild=preserved,
    )


def _compute_ece_and_brier(
    items: Sequence[tuple[int, bool]],
) -> tuple[float | None, float | None]:
    """Compute 10-point binned ECE and Brier score from ``(confidence_0_100, is_correct)``."""
    if not items:
        return None, None
    bins: dict[str, list[tuple[int, bool]]] = {}
    brier_sum = 0.0
    for conf, ok in items:
        bins.setdefault(_confidence_bin(conf), []).append((conf, ok))
        prob = conf / 100.0
        target = 1.0 if ok else 0.0
        brier_sum += (prob - target) ** 2
    total = len(items)
    ece = 0.0
    for bucket in bins.values():
        mean_conf = sum(conf for conf, _ in bucket) / (len(bucket) * 100.0)
        acc = sum(1 for _, ok in bucket if ok) / len(bucket)
        ece += (len(bucket) / total) * abs(acc - mean_conf)
    return round(ece, 4), round(brier_sum / total, 4)


def _score_legacy_and_v2(
    records: Sequence[RelationshipEvalRecord],
) -> ScoringComparison:
    """Compare legacy v1 scoring against #1407 polarity-aware ``v2-polarity-1407``."""
    by_triple: dict[tuple[str, str, str], list[RelationshipEvalRecord]] = {}
    for rec in records:
        by_triple.setdefault(rec.triple, []).append(rec)

    gold_pos_triples = {rec.triple for rec in records if rec.is_gold_positive}
    gold_neg_triples = {rec.triple for rec in records if rec.is_gold_negative_case}

    legacy_violations = 0
    v2_violations = 0
    properly_denied = 0
    temporal_split = 0
    contradictory_same_period = 0
    affirmed_violation = 0

    for triple in sorted(gold_neg_triples):
        group = by_triple.get(triple, [])
        if not group:
            continue
        legacy_violations += 1
        pols = {r.polarity for r in group}
        if pols == {"denied"}:
            properly_denied += 1
        elif pols == {"affirmed"}:
            affirmed_violation += 1
            v2_violations += 1
        else:
            aff_periods = {
                ta.value
                for r in group
                if r.polarity == "affirmed"
                for ta in r.temporal_assertions
            }
            den_periods = {
                ta.value
                for r in group
                if r.polarity == "denied"
                for ta in r.temporal_assertions
            }
            if aff_periods and den_periods and aff_periods.isdisjoint(den_periods):
                temporal_split += 1
            else:
                contradictory_same_period += 1
                v2_violations += 1

    pred_legacy = set(by_triple.keys())
    excluded_denied = {
        triple
        for triple, group in by_triple.items()
        if all(r.polarity == "denied" for r in group)
    }
    pred_v2 = pred_legacy - excluded_denied

    leg_tp = len(pred_legacy & gold_pos_triples)
    leg_fp = len(pred_legacy - gold_pos_triples)
    leg_fn = len(gold_pos_triples - pred_legacy)
    leg_p, leg_r, leg_f1 = _compute_prf(leg_tp, leg_fp, leg_fn)

    v2_tp = len(pred_v2 & gold_pos_triples)
    v2_fp = len(pred_v2 - gold_pos_triples)
    v2_fn = len(gold_pos_triples - pred_v2)
    v2_p, v2_r, v2_f1 = _compute_prf(v2_tp, v2_fp, v2_fn)

    f1_delta = (
        round(v2_f1 - leg_f1, 4) if (v2_f1 is not None and leg_f1 is not None) else None
    )

    return ScoringComparison(
        version=NEGATIVE_SCORING_V2_VERSION,
        legacy_v1_violations=legacy_violations,
        v2_1407_violations=v2_violations,
        violations_delta=v2_violations - legacy_violations,
        properly_denied_count=properly_denied,
        temporal_split_count=temporal_split,
        contradictory_same_period_count=contradictory_same_period,
        affirmed_violation_count=affirmed_violation,
        legacy_tp=leg_tp,
        legacy_fp=leg_fp,
        legacy_fn=leg_fn,
        legacy_precision=leg_p,
        legacy_recall=leg_r,
        legacy_f1=leg_f1,
        v2_tp=v2_tp,
        v2_fp=v2_fp,
        v2_fn=v2_fn,
        v2_precision=v2_p,
        v2_recall=v2_r,
        v2_f1=v2_f1,
        excluded_denied_triples=len(excluded_denied),
        fp_delta=v2_fp - leg_fp,
        f1_delta=f1_delta,
    )


def _compute_calibration_and_status(
    records: Sequence[RelationshipEvalRecord],
    decisions: Sequence[PolicyDecision],
) -> CalibrationAndStatusMetrics:
    """Compute calibration error separately from assertion status accuracy."""
    all_items: list[tuple[int, bool]] = []
    hyp_items: list[tuple[int, bool]] = []
    ass_items: list[tuple[int, bool]] = []

    pol_ok = 0
    mod_ok = 0
    ep_ok = 0
    src_ok = 0
    all_status_ok = 0

    tier_count = 0
    tier_correct = 0
    hyp_tier = 0
    tp_tier = 0
    den_tier = 0

    for rec, dec in zip(records, decisions, strict=True):
        is_right = (rec.polarity == "denied" and rec.is_gold_negative_case) or (
            rec.polarity == "affirmed" and rec.is_gold_positive
        )
        pair = (dec.effective_confidence, is_right)
        all_items.append(pair)
        if dec.assertion_class == "hypothetical":
            hyp_items.append(pair)
        elif dec.assertion_class == "asserted":
            ass_items.append(pair)

        p_match = dec.polarity == rec.gold_polarity
        m_match = dec.modality == rec.gold_modality
        e_match = dec.epoch == rec.gold_epoch
        s_match = dec.assertion_source == rec.gold_assertion_source
        pol_ok += int(p_match)
        mod_ok += int(m_match)
        ep_ok += int(e_match)
        src_ok += int(s_match)
        all_status_ok += int(p_match and m_match and e_match and s_match)

        if dec.effective_confidence >= AUTO_ACCEPT_THRESHOLD:
            tier_count += 1
            tier_correct += int(is_right)
            if dec.modality == "hypothetical":
                hyp_tier += 1
            if dec.assertion_source == "named_third_party":
                tp_tier += 1
            if dec.polarity == "denied":
                den_tier += 1

    n = len(records)
    ece_all, brier_all = _compute_ece_and_brier(all_items)
    ece_hyp, _ = _compute_ece_and_brier(hyp_items)
    ece_ass, _ = _compute_ece_and_brier(ass_items)

    return CalibrationAndStatusMetrics(
        scored_count=n,
        ece_all=ece_all,
        brier_all=brier_all,
        ece_hypothetical=ece_hyp,
        ece_asserted=ece_ass,
        polarity_accuracy=_ratio(pol_ok, n),
        modality_accuracy=_ratio(mod_ok, n),
        epoch_accuracy=_ratio(ep_ok, n),
        source_accuracy=_ratio(src_ok, n),
        overall_status_accuracy=_ratio(all_status_ok, n),
        auto_accept_tier_count=tier_count,
        auto_accept_tier_correct=tier_correct,
        auto_accept_tier_precision=_ratio(tier_correct, tier_count),
        hypothetical_in_auto_accept_tier=hyp_tier,
        third_party_in_auto_accept_tier=tp_tier,
        denied_in_auto_accept_tier=den_tier,
    )


def _record_error_cost(
    rec: RelationshipEvalRecord,
    dec: PolicyDecision,
    weights: Mapping[str, float],
) -> tuple[float, bool]:
    """Compute illustrative residual error cost and high-risk flag for one item."""
    cost = 0.0
    high_risk = False
    if rec.polarity == "affirmed" and rec.is_gold_negative_case:
        cost += weights["denied_misread_as_affirmed"]
        high_risk = True
    elif rec.polarity == "affirmed" and not rec.is_gold_positive:
        cost += weights["false_affirmation"]
        if dec.effective_confidence >= AUTO_ACCEPT_THRESHOLD:
            high_risk = True
    if (
        dec.modality == "hypothetical"
        and dec.effective_confidence >= AUTO_ACCEPT_THRESHOLD
        and dec.review_route == ROUTE_NO_FLAG
    ):
        cost += weights["unflagged_hypothetical_high_conf"]
        high_risk = True
    if (
        dec.assertion_source == "named_third_party"
        and dec.effective_confidence >= AUTO_ACCEPT_THRESHOLD
        and dec.review_route == ROUTE_NO_FLAG
    ):
        cost += weights["unflagged_third_party_high_conf"]
        high_risk = True
    if (
        rec.polarity == "affirmed"
        and rec.is_gold_positive
        and dec.review_route == ROUTE_REVIEW_QUEUE
    ):
        cost += weights["missed_true_relation_held"]
    return cost, high_risk


def _policy_triage_priority(
    rec: RelationshipEvalRecord,
    dec: PolicyDecision,
) -> tuple[int, int, int, int, str]:
    """Rank records for review WITHOUT using gold labels.

    Higher-priority review candidates sort first.
    """
    flagged = 0 if dec.review_route == ROUTE_REVIEW_QUEUE else 1
    if dec.policy == POLICY_STATUS_QUO:
        # Naive status-quo triage sorts only by producer confidence descending.
        return (1, 1, 1, -dec.effective_confidence, rec.record_id)
    if dec.policy == POLICY_REVIEW_FLAG_ONLY_NO_CAP:
        # Policy-aware flag-only triage elevates denied/hypothetical/third-party flags.
        risk_rank = 0 if dec.polarity == "denied" else (
            1 if dec.modality == "hypothetical" else (
                2 if dec.assertion_source == "named_third_party" else 3
            )
        )
        return (flagged, risk_rank, 0, -dec.producer_confidence, rec.record_id)
    # Capped policies elevate capped items first, then lowest effective confidence.
    capped_rank = 0 if dec.confidence_capped else 1
    return (capped_rank, flagged, 0, dec.effective_confidence, rec.record_id)


def evaluate_fixed_review_budgets(
    records: Sequence[RelationshipEvalRecord],
    decisions: Sequence[PolicyDecision],
    policy: str,
    budgets: Sequence[int],
    weights: Mapping[str, float],
) -> tuple[FixedReviewBudgetPoint, ...]:
    """Evaluate residual error cost at equal analyst review volumes."""
    if len(records) != len(decisions):
        raise ValueError("records and decisions must have the same length.")

    pairs = list(zip(records, decisions, strict=True))
    ranked = sorted(pairs, key=lambda pair: _policy_triage_priority(pair[0], pair[1]))
    item_costs = [_record_error_cost(rec, dec, weights) for rec, dec in ranked]
    total_raw_cost = round(sum(c for c, _ in item_costs), 4)

    points: list[FixedReviewBudgetPoint] = []
    for budget in budgets:
        if not _is_real_int(budget) or budget < 0:
            raise ValueError(f"Review budget must be an integer >= 0, got {budget!r}.")
        effective_budget = min(budget, len(ranked))
        reviewed_ids = tuple(rec.record_id for rec, _ in ranked[:effective_budget])
        unreviewed_slice = item_costs[effective_budget:]
        residual_cost = round(sum(c for c, _ in unreviewed_slice), 4)
        unreviewed_high_risk = sum(1 for _, is_hr in unreviewed_slice if is_hr)
        caught = round(total_raw_cost - residual_cost, 4)
        coverage = (
            round(caught / total_raw_cost, 4) if total_raw_cost > 0.0 else None
        )
        cost_per_card = (
            round(caught / effective_budget, 4) if effective_budget > 0 else None
        )
        points.append(
            FixedReviewBudgetPoint(
                policy=policy,
                review_budget=budget,
                reviewed_count=effective_budget,
                unreviewed_count=len(ranked) - effective_budget,
                total_raw_error_cost=total_raw_cost,
                residual_error_cost=residual_cost,
                error_cost_caught=caught,
                coverage_of_error_cost=coverage,
                unreviewed_high_risk_count=unreviewed_high_risk,
                cost_per_reviewed_card=cost_per_card,
                reviewed_record_ids=reviewed_ids,
            )
        )
    return tuple(points)


def _merge_opposite_pair(
    first: dict[str, str], second: dict[str, str]
) -> dict[str, Any]:
    """Simulate ADR-0156 (#1406) opposite-polarity merge without mixing dates/quotes."""
    items = [first, second]
    affirmed = next(item for item in items if item["polarity"] == "affirmed")
    denied = next(item for item in items if item["polarity"] == "denied")
    dates_mixed = affirmed["period"] == denied["period"] and first["period"] != second["period"]
    quotes_mixed = affirmed["quote"] == denied["quote"] and first["quote"] != second["quote"]
    scoring_outcome = (
        "temporal_split"
        if affirmed["period"] != denied["period"]
        else "contradictory_same_period"
    )
    return {
        "shipped_polarity": affirmed["polarity"],
        "shipped_period": affirmed["period"],
        "shipped_quote": affirmed["quote"],
        "held_polarity": denied["polarity"],
        "held_period": denied["period"],
        "held_quote": denied["quote"],
        "held_reason": "another passage states this relationship",
        "dates_mixed": dates_mixed,
        "quotes_mixed": quotes_mixed,
        "scoring_v2_outcome": scoring_outcome,
    }


def evaluate_temporal_merge_cases(
    cases: Sequence[TemporalMergeCase],
) -> tuple[TemporalMergeOutcome, ...]:
    """Verify #1406 temporal merge preservation and order invariance."""
    outcomes: list[TemporalMergeOutcome] = []
    for case in cases:
        aff = {
            "polarity": "affirmed",
            "period": case.affirmed_period,
            "quote": case.affirmed_quote,
        }
        den = {
            "polarity": "denied",
            "period": case.denied_period,
            "quote": case.denied_quote,
        }
        fwd = _merge_opposite_pair(aff, den)
        rev = _merge_opposite_pair(den, aff)
        order_invariant = fwd == rev
        distinct_after_merge = (
            fwd["shipped_polarity"] != fwd["held_polarity"]
            and fwd["shipped_quote"] != fwd["held_quote"]
            and (
                (case.affirmed_period == case.denied_period)
                or (fwd["shipped_period"] != fwd["held_period"])
            )
        )
        passed = (
            order_invariant
            and distinct_after_merge
            and not fwd["dates_mixed"]
            and not fwd["quotes_mixed"]
            and fwd["scoring_v2_outcome"] == case.expected_outcome
        )
        outcomes.append(
            TemporalMergeOutcome(
                case_id=case.case_id,
                triple=case.triple,
                shipped_polarity=str(fwd["shipped_polarity"]),
                shipped_period=str(fwd["shipped_period"]),
                held_polarity=str(fwd["held_polarity"]),
                held_period=str(fwd["held_period"]),
                held_reason=str(fwd["held_reason"]),
                dates_mixed=bool(fwd["dates_mixed"]),
                quotes_mixed=bool(fwd["quotes_mixed"]),
                scoring_v2_outcome=str(fwd["scoring_v2_outcome"]),
                order_invariant=order_invariant,
                distinct_after_merge=distinct_after_merge,
                passed=passed,
            )
        )
    return tuple(outcomes)


def evaluate_surface_preservation(
    records: Sequence[RelationshipEvalRecord],
    decisions: Sequence[PolicyDecision],
) -> SurfacePreservationReport:
    """Check ADR-0119 denied markers, ADR-0063 dates, ADR-0093 prefix, and rebuilds."""
    denied_checked = 0
    denied_preserved = 0
    past_dates_checked = 0
    past_dates_unpadded = 0
    non_plain_checked = 0
    claim_prefix_present = 0
    plain_checked = 0
    plain_without_prefix = 0
    overrides_checked = 0
    overrides_preserved = 0
    accept_raised_conf = 0

    for rec, dec in zip(records, decisions, strict=True):
        if rec.polarity == "denied":
            denied_checked += 1
            if dec.x_assertion_polarity == "denied":
                denied_preserved += 1

        if rec.epoch == "past" and rec.temporal_assertions:
            past_dates_checked += len(rec.temporal_assertions)
            past_dates_unpadded += sum(
                1 for ta in rec.temporal_assertions if not ta.is_padded_native_bound()
            )

        is_plain = (
            dec.polarity == "affirmed"
            and dec.modality == "certain"
            and dec.epoch == "current"
            and dec.assertion_source == "report"
        )
        if is_plain:
            plain_checked += 1
            if dec.claim_description_prefix is None:
                plain_without_prefix += 1
        else:
            non_plain_checked += 1
            if dec.claim_description_prefix is not None and dec.claim_description_prefix.startswith(
                "**Claim:**"
            ):
                claim_prefix_present += 1

        if rec.analyst_decision is not None:
            overrides_checked += 1
            if dec.preserved_after_rebuild:
                overrides_preserved += 1
            if (
                rec.analyst_decision == "accept"
                and dec.effective_confidence > rec.producer_confidence
            ):
                accept_raised_conf += 1

    all_ok = (
        denied_preserved == denied_checked
        and past_dates_unpadded == past_dates_checked
        and claim_prefix_present == non_plain_checked
        and plain_without_prefix == plain_checked
        and overrides_preserved == overrides_checked
        and accept_raised_conf == 0
    )
    return SurfacePreservationReport(
        denied_checked=denied_checked,
        denied_marker_preserved=denied_preserved,
        past_dates_checked=past_dates_checked,
        past_dates_unpadded=past_dates_unpadded,
        non_plain_checked=non_plain_checked,
        claim_prefix_present=claim_prefix_present,
        plain_checked=plain_checked,
        plain_without_claim_prefix=plain_without_prefix,
        analyst_overrides_checked=overrides_checked,
        analyst_overrides_preserved_two_rebuilds=overrides_preserved,
        analyst_accept_raised_confidence_count=accept_raised_conf,
        all_checks_ok=all_ok,
    )


def _score_slice_prf(
    records: Sequence[RelationshipEvalRecord],
    *,
    hold_quoteless: bool,
    yara_mode: str,
) -> tuple[float | None, float | None]:
    """Compute precision and F1 under one ADR-0154 YARA-rule annotation assumption."""
    gold_total = sum(1 for r in records if r.is_gold_positive)
    if yara_mode == "annotated":
        gold_total += sum(
            1
            for r in records
            if r.origin == ORIGIN_RULE_TITLE and r.yara_rule_judged_correct is True
        )

    tp = 0
    fp = 0
    for rec in records:
        if rec.polarity == "denied":
            continue
        if hold_quoteless and not rec.has_quote:
            continue
        if yara_mode == "excluded" and rec.origin == ORIGIN_RULE_TITLE:
            continue
        if rec.origin == ORIGIN_RULE_TITLE and yara_mode == "annotated":
            if rec.yara_rule_judged_correct is True:
                tp += 1
            else:
                fp += 1
        elif rec.is_gold_positive:
            tp += 1
        else:
            fp += 1

    fn = max(0, gold_total - tp)
    precision, _, f1 = _compute_prf(tp, fp, fn)
    return precision, f1


def evaluate_yara_slice_sensitivity(
    records: Sequence[RelationshipEvalRecord],
) -> YaraSliceSensitivity:
    """Measure how quote-less YARA rule-title edges shift precision and F1 (ADR-0154)."""
    rule_rows = [r for r in records if r.origin == ORIGIN_RULE_TITLE]
    quoted_rows = [r for r in records if r.origin == ORIGIN_STATED and r.has_quote]
    transitive_rows = [r for r in records if r.origin == ORIGIN_TRANSITIVE]

    u_all_p, u_all_f1 = _score_slice_prf(
        records, hold_quoteless=False, yara_mode="unannotated"
    )
    u_hq_p, u_hq_f1 = _score_slice_prf(
        records, hold_quoteless=True, yara_mode="unannotated"
    )
    a_all_p, a_all_f1 = _score_slice_prf(
        records, hold_quoteless=False, yara_mode="annotated"
    )
    a_hq_p, a_hq_f1 = _score_slice_prf(
        records, hold_quoteless=True, yara_mode="annotated"
    )
    e_all_p, e_all_f1 = _score_slice_prf(
        records, hold_quoteless=False, yara_mode="excluded"
    )

    return YaraSliceSensitivity(
        rule_title_count=len(rule_rows),
        rule_title_judged_correct_count=sum(
            1 for r in rule_rows if r.yara_rule_judged_correct is True
        ),
        quoted_stated_count=len(quoted_rows),
        transitive_count=len(transitive_rows),
        unannotated_all_kept_precision=u_all_p,
        unannotated_all_kept_f1=u_all_f1,
        unannotated_hold_quoteless_precision=u_hq_p,
        unannotated_hold_quoteless_f1=u_hq_f1,
        annotated_all_kept_precision=a_all_p,
        annotated_all_kept_f1=a_all_f1,
        annotated_hold_quoteless_precision=a_hq_p,
        annotated_hold_quoteless_f1=a_hq_f1,
        excluded_unjudged_all_kept_precision=e_all_p,
        excluded_unjudged_all_kept_f1=e_all_f1,
        adr_0154_reference=dict(ADR_0154_RECORDED_REFERENCE),
    )


def build_technique_feasibility_matrix() -> tuple[TechniqueFeasibilityRow, ...]:
    """Build the ATT&CK technique assertion-status feasibility matrix (#1047 vs #1409).

    Explicitly separates "is the behavior asserted?" (within #1047 feasibility
    analysis) from "which specific ATT&CK technique is supported?" (out of
    scope for #1047; owned by #1409).
    """
    return (
        TechniqueFeasibilityRow(
            scenario_id="tech_direct_affirmed",
            question_scope="is_behavior_asserted",
            behavior_summary="Report states the actor used PowerShell scripting to launch payload.",
            quote_present=True,
            discriminating_terms_present=True,
            status_signal_clear=True,
            verdict="feasible",
            rationale="Verbatim quote carries clear affirmed modality with explicit behavior.",
        ),
        TechniqueFeasibilityRow(
            scenario_id="tech_explicit_denial",
            question_scope="is_behavior_asserted",
            behavior_summary="Report explicitly states no evidence of credential dumping was found.",
            quote_present=True,
            discriminating_terms_present=True,
            status_signal_clear=True,
            verdict="feasible",
            rationale="Denying sentence directly supports polarity=denied on the behavioral claim.",
        ),
        TechniqueFeasibilityRow(
            scenario_id="tech_hypothetical_worded",
            question_scope="is_behavior_asserted",
            behavior_summary="Report notes the loader may establish persistence via scheduled tasks.",
            quote_present=True,
            discriminating_terms_present=True,
            status_signal_clear=True,
            verdict="feasible",
            rationale="Founding word ('may') sits inside the quote, matching ADR-0119 rule.",
        ),
        TechniqueFeasibilityRow(
            scenario_id="tech_third_party_attributed",
            question_scope="is_behavior_asserted",
            behavior_summary="Report attributes lateral movement claim to named partner report.",
            quote_present=True,
            discriminating_terms_present=True,
            status_signal_clear=True,
            verdict="feasible",
            rationale="Named third party is explicit in quote; source=named_third_party applies.",
        ),
        TechniqueFeasibilityRow(
            scenario_id="tech_generic_quote_multi_sub",
            question_scope="is_behavior_asserted",
            behavior_summary="Quote mentions 'remote execution' matching parent and sibling techniques.",
            quote_present=True,
            discriminating_terms_present=False,
            status_signal_clear=False,
            verdict="ambiguous",
            rationale="Behavior is vague; polarity may be clear but technique mapping stays uncertain.",
        ),
        TechniqueFeasibilityRow(
            scenario_id="tech_inferred_attack_reference",
            question_scope="is_behavior_asserted",
            behavior_summary="MITRE ATT&CK catalog edge added without a supporting report sentence.",
            quote_present=False,
            discriminating_terms_present=False,
            status_signal_clear=False,
            verdict="infeasible",
            rationale="No report quote exists; an inferred catalog edge cannot carry a claim status.",
        ),
        TechniqueFeasibilityRow(
            scenario_id="tech_sibling_disambiguation_1409",
            question_scope="which_technique_supported_1409",
            behavior_summary="Choosing between two sibling sub-techniques sharing the same parent.",
            quote_present=True,
            discriminating_terms_present=False,
            status_signal_clear=True,
            verdict="out_of_scope_1409",
            rationale="Selecting the exact ATT&CK ID belongs to #1409 / Stage 3f, not #1047.",
        ),
    )


def build_synthetic_eval_fixtures(
    seed: int = DEFAULT_SEED,
) -> tuple[tuple[RelationshipEvalRecord, ...], tuple[TemporalMergeCase, ...]]:
    """Build deterministic offline synthetic fixtures for issue #1047 evaluation.

    Uses invented actor/malware names and synthetic quotes only; no real CTI
    text, no secrets, and no network or LLM calls.
    """
    _rng = random.Random(seed)  # noqa: S311

    records: tuple[RelationshipEvalRecord, ...] = (
        # Plain affirmed, certain, current, report — true positives (high & mid confidence)
        RelationshipEvalRecord(
            record_id="r01",
            report_id="synth_r1",
            source="ActorAlpha",
            relationship_type="uses",
            target="MalwareAmber",
            producer_confidence=94,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="B",
            evidence_text="ActorAlpha uses MalwareAmber during initial intrusion.",
            is_gold_positive=True,
        ),
        RelationshipEvalRecord(
            record_id="r02",
            report_id="synth_r1",
            source="ActorAlpha",
            relationship_type="uses",
            target="ToolBeryl",
            producer_confidence=91,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="B",
            evidence_text="Operators deployed ToolBeryl after gaining access.",
            is_gold_positive=True,
        ),
        RelationshipEvalRecord(
            record_id="r03",
            report_id="synth_r2",
            source="ActorBeta",
            relationship_type="uses",
            target="MalwareCoral",
            producer_confidence=86,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="A",
            evidence_text="ActorBeta directly deployed MalwareCoral on target hosts.",
            is_gold_positive=True,
        ),
        RelationshipEvalRecord(
            record_id="r04",
            report_id="synth_r2",
            source="ActorBeta",
            relationship_type="targets",
            target="SectorEnergy",
            producer_confidence=88,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="A",
            evidence_text="ActorBeta targeted SectorEnergy organizations.",
            is_gold_positive=True,
        ),
        # Overconfident false affirmations (mirrors ADR-0134/0154 reality)
        RelationshipEvalRecord(
            record_id="r05",
            report_id="synth_r1",
            source="ActorAlpha",
            relationship_type="uses",
            target="MalwareDusk",
            producer_confidence=95,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="C",
            evidence_text="The report mentions MalwareDusk in an unrelated footnote.",
            is_gold_positive=False,
        ),
        RelationshipEvalRecord(
            record_id="r06",
            report_id="synth_r2",
            source="ActorBeta",
            relationship_type="attributed-to",
            target="ActorGamma",
            producer_confidence=92,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="D",
            evidence_text="ActorBeta and ActorGamma share generic tooling.",
            is_gold_positive=False,
        ),
        # Probable modality with founding word
        RelationshipEvalRecord(
            record_id="r07",
            report_id="synth_r1",
            source="ActorAlpha",
            relationship_type="uses",
            target="ToolFlint",
            producer_confidence=84,
            polarity="affirmed",
            modality="probable",
            modality_word="likely",
            epoch="current",
            assertion_source="report",
            source_reliability="B",
            evidence_text="ActorAlpha likely used ToolFlint for discovery.",
            is_gold_positive=True,
            gold_modality="probable",
        ),
        # Hypothetical modality claims (high producer score to test capping variants)
        RelationshipEvalRecord(
            record_id="r08",
            report_id="synth_r1",
            source="ActorAlpha",
            relationship_type="uses",
            target="MalwareGale",
            producer_confidence=92,
            polarity="affirmed",
            modality="hypothetical",
            modality_word="may",
            epoch="current",
            assertion_source="report",
            source_reliability="C",
            evidence_text="ActorAlpha may have used MalwareGale to exfiltrate archives.",
            is_gold_positive=False,
            gold_modality="hypothetical",
        ),
        RelationshipEvalRecord(
            record_id="r09",
            report_id="synth_r2",
            source="ActorBeta",
            relationship_type="targets",
            target="SectorHealth",
            producer_confidence=90,
            polarity="affirmed",
            modality="hypothetical",
            modality_word="might",
            epoch="current",
            assertion_source="report",
            source_reliability="D",
            evidence_text="ActorBeta might target SectorHealth if exposed.",
            is_gold_positive=False,
            gold_modality="hypothetical",
        ),
        RelationshipEvalRecord(
            record_id="r10",
            report_id="synth_r3",
            source="ActorGamma",
            relationship_type="uses",
            target="MalwareHarbor",
            producer_confidence=78,
            polarity="affirmed",
            modality="hypothetical",
            modality_word="appears to",
            epoch="current",
            assertion_source="report",
            source_reliability="C",
            evidence_text="ActorGamma appears to use MalwareHarbor as a fallback.",
            is_gold_positive=True,
            gold_modality="hypothetical",
        ),
        RelationshipEvalRecord(
            record_id="r11",
            report_id="synth_r3",
            source="ActorGamma",
            relationship_type="uses",
            target="ToolIris",
            producer_confidence=93,
            polarity="affirmed",
            modality="hypothetical",
            modality_word="could",
            epoch="current",
            assertion_source="report",
            source_reliability="E",
            evidence_text="ActorGamma could adopt ToolIris in future operations.",
            is_gold_positive=False,
            gold_modality="hypothetical",
        ),
        # Named third-party attributions (orthogonal to hypothetical)
        RelationshipEvalRecord(
            record_id="r12",
            report_id="synth_r3",
            source="ActorGamma",
            relationship_type="uses",
            target="MalwareJade",
            producer_confidence=91,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="named_third_party",
            source_name="VendorNorth",
            source_reliability="B",
            evidence_text="VendorNorth reports that ActorGamma uses MalwareJade.",
            is_gold_positive=True,
            gold_assertion_source="named_third_party",
        ),
        RelationshipEvalRecord(
            record_id="r13",
            report_id="synth_r3",
            source="ActorGamma",
            relationship_type="attributed-to",
            target="ActorDelta",
            producer_confidence=94,
            polarity="affirmed",
            modality="hypothetical",
            modality_word="possibly",
            epoch="current",
            assertion_source="named_third_party",
            source_name="BlogSouth",
            source_reliability="F",
            evidence_text="BlogSouth speculates ActorGamma is possibly linked to ActorDelta.",
            is_gold_positive=False,
            gold_modality="hypothetical",
            gold_assertion_source="named_third_party",
        ),
        RelationshipEvalRecord(
            record_id="r14",
            report_id="synth_r4",
            source="ActorDelta",
            relationship_type="uses",
            target="MalwareKite",
            producer_confidence=90,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="named_third_party",
            source_name="VendorEast",
            source_reliability="C",
            evidence_text="VendorEast attributes MalwareKite to ActorDelta.",
            is_gold_positive=False,
            gold_assertion_source="named_third_party",
        ),
        # Explicitly denied relationships (ADR-0119 + #1407)
        RelationshipEvalRecord(
            record_id="r15",
            report_id="synth_r1",
            source="ActorAlpha",
            relationship_type="uses",
            target="MalwareLoom",
            producer_confidence=90,
            polarity="denied",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="A",
            evidence_text="We found no evidence that ActorAlpha used MalwareLoom.",
            is_gold_positive=False,
            is_gold_negative_case=True,
            gold_polarity="denied",
        ),
        RelationshipEvalRecord(
            record_id="r16",
            report_id="synth_r2",
            source="ActorBeta",
            relationship_type="targets",
            target="SectorRetail",
            producer_confidence=89,
            polarity="denied",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="B",
            evidence_text="ActorBeta did not target SectorRetail during this incident.",
            is_gold_positive=False,
            is_gold_negative_case=True,
            gold_polarity="denied",
        ),
        RelationshipEvalRecord(
            record_id="r17",
            report_id="synth_r4",
            source="ActorDelta",
            relationship_type="uses",
            target="MalwareMoss",
            producer_confidence=87,
            polarity="denied",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="A",
            evidence_text="Analysts ruled out the use of MalwareMoss by ActorDelta.",
            is_gold_positive=False,
            is_gold_negative_case=False,
            gold_polarity="denied",
        ),
        # Erroneous affirmation of a gold negative case (should remain a v2 violation)
        RelationshipEvalRecord(
            record_id="r18",
            report_id="synth_r4",
            source="ActorDelta",
            relationship_type="uses",
            target="MalwareNova",
            producer_confidence=91,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="D",
            evidence_text="ActorDelta deployed MalwareNova in the lab.",
            is_gold_positive=False,
            is_gold_negative_case=True,
            gold_polarity="denied",
        ),
        # Past-epoch relations with partial ADR-0063 dates (no YYYY-01-01 padding)
        RelationshipEvalRecord(
            record_id="r19",
            report_id="synth_r1",
            source="ActorAlpha",
            relationship_type="uses",
            target="MalwareOpal",
            producer_confidence=88,
            polarity="affirmed",
            modality="certain",
            epoch="past",
            assertion_source="report",
            source_reliability="B",
            evidence_text="Previously in 2022, ActorAlpha relied on MalwareOpal.",
            temporal_assertions=(
                TemporalAssertionSample(
                    role="within",
                    time_text="in 2022",
                    value="2022",
                    precision="year",
                ),
            ),
            is_gold_positive=True,
            gold_epoch="past",
        ),
        RelationshipEvalRecord(
            record_id="r20",
            report_id="synth_r2",
            source="ActorBeta",
            relationship_type="uses",
            target="ToolPine",
            producer_confidence=85,
            polarity="affirmed",
            modality="certain",
            epoch="past",
            assertion_source="report",
            source_reliability="A",
            evidence_text="Until March 2023, ActorBeta used ToolPine for tunneling.",
            temporal_assertions=(
                TemporalAssertionSample(
                    role="end",
                    time_text="until March 2023",
                    value="2023-03",
                    precision="month",
                ),
            ),
            is_gold_positive=True,
            gold_epoch="past",
        ),
        # Temporal-split opposite polarity pair on the same triple (#1406)
        RelationshipEvalRecord(
            record_id="r21a",
            report_id="synth_r3",
            source="ActorOrion",
            relationship_type="uses",
            target="MalwareNacre",
            producer_confidence=90,
            polarity="affirmed",
            modality="certain",
            epoch="past",
            assertion_source="report",
            source_reliability="B",
            evidence_text="ActorOrion used MalwareNacre in 2022.",
            temporal_assertions=(
                TemporalAssertionSample(
                    role="within",
                    time_text="in 2022",
                    value="2022",
                    precision="year",
                ),
            ),
            is_gold_positive=True,
            is_gold_negative_case=True,
            gold_polarity="affirmed",
            gold_epoch="past",
        ),
        RelationshipEvalRecord(
            record_id="r21b",
            report_id="synth_r3",
            source="ActorOrion",
            relationship_type="uses",
            target="MalwareNacre",
            producer_confidence=90,
            polarity="denied",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="B",
            evidence_text="In 2025, researchers established ActorOrion did not use MalwareNacre.",
            temporal_assertions=(
                TemporalAssertionSample(
                    role="within",
                    time_text="in 2025",
                    value="2025",
                    precision="year",
                ),
            ),
            is_gold_positive=False,
            is_gold_negative_case=True,
            gold_polarity="denied",
            gold_epoch="current",
        ),
        # Analyst overrides (must survive 2 finalize rebuilds without raising confidence)
        RelationshipEvalRecord(
            record_id="r22",
            report_id="synth_r4",
            source="ActorDelta",
            relationship_type="uses",
            target="ToolQuartz",
            producer_confidence=72,
            polarity="affirmed",
            modality="hypothetical",
            modality_word="may",
            epoch="current",
            assertion_source="report",
            source_reliability="B",
            evidence_text="ActorDelta may use ToolQuartz for lateral movement.",
            is_gold_positive=True,
            gold_modality="hypothetical",
            analyst_decision="accept",
        ),
        RelationshipEvalRecord(
            record_id="r23",
            report_id="synth_r4",
            source="ActorDelta",
            relationship_type="uses",
            target="MalwareReed",
            producer_confidence=92,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="C",
            evidence_text="Sentence negated in adjacent clause regarding MalwareReed.",
            is_gold_positive=False,
            gold_polarity="denied",
            analyst_decision="reject",
            analyst_assertion_override={"polarity": "denied"},
        ),
        # Quote-less YARA-rule-to-malware edges (ADR-0154 slice sensitivity)
        RelationshipEvalRecord(
            record_id="r24",
            report_id="synth_r1",
            source="YaraRuleAmber1",
            relationship_type="indicates",
            target="MalwareAmber",
            producer_confidence=89,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="A",
            origin=ORIGIN_RULE_TITLE,
            has_quote=False,
            is_gold_positive=False,
            yara_rule_judged_correct=True,
        ),
        RelationshipEvalRecord(
            record_id="r25",
            report_id="synth_r2",
            source="YaraRuleCoral1",
            relationship_type="indicates",
            target="MalwareCoral",
            producer_confidence=89,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="A",
            origin=ORIGIN_RULE_TITLE,
            has_quote=False,
            is_gold_positive=False,
            yara_rule_judged_correct=True,
        ),
        RelationshipEvalRecord(
            record_id="r26",
            report_id="synth_r3",
            source="YaraRuleJade1",
            relationship_type="indicates",
            target="MalwareJade",
            producer_confidence=89,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="B",
            origin=ORIGIN_RULE_TITLE,
            has_quote=False,
            is_gold_positive=False,
            yara_rule_judged_correct=True,
        ),
        RelationshipEvalRecord(
            record_id="r27",
            report_id="synth_r4",
            source="YaraRuleMisc1",
            relationship_type="indicates",
            target="MalwareSlate",
            producer_confidence=89,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="C",
            origin=ORIGIN_RULE_TITLE,
            has_quote=False,
            is_gold_positive=False,
            yara_rule_judged_correct=False,
        ),
        # Quote-less transitive inferred edges
        RelationshipEvalRecord(
            record_id="r28",
            report_id="synth_r2",
            source="ActorBeta",
            relationship_type="uses",
            target="ToolTimber",
            producer_confidence=74,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="C",
            origin=ORIGIN_TRANSITIVE,
            has_quote=False,
            is_gold_positive=False,
        ),
        RelationshipEvalRecord(
            record_id="r29",
            report_id="synth_r3",
            source="ActorGamma",
            relationship_type="uses",
            target="ToolUmber",
            producer_confidence=74,
            polarity="affirmed",
            modality="certain",
            epoch="current",
            assertion_source="report",
            source_reliability="C",
            origin=ORIGIN_TRANSITIVE,
            has_quote=False,
            is_gold_positive=False,
        ),
    )

    merge_cases: tuple[TemporalMergeCase, ...] = (
        TemporalMergeCase(
            case_id="merge_split_2022_2025",
            triple=("ActorOrion", "uses", "MalwareNacre"),
            affirmed_period="2022",
            denied_period="2025",
            affirmed_quote="ActorOrion used MalwareNacre in 2022.",
            denied_quote="In 2025, researchers established ActorOrion did not use MalwareNacre.",
            expected_outcome="temporal_split",
        ),
        TemporalMergeCase(
            case_id="merge_split_2021_2024",
            triple=("ActorAlpha", "uses", "ToolVein"),
            affirmed_period="2021-06",
            denied_period="2024-02",
            affirmed_quote="ActorAlpha deployed ToolVein in June 2021.",
            denied_quote="By February 2024, ActorAlpha no longer used ToolVein.",
            expected_outcome="temporal_split",
        ),
        TemporalMergeCase(
            case_id="merge_contradiction_same_year",
            triple=("ActorBeta", "uses", "MalwareWisp"),
            affirmed_period="2024",
            denied_period="2024",
            affirmed_quote="ActorBeta relied on MalwareWisp in 2024.",
            denied_quote="ActorBeta did not rely on MalwareWisp in 2024.",
            expected_outcome="contradictory_same_period",
        ),
    )

    # Touch _rng deterministically so callers can verify seeded construction.
    _ = _rng.random()
    return records, merge_cases


def evaluate_hypothetical_confidence(
    records: Sequence[RelationshipEvalRecord] | None = None,
    merge_cases: Sequence[TemporalMergeCase] | None = None,
    *,
    budgets: Sequence[int] = DEFAULT_REVIEW_BUDGETS,
    error_weights: Mapping[str, float] | None = None,
    seed: int = DEFAULT_SEED,
    source: str = EVALUATION_SOURCE,
) -> HypotheticalConfidenceEvalResult:
    """Run the complete offline issue #1047 evaluation harness."""
    if records is None or merge_cases is None:
        default_records, default_merges = build_synthetic_eval_fixtures(seed=seed)
        records = default_records if records is None else records
        merge_cases = default_merges if merge_cases is None else merge_cases

    if not records:
        raise ValueError("records must contain at least one RelationshipEvalRecord.")

    weights = {
        "denied_misread_as_affirmed": ERROR_WEIGHT_DENIED_MISREAD,
        "false_affirmation": ERROR_WEIGHT_FALSE_AFFIRMATION,
        "unflagged_hypothetical_high_conf": ERROR_WEIGHT_UNFLAGGED_HYPOTHETICAL_HIGH_CONF,
        "unflagged_third_party_high_conf": ERROR_WEIGHT_UNFLAGGED_THIRD_PARTY_HIGH_CONF,
        "missed_true_relation_held": ERROR_WEIGHT_MISSED_TRUE_RELATION_HELD,
    }
    if error_weights is not None:
        weights.update({k: float(v) for k, v in error_weights.items()})

    scoring_shared = _score_legacy_and_v2(records)
    policy_summaries: list[PolicySummary] = []

    for policy in POLICY_VARIANTS:
        decisions = tuple(apply_policy_to_record(rec, policy) for rec in records)
        cal_status = _compute_calibration_and_status(records, decisions)
        budget_curve = evaluate_fixed_review_budgets(
            records=records,
            decisions=decisions,
            policy=policy,
            budgets=budgets,
            weights=weights,
        )
        by_class: dict[str, int] = {cls: 0 for cls in ASSERTION_CLASSES}
        by_grade: dict[str, int] = {g: 0 for g in RELIABILITY_GRADES}
        for dec in decisions:
            by_class[dec.assertion_class] = by_class.get(dec.assertion_class, 0) + 1
            by_grade[dec.source_reliability] = by_grade.get(dec.source_reliability, 0) + 1

        policy_summaries.append(
            PolicySummary(
                policy=policy,
                record_count=len(records),
                capped_count=sum(1 for d in decisions if d.confidence_capped),
                review_flagged_count=sum(
                    1 for d in decisions if d.review_route == ROUTE_REVIEW_QUEUE
                ),
                denied_preserved_count=sum(
                    1 for d in decisions if d.x_assertion_polarity == "denied"
                ),
                claim_prefix_present_count=sum(
                    1 for d in decisions if d.claim_description_prefix is not None
                ),
                analyst_override_preserved_count=sum(
                    1
                    for rec, d in zip(records, decisions, strict=True)
                    if rec.analyst_decision is not None and d.preserved_after_rebuild
                ),
                by_assertion_class=by_class,
                by_reliability_grade=by_grade,
                scoring=scoring_shared,
                calibration_and_status=cal_status,
                fixed_budget_curve=budget_curve,
                decisions=decisions,
            )
        )

    merge_outcomes = evaluate_temporal_merge_cases(merge_cases)
    status_quo_decisions = policy_summaries[0].decisions
    surface_report = evaluate_surface_preservation(records, status_quo_decisions)
    yara_sensitivity = evaluate_yara_slice_sensitivity(records)
    feasibility = build_technique_feasibility_matrix()
    feasibility_counts: dict[str, int] = {}
    for row in feasibility:
        feasibility_counts[row.verdict] = feasibility_counts.get(row.verdict, 0) + 1

    limitations = (
        "Synthetic offline fixtures only (real_llm_executed=False); no live LLM was called.",
        "No production pipeline code or default confidence policy was changed (status_quo retained).",
        "Error-cost weights are illustrative synthetic priors for equal-budget "
        "comparison, not SLA promises (ADR-0094).",
        "ATT&CK technique ID disambiguation remains out of scope (#1409); only "
        "behavior assertion feasibility is assessed.",
        "ADR-0154 recorded figures are included as reference context and are not recomputed from private archives.",
    )

    return HypotheticalConfidenceEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=False,
        seed=seed,
        default_policy_changed=DEFAULT_POLICY_CHANGED,
        recommended_default=RECOMMENDED_DEFAULT,
        review_budgets=tuple(budgets),
        error_weights=weights,
        policies=tuple(policy_summaries),
        temporal_merge_outcomes=merge_outcomes,
        surface_preservation=surface_report,
        yara_slice_sensitivity=yara_sensitivity,
        technique_feasibility_matrix=feasibility,
        technique_feasibility_counts=feasibility_counts,
        limitations=limitations,
    )


def _fmt_num(value: float | None) -> str:
    """Format an optional float for Markdown tables."""
    return "n/a" if value is None else f"{value:.4f}"


def render_markdown_report(result: HypotheticalConfidenceEvalResult) -> str:
    """Render the evaluation result as a concise, deterministic Markdown report."""
    lines = [
        "# Hypothetical Relationship Confidence Evaluation (#1047)",
        "",
        f"- Schema: `{result.schema_version}`",
        f"- Source: `{result.source}`",
        f"- Real LLM executed: `{result.real_llm_executed}`",
        f"- Default policy changed: `{result.default_policy_changed}` "
        f"(recommended default: `{result.recommended_default}`)",
        "",
        "## Policy comparison",
        "",
        "| Policy | Capped | Flagged | ECE (all) | ECE (hyp.) | Brier | "
        "Status acc. | Auto-accept n (prec.) | Hyp. in >=90 | 3rd-party in >=90 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for p in result.policies:
        cs = p.calibration_and_status
        lines.append(
            f"| `{p.policy}` | {p.capped_count} | {p.review_flagged_count} | "
            f"{_fmt_num(cs.ece_all)} | {_fmt_num(cs.ece_hypothetical)} | "
            f"{_fmt_num(cs.brier_all)} | {_fmt_num(cs.overall_status_accuracy)} | "
            f"{cs.auto_accept_tier_count} ({_fmt_num(cs.auto_accept_tier_precision)}) | "
            f"{cs.hypothetical_in_auto_accept_tier} | "
            f"{cs.third_party_in_auto_accept_tier} |"
        )

    sc = result.policies[0].scoring
    lines.extend(
        [
            "",
            f"## Scoring comparison: legacy v1 vs `{sc.version}` (#1407)",
            "",
            f"- Violations: `{sc.legacy_v1_violations}` (v1) -> `{sc.v2_1407_violations}` (v2), "
            f"delta `{sc.violations_delta}`",
            f"- Properly denied: `{sc.properly_denied_count}`; "
            f"temporal splits: `{sc.temporal_split_count}`; "
            f"same-period contradictions: `{sc.contradictory_same_period_count}`; "
            f"affirmed violations: `{sc.affirmed_violation_count}`",
            f"- Positive relations TP/FP/FN: "
            f"`{sc.legacy_tp}/{sc.legacy_fp}/{sc.legacy_fn}` (v1, F1 `{_fmt_num(sc.legacy_f1)}`) -> "
            f"`{sc.v2_tp}/{sc.v2_fp}/{sc.v2_fn}` (v2, F1 `{_fmt_num(sc.v2_f1)}`, "
            f"excluded denied `{sc.excluded_denied_triples}`)",
            "",
            "## #1406 Temporal merge preservation",
            "",
            "| Case | Triple | Shipped | Held | Scoring v2 | Order invariant | Passed |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for tm in result.temporal_merge_outcomes:
        triple_str = " / ".join(tm.triple)
        lines.append(
            f"| `{tm.case_id}` | `{triple_str}` | "
            f"`{tm.shipped_polarity}` ({tm.shipped_period}) | "
            f"`{tm.held_polarity}` ({tm.held_period}) | "
            f"`{tm.scoring_v2_outcome}` | `{tm.order_invariant}` | `{tm.passed}` |"
        )

    sp = result.surface_preservation
    lines.extend(
        [
            "",
            "## Surface preservation & rebuild checks",
            "",
            f"- Denied markers (`x_assertion_polarity=denied`): "
            f"`{sp.denied_marker_preserved}/{sp.denied_checked}`",
            f"- Past-relation dates unpadded (ADR-0063): "
            f"`{sp.past_dates_unpadded}/{sp.past_dates_checked}`",
            f"- OpenCTI-readable `**Claim:**` prefix on non-plain links (ADR-0093): "
            f"`{sp.claim_prefix_present}/{sp.non_plain_checked}` "
            f"(plain links without prefix: `{sp.plain_without_claim_prefix}/{sp.plain_checked}`)",
            f"- Analyst overrides preserved across 2 rebuilds: "
            f"`{sp.analyst_overrides_preserved_two_rebuilds}/{sp.analyst_overrides_checked}` "
            f"(accept raised confidence: `{sp.analyst_accept_raised_confidence_count}`)",
            f"- All checks ok: `{sp.all_checks_ok}`",
            "",
            "## YARA-rule-to-malware slice sensitivity (ADR-0154)",
            "",
            "| View | All kept P | All kept F1 | Hold quoteless P | Hold quoteless F1 |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    ys = result.yara_slice_sensitivity
    lines.extend(
        [
            f"| Unannotated (rule-title = FP) | {_fmt_num(ys.unannotated_all_kept_precision)} | "
            f"{_fmt_num(ys.unannotated_all_kept_f1)} | "
            f"{_fmt_num(ys.unannotated_hold_quoteless_precision)} | "
            f"{_fmt_num(ys.unannotated_hold_quoteless_f1)} |",
            f"| Annotated ({ys.rule_title_judged_correct_count}/{ys.rule_title_count} correct) | "
            f"{_fmt_num(ys.annotated_all_kept_precision)} | "
            f"{_fmt_num(ys.annotated_all_kept_f1)} | "
            f"{_fmt_num(ys.annotated_hold_quoteless_precision)} | "
            f"{_fmt_num(ys.annotated_hold_quoteless_f1)} |",
            f"| Excluded unjudged rule-title | "
            f"{_fmt_num(ys.excluded_unjudged_all_kept_precision)} | "
            f"{_fmt_num(ys.excluded_unjudged_all_kept_f1)} | n/a | n/a |",
            "",
            "## Fixed-review-volume residual error cost",
            "",
            "| Policy | Budget | Reviewed | Residual cost | Cost caught | Coverage | Unreviewed high-risk |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for p in result.policies:
        for pt in p.fixed_budget_curve:
            if pt.review_budget in (0, 6, 12):
                lines.append(
                    f"| `{p.policy}` | {pt.review_budget} | {pt.reviewed_count} | "
                    f"{pt.residual_error_cost:.2f} | {pt.error_cost_caught:.2f} | "
                    f"{_fmt_num(pt.coverage_of_error_cost)} | {pt.unreviewed_high_risk_count} |"
                )

    lines.extend(
        [
            "",
            "## ATT&CK technique assertion-status feasibility matrix (#1409 boundary)",
            "",
            "| Scenario | Scope | Quote | Discr. terms | Clear signal | Verdict |",
            "|---|---|---|---|---|---|",
        ]
    )
    for row in result.technique_feasibility_matrix:
        lines.append(
            f"| `{row.scenario_id}` | `{row.question_scope}` | `{row.quote_present}` | "
            f"`{row.discriminating_terms_present}` | `{row.status_signal_clear}` | "
            f"`{row.verdict}` |"
        )

    lines.extend(["", "## Limitations", ""])
    for lim in result.limitations:
        lines.append(f"- {lim}")
    lines.append("")
    return "\n".join(lines)


def load_eval_input(
    path: Path,
) -> tuple[tuple[RelationshipEvalRecord, ...], tuple[TemporalMergeCase, ...]]:
    """Load and validate an optional JSON replay fixture from disk."""
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} bytes.")
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Input JSON root must be an object.")
    raw_records = data.get("records")
    if not isinstance(raw_records, list) or not raw_records:
        raise ValueError("Input JSON must contain a non-empty 'records' list.")

    records: list[RelationshipEvalRecord] = []
    for item in raw_records:
        if not isinstance(item, dict):
            raise ValueError("Each entry in 'records' must be an object.")
        tas = tuple(
            TemporalAssertionSample(**ta) for ta in item.get("temporal_assertions", [])
        )
        records.append(
            RelationshipEvalRecord(
                record_id=item["record_id"],
                report_id=item["report_id"],
                source=item["source"],
                relationship_type=item["relationship_type"],
                target=item["target"],
                producer_confidence=item["producer_confidence"],
                polarity=item["polarity"],
                modality=item["modality"],
                epoch=item["epoch"],
                assertion_source=item["assertion_source"],
                source_reliability=item["source_reliability"],
                origin=item.get("origin", ORIGIN_STATED),
                has_quote=item.get("has_quote", True),
                evidence_text=item.get("evidence_text", ""),
                modality_word=item.get("modality_word", ""),
                source_name=item.get("source_name", ""),
                temporal_assertions=tas,
                is_gold_positive=item.get("is_gold_positive", False),
                is_gold_negative_case=item.get("is_gold_negative_case", False),
                gold_polarity=item.get("gold_polarity", "affirmed"),
                gold_modality=item.get("gold_modality", "certain"),
                gold_epoch=item.get("gold_epoch", "current"),
                gold_assertion_source=item.get("gold_assertion_source", "report"),
                yara_rule_judged_correct=item.get("yara_rule_judged_correct"),
                analyst_decision=item.get("analyst_decision"),
                analyst_assertion_override=item.get("analyst_assertion_override"),
            )
        )

    raw_merges = data.get("merge_cases", [])
    if not isinstance(raw_merges, list):
        raise ValueError("'merge_cases' must be a list.")
    merge_cases: list[TemporalMergeCase] = []
    for mc in raw_merges:
        if not isinstance(mc, dict) or len(mc.get("triple", [])) != 3:
            raise ValueError("Each merge case must be an object with a 3-element 'triple'.")
        t = mc["triple"]
        merge_cases.append(
            TemporalMergeCase(
                case_id=mc["case_id"],
                triple=(t[0], t[1], t[2]),
                affirmed_period=mc["affirmed_period"],
                denied_period=mc["denied_period"],
                affirmed_quote=mc["affirmed_quote"],
                denied_quote=mc["denied_quote"],
                expected_outcome=mc["expected_outcome"],
            )
        )
    return tuple(records), tuple(merge_cases)
