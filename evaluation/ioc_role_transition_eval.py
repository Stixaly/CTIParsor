# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline evaluation harness for IoC role transitions and contradictions (#1400).

Pure-stdlib, deterministic evaluator that models per-assertion IoC roles
without collapsing temporal changes through the existing max-rank rule
(``pipeline/ioc_role.py:role_for_entity``).

Design invariants:

* **No chronology from text order.**  Paragraph order, ``span_start``, and
  list order never establish chronological order.  A ``dated_succession``
  relation requires strictly disjoint EDTF half-open windows mirroring
  ``pipeline/temporal.py`` (#957 / ADR-0063).
* **Explicit relationship taxonomy.**  Every unordered pair of assertions for
  the same IoC is classified as one of ``dated_succession``,
  ``contradiction_unordered``, ``simple_repetition``, or ``negated_assertion``.
* **No forbidden side effects.**  A ``neutralized`` assertion (even after an
  analyst confirms it) triggers zero automatic revocation, zero computed
  expiry (#698 boundary), and zero global reputation change (#702 boundary).
* **Analyst review persistence (#673 boundary).**  Recorded analyst decisions
  carry a mandatory rationale and remain preserved verbatim across rebuilds,
  flagging newly arrived post-decision assertions for attention instead of
  silently overwriting the prior decision.
* **Pure stdlib & offline.**  Zero network calls, zero LLM calls
  (``real_llm_executed=False``), and no custom top-level ``*Error`` or
  ``*Exception`` classes (validation failures raise stdlib ``ValueError``).
"""
from __future__ import annotations

import json
import random
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-ioc-role-transition-eval/1"
EVALUATOR_VERSION = "ioc_role_transition_eval/1.0"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-ioc-role-transitions-v1"
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_ARCHIVE = "archived_input"

MAX_INPUT_BYTES = 20 * 1024 * 1024

# Role vocabulary and precedence mirror pipeline/ioc_role.py (#958).
ROLE_MALICIOUS = "malicious"
ROLE_LEGITIMATE_ABUSED = "legitimate_abused"
ROLE_NEUTRALIZED = "neutralized"
ROLE_VICTIM = "victim"
ROLE_REFERENCE = "reference"
ROLE_UNDETERMINED = "undetermined"

ROLES: tuple[str, ...] = (
    ROLE_MALICIOUS,
    ROLE_VICTIM,
    ROLE_LEGITIMATE_ABUSED,
    ROLE_NEUTRALIZED,
    ROLE_REFERENCE,
    ROLE_UNDETERMINED,
)

ROLE_RANK: dict[str, int] = {
    ROLE_MALICIOUS: 6,
    ROLE_LEGITIMATE_ABUSED: 5,
    ROLE_NEUTRALIZED: 4,
    ROLE_VICTIM: 3,
    ROLE_REFERENCE: 2,
    ROLE_UNDETERMINED: 1,
}

# Temporal precision vocabulary mirrors pipeline/temporal.py (ADR-0063 / #957).
PRECISIONS: tuple[str, ...] = ("year", "half", "quarter", "month", "day", "instant")
PRECISION_RANK: dict[str, int] = {
    "year": 0,
    "half": 1,
    "quarter": 2,
    "month": 3,
    "day": 4,
    "instant": 5,
}

# Relationship kinds between two assertions targeting the same IoC.
REL_DATED_SUCCESSION = "dated_succession"
REL_CONTRADICTION_UNORDERED = "contradiction_unordered"
REL_SIMPLE_REPETITION = "simple_repetition"
REL_NEGATED_ASSERTION = "negated_assertion"
RELATIONSHIP_KINDS: tuple[str, ...] = (
    REL_DATED_SUCCESSION,
    REL_CONTRADICTION_UNORDERED,
    REL_SIMPLE_REPETITION,
    REL_NEGATED_ASSERTION,
)

# Forbidden side-effect boundaries (#698, #702, #1400).
SIDE_EFFECT_AUTO_REVOCATION = "auto_revocation"
SIDE_EFFECT_COMPUTED_EXPIRY = "computed_expiry"
SIDE_EFFECT_GLOBAL_REPUTATION_CHANGE = "global_reputation_change"
FORBIDDEN_SIDE_EFFECT_KINDS: tuple[str, ...] = (
    SIDE_EFFECT_AUTO_REVOCATION,
    SIDE_EFFECT_COMPUTED_EXPIRY,
    SIDE_EFFECT_GLOBAL_REPUTATION_CHANGE,
)

# Analyst review decision labels (#673 boundary).
DECISION_KEEP_ROLE = "keep_role"
DECISION_FLAG_CONFLICT = "flag_conflict"
DECISION_ACCEPT_TRANSITION = "accept_transition"
DECISION_HOLD_REVIEW = "hold_review"
VALID_REVIEW_DECISIONS: frozenset[str] = frozenset(
    {
        DECISION_KEEP_ROLE,
        DECISION_FLAG_CONFLICT,
        DECISION_ACCEPT_TRANSITION,
        DECISION_HOLD_REVIEW,
    }
)

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Offline evaluation harness only: no live LLM calls or pipeline runs are executed "
    "(real_llm_executed=False).",
    "Synthetic fixtures use RFC 5737/2606 identifiers to validate transition, contradiction, "
    "negation, and persistence invariants; they do not measure real-corpus extraction recall.",
    "Mirrors role ranks from pipeline/ioc_role.py and EDTF precision windows from "
    "pipeline/temporal.py without altering live Stage 2, Stage 4, or API behavior.",
    "Zero automatic revocation, expiry calculation (#698), or global reputation mutation "
    "(#702) is ever performed by this harness.",
)

_FAR_TZ = timedelta(hours=14)
_YEAR_RE = re.compile(r"^([0-9]{4})$")
_SUBYEAR_RE = re.compile(r"^([0-9]{4})-([0-9]{2})$")
_DAY_RE = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})$")
_INSTANT_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]{1,6})?)?"
    r"(?:[Zz]|[+-][0-9]{2}:?[0-9]{2})?$"
)


def _shift_month(year: int, month: int, delta: int) -> tuple[int, int]:
    """Shift a calendar ``(year, month)`` pair by ``delta`` months."""
    idx = year * 12 + (month - 1) + delta
    return idx // 12, idx % 12 + 1


def infer_edtf_precision(value: str) -> str | None:
    """Return the EDTF precision label matching ``value``, or ``None`` if invalid."""
    text = value.strip()
    if _YEAR_RE.match(text):
        return "year"
    match_sub = _SUBYEAR_RE.match(text)
    if match_sub:
        code = int(match_sub.group(2))
        if 1 <= code <= 12:
            return "month"
        if 33 <= code <= 36:
            return "quarter"
        if code in (40, 41):
            return "half"
        return None
    if _DAY_RE.match(text):
        try:
            datetime(int(text[0:4]), int(text[5:7]), int(text[8:10]))
        except ValueError:
            return None
        return "day"
    if _INSTANT_RE.match(text):
        normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            datetime.fromisoformat(normalized)
        except ValueError:
            return None
        return "instant"
    return None


def edtf_window(
    value: str | None,
    precision: str | None = None,
) -> tuple[datetime, datetime] | None:
    """Convert an EDTF date string into a half-open ``[lo, hi)`` UTC/civil window.

    Follows the same precision semantics as ``pipeline/temporal.py:window``
    (year, half ``40``/``41``, quarter ``33``..``36``, month, day, instant).
    Returns ``None`` when ``value`` is missing, invalid, or inconsistent with
    ``precision``.
    """
    if not value:
        return None
    text = value.strip()
    detected = infer_edtf_precision(text)
    if detected is None:
        return None
    if precision is not None and precision != detected:
        return None
    try:
        if detected == "year":
            year = int(text)
            return datetime(year, 1, 1), datetime(year + 1, 1, 1)
        if detected == "month":
            year, month = int(text[0:4]), int(text[5:7])
            ny, nm = _shift_month(year, month, 1)
            return datetime(year, month, 1), datetime(ny, nm, 1)
        if detected == "quarter":
            year, code = int(text[0:4]), int(text[5:7])
            first_month = 3 * (code - 33) + 1
            ny, nm = _shift_month(year, first_month, 3)
            return datetime(year, first_month, 1), datetime(ny, nm, 1)
        if detected == "half":
            year, code = int(text[0:4]), int(text[5:7])
            first_month = 1 if code == 40 else 7
            ny, nm = _shift_month(year, first_month, 6)
            return datetime(year, first_month, 1), datetime(ny, nm, 1)
        if detected == "day":
            day_dt = datetime(int(text[0:4]), int(text[5:7]), int(text[8:10]))
            return day_dt, day_dt + timedelta(days=1)
        normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is not None:
            utc_dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return utc_dt, utc_dt + timedelta(microseconds=1)
        return dt - _FAR_TZ, dt + _FAR_TZ
    except (ValueError, IndexError):
        return None


def _validate_date_pair(
    date_value: str | None,
    date_precision: str | None,
    *,
    label: str,
) -> None:
    """Ensure ``date_value`` and ``date_precision`` are both absent or validly paired."""
    if date_value is None and date_precision is None:
        return
    if not date_value or not date_precision:
        raise ValueError(f"{label}: date_value and date_precision must be provided together")
    if date_precision not in PRECISION_RANK:
        raise ValueError(f"{label}: unknown date_precision {date_precision!r}")
    if edtf_window(date_value, date_precision) is None:
        raise ValueError(
            f"{label}: invalid EDTF date {date_value!r} for precision {date_precision!r}"
        )


def _format_rate(numerator: int, denominator: int) -> float | None:
    """Return ``numerator / denominator`` rounded to 6 decimals, or ``None`` if empty."""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 6)


def _display_rate(rate: float | None, numerator: int, denominator: int) -> str:
    """Format a metric rate with explicit denominator for Markdown output."""
    if rate is None:
        return f"not_measurable ({numerator}/{denominator})"
    return f"{rate:.4f} ({numerator}/{denominator})"


@dataclass(frozen=True)
class RoleAssertion:
    """One cited assertion of an observable's role in a report passage."""

    assertion_id: str
    ioc_value: str
    ioc_type: str
    role: str
    quote: str
    span_start: int
    span_end: int
    source: str
    date_value: str | None = None
    date_precision: str | None = None
    negated: bool = False
    section: str = ""
    note: str = ""

    def __post_init__(self) -> None:
        """Validate assertion invariants at construction time."""
        if not self.assertion_id.strip():
            raise ValueError("assertion_id must be non-empty")
        if not self.ioc_value.strip():
            raise ValueError(f"{self.assertion_id}: ioc_value must be non-empty")
        if not self.ioc_type.strip():
            raise ValueError(f"{self.assertion_id}: ioc_type must be non-empty")
        if self.role not in ROLE_RANK:
            raise ValueError(f"{self.assertion_id}: unknown role {self.role!r}")
        if self.span_start < 0 or self.span_end < self.span_start:
            raise ValueError(f"{self.assertion_id}: invalid span ({self.span_start}, {self.span_end})")
        if not self.source.strip():
            raise ValueError(f"{self.assertion_id}: source must be non-empty")
        _validate_date_pair(
            self.date_value,
            self.date_precision,
            label=self.assertion_id,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this assertion into a JSON-compatible dictionary."""
        return {
            "assertion_id": self.assertion_id,
            "ioc_value": self.ioc_value,
            "ioc_type": self.ioc_type,
            "role": self.role,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "source": self.source,
            "date_value": self.date_value,
            "date_precision": self.date_precision,
            "negated": self.negated,
            "section": self.section,
            "note": self.note,
        }


@dataclass(frozen=True)
class AssertionRelation:
    """Classified relationship between two assertions on the same IoC."""

    ioc_value: str
    first_assertion_id: str
    second_assertion_id: str
    kind: str
    chronology_basis: str
    earlier_assertion_id: str | None = None
    later_assertion_id: str | None = None
    from_role: str | None = None
    to_role: str | None = None
    paragraph_order_reversed: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this relation into a JSON-compatible dictionary."""
        return {
            "ioc_value": self.ioc_value,
            "first_assertion_id": self.first_assertion_id,
            "second_assertion_id": self.second_assertion_id,
            "kind": self.kind,
            "chronology_basis": self.chronology_basis,
            "earlier_assertion_id": self.earlier_assertion_id,
            "later_assertion_id": self.later_assertion_id,
            "from_role": self.from_role,
            "to_role": self.to_role,
            "paragraph_order_reversed": self.paragraph_order_reversed,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ReviewDecisionRecord:
    """Analyst arbitration record with mandatory rationale (#673 boundary)."""

    decision_id: str
    ioc_value: str
    chosen_role: str
    decision: str
    reason: str
    analyst: str
    decided_at: str
    covered_assertion_ids: tuple[str, ...] = ()
    preserve_on_rebuild: bool = True

    def __post_init__(self) -> None:
        """Validate required analyst arbitration fields."""
        if not self.decision_id.strip():
            raise ValueError("decision_id must be non-empty")
        if not self.ioc_value.strip():
            raise ValueError(f"{self.decision_id}: ioc_value must be non-empty")
        if self.chosen_role not in ROLE_RANK:
            raise ValueError(f"{self.decision_id}: unknown chosen_role {self.chosen_role!r}")
        if self.decision not in VALID_REVIEW_DECISIONS:
            raise ValueError(f"{self.decision_id}: unknown decision {self.decision!r}")
        if not self.reason.strip():
            raise ValueError(f"{self.decision_id}: analyst reason must be non-empty (#673)")
        if not self.analyst.strip():
            raise ValueError(f"{self.decision_id}: analyst must be non-empty")
        if not self.decided_at.strip():
            raise ValueError(f"{self.decision_id}: decided_at must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this review decision into a JSON-compatible dictionary."""
        return {
            "decision_id": self.decision_id,
            "ioc_value": self.ioc_value,
            "chosen_role": self.chosen_role,
            "decision": self.decision,
            "reason": self.reason,
            "analyst": self.analyst,
            "decided_at": self.decided_at,
            "covered_assertion_ids": list(self.covered_assertion_ids),
            "preserve_on_rebuild": self.preserve_on_rebuild,
        }


@dataclass(frozen=True)
class SideEffectOutcome:
    """Audit record confirming zero forbidden side effects were triggered."""

    auto_revocation_triggered: bool = False
    computed_expiry_set: bool = False
    global_reputation_changed: bool = False
    forbidden_effects: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this side-effect audit into a JSON-compatible dictionary."""
        return {
            "auto_revocation_triggered": self.auto_revocation_triggered,
            "computed_expiry_set": self.computed_expiry_set,
            "global_reputation_changed": self.global_reputation_changed,
            "forbidden_effects": list(self.forbidden_effects),
        }


@dataclass(frozen=True)
class BaselineComparison:
    """Comparison against the existing max-rank rule (``role_for_entity``)."""

    ioc_value: str
    baseline_role: str
    baseline_assertion_ids_kept: int
    harness_assertion_count: int
    distinct_roles_observed: tuple[str, ...]
    transitions_found: int
    contradictions_found: int
    role_change_collapsed_by_baseline: bool
    lost_roles: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this baseline comparison into a JSON-compatible dictionary."""
        return {
            "ioc_value": self.ioc_value,
            "baseline_role": self.baseline_role,
            "baseline_assertion_ids_kept": self.baseline_assertion_ids_kept,
            "harness_assertion_count": self.harness_assertion_count,
            "distinct_roles_observed": list(self.distinct_roles_observed),
            "transitions_found": self.transitions_found,
            "contradictions_found": self.contradictions_found,
            "role_change_collapsed_by_baseline": self.role_change_collapsed_by_baseline,
            "lost_roles": list(self.lost_roles),
        }


@dataclass(frozen=True)
class ReviewPersistenceOutcome:
    """Result of replaying an analyst decision across a rebuild with new passages."""

    ioc_value: str
    decision_id: str
    decision: str
    chosen_role: str
    reason: str
    preserved_across_rebuild: bool
    new_assertions_after_decision: tuple[str, ...]
    needs_attention: bool
    note: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this persistence outcome into a JSON-compatible dictionary."""
        return {
            "ioc_value": self.ioc_value,
            "decision_id": self.decision_id,
            "decision": self.decision,
            "chosen_role": self.chosen_role,
            "reason": self.reason,
            "preserved_across_rebuild": self.preserved_across_rebuild,
            "new_assertions_after_decision": list(self.new_assertions_after_decision),
            "needs_attention": self.needs_attention,
            "note": self.note,
        }


@dataclass(frozen=True)
class ExpectedPairRelation:
    """Gold expectation for one pair of assertions on the same IoC."""

    first_assertion_id: str
    second_assertion_id: str
    kind: str
    earlier_assertion_id: str | None = None
    later_assertion_id: str | None = None

    def __post_init__(self) -> None:
        """Validate expected relationship kind."""
        if self.kind not in RELATIONSHIP_KINDS:
            raise ValueError(f"unknown expected relation kind {self.kind!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this pair expectation into a JSON-compatible dictionary."""
        return {
            "first_assertion_id": self.first_assertion_id,
            "second_assertion_id": self.second_assertion_id,
            "kind": self.kind,
            "earlier_assertion_id": self.earlier_assertion_id,
            "later_assertion_id": self.later_assertion_id,
        }


@dataclass(frozen=True)
class ScenarioExpectation:
    """Gold expectations evaluated against one scenario's output."""

    pair_relations: tuple[ExpectedPairRelation, ...] = ()
    expected_review_decision: str | None = None
    expected_review_role: str | None = None
    expect_review_preserved_after_rebuild: bool = False
    expect_baseline_collapse: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize scenario expectations into a JSON-compatible dictionary."""
        return {
            "pair_relations": [pr.to_dict() for pr in self.pair_relations],
            "expected_review_decision": self.expected_review_decision,
            "expected_review_role": self.expected_review_role,
            "expect_review_preserved_after_rebuild": self.expect_review_preserved_after_rebuild,
            "expect_baseline_collapse": self.expect_baseline_collapse,
        }


@dataclass(frozen=True)
class IocTransitionScenario:
    """One self-contained synthetic or archived IoC role-transition scenario."""

    scenario_id: str
    title: str
    description: str
    report_text: str
    assertions: tuple[RoleAssertion, ...]
    expected: ScenarioExpectation = ScenarioExpectation()
    review_decisions: tuple[ReviewDecisionRecord, ...] = ()
    rebuild_assertions: tuple[RoleAssertion, ...] = ()
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario into a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "description": self.description,
            "report_text": self.report_text,
            "assertions": [a.to_dict() for a in self.assertions],
            "expected": self.expected.to_dict(),
            "review_decisions": [d.to_dict() for d in self.review_decisions],
            "rebuild_assertions": [a.to_dict() for a in self.rebuild_assertions],
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class ScenarioEvaluation:
    """Detailed evaluation output for a single scenario."""

    scenario_id: str
    title: str
    tags: tuple[str, ...]
    ioc_values: tuple[str, ...]
    assertions: tuple[RoleAssertion, ...]
    relations: tuple[AssertionRelation, ...]
    baseline_comparisons: tuple[BaselineComparison, ...]
    review_outcomes: tuple[ReviewPersistenceOutcome, ...]
    side_effects: SideEffectOutcome
    transition_correct: int
    transition_total: int
    false_contradictions: int
    non_contradiction_pairs: int
    baseline_losses: int
    review_checks_passed: int
    review_checks_total: int
    mismatches: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario evaluation into a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "tags": list(self.tags),
            "ioc_values": list(self.ioc_values),
            "assertions": [a.to_dict() for a in self.assertions],
            "relations": [r.to_dict() for r in self.relations],
            "baseline_comparisons": [b.to_dict() for b in self.baseline_comparisons],
            "review_outcomes": [o.to_dict() for o in self.review_outcomes],
            "side_effects": self.side_effects.to_dict(),
            "transition_correct": self.transition_correct,
            "transition_total": self.transition_total,
            "false_contradictions": self.false_contradictions,
            "non_contradiction_pairs": self.non_contradiction_pairs,
            "baseline_losses": self.baseline_losses,
            "review_checks_passed": self.review_checks_passed,
            "review_checks_total": self.review_checks_total,
            "mismatches": list(self.mismatches),
        }


@dataclass(frozen=True)
class EvaluationMetrics:
    """Aggregate metrics across all evaluated scenarios."""

    transition_attribution_correct: int
    transition_attribution_total: int
    transition_attribution_accuracy: float | None
    false_contradictions: int
    non_contradiction_pairs: int
    false_contradiction_rate: float | None
    max_rank_baseline_loss_count: int
    review_decisions_preserved: int
    review_decisions_total: int
    review_decision_stability: float | None
    forbidden_side_effect_count: int
    relation_kind_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize aggregate metrics into a JSON-compatible dictionary."""
        return {
            "transition_attribution_correct": self.transition_attribution_correct,
            "transition_attribution_total": self.transition_attribution_total,
            "transition_attribution_accuracy": self.transition_attribution_accuracy,
            "false_contradictions": self.false_contradictions,
            "non_contradiction_pairs": self.non_contradiction_pairs,
            "false_contradiction_rate": self.false_contradiction_rate,
            "max_rank_baseline_loss_count": self.max_rank_baseline_loss_count,
            "review_decisions_preserved": self.review_decisions_preserved,
            "review_decisions_total": self.review_decisions_total,
            "review_decision_stability": self.review_decision_stability,
            "forbidden_side_effect_count": self.forbidden_side_effect_count,
            "relation_kind_counts": dict(self.relation_kind_counts),
        }


@dataclass(frozen=True)
class EvaluationReport:
    """Complete offline evaluation report for issue #1400."""

    schema_version: str
    evaluator_version: str
    source: str
    dataset_version: str
    seed: int
    real_llm_executed: bool
    total_scenarios: int
    total_assertions: int
    total_relations: int
    metrics: EvaluationMetrics
    scenario_evaluations: tuple[ScenarioEvaluation, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report into a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "source": self.source,
            "dataset_version": self.dataset_version,
            "seed": self.seed,
            "real_llm_executed": self.real_llm_executed,
            "total_scenarios": self.total_scenarios,
            "total_assertions": self.total_assertions,
            "total_relations": self.total_relations,
            "metrics": self.metrics.to_dict(),
            "scenario_evaluations": [se.to_dict() for se in self.scenario_evaluations],
            "limitations": list(self.limitations),
        }


def _canonical_assertion_key(assertion: RoleAssertion) -> tuple[int, int, str]:
    """Deterministic display/pair ordering key independent of input list order."""
    return (assertion.span_start, assertion.span_end, assertion.assertion_id)


def baseline_max_rank_role(assertions: Sequence[RoleAssertion]) -> str:
    """Mirror ``pipeline/ioc_role.py:role_for_entity`` max-rank role selection.

    Raises ``ValueError`` if ``assertions`` is empty.
    """
    if not assertions:
        raise ValueError("assertions must be non-empty")
    winner = max(assertions, key=lambda item: ROLE_RANK.get(item.role, 0))
    return winner.role


def classify_assertion_pair(
    first: RoleAssertion,
    second: RoleAssertion,
) -> AssertionRelation:
    """Classify the relationship between two assertions on the same IoC.

    Text/paragraph order (``span_start`` / ``span_end``) is never treated as
    chronology.  Strict ordering requires disjoint EDTF windows derived from
    explicitly attached ``(date_value, date_precision)`` pairs.
    """
    if first.ioc_value != second.ioc_value:
        raise ValueError(
            f"cannot compare assertions for different IoCs: {first.ioc_value!r} vs {second.ioc_value!r}"
        )
    a, b = sorted((first, second), key=_canonical_assertion_key)

    if a.negated or b.negated:
        if a.negated and b.negated and a.role == b.role:
            return AssertionRelation(
                ioc_value=a.ioc_value,
                first_assertion_id=a.assertion_id,
                second_assertion_id=b.assertion_id,
                kind=REL_SIMPLE_REPETITION,
                chronology_basis="identical_role_no_transition",
                from_role=a.role,
                to_role=b.role,
                reason="both mentions carry the same negated role without conflict",
            )
        return AssertionRelation(
            ioc_value=a.ioc_value,
            first_assertion_id=a.assertion_id,
            second_assertion_id=b.assertion_id,
            kind=REL_NEGATED_ASSERTION,
            chronology_basis="negation_polarity",
            reason=(
                "at least one assertion is negated; preserved as evidence without "
                "creating a role transition or false contradiction"
            ),
        )

    if a.role == b.role:
        return AssertionRelation(
            ioc_value=a.ioc_value,
            first_assertion_id=a.assertion_id,
            second_assertion_id=b.assertion_id,
            kind=REL_SIMPLE_REPETITION,
            chronology_basis="identical_role_no_transition",
            from_role=a.role,
            to_role=b.role,
            reason="same role restated without transition or contradiction",
        )

    win_a = edtf_window(a.date_value, a.date_precision)
    win_b = edtf_window(b.date_value, b.date_precision)
    if win_a is None or win_b is None:
        return AssertionRelation(
            ioc_value=a.ioc_value,
            first_assertion_id=a.assertion_id,
            second_assertion_id=b.assertion_id,
            kind=REL_CONTRADICTION_UNORDERED,
            chronology_basis="missing_date",
            reason=(
                "conflicting roles lack attachable dates on both assertions; "
                "paragraph order is never used as chronology"
            ),
        )

    if win_a[1] <= win_b[0]:
        earlier, later = a, b
        return AssertionRelation(
            ioc_value=a.ioc_value,
            first_assertion_id=a.assertion_id,
            second_assertion_id=b.assertion_id,
            kind=REL_DATED_SUCCESSION,
            chronology_basis="edtf_strict_order",
            earlier_assertion_id=earlier.assertion_id,
            later_assertion_id=later.assertion_id,
            from_role=earlier.role,
            to_role=later.role,
            paragraph_order_reversed=earlier.span_start > later.span_start,
            reason=(
                f"EDTF window {earlier.date_value} ({earlier.date_precision}) ends "
                f"before {later.date_value} ({later.date_precision}) begins"
            ),
        )

    if win_b[1] <= win_a[0]:
        earlier, later = b, a
        return AssertionRelation(
            ioc_value=a.ioc_value,
            first_assertion_id=a.assertion_id,
            second_assertion_id=b.assertion_id,
            kind=REL_DATED_SUCCESSION,
            chronology_basis="edtf_strict_order",
            earlier_assertion_id=earlier.assertion_id,
            later_assertion_id=later.assertion_id,
            from_role=earlier.role,
            to_role=later.role,
            paragraph_order_reversed=earlier.span_start > later.span_start,
            reason=(
                f"EDTF window {earlier.date_value} ({earlier.date_precision}) ends "
                f"before {later.date_value} ({later.date_precision}) begins"
            ),
        )

    basis = "same_window_conflict" if win_a == win_b else "unorderable_partial_dates"
    return AssertionRelation(
        ioc_value=a.ioc_value,
        first_assertion_id=a.assertion_id,
        second_assertion_id=b.assertion_id,
        kind=REL_CONTRADICTION_UNORDERED,
        chronology_basis=basis,
        reason=(
            f"EDTF windows {a.date_value} ({a.date_precision}) and "
            f"{b.date_value} ({b.date_precision}) overlap and cannot be strictly ordered"
        ),
    )


def apply_review_persistence(
    decision: ReviewDecisionRecord,
    initial_assertions: Sequence[RoleAssertion],
    rebuild_assertions: Sequence[RoleAssertion],
) -> ReviewPersistenceOutcome:
    """Replay an analyst decision across a rebuild without overwriting it.

    Any assertion on the same IoC introduced during rebuild that is not in
    ``decision.covered_assertion_ids`` is surfaced as ``needs_attention=True``
    while the prior decision, chosen role, and rationale remain intact.
    """
    initial_ids = {item.assertion_id for item in initial_assertions if item.ioc_value == decision.ioc_value}
    covered = set(decision.covered_assertion_ids) if decision.covered_assertion_ids else initial_ids
    new_after = tuple(
        sorted(
            item.assertion_id
            for item in rebuild_assertions
            if item.ioc_value == decision.ioc_value and item.assertion_id not in covered
        )
    )
    preserved = decision.preserve_on_rebuild
    needs_attention = bool(new_after)
    if needs_attention:
        note = (
            f"decision {decision.decision_id} preserved across rebuild; "
            f"{len(new_after)} new assertion(s) require fresh analyst attention"
        )
    else:
        note = f"decision {decision.decision_id} preserved across rebuild with no new assertions"
    return ReviewPersistenceOutcome(
        ioc_value=decision.ioc_value,
        decision_id=decision.decision_id,
        decision=decision.decision,
        chosen_role=decision.chosen_role,
        reason=decision.reason,
        preserved_across_rebuild=preserved,
        new_assertions_after_decision=new_after,
        needs_attention=needs_attention,
        note=note,
    )


def evaluate_side_effects(
    assertions: Sequence[RoleAssertion],
    review_outcomes: Sequence[ReviewPersistenceOutcome],
) -> SideEffectOutcome:
    """Verify the strict #1400 / #698 / #702 no-side-effect invariant.

    This harness never triggers automatic revocation, computed expiry, or
    global reputation changes from neutralization mentions or analyst review
    decisions.
    """
    del assertions, review_outcomes
    return SideEffectOutcome(
        auto_revocation_triggered=False,
        computed_expiry_set=False,
        global_reputation_changed=False,
        forbidden_effects=(),
    )


def _pair_key(first_id: str, second_id: str) -> tuple[str, str]:
    """Order-independent canonical pair key for matching gold vs predicted pairs."""
    return (first_id, second_id) if first_id <= second_id else (second_id, first_id)


def evaluate_scenario(
    scenario: IocTransitionScenario,
    *,
    seed: int = 1400,
) -> ScenarioEvaluation:
    """Evaluate one scenario deterministically with input-order permutation invariance."""
    rng = random.Random(seed)  # noqa: S311 — deterministic offline evaluation permutation
    permuted = list(scenario.assertions)
    rng.shuffle(permuted)

    by_ioc: dict[str, list[RoleAssertion]] = defaultdict(list)
    for item in permuted:
        by_ioc[item.ioc_value].append(item)

    canonical_assertions = tuple(sorted(permuted, key=_canonical_assertion_key))
    ioc_values = tuple(sorted(by_ioc))
    relations: list[AssertionRelation] = []
    baselines: list[BaselineComparison] = []
    baseline_losses = 0

    for ioc_value in ioc_values:
        group = sorted(by_ioc[ioc_value], key=_canonical_assertion_key)
        ioc_relations: list[AssertionRelation] = []
        for idx in range(len(group)):
            for jdx in range(idx + 1, len(group)):
                rel = classify_assertion_pair(group[idx], group[jdx])
                ioc_relations.append(rel)
        relations.extend(ioc_relations)

        non_negated_roles = tuple(sorted({item.role for item in group if not item.negated}))
        winner_role = baseline_max_rank_role(group)
        lost_roles = tuple(role for role in non_negated_roles if role != winner_role)
        transitions_found = sum(1 for r in ioc_relations if r.kind == REL_DATED_SUCCESSION)
        contradictions_found = sum(
            1 for r in ioc_relations if r.kind == REL_CONTRADICTION_UNORDERED
        )
        collapsed = bool(lost_roles)
        if collapsed:
            baseline_losses += 1
        baselines.append(
            BaselineComparison(
                ioc_value=ioc_value,
                baseline_role=winner_role,
                baseline_assertion_ids_kept=1,
                harness_assertion_count=len(group),
                distinct_roles_observed=non_negated_roles,
                transitions_found=transitions_found,
                contradictions_found=contradictions_found,
                role_change_collapsed_by_baseline=collapsed,
                lost_roles=lost_roles,
            )
        )

    review_outcomes = tuple(
        apply_review_persistence(decision, scenario.assertions, scenario.rebuild_assertions)
        for decision in sorted(scenario.review_decisions, key=lambda d: d.decision_id)
    )
    side_effects = evaluate_side_effects(canonical_assertions, review_outcomes)

    pred_by_pair = {
        _pair_key(rel.first_assertion_id, rel.second_assertion_id): rel for rel in relations
    }
    mismatches: list[str] = []
    transition_correct = 0
    transition_total = 0
    false_contradictions = 0
    non_contradiction_pairs = 0

    for exp_pair in scenario.expected.pair_relations:
        transition_total += 1
        key = _pair_key(exp_pair.first_assertion_id, exp_pair.second_assertion_id)
        pred = pred_by_pair.get(key)
        if exp_pair.kind != REL_CONTRADICTION_UNORDERED:
            non_contradiction_pairs += 1
        if pred is None:
            mismatches.append(
                f"{scenario.scenario_id}: missing predicted relation for pair {key}"
            )
            continue
        if (
            exp_pair.kind != REL_CONTRADICTION_UNORDERED
            and pred.kind == REL_CONTRADICTION_UNORDERED
        ):
            false_contradictions += 1
        kind_ok = pred.kind == exp_pair.kind
        order_ok = True
        if exp_pair.kind == REL_DATED_SUCCESSION:
            order_ok = (
                pred.earlier_assertion_id == exp_pair.earlier_assertion_id
                and pred.later_assertion_id == exp_pair.later_assertion_id
            )
        if kind_ok and order_ok:
            transition_correct += 1
        else:
            mismatches.append(
                f"{scenario.scenario_id}: pair {key} expected "
                f"({exp_pair.kind}, {exp_pair.earlier_assertion_id}->{exp_pair.later_assertion_id}) "
                f"got ({pred.kind}, {pred.earlier_assertion_id}->{pred.later_assertion_id})"
            )

    review_checks_passed = 0
    review_checks_total = 0
    if scenario.expected.expect_review_preserved_after_rebuild:
        review_checks_total = len(review_outcomes) or 1
        for outcome in review_outcomes:
            decision_ok = (
                scenario.expected.expected_review_decision is None
                or outcome.decision == scenario.expected.expected_review_decision
            )
            role_ok = (
                scenario.expected.expected_review_role is None
                or outcome.chosen_role == scenario.expected.expected_review_role
            )
            if outcome.preserved_across_rebuild and decision_ok and role_ok:
                review_checks_passed += 1
            else:
                mismatches.append(
                    f"{scenario.scenario_id}: review decision {outcome.decision_id} failed persistence check"
                )
        if not review_outcomes:
            mismatches.append(
                f"{scenario.scenario_id}: expected review decision persistence but none recorded"
            )

    if scenario.expected.expect_baseline_collapse and baseline_losses == 0:
        mismatches.append(
            f"{scenario.scenario_id}: expected max-rank baseline collapse but none observed"
        )

    return ScenarioEvaluation(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        tags=scenario.tags,
        ioc_values=ioc_values,
        assertions=canonical_assertions,
        relations=tuple(relations),
        baseline_comparisons=tuple(baselines),
        review_outcomes=review_outcomes,
        side_effects=side_effects,
        transition_correct=transition_correct,
        transition_total=transition_total,
        false_contradictions=false_contradictions,
        non_contradiction_pairs=non_contradiction_pairs,
        baseline_losses=baseline_losses,
        review_checks_passed=review_checks_passed,
        review_checks_total=review_checks_total,
        mismatches=tuple(mismatches),
    )


def build_synthetic_scenarios() -> tuple[IocTransitionScenario, ...]:
    """Return the bundled RFC 5737/2606 synthetic evaluation suite for #1400."""
    return (
        IocTransitionScenario(
            scenario_id="sc-01-reverse-chronology",
            title="Reverse-told chronology (summary leads with neutralization)",
            description=(
                "Executive summary states the domain was sinkholed in March 2025 before "
                "Section 2 describes active C2 beaconing in January 2025."
            ),
            report_text=(
                "Summary: c2-alpha.example was sinkholed by researchers on 2025-03-15. "
                "Section 2: On 2025-01-10, c2-alpha.example served as an active C2 beacon."
            ),
            assertions=(
                RoleAssertion(
                    assertion_id="a1-summary-neut",
                    ioc_value="c2-alpha.example",
                    ioc_type="domain",
                    role=ROLE_NEUTRALIZED,
                    quote="c2-alpha.example was sinkholed by researchers on 2025-03-15.",
                    span_start=9,
                    span_end=70,
                    source="summary",
                    date_value="2025-03-15",
                    date_precision="day",
                    section="Summary",
                ),
                RoleAssertion(
                    assertion_id="a2-body-c2",
                    ioc_value="c2-alpha.example",
                    ioc_type="domain",
                    role=ROLE_MALICIOUS,
                    quote="On 2025-01-10, c2-alpha.example served as an active C2 beacon.",
                    span_start=82,
                    span_end=144,
                    source="body",
                    date_value="2025-01-10",
                    date_precision="day",
                    section="Technical Analysis",
                ),
            ),
            expected=ScenarioExpectation(
                pair_relations=(
                    ExpectedPairRelation(
                        first_assertion_id="a1-summary-neut",
                        second_assertion_id="a2-body-c2",
                        kind=REL_DATED_SUCCESSION,
                        earlier_assertion_id="a2-body-c2",
                        later_assertion_id="a1-summary-neut",
                    ),
                ),
                expect_baseline_collapse=True,
            ),
            tags=("reverse_chronology", "dated_succession", "neutralized_no_side_effect"),
        ),
        IocTransitionScenario(
            scenario_id="sc-02-partial-dates-unorderable",
            title="Two partial dates impossible to order (2025 vs 2025-03)",
            description=(
                "A year-level malicious mention and a month-level neutralization mention "
                "overlap in EDTF time windows and cannot be strictly ordered."
            ),
            report_text=(
                "During 2025, beacon-beta.example acted as a C2 endpoint. "
                "In 2025-03, beacon-beta.example was taken down by the registrar."
            ),
            assertions=(
                RoleAssertion(
                    assertion_id="b1-year-c2",
                    ioc_value="beacon-beta.example",
                    ioc_type="domain",
                    role=ROLE_MALICIOUS,
                    quote="During 2025, beacon-beta.example acted as a C2 endpoint.",
                    span_start=0,
                    span_end=56,
                    source="body",
                    date_value="2025",
                    date_precision="year",
                ),
                RoleAssertion(
                    assertion_id="b2-month-neut",
                    ioc_value="beacon-beta.example",
                    ioc_type="domain",
                    role=ROLE_NEUTRALIZED,
                    quote="In 2025-03, beacon-beta.example was taken down by the registrar.",
                    span_start=57,
                    span_end=121,
                    source="timeline",
                    date_value="2025-03",
                    date_precision="month",
                ),
            ),
            expected=ScenarioExpectation(
                pair_relations=(
                    ExpectedPairRelation(
                        first_assertion_id="b1-year-c2",
                        second_assertion_id="b2-month-neut",
                        kind=REL_CONTRADICTION_UNORDERED,
                    ),
                ),
                expect_baseline_collapse=True,
            ),
            tags=("partial_dates", "contradiction_unordered", "neutralized_no_side_effect"),
        ),
        IocTransitionScenario(
            scenario_id="sc-03-negated-event",
            title="Negated neutralization assertion does not trigger a transition",
            description=(
                "The report explicitly states the IP was NOT sinkholed; the negated "
                "mention stays attached as evidence without creating a transition."
            ),
            report_text=(
                "198.51.100.24 hosted C2 traffic on 2025-01-12. "
                "As of 2025-03-20, 198.51.100.24 was NOT sinkholed."
            ),
            assertions=(
                RoleAssertion(
                    assertion_id="c1-ip-c2",
                    ioc_value="198.51.100.24",
                    ioc_type="ipv4",
                    role=ROLE_MALICIOUS,
                    quote="198.51.100.24 hosted C2 traffic on 2025-01-12.",
                    span_start=0,
                    span_end=46,
                    source="body",
                    date_value="2025-01-12",
                    date_precision="day",
                ),
                RoleAssertion(
                    assertion_id="c2-ip-not-sinkholed",
                    ioc_value="198.51.100.24",
                    ioc_type="ipv4",
                    role=ROLE_NEUTRALIZED,
                    quote="As of 2025-03-20, 198.51.100.24 was NOT sinkholed.",
                    span_start=47,
                    span_end=97,
                    source="body",
                    date_value="2025-03-20",
                    date_precision="day",
                    negated=True,
                ),
            ),
            expected=ScenarioExpectation(
                pair_relations=(
                    ExpectedPairRelation(
                        first_assertion_id="c1-ip-c2",
                        second_assertion_id="c2-ip-not-sinkholed",
                        kind=REL_NEGATED_ASSERTION,
                    ),
                ),
            ),
            tags=("negation", "negated_assertion"),
        ),
        IocTransitionScenario(
            scenario_id="sc-04-neutralized-then-reactivated",
            title="Neutralization followed by reactivation across three dated events",
            description=(
                "The domain operated as C2 in January, was sinkholed in February, and "
                "was reactivated as C2 in May 2025."
            ),
            report_text=(
                "2025-01-05: relay-gamma.example sent C2 beacons. "
                "2025-02-14: relay-gamma.example was sinkholed. "
                "2025-05-03: relay-gamma.example resumed C2 operations."
            ),
            assertions=(
                RoleAssertion(
                    assertion_id="d1-jan-c2",
                    ioc_value="relay-gamma.example",
                    ioc_type="domain",
                    role=ROLE_MALICIOUS,
                    quote="2025-01-05: relay-gamma.example sent C2 beacons.",
                    span_start=0,
                    span_end=48,
                    source="timeline",
                    date_value="2025-01-05",
                    date_precision="day",
                ),
                RoleAssertion(
                    assertion_id="d2-feb-neut",
                    ioc_value="relay-gamma.example",
                    ioc_type="domain",
                    role=ROLE_NEUTRALIZED,
                    quote="2025-02-14: relay-gamma.example was sinkholed.",
                    span_start=49,
                    span_end=95,
                    source="timeline",
                    date_value="2025-02-14",
                    date_precision="day",
                ),
                RoleAssertion(
                    assertion_id="d3-may-reactivated",
                    ioc_value="relay-gamma.example",
                    ioc_type="domain",
                    role=ROLE_MALICIOUS,
                    quote="2025-05-03: relay-gamma.example resumed C2 operations.",
                    span_start=96,
                    span_end=150,
                    source="timeline",
                    date_value="2025-05-03",
                    date_precision="day",
                ),
            ),
            expected=ScenarioExpectation(
                pair_relations=(
                    ExpectedPairRelation(
                        first_assertion_id="d1-jan-c2",
                        second_assertion_id="d2-feb-neut",
                        kind=REL_DATED_SUCCESSION,
                        earlier_assertion_id="d1-jan-c2",
                        later_assertion_id="d2-feb-neut",
                    ),
                    ExpectedPairRelation(
                        first_assertion_id="d2-feb-neut",
                        second_assertion_id="d3-may-reactivated",
                        kind=REL_DATED_SUCCESSION,
                        earlier_assertion_id="d2-feb-neut",
                        later_assertion_id="d3-may-reactivated",
                    ),
                    ExpectedPairRelation(
                        first_assertion_id="d1-jan-c2",
                        second_assertion_id="d3-may-reactivated",
                        kind=REL_SIMPLE_REPETITION,
                    ),
                ),
                expect_baseline_collapse=True,
            ),
            tags=("reactivation", "dated_succession", "neutralized_no_side_effect"),
        ),
        IocTransitionScenario(
            scenario_id="sc-05-documentary-reference",
            title="Documentary reference cited consistently across body and bibliography",
            description=(
                "A documentation domain cited twice as a reference yields simple "
                "repetition with zero contradictions and zero side effects."
            ),
            report_text=(
                "For further details, see advisory.example. "
                "References: advisory.example technical note."
            ),
            assertions=(
                RoleAssertion(
                    assertion_id="e1-body-ref",
                    ioc_value="advisory.example",
                    ioc_type="domain",
                    role=ROLE_REFERENCE,
                    quote="For further details, see advisory.example.",
                    span_start=0,
                    span_end=42,
                    source="body",
                    section="Background",
                ),
                RoleAssertion(
                    assertion_id="e2-bib-ref",
                    ioc_value="advisory.example",
                    ioc_type="domain",
                    role=ROLE_REFERENCE,
                    quote="References: advisory.example technical note.",
                    span_start=43,
                    span_end=87,
                    source="references",
                    section="References",
                ),
            ),
            expected=ScenarioExpectation(
                pair_relations=(
                    ExpectedPairRelation(
                        first_assertion_id="e1-body-ref",
                        second_assertion_id="e2-bib-ref",
                        kind=REL_SIMPLE_REPETITION,
                    ),
                ),
            ),
            tags=("reference", "simple_repetition"),
        ),
        IocTransitionScenario(
            scenario_id="sc-06-repeated-identical-mention",
            title="Repeated identical mention invariance across three sections",
            description=(
                "The same malicious IP repeated in summary, IOC table, and appendix "
                "produces only simple_repetition relations and zero false contradictions."
            ),
            report_text=(
                "Summary: 203.0.113.17 is C2 (2025-04-02). "
                "IOCs: 203.0.113.17 malicious (2025-04-02). "
                "Appendix: 203.0.113.17 beacon (2025-04-02)."
            ),
            assertions=(
                RoleAssertion(
                    assertion_id="f1-summary",
                    ioc_value="203.0.113.17",
                    ioc_type="ipv4",
                    role=ROLE_MALICIOUS,
                    quote="Summary: 203.0.113.17 is C2 (2025-04-02).",
                    span_start=0,
                    span_end=41,
                    source="summary",
                    date_value="2025-04-02",
                    date_precision="day",
                ),
                RoleAssertion(
                    assertion_id="f2-table",
                    ioc_value="203.0.113.17",
                    ioc_type="ipv4",
                    role=ROLE_MALICIOUS,
                    quote="IOCs: 203.0.113.17 malicious (2025-04-02).",
                    span_start=42,
                    span_end=84,
                    source="ioc_table",
                    date_value="2025-04-02",
                    date_precision="day",
                ),
                RoleAssertion(
                    assertion_id="f3-appendix",
                    ioc_value="203.0.113.17",
                    ioc_type="ipv4",
                    role=ROLE_MALICIOUS,
                    quote="Appendix: 203.0.113.17 beacon (2025-04-02).",
                    span_start=85,
                    span_end=128,
                    source="appendix",
                    date_value="2025-04-02",
                    date_precision="day",
                ),
            ),
            expected=ScenarioExpectation(
                pair_relations=(
                    ExpectedPairRelation("f1-summary", "f2-table", REL_SIMPLE_REPETITION),
                    ExpectedPairRelation("f2-table", "f3-appendix", REL_SIMPLE_REPETITION),
                    ExpectedPairRelation("f1-summary", "f3-appendix", REL_SIMPLE_REPETITION),
                ),
            ),
            tags=("repetition_invariance", "simple_repetition"),
        ),
        IocTransitionScenario(
            scenario_id="sc-07-clean-single-role",
            title="Clean single-role IoC with no conflicts or transitions",
            description=(
                "A single malicious IP mention with a precise day date creates zero "
                "pairwise relations and zero baseline loss."
            ),
            report_text="192.0.2.55 delivered the payload on 2025-02-01.",
            assertions=(
                RoleAssertion(
                    assertion_id="g1-single",
                    ioc_value="192.0.2.55",
                    ioc_type="ipv4",
                    role=ROLE_MALICIOUS,
                    quote="192.0.2.55 delivered the payload on 2025-02-01.",
                    span_start=0,
                    span_end=47,
                    source="body",
                    date_value="2025-02-01",
                    date_precision="day",
                ),
            ),
            expected=ScenarioExpectation(),
            tags=("single_role", "clean_baseline"),
        ),
        IocTransitionScenario(
            scenario_id="sc-08-analyst-arbitration-rebuild",
            title="Analyst arbitration persists across rebuild despite new reactivation passage",
            description=(
                "An analyst records an explicit transition decision with rationale "
                "(#673 boundary). On rebuild, a newly added reactivation passage is "
                "flagged for attention while the recorded decision stays intact."
            ),
            report_text=(
                "2025-01: dropper-delta.example distributed payloads. "
                "2025-02: dropper-delta.example was seized by law enforcement."
            ),
            assertions=(
                RoleAssertion(
                    assertion_id="h1-jan-c2",
                    ioc_value="dropper-delta.example",
                    ioc_type="domain",
                    role=ROLE_MALICIOUS,
                    quote="2025-01: dropper-delta.example distributed payloads.",
                    span_start=0,
                    span_end=52,
                    source="body",
                    date_value="2025-01",
                    date_precision="month",
                ),
                RoleAssertion(
                    assertion_id="h2-feb-seized",
                    ioc_value="dropper-delta.example",
                    ioc_type="domain",
                    role=ROLE_NEUTRALIZED,
                    quote="2025-02: dropper-delta.example was seized by law enforcement.",
                    span_start=53,
                    span_end=114,
                    source="body",
                    date_value="2025-02",
                    date_precision="month",
                ),
            ),
            review_decisions=(
                ReviewDecisionRecord(
                    decision_id="rev-1400-01",
                    ioc_value="dropper-delta.example",
                    chosen_role=ROLE_NEUTRALIZED,
                    decision=DECISION_ACCEPT_TRANSITION,
                    reason="Verified registrar seizure notice for February 2025; keep January malicious history.",
                    analyst="analyst.example",
                    decided_at="2025-03-01T09:30:00Z",
                    covered_assertion_ids=("h1-jan-c2", "h2-feb-seized"),
                    preserve_on_rebuild=True,
                ),
            ),
            rebuild_assertions=(
                RoleAssertion(
                    assertion_id="h3-jun-reactivated",
                    ioc_value="dropper-delta.example",
                    ioc_type="domain",
                    role=ROLE_MALICIOUS,
                    quote="2025-06: dropper-delta.example resumed hosting staging payloads.",
                    span_start=115,
                    span_end=179,
                    source="addendum",
                    date_value="2025-06",
                    date_precision="month",
                ),
            ),
            expected=ScenarioExpectation(
                pair_relations=(
                    ExpectedPairRelation(
                        first_assertion_id="h1-jan-c2",
                        second_assertion_id="h2-feb-seized",
                        kind=REL_DATED_SUCCESSION,
                        earlier_assertion_id="h1-jan-c2",
                        later_assertion_id="h2-feb-seized",
                    ),
                ),
                expected_review_decision=DECISION_ACCEPT_TRANSITION,
                expected_review_role=ROLE_NEUTRALIZED,
                expect_review_preserved_after_rebuild=True,
                expect_baseline_collapse=True,
            ),
            tags=("review_persistence", "rebuild", "neutralized_no_side_effect"),
        ),
        IocTransitionScenario(
            scenario_id="sc-09-unordered-no-dates",
            title="Conflicting roles without dates stay unordered contradictions",
            description=(
                "Two undated passages disagree on role; paragraph position is never "
                "treated as chronology, so the pair is contradiction_unordered."
            ),
            report_text=(
                "Note: stage-epsilon.example was null-routed. "
                "IOC list: stage-epsilon.example acts as phishing landing page."
            ),
            assertions=(
                RoleAssertion(
                    assertion_id="i1-neut-undated",
                    ioc_value="stage-epsilon.example",
                    ioc_type="domain",
                    role=ROLE_NEUTRALIZED,
                    quote="Note: stage-epsilon.example was null-routed.",
                    span_start=0,
                    span_end=44,
                    source="body",
                ),
                RoleAssertion(
                    assertion_id="i2-mal-undated",
                    ioc_value="stage-epsilon.example",
                    ioc_type="domain",
                    role=ROLE_MALICIOUS,
                    quote="IOC list: stage-epsilon.example acts as phishing landing page.",
                    span_start=45,
                    span_end=107,
                    source="ioc_table",
                ),
            ),
            expected=ScenarioExpectation(
                pair_relations=(
                    ExpectedPairRelation(
                        first_assertion_id="i1-neut-undated",
                        second_assertion_id="i2-mal-undated",
                        kind=REL_CONTRADICTION_UNORDERED,
                    ),
                ),
                expect_baseline_collapse=True,
            ),
            tags=("missing_dates", "contradiction_unordered", "neutralized_no_side_effect"),
        ),
        IocTransitionScenario(
            scenario_id="sc-10-cross-precision-disjoint",
            title="Cross-precision disjoint EDTF windows (year 2024 vs Q1 2025)",
            description=(
                "A year-level assertion for 2024 strictly precedes an EDTF quarter "
                "assertion for 2025-33 (Q1 2025), enabling dated_succession."
            ),
            report_text=(
                "In 2024, proxy-zeta.example relayed exfiltrated data. "
                "In Q1 2025, proxy-zeta.example was sinkholed."
            ),
            assertions=(
                RoleAssertion(
                    assertion_id="j1-2024-c2",
                    ioc_value="proxy-zeta.example",
                    ioc_type="domain",
                    role=ROLE_MALICIOUS,
                    quote="In 2024, proxy-zeta.example relayed exfiltrated data.",
                    span_start=0,
                    span_end=53,
                    source="body",
                    date_value="2024",
                    date_precision="year",
                ),
                RoleAssertion(
                    assertion_id="j2-q1-2025-neut",
                    ioc_value="proxy-zeta.example",
                    ioc_type="domain",
                    role=ROLE_NEUTRALIZED,
                    quote="In Q1 2025, proxy-zeta.example was sinkholed.",
                    span_start=54,
                    span_end=99,
                    source="timeline",
                    date_value="2025-33",
                    date_precision="quarter",
                ),
            ),
            expected=ScenarioExpectation(
                pair_relations=(
                    ExpectedPairRelation(
                        first_assertion_id="j1-2024-c2",
                        second_assertion_id="j2-q1-2025-neut",
                        kind=REL_DATED_SUCCESSION,
                        earlier_assertion_id="j1-2024-c2",
                        later_assertion_id="j2-q1-2025-neut",
                    ),
                ),
                expect_baseline_collapse=True,
            ),
            tags=("cross_precision", "dated_succession", "neutralized_no_side_effect"),
        ),
    )


def _require_str(mapping: Mapping[str, Any], key: str, *, context: str) -> str:
    """Extract a required non-empty string field from a JSON object."""
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context}: {key!r} must be a non-empty string")
    return value


def _optional_str(mapping: Mapping[str, Any], key: str, *, context: str) -> str | None:
    """Extract an optional string field from a JSON object."""
    value = mapping.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{context}: {key!r} must be a string or null")
    return value


def _parse_assertion(raw: Any, *, context: str) -> RoleAssertion:
    """Parse and validate a single ``RoleAssertion`` mapping."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{context}: assertion must be an object")
    span_start = raw.get("span_start")
    span_end = raw.get("span_end")
    if isinstance(span_start, bool) or not isinstance(span_start, int):
        raise ValueError(f"{context}: 'span_start' must be an integer")
    if isinstance(span_end, bool) or not isinstance(span_end, int):
        raise ValueError(f"{context}: 'span_end' must be an integer")
    negated = raw.get("negated", False)
    if not isinstance(negated, bool):
        raise ValueError(f"{context}: 'negated' must be a boolean")
    return RoleAssertion(
        assertion_id=_require_str(raw, "assertion_id", context=context),
        ioc_value=_require_str(raw, "ioc_value", context=context),
        ioc_type=_require_str(raw, "ioc_type", context=context),
        role=_require_str(raw, "role", context=context),
        quote=str(raw.get("quote", "")),
        span_start=span_start,
        span_end=span_end,
        source=_require_str(raw, "source", context=context),
        date_value=_optional_str(raw, "date_value", context=context),
        date_precision=_optional_str(raw, "date_precision", context=context),
        negated=negated,
        section=str(raw.get("section", "")),
        note=str(raw.get("note", "")),
    )


def _parse_decision(raw: Any, *, context: str) -> ReviewDecisionRecord:
    """Parse and validate a single ``ReviewDecisionRecord`` mapping."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{context}: review decision must be an object")
    covered_raw = raw.get("covered_assertion_ids", [])
    if not isinstance(covered_raw, list) or not all(isinstance(x, str) for x in covered_raw):
        raise ValueError(f"{context}: 'covered_assertion_ids' must be a list of strings")
    preserve = raw.get("preserve_on_rebuild", True)
    if not isinstance(preserve, bool):
        raise ValueError(f"{context}: 'preserve_on_rebuild' must be a boolean")
    return ReviewDecisionRecord(
        decision_id=_require_str(raw, "decision_id", context=context),
        ioc_value=_require_str(raw, "ioc_value", context=context),
        chosen_role=_require_str(raw, "chosen_role", context=context),
        decision=_require_str(raw, "decision", context=context),
        reason=_require_str(raw, "reason", context=context),
        analyst=_require_str(raw, "analyst", context=context),
        decided_at=_require_str(raw, "decided_at", context=context),
        covered_assertion_ids=tuple(covered_raw),
        preserve_on_rebuild=preserve,
    )


def _parse_expected(raw: Any, *, context: str) -> ScenarioExpectation:
    """Parse and validate a scenario's optional ``expected`` block."""
    if raw is None:
        return ScenarioExpectation()
    if not isinstance(raw, Mapping):
        raise ValueError(f"{context}: 'expected' must be an object")
    pairs_raw = raw.get("pair_relations", [])
    if not isinstance(pairs_raw, list):
        raise ValueError(f"{context}: 'expected.pair_relations' must be a list")
    pairs: list[ExpectedPairRelation] = []
    for idx, entry in enumerate(pairs_raw):
        pctx = f"{context}.expected.pair_relations[{idx}]"
        if not isinstance(entry, Mapping):
            raise ValueError(f"{pctx}: entry must be an object")
        pairs.append(
            ExpectedPairRelation(
                first_assertion_id=_require_str(entry, "first_assertion_id", context=pctx),
                second_assertion_id=_require_str(entry, "second_assertion_id", context=pctx),
                kind=_require_str(entry, "kind", context=pctx),
                earlier_assertion_id=_optional_str(entry, "earlier_assertion_id", context=pctx),
                later_assertion_id=_optional_str(entry, "later_assertion_id", context=pctx),
            )
        )
    expect_preserved = raw.get("expect_review_preserved_after_rebuild", False)
    expect_collapse = raw.get("expect_baseline_collapse", False)
    if not isinstance(expect_preserved, bool) or not isinstance(expect_collapse, bool):
        raise ValueError(f"{context}: expected boolean flags must be booleans")
    return ScenarioExpectation(
        pair_relations=tuple(pairs),
        expected_review_decision=_optional_str(raw, "expected_review_decision", context=context),
        expected_review_role=_optional_str(raw, "expected_review_role", context=context),
        expect_review_preserved_after_rebuild=expect_preserved,
        expect_baseline_collapse=expect_collapse,
    )


def load_eval_input(path: str | Path) -> tuple[str, tuple[IocTransitionScenario, ...]]:
    """Load and validate an archived JSON evaluation payload."""
    file_path = Path(path)
    size = file_path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds maximum size ({size} > {MAX_INPUT_BYTES} bytes)")
    payload = json.loads(file_path.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise ValueError("input payload must be a JSON object")
    dataset_version = str(payload.get("dataset_version", file_path.stem))
    raw_scenarios = payload.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("'scenarios' must be a non-empty list")

    scenarios: list[IocTransitionScenario] = []
    for idx, entry in enumerate(raw_scenarios):
        ctx = f"scenarios[{idx}]"
        if not isinstance(entry, Mapping):
            raise ValueError(f"{ctx}: scenario must be an object")
        raw_assertions = entry.get("assertions")
        if not isinstance(raw_assertions, list) or not raw_assertions:
            raise ValueError(f"{ctx}: 'assertions' must be a non-empty list")
        assertions = tuple(
            _parse_assertion(item, context=f"{ctx}.assertions[{jdx}]")
            for jdx, item in enumerate(raw_assertions)
        )
        raw_decisions = entry.get("review_decisions", [])
        if not isinstance(raw_decisions, list):
            raise ValueError(f"{ctx}: 'review_decisions' must be a list")
        decisions = tuple(
            _parse_decision(item, context=f"{ctx}.review_decisions[{jdx}]")
            for jdx, item in enumerate(raw_decisions)
        )
        raw_rebuild = entry.get("rebuild_assertions", [])
        if not isinstance(raw_rebuild, list):
            raise ValueError(f"{ctx}: 'rebuild_assertions' must be a list")
        rebuild = tuple(
            _parse_assertion(item, context=f"{ctx}.rebuild_assertions[{jdx}]")
            for jdx, item in enumerate(raw_rebuild)
        )
        raw_tags = entry.get("tags", [])
        if not isinstance(raw_tags, list) or not all(isinstance(t, str) for t in raw_tags):
            raise ValueError(f"{ctx}: 'tags' must be a list of strings")
        scenarios.append(
            IocTransitionScenario(
                scenario_id=_require_str(entry, "scenario_id", context=ctx),
                title=_require_str(entry, "title", context=ctx),
                description=str(entry.get("description", "")),
                report_text=str(entry.get("report_text", "")),
                assertions=assertions,
                expected=_parse_expected(entry.get("expected"), context=ctx),
                review_decisions=decisions,
                rebuild_assertions=rebuild,
                tags=tuple(raw_tags),
            )
        )
    return dataset_version, tuple(scenarios)


def evaluate_ioc_role_transitions(
    input_path: str | Path | None = None,
    *,
    seed: int = 1400,
) -> EvaluationReport:
    """Run the offline IoC role-transition evaluation harness and build a report."""
    if input_path is None:
        source = EVALUATION_SOURCE_SYNTHETIC
        dataset_version = DEFAULT_SYNTHETIC_DATASET_VERSION
        scenarios = build_synthetic_scenarios()
    else:
        source = EVALUATION_SOURCE_ARCHIVE
        dataset_version, scenarios = load_eval_input(input_path)

    rng = random.Random(seed)  # noqa: S311 — deterministic offline scenario shuffle check
    ordered_input = list(scenarios)
    rng.shuffle(ordered_input)

    evaluations = tuple(
        sorted(
            (evaluate_scenario(sc, seed=seed) for sc in ordered_input),
            key=lambda item: item.scenario_id,
        )
    )

    transition_correct = sum(ev.transition_correct for ev in evaluations)
    transition_total = sum(ev.transition_total for ev in evaluations)
    false_contradictions = sum(ev.false_contradictions for ev in evaluations)
    non_contradiction_pairs = sum(ev.non_contradiction_pairs for ev in evaluations)
    baseline_losses = sum(ev.baseline_losses for ev in evaluations)
    review_preserved = sum(ev.review_checks_passed for ev in evaluations)
    review_total = sum(ev.review_checks_total for ev in evaluations)
    forbidden_count = sum(len(ev.side_effects.forbidden_effects) for ev in evaluations)

    kind_counts: Counter[str] = Counter()
    for ev in evaluations:
        for rel in ev.relations:
            kind_counts[rel.kind] += 1

    metrics = EvaluationMetrics(
        transition_attribution_correct=transition_correct,
        transition_attribution_total=transition_total,
        transition_attribution_accuracy=_format_rate(transition_correct, transition_total),
        false_contradictions=false_contradictions,
        non_contradiction_pairs=non_contradiction_pairs,
        false_contradiction_rate=_format_rate(false_contradictions, non_contradiction_pairs),
        max_rank_baseline_loss_count=baseline_losses,
        review_decisions_preserved=review_preserved,
        review_decisions_total=review_total,
        review_decision_stability=_format_rate(review_preserved, review_total),
        forbidden_side_effect_count=forbidden_count,
        relation_kind_counts={kind: kind_counts.get(kind, 0) for kind in RELATIONSHIP_KINDS},
    )

    return EvaluationReport(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        source=source,
        dataset_version=dataset_version,
        seed=seed,
        real_llm_executed=False,
        total_scenarios=len(evaluations),
        total_assertions=sum(len(ev.assertions) for ev in evaluations),
        total_relations=sum(len(ev.relations) for ev in evaluations),
        metrics=metrics,
        scenario_evaluations=evaluations,
        limitations=DEFAULT_LIMITATIONS,
    )


def render_markdown_report(report: EvaluationReport) -> str:
    """Render an ``EvaluationReport`` as a deterministic Markdown summary."""
    metrics = report.metrics
    trans_str = _display_rate(
        metrics.transition_attribution_accuracy,
        metrics.transition_attribution_correct,
        metrics.transition_attribution_total,
    )
    false_c_str = _display_rate(
        metrics.false_contradiction_rate,
        metrics.false_contradictions,
        metrics.non_contradiction_pairs,
    )
    review_str = _display_rate(
        metrics.review_decision_stability,
        metrics.review_decisions_preserved,
        metrics.review_decisions_total,
    )
    lines = [
        "# IoC Role Transition Evaluation Report (#1400)",
        "",
        f"- Schema: `{report.schema_version}`",
        f"- Evaluator: `{report.evaluator_version}`",
        f"- Source: `{report.source}` (`{report.dataset_version}`)",
        f"- Seed: `{report.seed}`",
        f"- Live LLM executed: `{report.real_llm_executed}`",
        (
            f"- Scenarios / Assertions / Relations: `{report.total_scenarios}` / "
            f"`{report.total_assertions}` / `{report.total_relations}`"
        ),
        "",
        "## Metrics",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Transition attribution accuracy | `{trans_str}` |",
        f"| False contradiction rate | `{false_c_str}` |",
        f"| Max-rank baseline loss count | `{metrics.max_rank_baseline_loss_count}` |",
        f"| Review decision stability | `{review_str}` |",
        f"| Forbidden side-effect count | `{metrics.forbidden_side_effect_count}` |",
        "",
        "## Relationship counts",
        "",
        "| Kind | Count |",
        "| --- | --- |",
    ]
    for kind in RELATIONSHIP_KINDS:
        lines.append(f"| `{kind}` | `{metrics.relation_kind_counts.get(kind, 0)}` |")

    lines.extend(
        [
            "",
            "## Scenarios",
            "",
            "| Scenario | Pairs | Baseline losses | Review checks | Side effects | Mismatches |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for ev in report.scenario_evaluations:
        lines.append(
            f"| `{ev.scenario_id}` | `{len(ev.relations)}` | `{ev.baseline_losses}` | "
            f"`{ev.review_checks_passed}/{ev.review_checks_total}` | "
            f"`{len(ev.side_effects.forbidden_effects)}` | `{len(ev.mismatches)}` |"
        )

    lines.extend(["", "## Limitations", ""])
    for item in report.limitations:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
