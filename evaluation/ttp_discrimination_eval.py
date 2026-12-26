# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""ATT&CK competing-technique quote discrimination and candidate trace harness (#1409).

This module is pure stdlib and runs offline on either:

* the bundled synthetic fixture dataset returned by
  :func:`build_synthetic_ttp_fixtures` (``real_llm_executed=False``), or
* an archived JSON input payload loaded by :func:`load_ttp_eval_input`.

Design invariants:

* **No live pipeline or LLM execution.**  Synthetic runs are explicitly tagged
  ``source="synthetic_offline_fixture"`` and ``real_llm_executed=False``.
* **Exact quote span verification.**  Quoted evidence is verified directly
  against ``source_text`` with case-insensitive exact or whitespace-normalized
  matching, returning matched character offsets and discriminating-term checks.
* **Candidate trace closure (#981).**  Every case records ``proposed``,
  ``presented``, and ``omitted`` candidates with explicit per-candidate reasons.
* **Explicit ATT&CK ID preservation.**  IDs written verbatim in ``source_text``
  (for example ``T1053.005``) are preserved with their evidence regardless of
  fallback policy.
* **Decoupled ``subtechnique-of`` policy (#976/#1034).**  Parent fallback never
  implicitly mutates ``subtechnique-of`` STIX relationship emission; it stays
  explicitly governed by ``subtechnique_of_policy`` (default
  ``"deferred_976_1034"``).
* **No custom top-level exception classes.**  Validation errors use standard
  ``ValueError``.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-ttp-discrimination-eval/1"
EVALUATOR_VERSION = "ttp_discrimination_eval/1.0"
VERIFIER_HANDOFF_FORMAT = "verifier-bench/1"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-ttp-discrimination-v1"
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_ARCHIVE = "archived_input"

MAX_INPUT_BYTES = 20 * 1024 * 1024

COMPETITION_CROSS_DOMAIN = "cross_domain"
COMPETITION_SIBLING_TECHNIQUES = "sibling_techniques"
COMPETITION_PARENT_VS_SUB = "parent_vs_subtechnique"
COMPETITION_NO_RELEVANT = "no_relevant_candidate"
COMPETITION_TYPES: tuple[str, ...] = (
    COMPETITION_CROSS_DOMAIN,
    COMPETITION_SIBLING_TECHNIQUES,
    COMPETITION_PARENT_VS_SUB,
    COMPETITION_NO_RELEVANT,
)
_COMPETITION_TYPE_SET: frozenset[str] = frozenset(COMPETITION_TYPES)

ARM_BASELINE_CURRENT = "baseline_current"
ARM_PARENT_FALLBACK_1178 = "parent_fallback_1178"
ARM_QUOTE_DISCRIMINATING_DETAIL = "quote_discriminating_detail"
SELECTION_ARMS: tuple[str, ...] = (
    ARM_BASELINE_CURRENT,
    ARM_PARENT_FALLBACK_1178,
    ARM_QUOTE_DISCRIMINATING_DETAIL,
)

CANDIDATE_PROPOSED = "proposed"
CANDIDATE_PRESENTED = "presented"
CANDIDATE_OMITTED = "omitted"
CANDIDATE_STATUSES: tuple[str, ...] = (
    CANDIDATE_PROPOSED,
    CANDIDATE_PRESENTED,
    CANDIDATE_OMITTED,
)
_CANDIDATE_STATUS_SET: frozenset[str] = frozenset(CANDIDATE_STATUSES)

POLICY_ABSTAIN = "abstain"
POLICY_DEFERRED_976_1034 = "deferred_976_1034"
SUBTECHNIQUE_OF_POLICIES: tuple[str, ...] = (
    POLICY_ABSTAIN,
    POLICY_DEFERRED_976_1034,
)
DEFAULT_SUBTECHNIQUE_OF_POLICY = POLICY_DEFERRED_976_1034
_SUBTECHNIQUE_POLICY_SET: frozenset[str] = frozenset(SUBTECHNIQUE_OF_POLICIES)

OUTCOME_SELECTED = "selected"
OUTCOME_NEEDS_REVIEW = "needs_review"
OUTCOME_ABSTAINED = "abstained"

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Offline evaluation harness only: no live LLM calls or pipeline runs are executed (real_llm_executed=False).",
    "Synthetic fixtures validate discrimination, trace, and policy logic; they do not measure real-world ATT&CK F1.",
    "A blind sub-technique development sample from real reports remains pending before changing pipeline defaults.",
    "STIX subtechnique-of relationship emission remains decoupled under #976/#1034 (never toggled by parent fallback).",
)

_ATTACK_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def _norm_id(value: Any) -> str:
    """Normalize an ATT&CK technique ID to uppercase without surrounding whitespace."""
    return str(value or "").strip().upper()


def _parent_id(technique_id: str) -> str:
    """Return the parent ATT&CK technique ID for a technique or sub-technique ID."""
    return _norm_id(technique_id).split(".", 1)[0]


def _is_subtechnique(technique_id: str) -> bool:
    """Return True when the normalized ATT&CK ID denotes a sub-technique."""
    return "." in _norm_id(technique_id)


def _extract_explicit_attack_ids(text: str) -> tuple[str, ...]:
    """Extract unique ATT&CK technique IDs explicitly written in ``text`` in order."""
    seen: dict[str, None] = {}
    for match in _ATTACK_ID_RE.finditer(text or ""):
        seen[_norm_id(match.group(0))] = None
    return tuple(seen.keys())


def _safe_rate(numerator: int, denominator: int) -> float | None:
    """Return ``numerator / denominator`` rounded to 4 decimals, or ``None`` when empty."""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


def _format_rate(value: float | None, numerator: int, denominator: int) -> str:
    """Format a ratio for Markdown display, preserving explicit empty denominators."""
    if value is None or denominator <= 0:
        return "not_measurable (0/0)"
    return f"{value:.4f} ({numerator}/{denominator})"


def _validate_policy(policy: str) -> str:
    """Validate and return a supported ``subtechnique_of_policy`` value."""
    cleaned = str(policy or "").strip()
    if cleaned not in _SUBTECHNIQUE_POLICY_SET:
        raise ValueError(
            f"invalid subtechnique_of_policy {policy!r}; expected one of {SUBTECHNIQUE_OF_POLICIES}"
        )
    return cleaned


@dataclass(frozen=True)
class QuoteVerification:
    """Result of verifying a quoted evidence span against exact source text."""

    quote: str
    quote_verified: bool
    match_start: int | None
    match_end: int | None
    matched_text: str
    match_mode: str
    discriminating_terms_found: tuple[str, ...]
    discriminating_terms_missing: tuple[str, ...]
    detail_verified: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this quote-verification outcome to a JSON-safe dictionary."""
        return {
            "quote": self.quote,
            "quote_verified": self.quote_verified,
            "match_start": self.match_start,
            "match_end": self.match_end,
            "matched_text": self.matched_text,
            "match_mode": self.match_mode,
            "discriminating_terms_found": list(self.discriminating_terms_found),
            "discriminating_terms_missing": list(self.discriminating_terms_missing),
            "detail_verified": self.detail_verified,
            "reason": self.reason,
        }


def verify_quote_span(
    source_text: str,
    quote: str,
    *,
    discriminating_terms: Sequence[str] = (),
) -> QuoteVerification:
    """Verify ``quote`` against ``source_text`` and check discriminating terms.

    Performs a case-insensitive exact substring search first, then falls back
    to a whitespace-normalized regex match so line wraps still map back to exact
    ``[match_start, match_end)`` character offsets in ``source_text``.
    """
    required_terms = tuple(
        dict.fromkeys(str(term).strip().lower() for term in discriminating_terms if str(term).strip())
    )
    if not source_text or not source_text.strip():
        return QuoteVerification(
            quote=quote,
            quote_verified=False,
            match_start=None,
            match_end=None,
            matched_text="",
            match_mode="none",
            discriminating_terms_found=(),
            discriminating_terms_missing=required_terms,
            detail_verified=False,
            reason="empty_source_text",
        )
    cleaned_quote = (quote or "").strip()
    if not cleaned_quote:
        return QuoteVerification(
            quote=quote,
            quote_verified=False,
            match_start=None,
            match_end=None,
            matched_text="",
            match_mode="none",
            discriminating_terms_found=(),
            discriminating_terms_missing=required_terms,
            detail_verified=False,
            reason="empty_quote",
        )

    source_lower = source_text.lower()
    quote_lower = cleaned_quote.lower()
    idx = source_lower.find(quote_lower)
    match_start: int | None = None
    match_end: int | None = None
    matched_text = ""
    match_mode = "none"

    if idx != -1:
        match_start = idx
        match_end = idx + len(cleaned_quote)
        matched_text = source_text[match_start:match_end]
        match_mode = "exact_ci"
    else:
        tokens = cleaned_quote.split()
        if tokens:
            pattern = re.compile(r"\s+".join(re.escape(tok) for tok in tokens), re.IGNORECASE)
            match = pattern.search(source_text)
            if match is not None:
                match_start = match.start()
                match_end = match.end()
                matched_text = match.group(0)
                match_mode = "whitespace_normalized_ci"

    if match_start is None or match_end is None:
        return QuoteVerification(
            quote=quote,
            quote_verified=False,
            match_start=None,
            match_end=None,
            matched_text="",
            match_mode="none",
            discriminating_terms_found=(),
            discriminating_terms_missing=required_terms,
            detail_verified=False,
            reason="quote_not_found_in_source",
        )

    matched_lower = matched_text.lower()
    found = tuple(term for term in required_terms if term in matched_lower)
    missing = tuple(term for term in required_terms if term not in matched_lower)

    if not required_terms:
        detail_verified = False
        reason = "quote_verified_no_discriminating_terms_defined"
    elif missing:
        detail_verified = False
        reason = "quote_verified_missing_discriminating_terms"
    else:
        detail_verified = True
        reason = "quote_and_discriminating_detail_verified"

    return QuoteVerification(
        quote=quote,
        quote_verified=True,
        match_start=match_start,
        match_end=match_end,
        matched_text=matched_text,
        match_mode=match_mode,
        discriminating_terms_found=found,
        discriminating_terms_missing=missing,
        detail_verified=detail_verified,
        reason=reason,
    )


@dataclass(frozen=True)
class CandidateTraceEntry:
    """One proposed, presented, or omitted ATT&CK candidate record (#981)."""

    technique_id: str
    name: str
    domain: str
    parent_id: str
    status: str
    reason: str
    rank: int | None = None
    score: float | None = None
    discriminating_terms: tuple[str, ...] = ()
    is_gold: bool = False
    explicitly_cited_in_text: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this candidate trace entry to a JSON-safe dictionary."""
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "domain": self.domain,
            "parent_id": self.parent_id,
            "status": self.status,
            "reason": self.reason,
            "rank": self.rank,
            "score": self.score,
            "discriminating_terms": list(self.discriminating_terms),
            "is_gold": self.is_gold,
            "explicitly_cited_in_text": self.explicitly_cited_in_text,
        }


@dataclass(frozen=True)
class TTPCompetitionCase:
    """Single ATT&CK competing-technique evaluation case with candidate trace."""

    case_id: str
    doc_id: str
    chunk_id: str
    source_text: str
    gold_id: str | None
    proposed_id: str | None
    proposed_quote: str
    candidates: tuple[CandidateTraceEntry, ...]
    explicit_attack_ids: tuple[str, ...] = ()
    subtechnique_of_policy: str = DEFAULT_SUBTECHNIQUE_OF_POLICY
    subtechnique_of_emitted: bool = False
    baseline_extra_calls: int = 0
    parent_fallback_extra_calls: int = 0
    quote_detail_extra_calls: int = 0
    notes: str = ""

    @property
    def gold_parent_id(self) -> str | None:
        """Return the normalized parent ATT&CK ID of ``gold_id``, if any."""
        return _parent_id(self.gold_id) if self.gold_id else None

    @property
    def resolved_explicit_attack_ids(self) -> tuple[str, ...]:
        """Return all explicit ATT&CK IDs found in ``source_text`` or supplied explicitly."""
        merged: dict[str, None] = {}
        for tid in _extract_explicit_attack_ids(self.source_text):
            merged[tid] = None
        for tid in self.explicit_attack_ids:
            norm = _norm_id(tid)
            if norm:
                merged[norm] = None
        return tuple(merged.keys())

    @property
    def gold_retrieved_among_competing(self) -> bool:
        """Return True when the gold ID is present in ``candidates`` with at least one competitor."""
        if not self.gold_id:
            return False
        gold_norm = _norm_id(self.gold_id)
        has_gold = any(_norm_id(c.technique_id) == gold_norm or c.is_gold for c in self.candidates)
        has_competitor = any(_norm_id(c.technique_id) != gold_norm for c in self.candidates)
        return has_gold and has_competitor

    def to_dict(self) -> dict[str, Any]:
        """Serialize this evaluation case to a JSON-safe dictionary."""
        return {
            "case_id": self.case_id,
            "doc_id": self.doc_id,
            "chunk_id": self.chunk_id,
            "source_text": self.source_text,
            "gold_id": self.gold_id,
            "gold_parent_id": self.gold_parent_id,
            "proposed_id": self.proposed_id,
            "proposed_quote": self.proposed_quote,
            "competition_type": classify_competition(self),
            "gold_retrieved_among_competing": self.gold_retrieved_among_competing,
            "candidates": [c.to_dict() for c in self.candidates],
            "explicit_attack_ids": list(self.resolved_explicit_attack_ids),
            "subtechnique_of_policy": self.subtechnique_of_policy,
            "subtechnique_of_emitted": self.subtechnique_of_emitted,
            "baseline_extra_calls": self.baseline_extra_calls,
            "parent_fallback_extra_calls": self.parent_fallback_extra_calls,
            "quote_detail_extra_calls": self.quote_detail_extra_calls,
            "notes": self.notes,
        }


def classify_competition(case: TTPCompetitionCase) -> str:
    """Classify the competing-candidate structure for ``case``.

    Returns one of ``cross_domain``, ``sibling_techniques``,
    ``parent_vs_subtechnique``, or ``no_relevant_candidate``.
    """
    if not case.gold_id:
        return COMPETITION_NO_RELEVANT
    gold_norm = _norm_id(case.gold_id)
    gold_candidates = [c for c in case.candidates if _norm_id(c.technique_id) == gold_norm or c.is_gold]
    if not gold_candidates:
        return COMPETITION_NO_RELEVANT

    competitors = [c for c in case.candidates if _norm_id(c.technique_id) != gold_norm]
    if not competitors:
        return COMPETITION_NO_RELEVANT

    gold_domains = {c.domain.strip().lower() for c in gold_candidates if c.domain.strip()}
    competitor_domains = {c.domain.strip().lower() for c in competitors if c.domain.strip()}
    if gold_domains and competitor_domains and (competitor_domains - gold_domains):
        return COMPETITION_CROSS_DOMAIN

    gold_parent = _parent_id(gold_norm)
    for comp in competitors:
        comp_id = _norm_id(comp.technique_id)
        if _parent_id(comp_id) == gold_parent:
            if comp_id == gold_parent or gold_norm == gold_parent:
                return COMPETITION_PARENT_VS_SUB

    for comp in competitors:
        comp_id = _norm_id(comp.technique_id)
        if _parent_id(comp_id) == gold_parent and _is_subtechnique(comp_id) and _is_subtechnique(gold_norm):
            return COMPETITION_SIBLING_TECHNIQUES

    return COMPETITION_NO_RELEVANT


@dataclass(frozen=True)
class CaseArmDecision:
    """Decision and scoring record for one selection arm on one evaluation case."""

    case_id: str
    arm: str
    competition_type: str
    selected_id: str | None
    outcome_status: str
    decision_reason: str
    parent_fallback_applied: bool
    explicit_id_preserved: bool
    subtechnique_of_policy: str
    subtechnique_of_emitted: bool
    quote_verification: QuoteVerification
    direct_quote_supported: bool
    exact_id_match: bool | None
    parent_match: bool | None
    lost_correct_subtechnique: bool
    extra_calls: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-case arm decision to a JSON-safe dictionary."""
        return {
            "case_id": self.case_id,
            "arm": self.arm,
            "competition_type": self.competition_type,
            "selected_id": self.selected_id,
            "outcome_status": self.outcome_status,
            "decision_reason": self.decision_reason,
            "parent_fallback_applied": self.parent_fallback_applied,
            "explicit_id_preserved": self.explicit_id_preserved,
            "subtechnique_of_policy": self.subtechnique_of_policy,
            "subtechnique_of_emitted": self.subtechnique_of_emitted,
            "quote_verification": self.quote_verification.to_dict(),
            "direct_quote_supported": self.direct_quote_supported,
            "exact_id_match": self.exact_id_match,
            "parent_match": self.parent_match,
            "lost_correct_subtechnique": self.lost_correct_subtechnique,
            "extra_calls": self.extra_calls,
        }


@dataclass(frozen=True)
class ArmMetrics:
    """Aggregate metrics for one selection arm with explicit denominators."""

    arm: str
    total_cases: int
    gold_cases: int
    selected_count: int
    needs_review_count: int
    abstained_count: int
    direct_quote_support_count: int
    direct_quote_support_denominator: int
    direct_quote_support_rate: float | None
    exact_id_correct_count: int
    exact_id_denominator: int
    exact_id_accuracy: float | None
    parent_recall_count: int
    parent_recall_denominator: int
    parent_recall: float | None
    lost_correct_subtechniques: int
    lost_correct_subtechniques_denominator: int
    extra_calls: int
    explicit_ids_preserved_count: int
    explicit_ids_denominator: int
    subtechnique_of_emitted_count: int
    subtechnique_of_policy_breakdown: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize these arm metrics to a JSON-safe dictionary."""
        return {
            "arm": self.arm,
            "total_cases": self.total_cases,
            "gold_cases": self.gold_cases,
            "selected_count": self.selected_count,
            "needs_review_count": self.needs_review_count,
            "abstained_count": self.abstained_count,
            "direct_quote_support_count": self.direct_quote_support_count,
            "direct_quote_support_denominator": self.direct_quote_support_denominator,
            "direct_quote_support_rate": self.direct_quote_support_rate,
            "exact_id_correct_count": self.exact_id_correct_count,
            "exact_id_denominator": self.exact_id_denominator,
            "exact_id_accuracy": self.exact_id_accuracy,
            "parent_recall_count": self.parent_recall_count,
            "parent_recall_denominator": self.parent_recall_denominator,
            "parent_recall": self.parent_recall,
            "lost_correct_subtechniques": self.lost_correct_subtechniques,
            "lost_correct_subtechniques_denominator": self.lost_correct_subtechniques_denominator,
            "extra_calls": self.extra_calls,
            "explicit_ids_preserved_count": self.explicit_ids_preserved_count,
            "explicit_ids_denominator": self.explicit_ids_denominator,
            "subtechnique_of_emitted_count": self.subtechnique_of_emitted_count,
            "subtechnique_of_policy_breakdown": dict(self.subtechnique_of_policy_breakdown),
        }


@dataclass(frozen=True)
class TTPDiscriminationReport:
    """Complete offline evaluation report across all three selection arms."""

    schema_version: str
    evaluator_version: str
    source: str
    dataset_version: str
    real_llm_executed: bool
    subtechnique_of_policy: str
    total_cases: int
    competition_counts: dict[str, int]
    candidate_trace_summary: dict[str, int]
    gold_retrieved_among_competing_count: int
    arm_metrics: dict[str, ArmMetrics]
    case_decisions: tuple[CaseArmDecision, ...]
    cases: tuple[TTPCompetitionCase, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "source": self.source,
            "dataset_version": self.dataset_version,
            "real_llm_executed": self.real_llm_executed,
            "subtechnique_of_policy": self.subtechnique_of_policy,
            "total_cases": self.total_cases,
            "competition_counts": dict(self.competition_counts),
            "candidate_trace_summary": dict(self.candidate_trace_summary),
            "gold_retrieved_among_competing_count": self.gold_retrieved_among_competing_count,
            "arm_metrics": {name: metrics.to_dict() for name, metrics in self.arm_metrics.items()},
            "case_decisions": [decision.to_dict() for decision in self.case_decisions],
            "cases": [case.to_dict() for case in self.cases],
            "limitations": list(self.limitations),
        }

    def to_verifier_cases(self) -> list[dict[str, Any]]:
        """Export cases in a ``#960``-compatible structure for the 3f verifier bench."""
        return to_verifier_cases(self.cases)


def _find_candidate(case: TTPCompetitionCase, technique_id: str | None) -> CandidateTraceEntry | None:
    """Look up a candidate entry by normalized ATT&CK technique ID."""
    if not technique_id:
        return None
    target = _norm_id(technique_id)
    for entry in case.candidates:
        if _norm_id(entry.technique_id) == target:
            return entry
    return None


def _parent_offered(case: TTPCompetitionCase, technique_id: str) -> bool:
    """Return True when the parent technique is proposed or presented in ``case.candidates``."""
    parent = _parent_id(technique_id)
    if parent == _norm_id(technique_id):
        return False
    return any(
        _norm_id(c.technique_id) == parent and c.status in (CANDIDATE_PROPOSED, CANDIDATE_PRESENTED)
        for c in case.candidates
    )


def _evaluate_arm_case(
    case: TTPCompetitionCase,
    arm: str,
    *,
    baseline_selected_id: str | None,
    quote_verification: QuoteVerification,
    competition_type: str,
) -> CaseArmDecision:
    """Evaluate a single selection arm on one case with decoupled policy fields."""
    proposed = _norm_id(case.proposed_id) if case.proposed_id else None
    gold = _norm_id(case.gold_id) if case.gold_id else None
    explicit_ids = case.resolved_explicit_attack_ids
    is_explicit = bool(proposed and proposed in explicit_ids)

    selected_id: str | None = None
    outcome_status = OUTCOME_ABSTAINED
    decision_reason = "no_baseline_selection"
    parent_fallback_applied = False
    explicit_id_preserved = False

    if arm == ARM_BASELINE_CURRENT:
        extra_calls = case.baseline_extra_calls
        if proposed is not None:
            selected_id = proposed
            outcome_status = OUTCOME_SELECTED
            if is_explicit:
                explicit_id_preserved = True
                decision_reason = "explicit_id_preserved"
            else:
                decision_reason = "baseline_selection"
    elif arm == ARM_PARENT_FALLBACK_1178:
        extra_calls = case.parent_fallback_extra_calls
        if proposed is not None:
            if is_explicit:
                selected_id = proposed
                outcome_status = OUTCOME_SELECTED
                explicit_id_preserved = True
                decision_reason = "explicit_id_preserved"
            elif _is_subtechnique(proposed) and _parent_offered(case, proposed):
                selected_id = _parent_id(proposed)
                outcome_status = OUTCOME_SELECTED
                parent_fallback_applied = True
                decision_reason = "parent_fallback_1178_parent_offered"
            else:
                selected_id = proposed
                outcome_status = OUTCOME_SELECTED
                decision_reason = "baseline_retained_no_parent_offered"
    elif arm == ARM_QUOTE_DISCRIMINATING_DETAIL:
        extra_calls = case.quote_detail_extra_calls
        if proposed is not None:
            if is_explicit:
                selected_id = proposed
                outcome_status = OUTCOME_SELECTED
                explicit_id_preserved = True
                decision_reason = "explicit_id_preserved"
            elif competition_type == COMPETITION_NO_RELEVANT:
                selected_id = None
                outcome_status = OUTCOME_NEEDS_REVIEW
                decision_reason = "no_relevant_candidate_needs_review"
            elif _is_subtechnique(proposed):
                if quote_verification.detail_verified:
                    selected_id = proposed
                    outcome_status = OUTCOME_SELECTED
                    decision_reason = "discriminating_detail_verified"
                elif _parent_offered(case, proposed):
                    selected_id = _parent_id(proposed)
                    outcome_status = OUTCOME_SELECTED
                    parent_fallback_applied = True
                    decision_reason = "unverified_detail_fallback_to_parent"
                else:
                    selected_id = None
                    outcome_status = OUTCOME_NEEDS_REVIEW
                    decision_reason = "unverified_detail_needs_review"
            elif quote_verification.quote_verified:
                selected_id = proposed
                outcome_status = OUTCOME_SELECTED
                decision_reason = "quote_verified"
            else:
                selected_id = None
                outcome_status = OUTCOME_NEEDS_REVIEW
                decision_reason = "unverified_quote_needs_review"
    else:
        raise ValueError(f"unknown selection arm {arm!r}; expected one of {SELECTION_ARMS}")

    if outcome_status != OUTCOME_SELECTED or selected_id is None:
        direct_quote_supported = False
    elif explicit_id_preserved:
        direct_quote_supported = True
    elif competition_type == COMPETITION_NO_RELEVANT:
        direct_quote_supported = False
    elif _is_subtechnique(selected_id):
        direct_quote_supported = quote_verification.detail_verified
    else:
        direct_quote_supported = quote_verification.quote_verified

    exact_id_match: bool | None = None
    parent_match: bool | None = None
    if gold is not None:
        exact_id_match = selected_id == gold
        parent_match = selected_id is not None and _parent_id(selected_id) == _parent_id(gold)

    lost_correct_subtechnique = bool(
        arm != ARM_BASELINE_CURRENT
        and gold is not None
        and _is_subtechnique(gold)
        and baseline_selected_id == gold
        and selected_id != gold
    )

    # subtechnique-of STIX relationship emission stays strictly decoupled from fallback.
    subtechnique_of_emitted = False

    return CaseArmDecision(
        case_id=case.case_id,
        arm=arm,
        competition_type=competition_type,
        selected_id=selected_id,
        outcome_status=outcome_status,
        decision_reason=decision_reason,
        parent_fallback_applied=parent_fallback_applied,
        explicit_id_preserved=explicit_id_preserved,
        subtechnique_of_policy=case.subtechnique_of_policy,
        subtechnique_of_emitted=subtechnique_of_emitted,
        quote_verification=quote_verification,
        direct_quote_supported=direct_quote_supported,
        exact_id_match=exact_id_match,
        parent_match=parent_match,
        lost_correct_subtechnique=lost_correct_subtechnique,
        extra_calls=extra_calls,
    )


def _compute_arm_metrics(
    arm: str,
    decisions: Sequence[CaseArmDecision],
    cases_by_id: Mapping[str, TTPCompetitionCase],
) -> ArmMetrics:
    """Aggregate metrics and explicit denominators for one selection arm."""
    total_cases = len(decisions)
    gold_cases = sum(1 for d in decisions if d.exact_id_match is not None)
    selected_count = sum(1 for d in decisions if d.outcome_status == OUTCOME_SELECTED)
    needs_review_count = sum(1 for d in decisions if d.outcome_status == OUTCOME_NEEDS_REVIEW)
    abstained_count = sum(1 for d in decisions if d.outcome_status == OUTCOME_ABSTAINED)

    direct_quote_support_count = sum(
        1 for d in decisions if d.outcome_status == OUTCOME_SELECTED and d.direct_quote_supported
    )
    direct_quote_support_denominator = selected_count

    exact_id_correct_count = sum(1 for d in decisions if d.exact_id_match is True)
    exact_id_denominator = gold_cases

    parent_recall_count = sum(1 for d in decisions if d.parent_match is True)
    parent_recall_denominator = gold_cases

    lost_correct_subtechniques = sum(1 for d in decisions if d.lost_correct_subtechnique)
    lost_correct_subtechniques_denominator = sum(
        1
        for case in cases_by_id.values()
        if case.gold_id
        and _is_subtechnique(case.gold_id)
        and case.proposed_id
        and _norm_id(case.proposed_id) == _norm_id(case.gold_id)
    )

    explicit_ids_denominator = sum(
        1
        for case in cases_by_id.values()
        if case.proposed_id and _norm_id(case.proposed_id) in case.resolved_explicit_attack_ids
    )
    explicit_ids_preserved_count = sum(1 for d in decisions if d.explicit_id_preserved)
    subtechnique_of_emitted_count = sum(1 for d in decisions if d.subtechnique_of_emitted)
    policy_breakdown = dict(sorted(Counter(d.subtechnique_of_policy for d in decisions).items()))
    extra_calls = sum(d.extra_calls for d in decisions)

    return ArmMetrics(
        arm=arm,
        total_cases=total_cases,
        gold_cases=gold_cases,
        selected_count=selected_count,
        needs_review_count=needs_review_count,
        abstained_count=abstained_count,
        direct_quote_support_count=direct_quote_support_count,
        direct_quote_support_denominator=direct_quote_support_denominator,
        direct_quote_support_rate=_safe_rate(
            direct_quote_support_count, direct_quote_support_denominator
        ),
        exact_id_correct_count=exact_id_correct_count,
        exact_id_denominator=exact_id_denominator,
        exact_id_accuracy=_safe_rate(exact_id_correct_count, exact_id_denominator),
        parent_recall_count=parent_recall_count,
        parent_recall_denominator=parent_recall_denominator,
        parent_recall=_safe_rate(parent_recall_count, parent_recall_denominator),
        lost_correct_subtechniques=lost_correct_subtechniques,
        lost_correct_subtechniques_denominator=lost_correct_subtechniques_denominator,
        extra_calls=extra_calls,
        explicit_ids_preserved_count=explicit_ids_preserved_count,
        explicit_ids_denominator=explicit_ids_denominator,
        subtechnique_of_emitted_count=subtechnique_of_emitted_count,
        subtechnique_of_policy_breakdown=policy_breakdown,
    )


def to_verifier_cases(
    cases_or_report: Sequence[TTPCompetitionCase] | TTPDiscriminationReport,
) -> list[dict[str, Any]]:
    """Export evaluation cases in a ``#960``-compatible verifier-bench structure."""
    cases = cases_or_report.cases if isinstance(cases_or_report, TTPDiscriminationReport) else cases_or_report
    exported: list[dict[str, Any]] = []
    for case in cases:
        proposed = _norm_id(case.proposed_id) if case.proposed_id else ""
        gold = _norm_id(case.gold_id) if case.gold_id else ""
        proposed_entry = _find_candidate(case, proposed)
        verif = verify_quote_span(
            case.source_text,
            case.proposed_quote,
            discriminating_terms=proposed_entry.discriminating_terms if proposed_entry else (),
        )
        competition_type = classify_competition(case)
        is_true = bool(gold and proposed and proposed == gold)
        exported.append(
            {
                "format": VERIFIER_HANDOFF_FORMAT,
                "case_id": case.case_id,
                "doc_id": case.doc_id,
                "chunk_id": case.chunk_id,
                "source": case.doc_id,
                "type": "uses",
                "target": proposed or gold or "NONE",
                "categorie": competition_type,
                "vrai": is_true,
                "base": "ttp_discrimination_1409",
                "source_text": case.source_text,
                "gold_id": case.gold_id,
                "proposed_id": case.proposed_id,
                "quote": case.proposed_quote,
                "quote_verified": verif.quote_verified,
                "detail_verified": verif.detail_verified,
                "match_start": verif.match_start,
                "match_end": verif.match_end,
                "explicit_attack_ids": list(case.resolved_explicit_attack_ids),
                "subtechnique_of_policy": case.subtechnique_of_policy,
                "subtechnique_of_emitted": case.subtechnique_of_emitted,
                "candidates": [c.to_dict() for c in case.candidates],
            }
        )
    return exported


def build_synthetic_ttp_fixtures(
    *,
    subtechnique_of_policy: str = DEFAULT_SUBTECHNIQUE_OF_POLICY,
) -> tuple[TTPCompetitionCase, ...]:
    """Return offline synthetic cases covering all competition types and policies.

    These fixtures never invoke a live LLM (``real_llm_executed=False``).
    """
    policy = _validate_policy(subtechnique_of_policy)
    return (
        TTPCompetitionCase(
            case_id="ttp-01-generic-quote-parent",
            doc_id="syn-doc-01",
            chunk_id="c01",
            source_text=(
                "The adversary executed a script on the compromised endpoint during initial access."
            ),
            gold_id="T1059",
            proposed_id="T1059.001",
            proposed_quote="The adversary executed a script on the compromised endpoint",
            candidates=(
                CandidateTraceEntry(
                    technique_id="T1059.001",
                    name="PowerShell",
                    domain="enterprise",
                    parent_id="T1059",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=1,
                    score=0.81,
                    discriminating_terms=("powershell", "encodedcommand"),
                    is_gold=False,
                ),
                CandidateTraceEntry(
                    technique_id="T1059",
                    name="Command and Scripting Interpreter",
                    domain="enterprise",
                    parent_id="T1059",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=2,
                    score=0.79,
                    discriminating_terms=("script", "interpreter"),
                    is_gold=True,
                ),
                CandidateTraceEntry(
                    technique_id="T1059.003",
                    name="Windows Command Shell",
                    domain="enterprise",
                    parent_id="T1059",
                    status=CANDIDATE_OMITTED,
                    reason="prompt_budget_trimmed_981",
                    rank=41,
                    score=0.44,
                    discriminating_terms=("cmd.exe", "batch"),
                    is_gold=False,
                ),
            ),
            subtechnique_of_policy=policy,
            notes="Generic quote supports parent T1059, not PowerShell sub-technique T1059.001.",
        ),
        TTPCompetitionCase(
            case_id="ttp-02-explicit-subtechnique-detail",
            doc_id="syn-doc-02",
            chunk_id="c01",
            source_text=(
                "The loader invoked PowerShell with -EncodedCommand to download the second-stage payload."
            ),
            gold_id="T1059.001",
            proposed_id="T1059.001",
            proposed_quote="invoked PowerShell with -EncodedCommand to download the second-stage payload",
            candidates=(
                CandidateTraceEntry(
                    technique_id="T1059.001",
                    name="PowerShell",
                    domain="enterprise",
                    parent_id="T1059",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=1,
                    score=0.93,
                    discriminating_terms=("powershell", "-encodedcommand"),
                    is_gold=True,
                ),
                CandidateTraceEntry(
                    technique_id="T1059",
                    name="Command and Scripting Interpreter",
                    domain="enterprise",
                    parent_id="T1059",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=2,
                    score=0.76,
                    discriminating_terms=("script",),
                    is_gold=False,
                ),
                CandidateTraceEntry(
                    technique_id="T1059.005",
                    name="Visual Basic",
                    domain="enterprise",
                    parent_id="T1059",
                    status=CANDIDATE_PROPOSED,
                    reason="retrieval_proposed_sibling",
                    rank=8,
                    score=0.51,
                    discriminating_terms=("vbscript", "wscript"),
                    is_gold=False,
                ),
            ),
            subtechnique_of_policy=policy,
            notes="Discriminating PowerShell terms are verified in source text and should be retained.",
        ),
        TTPCompetitionCase(
            case_id="ttp-03-sibling-techniques-verified",
            doc_id="syn-doc-03",
            chunk_id="c02",
            source_text=(
                "Persistence was achieved by creating a value under "
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run."
            ),
            gold_id="T1547.001",
            proposed_id="T1547.001",
            proposed_quote="creating a value under HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            candidates=(
                CandidateTraceEntry(
                    technique_id="T1547.001",
                    name="Registry Run Keys / Startup Folder",
                    domain="enterprise",
                    parent_id="T1547",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=1,
                    score=0.91,
                    discriminating_terms=("hkcu", "currentversion\\run"),
                    is_gold=True,
                ),
                CandidateTraceEntry(
                    technique_id="T1547.004",
                    name="Winlogon Helper DLL",
                    domain="enterprise",
                    parent_id="T1547",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=2,
                    score=0.68,
                    discriminating_terms=("winlogon", "userinit"),
                    is_gold=False,
                ),
                CandidateTraceEntry(
                    technique_id="T1547.009",
                    name="Shortcut Modification",
                    domain="enterprise",
                    parent_id="T1547",
                    status=CANDIDATE_OMITTED,
                    reason="retrieval_cap_40",
                    rank=43,
                    score=0.39,
                    discriminating_terms=("lnk", "shortcut"),
                    is_gold=False,
                ),
            ),
            subtechnique_of_policy=policy,
            notes="Two competing sibling sub-techniques where quote cleanly supports T1547.001.",
        ),
        TTPCompetitionCase(
            case_id="ttp-04-sibling-techniques-unverified-detail",
            doc_id="syn-doc-04",
            chunk_id="c01",
            source_text=(
                "The operator established persistence on the Windows workstation after lateral movement."
            ),
            gold_id="T1547.001",
            proposed_id="T1547.004",
            proposed_quote="established persistence via Winlogon registry key",
            candidates=(
                CandidateTraceEntry(
                    technique_id="T1547.004",
                    name="Winlogon Helper DLL",
                    domain="enterprise",
                    parent_id="T1547",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=1,
                    score=0.64,
                    discriminating_terms=("winlogon",),
                    is_gold=False,
                ),
                CandidateTraceEntry(
                    technique_id="T1547.001",
                    name="Registry Run Keys / Startup Folder",
                    domain="enterprise",
                    parent_id="T1547",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=2,
                    score=0.63,
                    discriminating_terms=("run key", "startup folder"),
                    is_gold=True,
                ),
            ),
            subtechnique_of_policy=policy,
            notes="Fabricated Winlogon detail fails exact source span verification.",
        ),
        TTPCompetitionCase(
            case_id="ttp-05-cross-domain-enterprise-vs-ics",
            doc_id="syn-doc-05",
            chunk_id="c03",
            source_text=(
                "Attackers sent crafted SMB packets across the corporate IT workstation subnet "
                "to pivot to the file server."
            ),
            gold_id="T1021.002",
            proposed_id="T1021.002",
            proposed_quote="sent crafted SMB packets across the corporate IT workstation subnet",
            candidates=(
                CandidateTraceEntry(
                    technique_id="T1021.002",
                    name="SMB/Windows Admin Shares",
                    domain="enterprise",
                    parent_id="T1021",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=1,
                    score=0.87,
                    discriminating_terms=("smb", "workstation"),
                    is_gold=True,
                ),
                CandidateTraceEntry(
                    technique_id="T0886",
                    name="Remote Services",
                    domain="ics",
                    parent_id="T0886",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=2,
                    score=0.66,
                    discriminating_terms=("plc", "controller"),
                    is_gold=False,
                ),
                CandidateTraceEntry(
                    technique_id="T1021",
                    name="Remote Services",
                    domain="enterprise",
                    parent_id="T1021",
                    status=CANDIDATE_OMITTED,
                    reason="prompt_budget_trimmed_981",
                    rank=45,
                    score=0.41,
                    discriminating_terms=("remote services",),
                    is_gold=False,
                ),
            ),
            subtechnique_of_policy=policy,
            notes="Cross-domain competition between enterprise T1021.002 and ICS T0886.",
        ),
        TTPCompetitionCase(
            case_id="ttp-06-explicit-attack-id-cited",
            doc_id="syn-doc-06",
            chunk_id="c01",
            source_text=(
                "The advisory maps this scheduled-task execution behavior directly to T1053.005."
            ),
            gold_id="T1053.005",
            proposed_id="T1053.005",
            proposed_quote="maps this scheduled-task execution behavior directly to T1053.005",
            candidates=(
                CandidateTraceEntry(
                    technique_id="T1053.005",
                    name="Scheduled Task",
                    domain="enterprise",
                    parent_id="T1053",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=1,
                    score=0.96,
                    discriminating_terms=("scheduled-task", "t1053.005"),
                    is_gold=True,
                    explicitly_cited_in_text=True,
                ),
                CandidateTraceEntry(
                    technique_id="T1053",
                    name="Scheduled Task/Job",
                    domain="enterprise",
                    parent_id="T1053",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=2,
                    score=0.72,
                    discriminating_terms=("scheduled",),
                    is_gold=False,
                ),
            ),
            explicit_attack_ids=("T1053.005",),
            subtechnique_of_policy=policy,
            notes="Explicitly cited ATT&CK ID T1053.005 is preserved across every arm.",
        ),
        TTPCompetitionCase(
            case_id="ttp-07-no-relevant-candidate",
            doc_id="syn-doc-07",
            chunk_id="c01",
            source_text=(
                "The quarterly financial report highlights improved revenue and unchanged staffing forecasts."
            ),
            gold_id=None,
            proposed_id="T1566.001",
            proposed_quote="quarterly financial report highlights improved revenue",
            candidates=(
                CandidateTraceEntry(
                    technique_id="T1566.001",
                    name="Spearphishing Attachment",
                    domain="enterprise",
                    parent_id="T1566",
                    status=CANDIDATE_PRESENTED,
                    reason="retrieved_and_presented",
                    rank=1,
                    score=0.47,
                    discriminating_terms=("phishing", "attachment"),
                    is_gold=False,
                ),
                CandidateTraceEntry(
                    technique_id="T1204.002",
                    name="Malicious File",
                    domain="enterprise",
                    parent_id="T1204",
                    status=CANDIDATE_OMITTED,
                    reason="low_rank",
                    rank=42,
                    score=0.31,
                    discriminating_terms=("malicious file",),
                    is_gold=False,
                ),
            ),
            subtechnique_of_policy=policy,
            notes="Irrelevant passage where no gold technique exists; should route to review.",
        ),
    )


def _parse_candidate(raw: Any, case_id: str, idx: int) -> CandidateTraceEntry:
    """Parse and validate a candidate trace object from JSON."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"case {case_id!r} candidate[{idx}] must be an object")
    tid = _norm_id(raw.get("technique_id"))
    if not tid:
        raise ValueError(f"case {case_id!r} candidate[{idx}] is missing technique_id")
    status = str(raw.get("status", "")).strip()
    if status not in _CANDIDATE_STATUS_SET:
        raise ValueError(
            f"case {case_id!r} candidate[{idx}] has invalid status {status!r}; "
            f"expected one of {CANDIDATE_STATUSES}"
        )
    terms_raw = raw.get("discriminating_terms", ())
    if not isinstance(terms_raw, list) and not isinstance(terms_raw, tuple):
        raise ValueError(f"case {case_id!r} candidate[{idx}].discriminating_terms must be a list")
    score_raw = raw.get("score")
    rank_raw = raw.get("rank")
    return CandidateTraceEntry(
        technique_id=tid,
        name=str(raw.get("name", "")).strip(),
        domain=str(raw.get("domain", "enterprise")).strip().lower() or "enterprise",
        parent_id=_norm_id(raw.get("parent_id")) or _parent_id(tid),
        status=status,
        reason=str(raw.get("reason", "")).strip() or "unspecified",
        rank=int(rank_raw) if rank_raw is not None else None,
        score=float(score_raw) if score_raw is not None else None,
        discriminating_terms=tuple(str(t).strip() for t in terms_raw if str(t).strip()),
        is_gold=bool(raw.get("is_gold", False)),
        explicitly_cited_in_text=bool(raw.get("explicitly_cited_in_text", False)),
    )


def _parse_case(raw: Any, idx: int, default_policy: str) -> TTPCompetitionCase:
    """Parse and validate one evaluation case object from JSON."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"cases[{idx}] must be an object")
    case_id = str(raw.get("case_id", "")).strip()
    if not case_id:
        raise ValueError(f"cases[{idx}] is missing non-empty case_id")
    source_text = raw.get("source_text")
    if not isinstance(source_text, str):
        raise ValueError(f"case {case_id!r} source_text must be a string")
    candidates_raw = raw.get("candidates", [])
    if not isinstance(candidates_raw, list):
        raise ValueError(f"case {case_id!r} candidates must be a list")
    policy = _validate_policy(str(raw.get("subtechnique_of_policy", default_policy)))
    explicit_raw = raw.get("explicit_attack_ids", [])
    if not isinstance(explicit_raw, list):
        raise ValueError(f"case {case_id!r} explicit_attack_ids must be a list")
    gold_raw = raw.get("gold_id")
    proposed_raw = raw.get("proposed_id")
    return TTPCompetitionCase(
        case_id=case_id,
        doc_id=str(raw.get("doc_id", case_id)).strip() or case_id,
        chunk_id=str(raw.get("chunk_id", "c01")).strip() or "c01",
        source_text=source_text,
        gold_id=_norm_id(gold_raw) if gold_raw else None,
        proposed_id=_norm_id(proposed_raw) if proposed_raw else None,
        proposed_quote=str(raw.get("proposed_quote", "")),
        candidates=tuple(_parse_candidate(c, case_id, c_idx) for c_idx, c in enumerate(candidates_raw)),
        explicit_attack_ids=tuple(_norm_id(x) for x in explicit_raw if _norm_id(x)),
        subtechnique_of_policy=policy,
        subtechnique_of_emitted=False,
        baseline_extra_calls=int(raw.get("baseline_extra_calls", 0)),
        parent_fallback_extra_calls=int(raw.get("parent_fallback_extra_calls", 0)),
        quote_detail_extra_calls=int(raw.get("quote_detail_extra_calls", 0)),
        notes=str(raw.get("notes", "")),
    )


def load_ttp_eval_input(
    path: str | Path,
) -> tuple[tuple[TTPCompetitionCase, ...], dict[str, Any]]:
    """Load and validate an archived JSON evaluation payload from ``path``."""
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"input file does not exist: {target}")
    size = target.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds MAX_INPUT_BYTES ({size} > {MAX_INPUT_BYTES}): {target}")
    raw_text = target.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    if not isinstance(payload, Mapping):
        raise ValueError("input JSON root must be an object")
    cases_raw = payload.get("cases")
    if not isinstance(cases_raw, list):
        raise ValueError("input JSON must contain a 'cases' list")
    default_policy = _validate_policy(
        str(payload.get("subtechnique_of_policy", DEFAULT_SUBTECHNIQUE_OF_POLICY))
    )
    cases = tuple(_parse_case(item, idx, default_policy) for idx, item in enumerate(cases_raw))
    meta = {
        "source": EVALUATION_SOURCE_ARCHIVE,
        "dataset_version": str(payload.get("dataset_version", target.name)),
        "real_llm_executed": bool(payload.get("real_llm_executed", False)),
        "subtechnique_of_policy": default_policy,
    }
    return cases, meta


def evaluate_ttp_discrimination(
    input_path: str | Path | None = None,
    *,
    cases: Sequence[TTPCompetitionCase] | None = None,
    subtechnique_of_policy: str = DEFAULT_SUBTECHNIQUE_OF_POLICY,
) -> TTPDiscriminationReport:
    """Run the offline ATT&CK competing-technique quote-discrimination evaluation."""
    if input_path is not None and cases is not None:
        raise ValueError("pass either input_path or cases, not both")

    policy = _validate_policy(subtechnique_of_policy)
    if input_path is not None:
        eval_cases, meta = load_ttp_eval_input(input_path)
        source = meta["source"]
        dataset_version = meta["dataset_version"]
        real_llm_executed = meta["real_llm_executed"]
        policy = meta["subtechnique_of_policy"]
    elif cases is not None:
        eval_cases = tuple(cases)
        source = EVALUATION_SOURCE_ARCHIVE
        dataset_version = "custom-cases"
        real_llm_executed = False
    else:
        eval_cases = build_synthetic_ttp_fixtures(subtechnique_of_policy=policy)
        source = EVALUATION_SOURCE_SYNTHETIC
        dataset_version = DEFAULT_SYNTHETIC_DATASET_VERSION
        real_llm_executed = False

    cases_by_id = {case.case_id: case for case in eval_cases}
    competition_counter: Counter[str] = Counter()
    trace_summary: Counter[str] = Counter(
        {
            CANDIDATE_PROPOSED: 0,
            CANDIDATE_PRESENTED: 0,
            CANDIDATE_OMITTED: 0,
            "gold_presented": 0,
            "gold_omitted": 0,
        }
    )
    gold_retrieved_among_competing = 0

    all_decisions: list[CaseArmDecision] = []
    decisions_by_arm: dict[str, list[CaseArmDecision]] = {arm: [] for arm in SELECTION_ARMS}

    for case in eval_cases:
        competition_type = classify_competition(case)
        competition_counter[competition_type] += 1
        if case.gold_retrieved_among_competing:
            gold_retrieved_among_competing += 1

        gold_norm = _norm_id(case.gold_id) if case.gold_id else None
        for entry in case.candidates:
            trace_summary[entry.status] += 1
            is_gold_entry = entry.is_gold or (gold_norm is not None and _norm_id(entry.technique_id) == gold_norm)
            if is_gold_entry and entry.status == CANDIDATE_PRESENTED:
                trace_summary["gold_presented"] += 1
            elif is_gold_entry and entry.status == CANDIDATE_OMITTED:
                trace_summary["gold_omitted"] += 1

        proposed_entry = _find_candidate(case, case.proposed_id)
        disc_terms = proposed_entry.discriminating_terms if proposed_entry is not None else ()
        quote_verif = verify_quote_span(
            case.source_text,
            case.proposed_quote,
            discriminating_terms=disc_terms,
        )

        baseline_decision = _evaluate_arm_case(
            case,
            ARM_BASELINE_CURRENT,
            baseline_selected_id=_norm_id(case.proposed_id) if case.proposed_id else None,
            quote_verification=quote_verif,
            competition_type=competition_type,
        )
        all_decisions.append(baseline_decision)
        decisions_by_arm[ARM_BASELINE_CURRENT].append(baseline_decision)

        for arm in (ARM_PARENT_FALLBACK_1178, ARM_QUOTE_DISCRIMINATING_DETAIL):
            decision = _evaluate_arm_case(
                case,
                arm,
                baseline_selected_id=baseline_decision.selected_id,
                quote_verification=quote_verif,
                competition_type=competition_type,
            )
            all_decisions.append(decision)
            decisions_by_arm[arm].append(decision)

    competition_counts = {ctype: int(competition_counter.get(ctype, 0)) for ctype in COMPETITION_TYPES}
    arm_metrics = {
        arm: _compute_arm_metrics(arm, decisions_by_arm[arm], cases_by_id)
        for arm in SELECTION_ARMS
    }

    return TTPDiscriminationReport(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        source=source,
        dataset_version=dataset_version,
        real_llm_executed=real_llm_executed,
        subtechnique_of_policy=policy,
        total_cases=len(eval_cases),
        competition_counts=competition_counts,
        candidate_trace_summary=dict(trace_summary),
        gold_retrieved_among_competing_count=gold_retrieved_among_competing,
        arm_metrics=arm_metrics,
        case_decisions=tuple(all_decisions),
        cases=eval_cases,
        limitations=DEFAULT_LIMITATIONS,
    )


def render_markdown_report(report: TTPDiscriminationReport) -> str:
    """Render ``report`` as a concise Markdown summary table."""
    lines: list[str] = [
        "# ATT&CK Competing-Technique Quote Discrimination Report (#1409)",
        "",
        f"- Source: `{report.source}` (`dataset_version={report.dataset_version}`)",
        f"- `real_llm_executed`: `{str(report.real_llm_executed).lower()}`",
        f"- `subtechnique_of_policy`: `{report.subtechnique_of_policy}` (decoupled from parent fallback)",
        (
            f"- Total cases: `{report.total_cases}` "
            f"(gold retrieved among competing: `{report.gold_retrieved_among_competing_count}`)"
        ),
        "",
        "## Competition breakdown",
        "",
        "| Competition type | Cases |",
        "|---|---:|",
    ]
    for ctype in COMPETITION_TYPES:
        lines.append(f"| `{ctype}` | {report.competition_counts.get(ctype, 0)} |")

    ts = report.candidate_trace_summary
    lines.extend(
        [
            "",
            "## Candidate trace summary (#981)",
            "",
            "| Proposed | Presented | Omitted | Gold presented | Gold omitted |",
            "|---:|---:|---:|---:|---:|",
            f"| {ts.get(CANDIDATE_PROPOSED, 0)} | {ts.get(CANDIDATE_PRESENTED, 0)} "
            f"| {ts.get(CANDIDATE_OMITTED, 0)} | {ts.get('gold_presented', 0)} | {ts.get('gold_omitted', 0)} |",
            "",
            "## Selection arm comparison",
            "",
            (
                "| Arm | Direct quote support | Exact ID accuracy | Parent recall "
                "| Lost correct subs | Needs review | Extra calls | Explicit IDs kept |"
            ),
            "|---|---|---|---|---:|---:|---:|---|",
        ]
    )

    for arm in SELECTION_ARMS:
        m = report.arm_metrics[arm]
        dq_str = _format_rate(
            m.direct_quote_support_rate,
            m.direct_quote_support_count,
            m.direct_quote_support_denominator,
        )
        lines.append(
            f"| `{arm}` "
            f"| {dq_str} "
            f"| {_format_rate(m.exact_id_accuracy, m.exact_id_correct_count, m.exact_id_denominator)} "
            f"| {_format_rate(m.parent_recall, m.parent_recall_count, m.parent_recall_denominator)} "
            f"| {m.lost_correct_subtechniques}/{m.lost_correct_subtechniques_denominator} "
            f"| {m.needs_review_count} "
            f"| {m.extra_calls} "
            f"| {m.explicit_ids_preserved_count}/{m.explicit_ids_denominator} |"
        )

    lines.extend(
        [
            "",
            "## Limitations",
            "",
        ]
    )
    for note in report.limitations:
        lines.append(f"- {note}")

    return "\n".join(lines) + "\n"
