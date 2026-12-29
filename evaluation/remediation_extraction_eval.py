# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for remediation extraction (#1399).

Models the gap observed in CTIParsor 1.1.0 release bundles
(``inhouse-rel-1.1.0-b60d6d07``), where 242 ``course-of-action`` objects exist
yet 0 appear as an endpoint of any ``mitigates`` or ``remediates`` relationship.

The harness is pure-stdlib, deterministic, and offline: it executes no live LLM
calls and modifies no production code. It compares two evaluation arms on the
same input scenarios:

- ``baseline_stage4_current``: mirrors current Stage 3/4 behavior (bare
  ``course_of_action`` strings without verbatim quotes, status polarity, or
  ``coa:``-prefix-aware lookup), reproducing ``resolution_failure`` when a
  relationship references a ``course-of-action`` registered only under
  ``coa:<lower>`` (``pipeline/stage4_stix_mapping.py`` lines 1699/1706 vs 1163).
- ``guarded_remediation_extraction``: enforces verbatim quote and character
  span verification, status classification (``recommendation`` vs
  ``already_applied_measure`` vs ``negated_recommendation``), duplicate merging
  across passages preserving all verified quotes, exact STIX 2.1
  ``course-of-action`` relationship direction/target validation (aligned with
  ``pipeline/stix_rel_spec.py``), ``coa:``-prefix-aware resolution,
  no-proximity cross-link prevention, generic-advice non-fabrication, and
  ambiguous target routing to analyst review.
"""
from __future__ import annotations

import json
import random
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

EVALUATION_ISSUE = 1399
EVALUATION_SOURCE = "synthetic_offline_fixture"
ARM_BASELINE = "baseline_stage4_current"
ARM_GUARDED = "guarded_remediation_extraction"

# Action status taxonomy distinguishing actionable recommendations from
# already-applied historical measures and negated advice.
STATUS_RECOMMENDATION = "recommendation"
STATUS_ALREADY_APPLIED = "already_applied_measure"
STATUS_NEGATED = "negated_recommendation"
VALID_ACTION_STATUSES: frozenset[str] = frozenset({
    STATUS_RECOMMENDATION,
    STATUS_ALREADY_APPLIED,
    STATUS_NEGATED,
})

# Stage-by-stage loss-cause taxonomy for tracing sentence -> CoA -> target link.
LOSS_TARGET_ABSENT = "target_absent_from_text"
LOSS_MODEL_OMISSION = "model_omission"
LOSS_VALIDATION_REJECTED = "validation_rejected"
LOSS_RESOLUTION_FAILURE = "resolution_failure"
LOSS_AMBIGUOUS_REVIEW = "ambiguous_review"
LOSS_LINKED = "linked"
LOSS_CAUSES: tuple[str, ...] = (
    LOSS_TARGET_ABSENT,
    LOSS_MODEL_OMISSION,
    LOSS_VALIDATION_REJECTED,
    LOSS_RESOLUTION_FAILURE,
    LOSS_LINKED,
)

# STIX 2.1 suggested forward relationships for course-of-action, mirroring
# pipeline/stix_rel_spec.py (_SUGGESTED["course-of-action"]).
COA_SUGGESTED_TARGETS: dict[str, frozenset[str]] = {
    "investigates": frozenset({"indicator"}),
    "mitigates": frozenset({
        "attack-pattern",
        "indicator",
        "malware",
        "tool",
        "vulnerability",
    }),
    "remediates": frozenset({"malware", "vulnerability"}),
}

# Remediation verbs evaluated for target-link fidelity.
REMEDIATION_VERBS: frozenset[str] = frozenset({"mitigates", "remediates", "investigates"})

# Regex cues for deterministic offline status classification.
_NEGATED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bdo\s+not\b", re.IGNORECASE),
    re.compile(r"\bdon't\b", re.IGNORECASE),
    re.compile(r"\bshould\s+not\b", re.IGNORECASE),
    re.compile(r"\bmust\s+not\b", re.IGNORECASE),
    re.compile(r"\bavoid\b", re.IGNORECASE),
    re.compile(r"\bnot\s+recommended\b", re.IGNORECASE),
    re.compile(r"\bnever\s+(?:disable|enable|apply|deploy|run|use)\b", re.IGNORECASE),
    re.compile(r"\bne\s+pas\b", re.IGNORECASE),
    re.compile(r"\bn'est\s+pas\s+recommand[eé]\b", re.IGNORECASE),
)

_APPLIED_VERBS = (
    r"(?:patched|applied|deployed|enabled|implemented|"
    r"blocked|isolated|updated|rotated|remediated)"
)
_ALREADY_APPLIED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(rf"\balready\s+{_APPLIED_VERBS}\b", re.IGNORECASE),
    re.compile(rf"\bwas\s+{_APPLIED_VERBS}\b", re.IGNORECASE),
    re.compile(rf"\bwere\s+{_APPLIED_VERBS}\b", re.IGNORECASE),
    re.compile(r"\bhas\s+already\s+been\b", re.IGNORECASE),
    re.compile(r"\bhave\s+already\s+been\b", re.IGNORECASE),
    re.compile(r"\bd[eé]j[aà]\s+(?:appliqu[eé]|corrig[eé]|d[eé]ploy[eé]|activ[eé])\b", re.IGNORECASE),
    re.compile(r"\ba\s+[eé]t[eé]\s+(?:appliqu[eé]|corrig[eé]|d[eé]ploy[eé]|activ[eé])\b", re.IGNORECASE),
)

_WHITESPACE_RE = re.compile(r"\s+")


def normalize_label(label: str) -> str:
    """Normalize an action label or entity reference for deterministic lookup."""
    return _WHITESPACE_RE.sub(" ", label.strip().lower())


def classify_action_status(quote: str, declared_status: str | None = None) -> str:
    """Classify an extracted action quote as recommendation, applied, or negated.

    Negated cues take precedence over already-applied cues, and explicit
    declared statuses are respected only when valid and consistent with the
    quote text.
    """
    if any(pat.search(quote) for pat in _NEGATED_PATTERNS):
        return STATUS_NEGATED
    if any(pat.search(quote) for pat in _ALREADY_APPLIED_PATTERNS):
        return STATUS_ALREADY_APPLIED
    if declared_status in VALID_ACTION_STATUSES:
        return declared_status
    return STATUS_RECOMMENDATION


def verify_quote_span(text: str, quote: str, span_start: int | None, span_end: int | None) -> bool:
    """Verify that a verbatim quote matches the exact character span in source text."""
    if not quote or span_start is None or span_end is None:
        return False
    if span_start < 0 or span_end <= span_start or span_end > len(text):
        return False
    return text[span_start:span_end] == quote


def validate_coa_relationship(
    source_type: str,
    relationship_type: str,
    target_type: str,
) -> tuple[bool, str]:
    """Validate direction and endpoint types for a course-of-action relationship.

    Mirrors ``pipeline/stix_rel_spec.py`` suggested relationships for
    ``course-of-action``. Returns ``(is_valid, reason)``.
    """
    src = (source_type or "").strip().lower()
    verb = (relationship_type or "").strip().lower()
    tgt = (target_type or "").strip().lower()

    if tgt == "course-of-action" and src != "course-of-action":
        return False, "invalid_reverse_direction"
    if src != "course-of-action":
        return False, "source_not_course_of_action"
    allowed_targets = COA_SUGGESTED_TARGETS.get(verb)
    if allowed_targets is None:
        return False, "unsupported_remediation_verb"
    if tgt not in allowed_targets:
        return False, "disallowed_target_type"
    return True, "valid"


def _safe_div(num: int | float, den: int | float) -> float:
    """Divide numerator by denominator, returning 0.0 when denominator is zero."""
    if den == 0:
        return 0.0
    return float(num) / float(den)


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    """Compute precision, recall, and F1 rounded to four decimal places."""
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    return round(precision, 4), round(recall, 4), round(f1, 4)


def _make_span(text: str, quote: str) -> tuple[int, int]:
    """Find the exact first character span of a quote inside synthetic fixture text."""
    idx = text.find(quote)
    if idx < 0:
        raise ValueError(f"fixture quote not found in text: {quote!r}")
    return idx, idx + len(quote)


def _contains_whole_term(haystack: str, term: str) -> bool:
    """Check case-insensitive whole-term presence without regex backtracking traps."""
    low_term = term.strip().lower()
    if not low_term:
        return False
    low_hay = haystack.lower()
    start = 0
    while True:
        idx = low_hay.find(low_term, start)
        if idx < 0:
            return False
        left_ok = idx == 0 or not low_hay[idx - 1].isalnum()
        right_idx = idx + len(low_term)
        right_ok = right_idx == len(low_hay) or not low_hay[right_idx].isalnum()
        if left_ok and right_ok:
            return True
        start = idx + 1


@dataclass(frozen=True)
class QuoteEvidence:
    """A verbatim source quote and its verified character offsets."""

    quote: str
    span_start: int
    span_end: int
    passage_id: str = "p1"
    verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize quote evidence to a JSON-compatible dictionary."""
        return {
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "passage_id": self.passage_id,
            "verified": self.verified,
        }


@dataclass(frozen=True)
class TargetEntity:
    """A known STIX target entity available during Stage 4 resolution."""

    entity_id: str
    name: str
    stix_type: str
    aliases: tuple[str, ...] = ()

    def lookup_keys(self) -> tuple[str, ...]:
        """Return normalized lookup keys for name and aliases."""
        keys = [normalize_label(self.name)]
        for alias in self.aliases:
            norm = normalize_label(alias)
            if norm and norm not in keys:
                keys.append(norm)
        return tuple(keys)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the target entity to a JSON-compatible dictionary."""
        return {
            "entity_id": self.entity_id,
            "name": self.name,
            "stix_type": self.stix_type,
            "aliases": list(self.aliases),
        }


@dataclass(frozen=True)
class CandidateAction:
    """A remediation action candidate produced by an extraction stage."""

    candidate_id: str
    label: str
    quote: str
    span_start: int | None
    span_end: int | None
    passage_id: str = "p1"
    declared_status: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the candidate action to a JSON-compatible dictionary."""
        return {
            "candidate_id": self.candidate_id,
            "label": self.label,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "passage_id": self.passage_id,
            "declared_status": self.declared_status,
        }


@dataclass(frozen=True)
class CandidateLink:
    """A candidate relationship touching a course-of-action object."""

    link_id: str
    source_ref: str
    source_type: str
    relationship_type: str
    target_ref: str
    target_type: str
    quote: str
    span_start: int | None
    span_end: int | None
    explicit_binding: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize the candidate link to a JSON-compatible dictionary."""
        return {
            "link_id": self.link_id,
            "source_ref": self.source_ref,
            "source_type": self.source_type,
            "relationship_type": self.relationship_type,
            "target_ref": self.target_ref,
            "target_type": self.target_type,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "explicit_binding": self.explicit_binding,
        }


@dataclass(frozen=True)
class GoldAction:
    """Expected ground-truth remediation action for scoring."""

    label: str
    expected_status: str
    expected_quote_count: int = 1
    target_in_text: bool = False
    expected_targets: tuple[tuple[str, str], ...] = ()  # (verb, target_entity_id)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the gold action specification to a JSON-compatible dictionary."""
        return {
            "label": self.label,
            "expected_status": self.expected_status,
            "expected_quote_count": self.expected_quote_count,
            "target_in_text": self.target_in_text,
            "expected_targets": [
                {"relationship_type": verb, "target_id": tid}
                for verb, tid in self.expected_targets
            ],
        }


@dataclass(frozen=True)
class RemediationScenario:
    """A self-contained offline evaluation scenario."""

    scenario_id: str
    description: str
    text: str
    targets: tuple[TargetEntity, ...]
    candidate_actions: tuple[CandidateAction, ...]
    candidate_links: tuple[CandidateLink, ...]
    gold_actions: tuple[GoldAction, ...]
    expected_review_links: int = 0
    expected_loss_causes: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scenario to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "description": self.description,
            "text": self.text,
            "targets": [t.to_dict() for t in self.targets],
            "candidate_actions": [a.to_dict() for a in self.candidate_actions],
            "candidate_links": [lnk.to_dict() for lnk in self.candidate_links],
            "gold_actions": [g.to_dict() for g in self.gold_actions],
            "expected_review_links": self.expected_review_links,
            "expected_loss_causes": list(self.expected_loss_causes),
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class ResolvedAction:
    """A canonical course-of-action record after deduplication and verification."""

    coa_id: str
    label: str
    status: str
    quotes: tuple[QuoteEvidence, ...]
    merged_count: int = 1

    def to_dict(self) -> dict[str, Any]:
        """Serialize the resolved action to a JSON-compatible dictionary."""
        return {
            "coa_id": self.coa_id,
            "label": self.label,
            "status": self.status,
            "quotes": [q.to_dict() for q in self.quotes],
            "merged_count": self.merged_count,
        }


@dataclass(frozen=True)
class TraceRecord:
    """Stage-by-stage trace entry for one gold or candidate remediation link."""

    scenario_id: str
    action_label: str
    relationship_type: str | None
    target_ref: str | None
    stage: str
    cause: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the trace record to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "action_label": self.action_label,
            "relationship_type": self.relationship_type,
            "target_ref": self.target_ref,
            "stage": self.stage,
            "cause": self.cause,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class LinkedEdge:
    """A validated course-of-action relationship emitted by an evaluation arm."""

    coa_id: str
    action_label: str
    relationship_type: str
    target_id: str
    target_type: str
    quote: str
    span_start: int
    span_end: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the emitted link to a JSON-compatible dictionary."""
        return {
            "coa_id": self.coa_id,
            "action_label": self.action_label,
            "relationship_type": self.relationship_type,
            "target_id": self.target_id,
            "target_type": self.target_type,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
        }


@dataclass(frozen=True)
class ArmScenarioResult:
    """Per-scenario evaluation output for a single arm."""

    scenario_id: str
    arm_name: str
    actions: tuple[ResolvedAction, ...]
    links: tuple[LinkedEdge, ...]
    review_queue: tuple[TraceRecord, ...]
    traces: tuple[TraceRecord, ...]
    rejected_actions: tuple[str, ...]
    duplicate_merges: int
    cross_link_errors: int
    fabricated_generic_links: int
    action_tp: int
    action_fp: int
    action_fn: int
    status_correct: int
    status_total: int
    verified_quotes: int
    total_quotes: int
    link_tp: int
    link_fp: int
    link_fn: int
    gold_target_available: int
    gold_actions_total: int
    loss_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the per-scenario arm result to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "arm_name": self.arm_name,
            "actions": [a.to_dict() for a in self.actions],
            "links": [lnk.to_dict() for lnk in self.links],
            "review_queue": [r.to_dict() for r in self.review_queue],
            "traces": [t.to_dict() for t in self.traces],
            "rejected_actions": list(self.rejected_actions),
            "duplicate_merges": self.duplicate_merges,
            "cross_link_errors": self.cross_link_errors,
            "fabricated_generic_links": self.fabricated_generic_links,
            "action_tp": self.action_tp,
            "action_fp": self.action_fp,
            "action_fn": self.action_fn,
            "status_correct": self.status_correct,
            "status_total": self.status_total,
            "verified_quotes": self.verified_quotes,
            "total_quotes": self.total_quotes,
            "link_tp": self.link_tp,
            "link_fp": self.link_fp,
            "link_fn": self.link_fn,
            "gold_target_available": self.gold_target_available,
            "gold_actions_total": self.gold_actions_total,
            "loss_counts": dict(self.loss_counts),
        }


@dataclass(frozen=True)
class ArmMetrics:
    """Aggregated evaluation metrics for one arm across all scenarios."""

    arm_name: str
    scenario_count: int
    action_precision: float
    action_recall: float
    action_f1: float
    action_tp: int
    action_fp: int
    action_fn: int
    quote_verification_rate: float
    verified_quotes: int
    total_quotes: int
    status_accuracy: float
    status_correct: int
    status_total: int
    target_availability_rate: float
    gold_target_available: int
    gold_actions_total: int
    link_precision: float
    link_recall: float
    link_f1: float
    link_tp: int
    link_fp: int
    link_fn: int
    cross_link_errors: int
    fabricated_generic_links: int
    duplicate_actions_merged: int
    ambiguous_routed_to_review: int
    loss_breakdown: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize aggregated arm metrics to a JSON-compatible dictionary."""
        return {
            "arm_name": self.arm_name,
            "scenario_count": self.scenario_count,
            "action_precision": self.action_precision,
            "action_recall": self.action_recall,
            "action_f1": self.action_f1,
            "action_tp": self.action_tp,
            "action_fp": self.action_fp,
            "action_fn": self.action_fn,
            "quote_verification_rate": self.quote_verification_rate,
            "verified_quotes": self.verified_quotes,
            "total_quotes": self.total_quotes,
            "status_accuracy": self.status_accuracy,
            "status_correct": self.status_correct,
            "status_total": self.status_total,
            "target_availability_rate": self.target_availability_rate,
            "gold_target_available": self.gold_target_available,
            "gold_actions_total": self.gold_actions_total,
            "link_precision": self.link_precision,
            "link_recall": self.link_recall,
            "link_f1": self.link_f1,
            "link_tp": self.link_tp,
            "link_fp": self.link_fp,
            "link_fn": self.link_fn,
            "cross_link_errors": self.cross_link_errors,
            "fabricated_generic_links": self.fabricated_generic_links,
            "duplicate_actions_merged": self.duplicate_actions_merged,
            "ambiguous_routed_to_review": self.ambiguous_routed_to_review,
            "loss_breakdown": dict(self.loss_breakdown),
        }


@dataclass(frozen=True)
class EvaluationReport:
    """Complete offline evaluation report comparing baseline and guarded arms."""

    issue: int
    source: str
    seed: int
    real_llm_executed: bool
    live_pipeline_modified: bool
    scenario_count: int
    determinism_verified: bool
    baseline_metrics: ArmMetrics
    guarded_metrics: ArmMetrics
    baseline_results: tuple[ArmScenarioResult, ...]
    guarded_results: tuple[ArmScenarioResult, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full evaluation report to a JSON-compatible dictionary."""
        return {
            "issue": self.issue,
            "source": self.source,
            "seed": self.seed,
            "real_llm_executed": self.real_llm_executed,
            "live_pipeline_modified": self.live_pipeline_modified,
            "scenario_count": self.scenario_count,
            "determinism_verified": self.determinism_verified,
            "baseline_metrics": self.baseline_metrics.to_dict(),
            "guarded_metrics": self.guarded_metrics.to_dict(),
            "baseline_results": [r.to_dict() for r in self.baseline_results],
            "guarded_results": [r.to_dict() for r in self.guarded_results],
        }


def _build_target_index(targets: tuple[TargetEntity, ...]) -> dict[str, list[TargetEntity]]:
    """Build a normalized lookup index mapping names/aliases to target entities."""
    index: dict[str, list[TargetEntity]] = {}
    for target in targets:
        for key in target.lookup_keys():
            bucket = index.setdefault(key, [])
            if all(existing.entity_id != target.entity_id for existing in bucket):
                bucket.append(target)
    return index


def _build_coa_index(
    actions: list[ResolvedAction],
    *,
    allow_raw_lookup: bool,
) -> dict[str, ResolvedAction]:
    """Build a Stage-4-style CourseOfAction name index.

    When ``allow_raw_lookup`` is ``False``, only ``coa:<lower>`` keys are
    indexed while lookups omit the prefix, reproducing ``pipeline/stage4_stix_mapping.py``
    lines 1699/1706 vs line 1163.
    """
    index: dict[str, ResolvedAction] = {}
    for action in actions:
        norm = normalize_label(action.label)
        index[f"coa:{norm}"] = action
        if allow_raw_lookup:
            index[norm] = action
    return index


def _lookup_coa(
    index: dict[str, ResolvedAction],
    source_ref: str,
    *,
    allow_prefix_fallback: bool,
) -> ResolvedAction | None:
    """Resolve a candidate source reference against the CourseOfAction index."""
    norm = normalize_label(source_ref)
    if allow_prefix_fallback:
        if norm.startswith("coa:"):
            return index.get(norm) or index.get(norm[4:].strip())
        return index.get(f"coa:{norm}") or index.get(norm)
    # Baseline mirrors stage4_stix_mapping.py line 1163: raw candidates(value.lower())
    # without adding the "coa:" prefix. A ref already carrying "coa:" matches, while
    # a plain CourseOfAction name fails to resolve.
    return index.get(norm)


def evaluate_scenario_arm(scenario: RemediationScenario, arm_name: str) -> ArmScenarioResult:
    """Evaluate a single scenario under either the baseline or guarded arm."""
    guarded = arm_name == ARM_GUARDED
    target_index = _build_target_index(scenario.targets)

    # Sort candidates canonically so replay order never affects deduplication.
    ordered_actions = sorted(
        scenario.candidate_actions,
        key=lambda a: (
            normalize_label(a.label),
            a.span_start if a.span_start is not None else -1,
            a.passage_id,
            a.candidate_id,
        ),
    )

    merged_actions: dict[str, ResolvedAction] = {}
    rejected_actions: list[str] = []
    traces: list[TraceRecord] = []
    duplicate_merges = 0
    verified_quotes = 0
    total_quotes = 0

    for cand in ordered_actions:
        norm = normalize_label(cand.label)
        total_quotes += 1
        quote_ok = verify_quote_span(scenario.text, cand.quote, cand.span_start, cand.span_end)
        if guarded:
            if not quote_ok:
                rejected_actions.append(cand.candidate_id)
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=cand.label,
                    relationship_type=None,
                    target_ref=None,
                    stage="action_extraction",
                    cause=LOSS_VALIDATION_REJECTED,
                    detail="quote_span_unverified",
                ))
                continue
            verified_quotes += 1
            status = classify_action_status(cand.quote, cand.declared_status)
            evidence = QuoteEvidence(
                quote=cand.quote,
                span_start=cand.span_start or 0,
                span_end=cand.span_end or 0,
                passage_id=cand.passage_id,
                verified=True,
            )
        else:
            # Baseline Stage 3/4 stores bare strings: no quote verification, no status.
            status = STATUS_RECOMMENDATION
            evidence = QuoteEvidence(
                quote="",
                span_start=0,
                span_end=0,
                passage_id=cand.passage_id,
                verified=False,
            )

        existing = merged_actions.get(norm)
        if existing is not None:
            duplicate_merges += 1
            # Keep all verified quotes when guarded; baseline drops duplicate quotes.
            quotes = existing.quotes + (evidence,) if guarded else existing.quotes
            merged_status = existing.status
            if guarded and existing.status == STATUS_RECOMMENDATION and status != STATUS_RECOMMENDATION:
                merged_status = status
            merged_actions[norm] = ResolvedAction(
                coa_id=existing.coa_id,
                label=existing.label,
                status=merged_status,
                quotes=quotes,
                merged_count=existing.merged_count + 1,
            )
        else:
            coa_id = f"course-of-action--{re.sub(r'[^a-z0-9]+', '-', norm).strip('-')}"
            merged_actions[norm] = ResolvedAction(
                coa_id=coa_id,
                label=cand.label.strip(),
                status=status,
                quotes=(evidence,) if guarded else (),
                merged_count=1,
            )

    resolved_list = sorted(merged_actions.values(), key=lambda a: normalize_label(a.label))
    coa_index = _build_coa_index(resolved_list, allow_raw_lookup=guarded)

    # Index gold actions and expected links for scoring and cross-link detection.
    gold_by_label: dict[str, GoldAction] = {
        normalize_label(g.label): g for g in scenario.gold_actions
    }
    gold_links: set[tuple[str, str, str]] = set()
    generic_gold_labels: set[str] = set()
    for gold in scenario.gold_actions:
        g_norm = normalize_label(gold.label)
        if not gold.target_in_text:
            generic_gold_labels.add(g_norm)
        for verb, tid in gold.expected_targets:
            gold_links.add((g_norm, verb.lower(), tid))

    emitted_links: dict[tuple[str, str, str], LinkedEdge] = {}
    review_queue: list[TraceRecord] = []
    loss_counts: Counter[str] = Counter()
    cross_link_errors = 0
    fabricated_generic_links = 0

    ordered_links = sorted(
        scenario.candidate_links,
        key=lambda lnk: (
            normalize_label(lnk.source_ref),
            lnk.relationship_type.lower(),
            normalize_label(lnk.target_ref),
            lnk.link_id,
        ),
    )

    # Track which gold links had a candidate link attempted.
    attempted_gold_links: set[tuple[str, str, str]] = set()

    for lnk in ordered_links:
        src_is_coa = lnk.source_type.strip().lower() == "course-of-action"
        tgt_is_coa = lnk.target_type.strip().lower() == "course-of-action"
        action_ref = lnk.source_ref if src_is_coa else lnk.target_ref
        action_norm = normalize_label(action_ref)
        if action_norm.startswith("coa:"):
            action_norm = action_norm[4:].strip()
        verb = lnk.relationship_type.strip().lower()

        if guarded:
            # 1. Validate STIX direction and endpoint types first.
            valid_rel, rel_reason = validate_coa_relationship(
                lnk.source_type, verb, lnk.target_type,
            )
            if not valid_rel:
                loss_counts[LOSS_VALIDATION_REJECTED] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=action_ref,
                    relationship_type=verb,
                    target_ref=lnk.target_ref if src_is_coa else lnk.source_ref,
                    stage="stix_validation",
                    cause=LOSS_VALIDATION_REJECTED,
                    detail=rel_reason,
                ))
                continue

            # 2. Enforce explicit binding and verified quote span (NO proximity linking).
            if not lnk.explicit_binding:
                loss_counts[LOSS_VALIDATION_REJECTED] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=action_ref,
                    relationship_type=verb,
                    target_ref=lnk.target_ref,
                    stage="binding_validation",
                    cause=LOSS_VALIDATION_REJECTED,
                    detail="proximity_only_rejected",
                ))
                continue

            if not verify_quote_span(scenario.text, lnk.quote, lnk.span_start, lnk.span_end):
                loss_counts[LOSS_VALIDATION_REJECTED] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=action_ref,
                    relationship_type=verb,
                    target_ref=lnk.target_ref,
                    stage="quote_validation",
                    cause=LOSS_VALIDATION_REJECTED,
                    detail="link_quote_span_unverified",
                ))
                continue

            # 3. Resolve source course-of-action using coa:-prefix-aware lookup.
            coa_obj = _lookup_coa(coa_index, lnk.source_ref, allow_prefix_fallback=True)
            if coa_obj is None:
                loss_counts[LOSS_RESOLUTION_FAILURE] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=lnk.source_ref,
                    relationship_type=verb,
                    target_ref=lnk.target_ref,
                    stage="stage4_resolution",
                    cause=LOSS_RESOLUTION_FAILURE,
                    detail="coa_source_unresolved",
                ))
                continue

            # 4. Only active recommendations may emit mitigates/remediates edges.
            if coa_obj.status != STATUS_RECOMMENDATION:
                loss_counts[LOSS_VALIDATION_REJECTED] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=coa_obj.label,
                    relationship_type=verb,
                    target_ref=lnk.target_ref,
                    stage="status_gate",
                    cause=LOSS_VALIDATION_REJECTED,
                    detail=f"non_recommendation_status:{coa_obj.status}",
                ))
                continue

            # 5. Do not fabricate targets for generic recommendations.
            coa_norm = normalize_label(coa_obj.label)
            if not _contains_whole_term(lnk.quote, lnk.target_ref):
                loss_counts[LOSS_VALIDATION_REJECTED] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=coa_obj.label,
                    relationship_type=verb,
                    target_ref=lnk.target_ref,
                    stage="grounding_gate",
                    cause=LOSS_VALIDATION_REJECTED,
                    detail="target_not_in_action_quote",
                ))
                continue

            # 6. Resolve target entity by exact name/alias, routing ambiguities to review.
            tgt_key = normalize_label(lnk.target_ref)
            candidates = target_index.get(tgt_key, [])
            if not candidates:
                # Allow direct entity_id lookup when candidate specifies canonical ID.
                candidates = [t for t in scenario.targets if t.entity_id == lnk.target_ref]
            if not candidates:
                loss_counts[LOSS_RESOLUTION_FAILURE] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=coa_obj.label,
                    relationship_type=verb,
                    target_ref=lnk.target_ref,
                    stage="stage4_resolution",
                    cause=LOSS_RESOLUTION_FAILURE,
                    detail="target_entity_unresolved",
                ))
                continue
            if len(candidates) > 1:
                loss_counts[LOSS_AMBIGUOUS_REVIEW] += 1
                review_entry = TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=coa_obj.label,
                    relationship_type=verb,
                    target_ref=lnk.target_ref,
                    stage="stage4_resolution",
                    cause=LOSS_AMBIGUOUS_REVIEW,
                    detail=f"ambiguous_targets:{','.join(c.entity_id for c in candidates)}",
                )
                review_queue.append(review_entry)
                traces.append(review_entry)
                for c in candidates:
                    if (coa_norm, verb, c.entity_id) in gold_links:
                        attempted_gold_links.add((coa_norm, verb, c.entity_id))
                continue

            target_obj = candidates[0]
            # Re-verify target type against actual resolved target STIX type.
            actual_valid, actual_reason = validate_coa_relationship(
                "course-of-action", verb, target_obj.stix_type,
            )
            if not actual_valid:
                loss_counts[LOSS_VALIDATION_REJECTED] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=coa_obj.label,
                    relationship_type=verb,
                    target_ref=target_obj.entity_id,
                    stage="stix_validation",
                    cause=LOSS_VALIDATION_REJECTED,
                    detail=actual_reason,
                ))
                continue

            edge_key = (coa_norm, verb, target_obj.entity_id)
            attempted_gold_links.add(edge_key)
            if edge_key not in emitted_links:
                emitted_links[edge_key] = LinkedEdge(
                    coa_id=coa_obj.coa_id,
                    action_label=coa_obj.label,
                    relationship_type=verb,
                    target_id=target_obj.entity_id,
                    target_type=target_obj.stix_type,
                    quote=lnk.quote,
                    span_start=lnk.span_start or 0,
                    span_end=lnk.span_end or 0,
                )
                loss_counts[LOSS_LINKED] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=coa_obj.label,
                    relationship_type=verb,
                    target_ref=target_obj.entity_id,
                    stage="linked",
                    cause=LOSS_LINKED,
                    detail="verified_explicit_link",
                ))
        else:
            # Baseline Stage 4 mirrors current behavior: raw lookup without "coa:"
            # prefix fails to resolve course-of-action objects registered under "coa:<lower>".
            if tgt_is_coa and not src_is_coa:
                loss_counts[LOSS_VALIDATION_REJECTED] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=lnk.target_ref,
                    relationship_type=verb,
                    target_ref=lnk.source_ref,
                    stage="stix_validation",
                    cause=LOSS_VALIDATION_REJECTED,
                    detail="invalid_reverse_direction",
                ))
                continue
            coa_obj = _lookup_coa(coa_index, lnk.source_ref, allow_prefix_fallback=False)
            if coa_obj is None:
                loss_counts[LOSS_RESOLUTION_FAILURE] += 1
                traces.append(TraceRecord(
                    scenario_id=scenario.scenario_id,
                    action_label=lnk.source_ref,
                    relationship_type=verb,
                    target_ref=lnk.target_ref,
                    stage="stage4_resolution",
                    cause=LOSS_RESOLUTION_FAILURE,
                    detail="coa_prefix_mismatch",
                ))
                continue
            # Even if somehow resolved, baseline does not validate quotes/types/ambiguity.
            tgt_key = normalize_label(lnk.target_ref)
            candidates = target_index.get(tgt_key, [])
            if not candidates:
                loss_counts[LOSS_RESOLUTION_FAILURE] += 1
                continue
            target_obj = candidates[0]
            edge_key = (normalize_label(coa_obj.label), verb, target_obj.entity_id)
            emitted_links[edge_key] = LinkedEdge(
                coa_id=coa_obj.coa_id,
                action_label=coa_obj.label,
                relationship_type=verb,
                target_id=target_obj.entity_id,
                target_type=target_obj.stix_type,
                quote=lnk.quote,
                span_start=lnk.span_start or 0,
                span_end=lnk.span_end or 0,
            )
            loss_counts[LOSS_LINKED] += 1

    # Trace gold actions that have no target in text or were omitted by extraction.
    for gold in scenario.gold_actions:
        g_norm = normalize_label(gold.label)
        if not gold.target_in_text:
            loss_counts[LOSS_TARGET_ABSENT] += 1
            traces.append(TraceRecord(
                scenario_id=scenario.scenario_id,
                action_label=gold.label,
                relationship_type=None,
                target_ref=None,
                stage="source_text",
                cause=LOSS_TARGET_ABSENT,
                detail="generic_or_no_target_in_text",
            ))
        elif g_norm not in merged_actions:
            loss_counts[LOSS_MODEL_OMISSION] += 1
            traces.append(TraceRecord(
                scenario_id=scenario.scenario_id,
                action_label=gold.label,
                relationship_type=None,
                target_ref=None,
                stage="action_extraction",
                cause=LOSS_MODEL_OMISSION,
                detail="gold_action_omitted",
            ))
        else:
            for verb, tid in gold.expected_targets:
                key = (g_norm, verb.lower(), tid)
                if key not in emitted_links and key not in attempted_gold_links:
                    # Only record omission if no validation/resolution/review trace already
                    # explained this gold action + target pair.
                    already_traced = any(
                        normalize_label(t.action_label).removeprefix("coa:").strip() == g_norm
                        and t.stage in {
                            "stix_validation",
                            "binding_validation",
                            "quote_validation",
                            "stage4_resolution",
                            "status_gate",
                            "grounding_gate",
                        }
                        for t in traces
                    )
                    if not already_traced:
                        loss_counts[LOSS_MODEL_OMISSION] += 1
                        traces.append(TraceRecord(
                            scenario_id=scenario.scenario_id,
                            action_label=gold.label,
                            relationship_type=verb,
                            target_ref=tid,
                            stage="relation_extraction",
                            cause=LOSS_MODEL_OMISSION,
                            detail="gold_link_omitted",
                        ))

    # Action fidelity P/R/F1 & status accuracy.
    pred_labels = set(merged_actions.keys())
    gold_labels = set(gold_by_label.keys())
    action_tp = len(pred_labels & gold_labels)
    action_fp = len(pred_labels - gold_labels)
    action_fn = len(gold_labels - pred_labels)

    status_correct = sum(
        1
        for lbl in (pred_labels & gold_labels)
        if merged_actions[lbl].status == gold_by_label[lbl].expected_status
    )
    status_total = len(pred_labels & gold_labels)

    # Link P/R/F1, cross-link error count, and generic fabrication check.
    emitted_keys = set(emitted_links.keys())
    link_tp = len(emitted_keys & gold_links)
    link_fp = len(emitted_keys - gold_links)
    link_fn = len(gold_links - emitted_keys)

    gold_targets_any = {tid for _, _, tid in gold_links}
    for key in emitted_keys - gold_links:
        a_norm, _verb, tid = key
        if a_norm in generic_gold_labels:
            fabricated_generic_links += 1
        elif tid in gold_targets_any:
            # Linked an action to a real target that belongs to a different action.
            cross_link_errors += 1

    gold_target_available = sum(1 for g in scenario.gold_actions if g.target_in_text)

    return ArmScenarioResult(
        scenario_id=scenario.scenario_id,
        arm_name=arm_name,
        actions=tuple(resolved_list),
        links=tuple(emitted_links[k] for k in sorted(emitted_links)),
        review_queue=tuple(review_queue),
        traces=tuple(traces),
        rejected_actions=tuple(rejected_actions),
        duplicate_merges=duplicate_merges,
        cross_link_errors=cross_link_errors,
        fabricated_generic_links=fabricated_generic_links,
        action_tp=action_tp,
        action_fp=action_fp,
        action_fn=action_fn,
        status_correct=status_correct,
        status_total=status_total,
        verified_quotes=verified_quotes,
        total_quotes=total_quotes,
        link_tp=link_tp,
        link_fp=link_fp,
        link_fn=link_fn,
        gold_target_available=gold_target_available,
        gold_actions_total=len(scenario.gold_actions),
        loss_counts=dict(sorted(loss_counts.items())),
    )


def _aggregate_arm(arm_name: str, results: list[ArmScenarioResult]) -> ArmMetrics:
    """Aggregate per-scenario results into summary metrics for one arm."""
    action_tp = sum(r.action_tp for r in results)
    action_fp = sum(r.action_fp for r in results)
    action_fn = sum(r.action_fn for r in results)
    a_p, a_r, a_f1 = _compute_prf(action_tp, action_fp, action_fn)

    link_tp = sum(r.link_tp for r in results)
    link_fp = sum(r.link_fp for r in results)
    link_fn = sum(r.link_fn for r in results)
    l_p, l_r, l_f1 = _compute_prf(link_tp, link_fp, link_fn)

    verified_quotes = sum(r.verified_quotes for r in results)
    total_quotes = sum(r.total_quotes for r in results)
    status_correct = sum(r.status_correct for r in results)
    status_total = sum(r.status_total for r in results)
    gold_target_available = sum(r.gold_target_available for r in results)
    gold_actions_total = sum(r.gold_actions_total for r in results)

    loss_counter: Counter[str] = Counter()
    for res in results:
        loss_counter.update(res.loss_counts)
    # Guarantee all primary loss causes appear in the report breakdown.
    breakdown = {cause: int(loss_counter.get(cause, 0)) for cause in LOSS_CAUSES}
    if loss_counter.get(LOSS_AMBIGUOUS_REVIEW, 0):
        breakdown[LOSS_AMBIGUOUS_REVIEW] = int(loss_counter[LOSS_AMBIGUOUS_REVIEW])

    return ArmMetrics(
        arm_name=arm_name,
        scenario_count=len(results),
        action_precision=a_p,
        action_recall=a_r,
        action_f1=a_f1,
        action_tp=action_tp,
        action_fp=action_fp,
        action_fn=action_fn,
        quote_verification_rate=round(_safe_div(verified_quotes, total_quotes), 4),
        verified_quotes=verified_quotes,
        total_quotes=total_quotes,
        status_accuracy=round(_safe_div(status_correct, status_total), 4),
        status_correct=status_correct,
        status_total=status_total,
        target_availability_rate=round(_safe_div(gold_target_available, gold_actions_total), 4),
        gold_target_available=gold_target_available,
        gold_actions_total=gold_actions_total,
        link_precision=l_p,
        link_recall=l_r,
        link_f1=l_f1,
        link_tp=link_tp,
        link_fp=link_fp,
        link_fn=link_fn,
        cross_link_errors=sum(r.cross_link_errors for r in results),
        fabricated_generic_links=sum(r.fabricated_generic_links for r in results),
        duplicate_actions_merged=sum(r.duplicate_merges for r in results),
        ambiguous_routed_to_review=sum(len(r.review_queue) for r in results),
        loss_breakdown=breakdown,
    )


def _shuffle_scenario(scenario: RemediationScenario, rng: random.Random) -> RemediationScenario:
    """Return a copy of a scenario with shuffled candidate action and link orders."""
    actions = list(scenario.candidate_actions)
    links = list(scenario.candidate_links)
    rng.shuffle(actions)
    rng.shuffle(links)
    return RemediationScenario(
        scenario_id=scenario.scenario_id,
        description=scenario.description,
        text=scenario.text,
        targets=scenario.targets,
        candidate_actions=tuple(actions),
        candidate_links=tuple(links),
        gold_actions=scenario.gold_actions,
        expected_review_links=scenario.expected_review_links,
        expected_loss_causes=scenario.expected_loss_causes,
        tags=scenario.tags,
    )


def evaluate_remediation_extraction(
    scenarios: list[RemediationScenario],
    *,
    source: str = EVALUATION_SOURCE,
    seed: int = 1399,
) -> EvaluationReport:
    """Run baseline and guarded evaluation arms and verify order determinism."""
    if not scenarios:
        raise ValueError("at least one remediation scenario is required")

    baseline_results = [evaluate_scenario_arm(s, ARM_BASELINE) for s in scenarios]
    guarded_results = [evaluate_scenario_arm(s, ARM_GUARDED) for s in scenarios]

    rng = random.Random(seed)  # noqa: S311
    shuffled_results = [
        evaluate_scenario_arm(_shuffle_scenario(s, rng), ARM_GUARDED)
        for s in scenarios
    ]
    determinism_ok = [r.to_dict() for r in guarded_results] == [
        r.to_dict() for r in shuffled_results
    ]

    return EvaluationReport(
        issue=EVALUATION_ISSUE,
        source=source,
        seed=seed,
        real_llm_executed=False,
        live_pipeline_modified=False,
        scenario_count=len(scenarios),
        determinism_verified=determinism_ok,
        baseline_metrics=_aggregate_arm(ARM_BASELINE, baseline_results),
        guarded_metrics=_aggregate_arm(ARM_GUARDED, guarded_results),
        baseline_results=tuple(baseline_results),
        guarded_results=tuple(guarded_results),
    )


def build_synthetic_scenarios() -> list[RemediationScenario]:
    """Construct the deterministic offline synthetic scenario suite for #1399."""
    scenarios: list[RemediationScenario] = []

    # 1. Two adjacent actions targeting two DIFFERENT targets (no cross-link!).
    t1 = (
        "Administrators should apply patch KB5001234 to remediate CVE-2026-1001. "
        "Separately, teams should block outbound traffic on port 8443 to mitigate KestrelLoader."
    )
    q1a = "Administrators should apply patch KB5001234 to remediate CVE-2026-1001."
    q1b = "Separately, teams should block outbound traffic on port 8443 to mitigate KestrelLoader."
    s1a, e1a = _make_span(t1, q1a)
    s1b, e1b = _make_span(t1, q1b)
    scenarios.append(RemediationScenario(
        scenario_id="adjacent_distinct_targets",
        description="Two adjacent remediation actions with distinct targets must not cross-link.",
        text=t1,
        targets=(
            TargetEntity("vuln-1001", "CVE-2026-1001", "vulnerability"),
            TargetEntity("mal-kestrel", "KestrelLoader", "malware"),
        ),
        candidate_actions=(
            CandidateAction("c1", "Apply patch KB5001234", q1a, s1a, e1a, "p1"),
            CandidateAction("c2", "Block outbound traffic on port 8443", q1b, s1b, e1b, "p1"),
        ),
        candidate_links=(
            CandidateLink(
                "l1", "Apply patch KB5001234", "course-of-action",
                "remediates", "CVE-2026-1001", "vulnerability", q1a, s1a, e1a, True,
            ),
            CandidateLink(
                "l2", "Block outbound traffic on port 8443", "course-of-action",
                "mitigates", "KestrelLoader", "malware", q1b, s1b, e1b, True,
            ),
            # Proximity-only cross-link candidate that MUST be rejected by guarded arm.
            CandidateLink(
                "l3", "Apply patch KB5001234", "course-of-action",
                "mitigates", "KestrelLoader", "malware", q1a, s1a, e1a, False,
            ),
        ),
        gold_actions=(
            GoldAction("Apply patch KB5001234", STATUS_RECOMMENDATION, 1, True, (("remediates", "vuln-1001"),)),
            GoldAction(
                "Block outbound traffic on port 8443",
                STATUS_RECOMMENDATION, 1, True, (("mitigates", "mal-kestrel"),),
            ),
        ),
        expected_loss_causes=(LOSS_LINKED, LOSS_VALIDATION_REJECTED),
        tags=("cross_link", "adjacent"),
    ))

    # 2. Generic advice without explicit target (intentionally unlinked).
    t2 = "Organizations should maintain regular offline backups and enforce least privilege."
    q2 = t2
    s2, e2 = _make_span(t2, q2)
    scenarios.append(RemediationScenario(
        scenario_id="generic_advice_no_target",
        description="Generic security hygiene recommendation stays intentionally unlinked.",
        text=t2,
        targets=(TargetEntity("mal-other", "VesperRat", "malware"),),
        candidate_actions=(
            CandidateAction("c2_1", "Maintain regular offline backups", q2, s2, e2, "p1"),
        ),
        candidate_links=(),
        gold_actions=(
            GoldAction("Maintain regular offline backups", STATUS_RECOMMENDATION, 1, False, ()),
        ),
        expected_loss_causes=(LOSS_TARGET_ABSENT,),
        tags=("generic", "no_fabrication"),
    ))

    # 3. Negated recommendation.
    t3 = "Analysts should not disable endpoint logging during triage of CVE-2026-2002."
    q3 = t3
    s3, e3 = _make_span(t3, q3)
    scenarios.append(RemediationScenario(
        scenario_id="negated_recommendation",
        description="Negated advice is classified as negated_recommendation and never linked.",
        text=t3,
        targets=(TargetEntity("vuln-2002", "CVE-2026-2002", "vulnerability"),),
        candidate_actions=(
            CandidateAction("c3_1", "Disable endpoint logging", q3, s3, e3, "p1"),
        ),
        candidate_links=(
            CandidateLink(
                "l3_1", "Disable endpoint logging", "course-of-action",
                "mitigates", "CVE-2026-2002", "vulnerability", q3, s3, e3, True,
            ),
        ),
        gold_actions=(
            GoldAction("Disable endpoint logging", STATUS_NEGATED, 1, False, ()),
        ),
        expected_loss_causes=(LOSS_TARGET_ABSENT, LOSS_VALIDATION_REJECTED),
        tags=("polarity", "negated"),
    ))

    # 4. Already-applied measure.
    t4 = "The SOC already isolated affected hosts after detecting CobaltStub activity."
    q4 = t4
    s4, e4 = _make_span(t4, q4)
    scenarios.append(RemediationScenario(
        scenario_id="already_applied_measure",
        description="Completed containment step is tagged already_applied_measure.",
        text=t4,
        targets=(TargetEntity("mal-cobaltstub", "CobaltStub", "malware"),),
        candidate_actions=(
            CandidateAction("c4_1", "Isolate affected hosts", q4, s4, e4, "p1"),
        ),
        candidate_links=(
            CandidateLink(
                "l4_1", "Isolate affected hosts", "course-of-action",
                "mitigates", "CobaltStub", "malware", q4, s4, e4, True,
            ),
        ),
        gold_actions=(
            GoldAction("Isolate affected hosts", STATUS_ALREADY_APPLIED, 1, False, ()),
        ),
        expected_loss_causes=(LOSS_TARGET_ABSENT, LOSS_VALIDATION_REJECTED),
        tags=("polarity", "already_applied"),
    ))

    # 5. coa: prefix resolution check.
    t5 = "Defenders should enable multi-factor authentication to mitigate Spearphishing Link."
    q5 = t5
    s5, e5 = _make_span(t5, q5)
    scenarios.append(RemediationScenario(
        scenario_id="coa_prefix_resolution",
        description="Baseline fails when coa: prefix is missing; guarded resolves both forms.",
        text=t5,
        targets=(TargetEntity("ap-t1566-002", "Spearphishing Link", "attack-pattern"),),
        candidate_actions=(
            CandidateAction("c5_1", "Enable multi-factor authentication", q5, s5, e5, "p1"),
        ),
        candidate_links=(
            CandidateLink(
                "l5_1", "Enable multi-factor authentication", "course-of-action",
                "mitigates", "Spearphishing Link", "attack-pattern", q5, s5, e5, True,
            ),
        ),
        gold_actions=(
            GoldAction(
                "Enable multi-factor authentication",
                STATUS_RECOMMENDATION, 1, True, (("mitigates", "ap-t1566-002"),),
            ),
        ),
        expected_loss_causes=(LOSS_LINKED,),
        tags=("coa_prefix", "stage4_resolution"),
    ))

    # 6. Duplicate action across passages preserving all verified quotes.
    t6 = (
        "Section 2: Organizations should rotate API credentials to mitigate TokenHijack. "
        "Section 5: Incident responders should rotate API credentials after containment."
    )
    q6a = "Section 2: Organizations should rotate API credentials to mitigate TokenHijack."
    q6b = "Section 5: Incident responders should rotate API credentials after containment."
    s6a, e6a = _make_span(t6, q6a)
    s6b, e6b = _make_span(t6, q6b)
    scenarios.append(RemediationScenario(
        scenario_id="duplicate_across_passages",
        description="Duplicate action merges into one CoA keeping all verified passage quotes.",
        text=t6,
        targets=(TargetEntity("mal-tokenhijack", "TokenHijack", "malware"),),
        candidate_actions=(
            CandidateAction("c6_1", "Rotate API credentials", q6a, s6a, e6a, "p1"),
            CandidateAction("c6_2", "rotate api credentials", q6b, s6b, e6b, "p2"),
        ),
        candidate_links=(
            CandidateLink(
                "l6_1", "coa:Rotate API credentials", "course-of-action",
                "mitigates", "TokenHijack", "malware", q6a, s6a, e6a, True,
            ),
        ),
        gold_actions=(
            GoldAction("Rotate API credentials", STATUS_RECOMMENDATION, 2, True, (("mitigates", "mal-tokenhijack"),)),
        ),
        expected_loss_causes=(LOSS_LINKED,),
        tags=("dedup", "quotes"),
    ))

    # 7. Invalid reverse direction rejection.
    t7 = "CVE-2026-3003 can be mitigated by disabling legacy SMBv1."
    q7 = t7
    s7, e7 = _make_span(t7, q7)
    scenarios.append(RemediationScenario(
        scenario_id="invalid_reverse_direction",
        description="Reverse edge vulnerability -> mitigates -> course-of-action is rejected.",
        text=t7,
        targets=(TargetEntity("vuln-3003", "CVE-2026-3003", "vulnerability"),),
        candidate_actions=(
            CandidateAction("c7_1", "Disable legacy SMBv1", q7, s7, e7, "p1"),
        ),
        candidate_links=(
            CandidateLink(
                "l7_1", "CVE-2026-3003", "vulnerability",
                "mitigates", "Disable legacy SMBv1", "course-of-action", q7, s7, e7, True,
            ),
        ),
        gold_actions=(
            GoldAction("Disable legacy SMBv1", STATUS_RECOMMENDATION, 1, True, (("mitigates", "vuln-3003"),)),
        ),
        expected_loss_causes=(LOSS_VALIDATION_REJECTED,),
        tags=("stix_validation", "reverse_direction"),
    ))

    # 8. Ambiguous target match routed to analyst review.
    t8 = "Teams should deploy sinkhole rules to mitigate Beacon."
    q8 = t8
    s8, e8 = _make_span(t8, q8)
    scenarios.append(RemediationScenario(
        scenario_id="ambiguous_target_review",
        description="Ambiguous target name matching two entities routes to review without guessing.",
        text=t8,
        targets=(
            TargetEntity("mal-beacon-a", "Beacon", "malware"),
            TargetEntity("tool-beacon-b", "Beacon", "tool"),
        ),
        candidate_actions=(
            CandidateAction("c8_1", "Deploy sinkhole rules", q8, s8, e8, "p1"),
        ),
        candidate_links=(
            CandidateLink(
                "l8_1", "Deploy sinkhole rules", "course-of-action",
                "mitigates", "Beacon", "malware", q8, s8, e8, True,
            ),
        ),
        gold_actions=(
            GoldAction("Deploy sinkhole rules", STATUS_RECOMMENDATION, 1, True, (("mitigates", "mal-beacon-a"),)),
        ),
        expected_review_links=1,
        expected_loss_causes=(LOSS_AMBIGUOUS_REVIEW,),
        tags=("ambiguity", "review"),
    ))

    # 9. Model omission trace (explicit target in text, extractor missed it).
    t9 = "Security teams should revoke compromised OAuth tokens to mitigate CloudStealer."
    q9 = t9
    s9, e9 = _make_span(t9, q9)
    scenarios.append(RemediationScenario(
        scenario_id="model_omission_trace",
        description="Explicit remediation in text omitted by extractor logs model_omission.",
        text=t9,
        targets=(TargetEntity("mal-cloudstealer", "CloudStealer", "malware"),),
        candidate_actions=(
            CandidateAction("c9_1", "Revoke compromised OAuth tokens", q9, s9, e9, "p1"),
        ),
        candidate_links=(),
        gold_actions=(
            GoldAction(
                "Revoke compromised OAuth tokens",
                STATUS_RECOMMENDATION, 1, True, (("mitigates", "mal-cloudstealer"),),
            ),
        ),
        expected_loss_causes=(LOSS_MODEL_OMISSION,),
        tags=("loss_trace", "omission"),
    ))

    # 10. Disallowed target type (mitigates -> threat-actor).
    t10 = "Organizations should deploy network segmentation to mitigate PhantomCrane."
    q10 = t10
    s10, e10 = _make_span(t10, q10)
    scenarios.append(RemediationScenario(
        scenario_id="disallowed_target_type",
        description="STIX rejects course-of-action mitigates threat-actor as disallowed target type.",
        text=t10,
        targets=(TargetEntity("ta-phantom", "PhantomCrane", "threat-actor"),),
        candidate_actions=(
            CandidateAction("c10_1", "Deploy network segmentation", q10, s10, e10, "p1"),
        ),
        candidate_links=(
            CandidateLink(
                "l10_1", "Deploy network segmentation", "course-of-action",
                "mitigates", "PhantomCrane", "threat-actor", q10, s10, e10, True,
            ),
        ),
        gold_actions=(
            GoldAction("Deploy network segmentation", STATUS_RECOMMENDATION, 1, False, ()),
        ),
        expected_loss_causes=(LOSS_TARGET_ABSENT, LOSS_VALIDATION_REJECTED),
        tags=("stix_validation", "disallowed_target"),
    ))

    # 11. Valid remediates vulnerability and mitigates indicator.
    t11 = (
        "Upgrade OpenGateway to 4.2.1 to remediate CVE-2026-4004. "
        "Add indicator ind-beacon.example.invalid to DNS blocklists to mitigate ind-beacon.example.invalid."
    )
    q11a = "Upgrade OpenGateway to 4.2.1 to remediate CVE-2026-4004."
    q11b = "Add indicator ind-beacon.example.invalid to DNS blocklists to mitigate ind-beacon.example.invalid."
    s11a, e11a = _make_span(t11, q11a)
    s11b, e11b = _make_span(t11, q11b)
    scenarios.append(RemediationScenario(
        scenario_id="valid_remediates_and_indicator",
        description="Valid remediates->vulnerability and mitigates->indicator links pass checks.",
        text=t11,
        targets=(
            TargetEntity("vuln-4004", "CVE-2026-4004", "vulnerability"),
            TargetEntity("ind-beacon", "ind-beacon.example.invalid", "indicator"),
        ),
        candidate_actions=(
            CandidateAction("c11_1", "Upgrade OpenGateway to 4.2.1", q11a, s11a, e11a, "p1"),
            CandidateAction("c11_2", "Block indicator on DNS", q11b, s11b, e11b, "p1"),
        ),
        candidate_links=(
            CandidateLink(
                "l11_1", "Upgrade OpenGateway to 4.2.1", "course-of-action",
                "remediates", "CVE-2026-4004", "vulnerability", q11a, s11a, e11a, True,
            ),
            CandidateLink(
                "l11_2", "Block indicator on DNS", "course-of-action",
                "mitigates", "ind-beacon.example.invalid", "indicator", q11b, s11b, e11b, True,
            ),
        ),
        gold_actions=(
            GoldAction("Upgrade OpenGateway to 4.2.1", STATUS_RECOMMENDATION, 1, True, (("remediates", "vuln-4004"),)),
            GoldAction("Block indicator on DNS", STATUS_RECOMMENDATION, 1, True, (("mitigates", "ind-beacon"),)),
        ),
        expected_loss_causes=(LOSS_LINKED,),
        tags=("valid", "stix_rules"),
    ))

    # 12. Unverified quote span rejected.
    t12 = "Defenders should monitor scheduled tasks for persistence."
    scenarios.append(RemediationScenario(
        scenario_id="unverified_quote_span_rejected",
        description="Action candidate with fabricated quote/span is rejected by quote verifier.",
        text=t12,
        targets=(),
        candidate_actions=(
            CandidateAction("c12_1", "Disable PowerShell v2", "Nonexistent fabricated quote.", 0, 29, "p1"),
        ),
        candidate_links=(),
        gold_actions=(),
        expected_loss_causes=(LOSS_VALIDATION_REJECTED,),
        tags=("grounding", "quote_verification"),
    ))

    return scenarios


def _parse_scenario(raw: dict[str, Any]) -> RemediationScenario:
    """Validate and parse one JSON object into a RemediationScenario."""
    if not isinstance(raw, dict):
        raise ValueError("each scenario must be a JSON object")
    for req in ("scenario_id", "description", "text"):
        if not isinstance(raw.get(req), str) or not raw[req]:
            raise ValueError(f"scenario missing non-empty string field: {req}")

    targets = tuple(
        TargetEntity(
            entity_id=str(t["entity_id"]),
            name=str(t["name"]),
            stix_type=str(t["stix_type"]),
            aliases=tuple(str(a) for a in t.get("aliases", [])),
        )
        for t in raw.get("targets", [])
    )
    actions = tuple(
        CandidateAction(
            candidate_id=str(a["candidate_id"]),
            label=str(a["label"]),
            quote=str(a.get("quote", "")),
            span_start=a.get("span_start"),
            span_end=a.get("span_end"),
            passage_id=str(a.get("passage_id", "p1")),
            declared_status=a.get("declared_status"),
        )
        for a in raw.get("candidate_actions", [])
    )
    links = tuple(
        CandidateLink(
            link_id=str(lnk["link_id"]),
            source_ref=str(lnk["source_ref"]),
            source_type=str(lnk["source_type"]),
            relationship_type=str(lnk["relationship_type"]),
            target_ref=str(lnk["target_ref"]),
            target_type=str(lnk["target_type"]),
            quote=str(lnk.get("quote", "")),
            span_start=lnk.get("span_start"),
            span_end=lnk.get("span_end"),
            explicit_binding=bool(lnk.get("explicit_binding", True)),
        )
        for lnk in raw.get("candidate_links", [])
    )
    gold = tuple(
        GoldAction(
            label=str(g["label"]),
            expected_status=str(g.get("expected_status", STATUS_RECOMMENDATION)),
            expected_quote_count=int(g.get("expected_quote_count", 1)),
            target_in_text=bool(g.get("target_in_text", False)),
            expected_targets=tuple(
                (str(item["relationship_type"]), str(item["target_id"]))
                for item in g.get("expected_targets", [])
            ),
        )
        for g in raw.get("gold_actions", [])
    )
    return RemediationScenario(
        scenario_id=raw["scenario_id"],
        description=raw["description"],
        text=raw["text"],
        targets=targets,
        candidate_actions=actions,
        candidate_links=links,
        gold_actions=gold,
        expected_review_links=int(raw.get("expected_review_links", 0)),
        expected_loss_causes=tuple(str(c) for c in raw.get("expected_loss_causes", [])),
        tags=tuple(str(t) for t in raw.get("tags", [])),
    )


def load_scenarios_input(path: Path) -> list[RemediationScenario]:
    """Load and validate evaluation scenarios from a JSON file."""
    if not path.exists():
        raise ValueError(f"input file not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {path}: {exc}") from exc

    if isinstance(payload, dict) and isinstance(payload.get("scenarios"), list):
        items = payload["scenarios"]
    elif isinstance(payload, list):
        items = payload
    else:
        raise ValueError("input JSON must be a list of scenarios or an object with 'scenarios'")

    try:
        scenarios = [_parse_scenario(item) for item in items]
    except KeyError as exc:
        raise ValueError(f"missing required field in scenario input: {exc}") from exc
    if not scenarios:
        raise ValueError("input file contains zero scenarios")
    return scenarios


def render_markdown_report(report: EvaluationReport) -> str:
    """Render a concise Markdown summary comparing baseline and guarded arms."""
    b = report.baseline_metrics
    g = report.guarded_metrics
    lines = [
        f"# Remediation Extraction Evaluation Report (#{report.issue})",
        "",
        f"- **Source:** `{report.source}`",
        f"- **Seed:** `{report.seed}`",
        f"- **Scenarios:** `{report.scenario_count}`",
        f"- **Determinism verified:** `{report.determinism_verified}`",
        f"- **Real LLM executed:** `{report.real_llm_executed}`",
        f"- **Live pipeline modified:** `{report.live_pipeline_modified}`",
        "",
        "## Arm Comparison",
        "",
        "| Metric | Baseline (`stage4_current`) | Guarded (`remediation_extraction`) |",
        "|---|---:|---:|",
        f"| Action Precision | {b.action_precision:.4f} | {g.action_precision:.4f} |",
        f"| Action Recall | {b.action_recall:.4f} | {g.action_recall:.4f} |",
        f"| Action F1 | {b.action_f1:.4f} | {g.action_f1:.4f} |",
        f"| Quote Verification Rate | {b.quote_verification_rate:.4f} | {g.quote_verification_rate:.4f} |",
        f"| Status Accuracy | {b.status_accuracy:.4f} | {g.status_accuracy:.4f} |",
        f"| Target Availability Rate | {b.target_availability_rate:.4f} | {g.target_availability_rate:.4f} |",
        f"| Link Precision | {b.link_precision:.4f} | {g.link_precision:.4f} |",
        f"| Link Recall | {b.link_recall:.4f} | {g.link_recall:.4f} |",
        f"| Link F1 | {b.link_f1:.4f} | {g.link_f1:.4f} |",
        f"| Cross-link Errors | {b.cross_link_errors} | {g.cross_link_errors} |",
        f"| Fabricated Generic Links | {b.fabricated_generic_links} | {g.fabricated_generic_links} |",
        f"| Duplicate Actions Merged | {b.duplicate_actions_merged} | {g.duplicate_actions_merged} |",
        f"| Ambiguous Links Routed to Review | {b.ambiguous_routed_to_review} | {g.ambiguous_routed_to_review} |",
        "",
        "## Stage-by-Stage Loss Breakdown",
        "",
        "| Cause | Baseline | Guarded |",
        "|---|---:|---:|",
    ]
    all_causes = list(LOSS_CAUSES)
    if (
        LOSS_AMBIGUOUS_REVIEW in b.loss_breakdown
        or LOSS_AMBIGUOUS_REVIEW in g.loss_breakdown
    ):
        all_causes.append(LOSS_AMBIGUOUS_REVIEW)
    for cause in all_causes:
        lines.append(
            f"| `{cause}` | {b.loss_breakdown.get(cause, 0)} | {g.loss_breakdown.get(cause, 0)} |"
        )
    lines.append("")
    return "\n".join(lines)
