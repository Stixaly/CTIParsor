# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone evaluation harness for conditional second-pass tool recall (#1378).

Measures whether a bounded second LLM extraction phase recovers missed tools
without degrading precision or re-counting upstream losses. The harness does
not modify ``pipeline/``, ``api/``, ``frontend/``, or ``contract/``.

Key safeguards modeled by this module:

- **Eligibility isolation:** restricts the trial strictly to fully-read,
  non-truncated chunks, keeping upstream #971 skipped chunks
  (``skipped_upstream_971``) and #1148 truncated responses
  (``truncated_upstream_1148``) separate from eligible recall denominators.
- **Three-arm comparison at constant model and seed:** compares
  ``baseline_single_pass``, ``closed_system_tools_second_pass``, and
  ``general_second_pass`` on the exact same eligible chunks.
- **Verified usage-quote gate:** rejects missing or fabricated quotes and
  rejects observable-only justifications (``rejected_observable_only``).
- **Taxonomy and context separation (#933):** distinguishes ``system_tool``,
  ``dual_use_software``, and ``hijacked_service`` (such as ``Dropbox``), and
  separates ``threat_activity`` from ``defensive_recommendation`` and
  ``comparison`` passages.
- **Issue routing:** routes malware-retyped items to #1383
  (``routed_to_1383``) and alias collisions to #1384 (``routed_to_1384``) so
  neither is ever counted as a missing-entity recall recovery.
- **Single-phase cost and timeout bound:** enforces at most one extra call per
  eligible chunk within ``timeout_budget_s`` (modeling
  ``WORKER_JOB_TIMEOUT``), tracking budget and call-bound refusals.
- **Explicit abandonment criteria (#1378):** sets ``abandon_recommended=True``
  when added precision is lower than baseline tool precision or when #971 plus
  #1148 explain strictly more than 50% of missed tools across the corpus.

Pure standard library; no real LLM calls are executed by this module.
"""
from __future__ import annotations

import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-tool-recall-second-pass-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_WORKER_JOB_TIMEOUT_S = 120.0
DEFAULT_MAX_EXTRA_CALLS_PER_CHUNK = 1
DEFAULT_MODEL_NAME = "offline-synthetic-constant"
DEFAULT_SEED = 13
MAX_INPUT_BYTES = 50 * 1024 * 1024

ELIGIBILITY_ELIGIBLE = "eligible"
ELIGIBILITY_SKIPPED_971 = "skipped_upstream_971"
ELIGIBILITY_TRUNCATED_1148 = "truncated_upstream_1148"
ELIGIBILITY_PARTIAL_READ = "partial_read_excluded"

ELIGIBILITY_VALUES: tuple[str, ...] = (
    ELIGIBILITY_ELIGIBLE,
    ELIGIBILITY_SKIPPED_971,
    ELIGIBILITY_TRUNCATED_1148,
    ELIGIBILITY_PARTIAL_READ,
)

CALL_SCOPES: tuple[str, ...] = ("chunk", "document")

ARM_BASELINE = "baseline_single_pass"
ARM_CLOSED_TOOLS = "closed_system_tools_second_pass"
ARM_GENERAL = "general_second_pass"

ARM_NAMES: tuple[str, ...] = (
    ARM_BASELINE,
    ARM_CLOSED_TOOLS,
    ARM_GENERAL,
)

PROVENANCE_BASELINE = "baseline_single_phase"
PROVENANCE_CLOSED_TOOLS = "second_phase_closed_tools"
PROVENANCE_GENERAL = "second_phase_general"

ARM_PROVENANCE: dict[str, str] = {
    ARM_BASELINE: PROVENANCE_BASELINE,
    ARM_CLOSED_TOOLS: PROVENANCE_CLOSED_TOOLS,
    ARM_GENERAL: PROVENANCE_GENERAL,
}

CATEGORY_SYSTEM_TOOL = "system_tool"
CATEGORY_DUAL_USE_SOFTWARE = "dual_use_software"
CATEGORY_HIJACKED_SERVICE = "hijacked_service"
CATEGORY_UNKNOWN = "unknown"

TOOL_CATEGORIES: tuple[str, ...] = (
    CATEGORY_SYSTEM_TOOL,
    CATEGORY_DUAL_USE_SOFTWARE,
    CATEGORY_HIJACKED_SERVICE,
    CATEGORY_UNKNOWN,
)

REVIEW_REQUIRED_CATEGORIES: frozenset[str] = frozenset(
    {CATEGORY_DUAL_USE_SOFTWARE, CATEGORY_HIJACKED_SERVICE}
)

CONTEXT_THREAT_ACTIVITY = "threat_activity"
CONTEXT_DEFENSIVE_RECOMMENDATION = "defensive_recommendation"
CONTEXT_COMPARISON = "comparison"

CONTEXT_VALUES: tuple[str, ...] = (
    CONTEXT_THREAT_ACTIVITY,
    CONTEXT_DEFENSIVE_RECOMMENDATION,
    CONTEXT_COMPARISON,
)

JUSTIFICATION_USAGE_QUOTE = "usage_quote"
JUSTIFICATION_OBSERVABLE_ONLY = "observable_only"

JUSTIFICATION_VALUES: tuple[str, ...] = (
    JUSTIFICATION_USAGE_QUOTE,
    JUSTIFICATION_OBSERVABLE_ONLY,
)

DISPOSITION_ACCEPTED_TP = "accepted_added_tp"
DISPOSITION_ACCEPTED_FP = "accepted_added_fp"
DISPOSITION_DUPLICATE = "duplicate_of_baseline"
DISPOSITION_ROUTED_1383 = "routed_to_1383"
DISPOSITION_ROUTED_1384 = "routed_to_1384"
DISPOSITION_REJECTED_OBSERVABLE_ONLY = "rejected_observable_only"
DISPOSITION_REJECTED_QUOTE_MISSING = "rejected_quote_missing"
DISPOSITION_REJECTED_QUOTE_NOT_IN_SOURCE = "rejected_quote_not_in_source"
DISPOSITION_REJECTED_NON_THREAT_CONTEXT = "rejected_non_threat_context"

CLOSED_SYSTEM_TOOLS: frozenset[str] = frozenset(
    {
        "wbadmin",
        "takeown",
        "rundll32",
        "whoami",
        "certutil",
        "vssadmin",
        "schtasks",
        "powershell",
        "cmd.exe",
        "netsh",
        "reg",
        "bitsadmin",
        "wmic",
        "bcdedit",
        "icacls",
        "sc.exe",
    }
)

_BUDGET_EPSILON = 1e-9
_ABANDON_REASON_PRECISION = "added_precision_below_baseline"
_ABANDON_REASON_UPSTREAM = "majority_missed_explained_by_971_and_1148"


def _normalize_name(value: str) -> str:
    """Return a trimmed, lowercase canonical key for tool-name matching."""
    return value.strip().lower()


def _safe_div(numerator: int, denominator: int) -> float | None:
    """Divide numerator by denominator, returning None when denominator is zero."""
    if denominator <= 0:
        return None
    return numerator / denominator


def _round_opt(value: float | None, digits: int = 4) -> float | None:
    """Round an optional float for JSON serialization, preserving None."""
    if value is None:
        return None
    return round(value, digits)


@dataclass(frozen=True)
class GoldTool:
    """One annotated tool mention used as reference ground truth for a chunk."""

    name: str
    category: str = CATEGORY_SYSTEM_TOOL
    context: str = CONTEXT_THREAT_ACTIVITY
    aliases: tuple[str, ...] = ()

    @property
    def canonical_keys(self) -> frozenset[str]:
        """Return normalized canonical name and alias keys for matching."""
        keys = {_normalize_name(self.name)}
        for alias in self.aliases:
            cleaned = _normalize_name(alias)
            if cleaned:
                keys.add(cleaned)
        return frozenset(keys)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the gold tool annotation to a JSON-compatible dict."""
        return {
            "name": self.name,
            "category": self.category,
            "context": self.context,
            "aliases": list(self.aliases),
        }


@dataclass(frozen=True)
class ExtraPhaseCost:
    """Bounded call, latency, and token cost for one chunk's second phase."""

    extra_calls: int = 1
    extra_duration_s: float = 0.0
    extra_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize the second-phase cost record to a JSON-compatible dict."""
        return {
            "extra_calls": self.extra_calls,
            "extra_duration_s": round(self.extra_duration_s, 3),
            "extra_tokens": self.extra_tokens,
        }


@dataclass(frozen=True)
class ToolCandidate:
    """One candidate tool emitted by a second-phase extraction arm."""

    name: str
    usage_quote: str = ""
    category: str = CATEGORY_UNKNOWN
    passage_context: str = CONTEXT_THREAT_ACTIVITY
    justification_kind: str = JUSTIFICATION_USAGE_QUOTE
    retyped_as_malware: bool = False
    alias_collision: bool = False
    alias_target: str = ""
    needs_review: bool = False
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the candidate tool metadata to a JSON-compatible dict."""
        return {
            "name": self.name,
            "usage_quote": self.usage_quote,
            "category": self.category,
            "passage_context": self.passage_context,
            "justification_kind": self.justification_kind,
            "retyped_as_malware": self.retyped_as_malware,
            "alias_collision": self.alias_collision,
            "alias_target": self.alias_target,
            "needs_review": self.needs_review,
            "note": self.note,
        }


@dataclass(frozen=True)
class ToolRecallChunk:
    """One chunk or document input record for second-pass tool recall evaluation."""

    doc_id: str
    chunk_id: str
    text: str
    call_scope: str = "chunk"
    fully_read: bool = True
    skipped_upstream_971: bool = False
    truncated_upstream_1148: bool = False
    gold_tools: tuple[GoldTool, ...] = ()
    baseline_predictions: tuple[str, ...] = ()
    closed_candidates: tuple[ToolCandidate, ...] = ()
    general_candidates: tuple[ToolCandidate, ...] = ()
    closed_cost: ExtraPhaseCost = ExtraPhaseCost()
    general_cost: ExtraPhaseCost = ExtraPhaseCost()
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the chunk record to a JSON-compatible dict."""
        return {
            "doc_id": self.doc_id,
            "chunk_id": self.chunk_id,
            "call_scope": self.call_scope,
            "fully_read": self.fully_read,
            "skipped_upstream_971": self.skipped_upstream_971,
            "truncated_upstream_1148": self.truncated_upstream_1148,
            "gold_tools": [gold.to_dict() for gold in self.gold_tools],
            "baseline_predictions": list(self.baseline_predictions),
            "closed_candidates": [cand.to_dict() for cand in self.closed_candidates],
            "general_candidates": [cand.to_dict() for cand in self.general_candidates],
            "closed_cost": self.closed_cost.to_dict(),
            "general_cost": self.general_cost.to_dict(),
            "note": self.note,
        }


@dataclass(frozen=True)
class CandidateDecision:
    """Audit decision recorded for one second-phase candidate tool."""

    doc_id: str
    chunk_id: str
    arm_name: str
    provenance_source: str
    candidate_name: str
    category: str
    passage_context: str
    disposition: str
    reason: str
    needs_review: bool
    usage_quote: str
    matched_gold_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the candidate decision to a JSON-compatible dict."""
        return {
            "doc_id": self.doc_id,
            "chunk_id": self.chunk_id,
            "arm_name": self.arm_name,
            "provenance_source": self.provenance_source,
            "candidate_name": self.candidate_name,
            "category": self.category,
            "passage_context": self.passage_context,
            "disposition": self.disposition,
            "reason": self.reason,
            "needs_review": self.needs_review,
            "usage_quote": self.usage_quote,
            "matched_gold_name": self.matched_gold_name,
        }


@dataclass(frozen=True)
class EligibilityBreakdown:
    """Corpus eligibility and missed-tool attribution counts."""

    total_chunks: int
    eligible_chunks: int
    skipped_upstream_971_chunks: int
    truncated_upstream_1148_chunks: int
    partial_read_excluded_chunks: int
    eligible_gold_tools: int
    total_corpus_gold_tools: int
    eligible_missed_tools: int
    missed_tools_971: int
    missed_tools_1148: int
    missed_tools_partial_read: int
    total_missed_tools: int
    upstream_971_1148_missed_tools: int
    upstream_971_1148_missed_share: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the eligibility and attribution breakdown to a dict."""
        return {
            "total_chunks": self.total_chunks,
            "eligible_chunks": self.eligible_chunks,
            "skipped_upstream_971_chunks": self.skipped_upstream_971_chunks,
            "truncated_upstream_1148_chunks": self.truncated_upstream_1148_chunks,
            "partial_read_excluded_chunks": self.partial_read_excluded_chunks,
            "eligible_gold_tools": self.eligible_gold_tools,
            "total_corpus_gold_tools": self.total_corpus_gold_tools,
            "eligible_missed_tools": self.eligible_missed_tools,
            "missed_tools_971": self.missed_tools_971,
            "missed_tools_1148": self.missed_tools_1148,
            "missed_tools_partial_read": self.missed_tools_partial_read,
            "total_missed_tools": self.total_missed_tools,
            "upstream_971_1148_missed_tools": self.upstream_971_1148_missed_tools,
            "upstream_971_1148_missed_share": _round_opt(self.upstream_971_1148_missed_share),
        }


@dataclass(frozen=True)
class ArmSummary:
    """Per-arm evaluation metrics on the eligible fully-read chunk subset."""

    arm_name: str
    provenance_source: str
    baseline_tp: int
    baseline_fp: int
    eligible_gold_tools: int
    baseline_precision: float | None
    baseline_recall: float | None
    added_tp: int
    added_fp: int
    added_precision: float | None
    total_tp: int
    total_fp: int
    total_precision: float | None
    total_recall: float | None
    duplicates: int
    review_count: int
    routed_to_1383: int
    routed_to_1384: int
    rejected_observable_only: int
    rejected_quote_missing: int
    rejected_quote_not_in_source: int
    rejected_non_threat_context: int
    accepted_by_category: dict[str, int]
    chunks_attempted: int
    refused_by_timeout_budget: int
    refused_by_call_bound: int
    extra_calls: int
    extra_duration_s: float
    extra_tokens: int
    precision_below_baseline: bool
    majority_upstream_explained: bool
    abandon_recommended: bool
    abandon_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the per-arm metrics summary to a JSON-compatible dict."""
        return {
            "arm_name": self.arm_name,
            "provenance_source": self.provenance_source,
            "baseline_tp": self.baseline_tp,
            "baseline_fp": self.baseline_fp,
            "eligible_gold_tools": self.eligible_gold_tools,
            "baseline_precision": _round_opt(self.baseline_precision),
            "baseline_recall": _round_opt(self.baseline_recall),
            "added_tp": self.added_tp,
            "added_fp": self.added_fp,
            "added_precision": _round_opt(self.added_precision),
            "total_tp": self.total_tp,
            "total_fp": self.total_fp,
            "total_precision": _round_opt(self.total_precision),
            "total_recall": _round_opt(self.total_recall),
            "duplicates": self.duplicates,
            "review_count": self.review_count,
            "routed_to_1383": self.routed_to_1383,
            "routed_to_1384": self.routed_to_1384,
            "rejected_observable_only": self.rejected_observable_only,
            "rejected_quote_missing": self.rejected_quote_missing,
            "rejected_quote_not_in_source": self.rejected_quote_not_in_source,
            "rejected_non_threat_context": self.rejected_non_threat_context,
            "accepted_by_category": dict(self.accepted_by_category),
            "chunks_attempted": self.chunks_attempted,
            "refused_by_timeout_budget": self.refused_by_timeout_budget,
            "refused_by_call_bound": self.refused_by_call_bound,
            "extra_calls": self.extra_calls,
            "extra_duration_s": round(self.extra_duration_s, 3),
            "extra_tokens": self.extra_tokens,
            "precision_below_baseline": self.precision_below_baseline,
            "majority_upstream_explained": self.majority_upstream_explained,
            "abandon_recommended": self.abandon_recommended,
            "abandon_reasons": list(self.abandon_reasons),
        }


@dataclass(frozen=True)
class AbandonmentDecision:
    """Corpus-level #1378 abandonment verdict and supporting triggers."""

    abandon_recommended: bool
    majority_upstream_explained: bool
    upstream_971_1148_missed_share: float | None
    arms_failing_precision: tuple[str, ...]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the abandonment verdict to a JSON-compatible dict."""
        return {
            "abandon_recommended": self.abandon_recommended,
            "majority_upstream_explained": self.majority_upstream_explained,
            "upstream_971_1148_missed_share": _round_opt(self.upstream_971_1148_missed_share),
            "arms_failing_precision": list(self.arms_failing_precision),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class ChunkEligibilityRecord:
    """Per-chunk eligibility classification and missed-tool count."""

    doc_id: str
    chunk_id: str
    call_scope: str
    status: str
    threat_gold_count: int
    baseline_tp: int
    baseline_fp: int
    missed_tool_count: int
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the chunk eligibility record to a JSON-compatible dict."""
        return {
            "doc_id": self.doc_id,
            "chunk_id": self.chunk_id,
            "call_scope": self.call_scope,
            "status": self.status,
            "threat_gold_count": self.threat_gold_count,
            "baseline_tp": self.baseline_tp,
            "baseline_fp": self.baseline_fp,
            "missed_tool_count": self.missed_tool_count,
            "note": self.note,
        }


@dataclass(frozen=True)
class ToolRecallEvalResult:
    """Complete evaluation report emitted by the #1378 tool recall harness."""

    schema_version: str
    source: str
    real_llm_executed: bool
    model_name: str
    seed: int
    timeout_budget_s: float
    max_extra_calls_per_chunk: int
    eligibility: EligibilityBreakdown
    abandonment: AbandonmentDecision
    arms: tuple[ArmSummary, ...]
    chunk_records: tuple[ChunkEligibilityRecord, ...]
    decisions: tuple[CandidateDecision, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full evaluation report to a JSON-compatible dict."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "model_name": self.model_name,
            "seed": self.seed,
            "timeout_budget_s": round(self.timeout_budget_s, 3),
            "max_extra_calls_per_chunk": self.max_extra_calls_per_chunk,
            "eligibility": self.eligibility.to_dict(),
            "abandonment": self.abandonment.to_dict(),
            "arms": [arm.to_dict() for arm in self.arms],
            "chunk_records": [rec.to_dict() for rec in self.chunk_records],
            "decisions": [dec.to_dict() for dec in self.decisions],
        }


def classify_chunk_eligibility(chunk: ToolRecallChunk) -> str:
    """Classify whether a chunk is eligible for second-phase tool recall scoring.

    Upstream #971 skips take precedence over #1148 truncations, which in turn
    take precedence over generic partial-read exclusions.
    """
    if chunk.skipped_upstream_971:
        return ELIGIBILITY_SKIPPED_971
    if chunk.truncated_upstream_1148:
        return ELIGIBILITY_TRUNCATED_1148
    if not chunk.fully_read:
        return ELIGIBILITY_PARTIAL_READ
    return ELIGIBILITY_ELIGIBLE


def _score_baseline_chunk(chunk: ToolRecallChunk) -> tuple[int, int, set[str], list[GoldTool]]:
    """Score baseline single-phase predictions against threat-activity gold tools."""
    threat_golds = [g for g in chunk.gold_tools if g.context == CONTEXT_THREAT_ACTIVITY]
    matched_gold_names: set[str] = set()
    seen_preds: set[str] = set()
    tp = 0
    fp = 0
    for pred in chunk.baseline_predictions:
        key = _normalize_name(pred)
        if not key or key in seen_preds:
            continue
        seen_preds.add(key)
        matched_gold = next((g for g in threat_golds if key in g.canonical_keys), None)
        if matched_gold is not None:
            canon = _normalize_name(matched_gold.name)
            if canon not in matched_gold_names:
                matched_gold_names.add(canon)
                tp += 1
        else:
            fp += 1
    return tp, fp, matched_gold_names, threat_golds


def _evaluate_candidate(
    chunk: ToolRecallChunk,
    candidate: ToolCandidate,
    *,
    arm_name: str,
    provenance_source: str,
    threat_golds: Sequence[GoldTool],
    baseline_pred_keys: set[str],
    matched_gold_names: set[str],
    accepted_keys: set[str],
) -> CandidateDecision:
    """Apply routing, duplicate, observable-only, quote, and context gates."""
    needs_review = candidate.needs_review or candidate.category in REVIEW_REQUIRED_CATEGORIES
    if candidate.retyped_as_malware:
        return CandidateDecision(
            doc_id=chunk.doc_id,
            chunk_id=chunk.chunk_id,
            arm_name=arm_name,
            provenance_source=provenance_source,
            candidate_name=candidate.name,
            category=candidate.category,
            passage_context=candidate.passage_context,
            disposition=DISPOSITION_ROUTED_1383,
            reason="malware-retyped item routed to #1383 instead of tool recall recovery",
            needs_review=True,
            usage_quote=candidate.usage_quote,
        )
    if candidate.alias_collision:
        target_note = f" ({candidate.alias_target})" if candidate.alias_target else ""
        return CandidateDecision(
            doc_id=chunk.doc_id,
            chunk_id=chunk.chunk_id,
            arm_name=arm_name,
            provenance_source=provenance_source,
            candidate_name=candidate.name,
            category=candidate.category,
            passage_context=candidate.passage_context,
            disposition=DISPOSITION_ROUTED_1384,
            reason=f"alias collision routed to #1384{target_note} instead of tool recall recovery",
            needs_review=True,
            usage_quote=candidate.usage_quote,
        )

    key = _normalize_name(candidate.name)
    matched_gold = next((g for g in threat_golds if key in g.canonical_keys), None)
    canonical_gold = _normalize_name(matched_gold.name) if matched_gold is not None else ""

    if key in baseline_pred_keys or key in accepted_keys or (canonical_gold and canonical_gold in matched_gold_names):
        return CandidateDecision(
            doc_id=chunk.doc_id,
            chunk_id=chunk.chunk_id,
            arm_name=arm_name,
            provenance_source=provenance_source,
            candidate_name=candidate.name,
            category=candidate.category,
            passage_context=candidate.passage_context,
            disposition=DISPOSITION_DUPLICATE,
            reason="tool already present in baseline or earlier accepted candidate",
            needs_review=False,
            usage_quote=candidate.usage_quote,
            matched_gold_name=matched_gold.name if matched_gold is not None else "",
        )

    if candidate.justification_kind == JUSTIFICATION_OBSERVABLE_ONLY:
        return CandidateDecision(
            doc_id=chunk.doc_id,
            chunk_id=chunk.chunk_id,
            arm_name=arm_name,
            provenance_source=provenance_source,
            candidate_name=candidate.name,
            category=candidate.category,
            passage_context=candidate.passage_context,
            disposition=DISPOSITION_REJECTED_OBSERVABLE_ONLY,
            reason="observable-only justification rejected without tool usage evidence",
            needs_review=False,
            usage_quote=candidate.usage_quote,
        )

    quote = candidate.usage_quote.strip()
    if not quote:
        return CandidateDecision(
            doc_id=chunk.doc_id,
            chunk_id=chunk.chunk_id,
            arm_name=arm_name,
            provenance_source=provenance_source,
            candidate_name=candidate.name,
            category=candidate.category,
            passage_context=candidate.passage_context,
            disposition=DISPOSITION_REJECTED_QUOTE_MISSING,
            reason="missing usage quote required for second-phase tool acceptance",
            needs_review=False,
            usage_quote=candidate.usage_quote,
        )

    if quote not in chunk.text:
        return CandidateDecision(
            doc_id=chunk.doc_id,
            chunk_id=chunk.chunk_id,
            arm_name=arm_name,
            provenance_source=provenance_source,
            candidate_name=candidate.name,
            category=candidate.category,
            passage_context=candidate.passage_context,
            disposition=DISPOSITION_REJECTED_QUOTE_NOT_IN_SOURCE,
            reason="usage quote does not appear verbatim in chunk source text",
            needs_review=False,
            usage_quote=candidate.usage_quote,
        )

    if candidate.passage_context != CONTEXT_THREAT_ACTIVITY:
        return CandidateDecision(
            doc_id=chunk.doc_id,
            chunk_id=chunk.chunk_id,
            arm_name=arm_name,
            provenance_source=provenance_source,
            candidate_name=candidate.name,
            category=candidate.category,
            passage_context=candidate.passage_context,
            disposition=DISPOSITION_REJECTED_NON_THREAT_CONTEXT,
            reason=f"non-threat passage context ({candidate.passage_context}) excluded from recall",
            needs_review=False,
            usage_quote=candidate.usage_quote,
        )

    accepted_keys.add(key)
    if matched_gold is not None:
        matched_gold_names.add(canonical_gold)
        return CandidateDecision(
            doc_id=chunk.doc_id,
            chunk_id=chunk.chunk_id,
            arm_name=arm_name,
            provenance_source=provenance_source,
            candidate_name=candidate.name,
            category=candidate.category,
            passage_context=candidate.passage_context,
            disposition=DISPOSITION_ACCEPTED_TP,
            reason="verified threat-activity usage quote matched missed gold tool",
            needs_review=needs_review,
            usage_quote=quote,
            matched_gold_name=matched_gold.name,
        )

    return CandidateDecision(
        doc_id=chunk.doc_id,
        chunk_id=chunk.chunk_id,
        arm_name=arm_name,
        provenance_source=provenance_source,
        candidate_name=candidate.name,
        category=candidate.category,
        passage_context=candidate.passage_context,
        disposition=DISPOSITION_ACCEPTED_FP,
        reason="verified usage quote accepted by gate but absent from threat-activity gold",
        needs_review=needs_review,
        usage_quote=quote,
    )


def _evaluate_arm(
    arm_name: str,
    eligible_chunks: Sequence[ToolRecallChunk],
    *,
    baseline_tp: int,
    baseline_fp: int,
    eligible_gold_tools: int,
    majority_upstream_explained: bool,
    timeout_budget_s: float,
    max_extra_calls_per_chunk: int,
) -> tuple[ArmSummary, list[CandidateDecision]]:
    """Evaluate one comparison arm across eligible chunks."""
    provenance_source = ARM_PROVENANCE[arm_name]
    baseline_precision = _safe_div(baseline_tp, baseline_tp + baseline_fp)
    baseline_recall = _safe_div(baseline_tp, eligible_gold_tools)
    accepted_by_category: dict[str, int] = {cat: 0 for cat in TOOL_CATEGORIES}

    if arm_name == ARM_BASELINE:
        reasons = (_ABANDON_REASON_UPSTREAM,) if majority_upstream_explained else ()
        return (
            ArmSummary(
                arm_name=arm_name,
                provenance_source=provenance_source,
                baseline_tp=baseline_tp,
                baseline_fp=baseline_fp,
                eligible_gold_tools=eligible_gold_tools,
                baseline_precision=baseline_precision,
                baseline_recall=baseline_recall,
                added_tp=0,
                added_fp=0,
                added_precision=None,
                total_tp=baseline_tp,
                total_fp=baseline_fp,
                total_precision=baseline_precision,
                total_recall=baseline_recall,
                duplicates=0,
                review_count=0,
                routed_to_1383=0,
                routed_to_1384=0,
                rejected_observable_only=0,
                rejected_quote_missing=0,
                rejected_quote_not_in_source=0,
                rejected_non_threat_context=0,
                accepted_by_category=accepted_by_category,
                chunks_attempted=0,
                refused_by_timeout_budget=0,
                refused_by_call_bound=0,
                extra_calls=0,
                extra_duration_s=0.0,
                extra_tokens=0,
                precision_below_baseline=False,
                majority_upstream_explained=majority_upstream_explained,
                abandon_recommended=majority_upstream_explained,
                abandon_reasons=reasons,
            ),
            [],
        )

    added_tp = 0
    added_fp = 0
    duplicates = 0
    review_count = 0
    routed_to_1383 = 0
    routed_to_1384 = 0
    rejected_observable_only = 0
    rejected_quote_missing = 0
    rejected_quote_not_in_source = 0
    rejected_non_threat_context = 0
    chunks_attempted = 0
    refused_by_timeout_budget = 0
    refused_by_call_bound = 0
    extra_calls = 0
    extra_duration_s = 0.0
    extra_tokens = 0
    decisions: list[CandidateDecision] = []

    for chunk in eligible_chunks:
        if arm_name == ARM_CLOSED_TOOLS:
            candidates = chunk.closed_candidates
            cost = chunk.closed_cost
        else:
            candidates = chunk.general_candidates
            cost = chunk.general_cost

        if cost.extra_calls > max_extra_calls_per_chunk:
            refused_by_call_bound += 1
            continue

        if extra_duration_s + cost.extra_duration_s > timeout_budget_s + _BUDGET_EPSILON:
            refused_by_timeout_budget += 1
            continue

        chunks_attempted += 1
        extra_calls += cost.extra_calls
        extra_duration_s += cost.extra_duration_s
        extra_tokens += cost.extra_tokens

        _, _, matched_gold_names, threat_golds = _score_baseline_chunk(chunk)
        baseline_pred_keys = {_normalize_name(p) for p in chunk.baseline_predictions if p.strip()}
        accepted_keys: set[str] = set()

        for candidate in candidates:
            decision = _evaluate_candidate(
                chunk,
                candidate,
                arm_name=arm_name,
                provenance_source=provenance_source,
                threat_golds=threat_golds,
                baseline_pred_keys=baseline_pred_keys,
                matched_gold_names=matched_gold_names,
                accepted_keys=accepted_keys,
            )
            decisions.append(decision)
            disp = decision.disposition
            if disp == DISPOSITION_ACCEPTED_TP:
                added_tp += 1
                accepted_by_category[decision.category] = accepted_by_category.get(decision.category, 0) + 1
                if decision.needs_review:
                    review_count += 1
            elif disp == DISPOSITION_ACCEPTED_FP:
                added_fp += 1
                accepted_by_category[decision.category] = accepted_by_category.get(decision.category, 0) + 1
                if decision.needs_review:
                    review_count += 1
            elif disp == DISPOSITION_DUPLICATE:
                duplicates += 1
            elif disp == DISPOSITION_ROUTED_1383:
                routed_to_1383 += 1
            elif disp == DISPOSITION_ROUTED_1384:
                routed_to_1384 += 1
            elif disp == DISPOSITION_REJECTED_OBSERVABLE_ONLY:
                rejected_observable_only += 1
            elif disp == DISPOSITION_REJECTED_QUOTE_MISSING:
                rejected_quote_missing += 1
            elif disp == DISPOSITION_REJECTED_QUOTE_NOT_IN_SOURCE:
                rejected_quote_not_in_source += 1
            elif disp == DISPOSITION_REJECTED_NON_THREAT_CONTEXT:
                rejected_non_threat_context += 1

    added_precision = _safe_div(added_tp, added_tp + added_fp)
    total_tp = baseline_tp + added_tp
    total_fp = baseline_fp + added_fp
    total_precision = _safe_div(total_tp, total_tp + total_fp)
    total_recall = _safe_div(total_tp, eligible_gold_tools)

    precision_below_baseline = (
        added_precision is not None
        and baseline_precision is not None
        and added_precision < baseline_precision
    )
    reasons_list: list[str] = []
    if precision_below_baseline:
        reasons_list.append(_ABANDON_REASON_PRECISION)
    if majority_upstream_explained:
        reasons_list.append(_ABANDON_REASON_UPSTREAM)

    return (
        ArmSummary(
            arm_name=arm_name,
            provenance_source=provenance_source,
            baseline_tp=baseline_tp,
            baseline_fp=baseline_fp,
            eligible_gold_tools=eligible_gold_tools,
            baseline_precision=baseline_precision,
            baseline_recall=baseline_recall,
            added_tp=added_tp,
            added_fp=added_fp,
            added_precision=added_precision,
            total_tp=total_tp,
            total_fp=total_fp,
            total_precision=total_precision,
            total_recall=total_recall,
            duplicates=duplicates,
            review_count=review_count,
            routed_to_1383=routed_to_1383,
            routed_to_1384=routed_to_1384,
            rejected_observable_only=rejected_observable_only,
            rejected_quote_missing=rejected_quote_missing,
            rejected_quote_not_in_source=rejected_quote_not_in_source,
            rejected_non_threat_context=rejected_non_threat_context,
            accepted_by_category=accepted_by_category,
            chunks_attempted=chunks_attempted,
            refused_by_timeout_budget=refused_by_timeout_budget,
            refused_by_call_bound=refused_by_call_bound,
            extra_calls=extra_calls,
            extra_duration_s=extra_duration_s,
            extra_tokens=extra_tokens,
            precision_below_baseline=precision_below_baseline,
            majority_upstream_explained=majority_upstream_explained,
            abandon_recommended=bool(reasons_list),
            abandon_reasons=tuple(reasons_list),
        ),
        decisions,
    )


def evaluate_tool_recall_second_pass(
    chunks: Sequence[ToolRecallChunk],
    *,
    source: str = EVALUATION_SOURCE,
    real_llm_executed: bool = False,
    model_name: str = DEFAULT_MODEL_NAME,
    seed: int = DEFAULT_SEED,
    timeout_budget_s: float = DEFAULT_WORKER_JOB_TIMEOUT_S,
    max_extra_calls_per_chunk: int = DEFAULT_MAX_EXTRA_CALLS_PER_CHUNK,
) -> ToolRecallEvalResult:
    """Evaluate all three tool-recall arms with strict #971/#1148 isolation.

    Args:
        chunks: Sequence of chunk or document records to evaluate.
        source: Origin label for the evaluated corpus.
        real_llm_executed: Whether predictions came from a live LLM run.
        model_name: Constant model identifier held fixed across all arms.
        seed: Constant seed held fixed across all arms.
        timeout_budget_s: Latency budget modeling ``WORKER_JOB_TIMEOUT``.
        max_extra_calls_per_chunk: Maximum extra calls permitted per eligible chunk.

    Returns:
        Frozen ``ToolRecallEvalResult`` containing eligibility attribution,
        per-arm metrics, abandonment verdict, and candidate audit decisions.

    Raises:
        ValueError: If numeric bounds are invalid or call scopes are unknown.
    """
    if not math.isfinite(timeout_budget_s) or timeout_budget_s < 0:
        raise ValueError(f"timeout_budget_s must be finite and >= 0, got {timeout_budget_s}")
    if max_extra_calls_per_chunk < 0 or max_extra_calls_per_chunk > 1:
        raise ValueError(
            f"max_extra_calls_per_chunk must be 0 or 1, got {max_extra_calls_per_chunk}"
        )

    eligible_chunks: list[ToolRecallChunk] = []
    chunk_records: list[ChunkEligibilityRecord] = []
    skipped_971_chunks = 0
    truncated_1148_chunks = 0
    partial_read_chunks = 0
    eligible_gold_tools = 0
    total_corpus_gold_tools = 0
    eligible_baseline_tp = 0
    eligible_baseline_fp = 0
    eligible_missed_tools = 0
    missed_tools_971 = 0
    missed_tools_1148 = 0
    missed_tools_partial_read = 0

    for chunk in chunks:
        if chunk.call_scope not in CALL_SCOPES:
            raise ValueError(f"unknown call_scope {chunk.call_scope!r} for chunk {chunk.chunk_id!r}")
        if (
            not math.isfinite(chunk.closed_cost.extra_duration_s)
            or chunk.closed_cost.extra_duration_s < 0
            or chunk.closed_cost.extra_calls < 0
            or chunk.closed_cost.extra_tokens < 0
        ):
            raise ValueError(f"invalid closed_cost for chunk {chunk.chunk_id!r}")
        if (
            not math.isfinite(chunk.general_cost.extra_duration_s)
            or chunk.general_cost.extra_duration_s < 0
            or chunk.general_cost.extra_calls < 0
            or chunk.general_cost.extra_tokens < 0
        ):
            raise ValueError(f"invalid general_cost for chunk {chunk.chunk_id!r}")

        status = classify_chunk_eligibility(chunk)
        tp, fp, _, threat_golds = _score_baseline_chunk(chunk)
        gold_count = len(threat_golds)
        missed = max(0, gold_count - tp)
        total_corpus_gold_tools += gold_count

        if status == ELIGIBILITY_ELIGIBLE:
            eligible_chunks.append(chunk)
            eligible_gold_tools += gold_count
            eligible_baseline_tp += tp
            eligible_baseline_fp += fp
            eligible_missed_tools += missed
        elif status == ELIGIBILITY_SKIPPED_971:
            skipped_971_chunks += 1
            missed_tools_971 += missed
        elif status == ELIGIBILITY_TRUNCATED_1148:
            truncated_1148_chunks += 1
            missed_tools_1148 += missed
        else:
            partial_read_chunks += 1
            missed_tools_partial_read += missed

        chunk_records.append(
            ChunkEligibilityRecord(
                doc_id=chunk.doc_id,
                chunk_id=chunk.chunk_id,
                call_scope=chunk.call_scope,
                status=status,
                threat_gold_count=gold_count,
                baseline_tp=tp,
                baseline_fp=fp,
                missed_tool_count=missed,
                note=chunk.note,
            )
        )

    total_missed = eligible_missed_tools + missed_tools_971 + missed_tools_1148 + missed_tools_partial_read
    upstream_missed = missed_tools_971 + missed_tools_1148
    upstream_share = _safe_div(upstream_missed, total_missed)
    majority_upstream_explained = upstream_share is not None and upstream_share > 0.5

    eligibility = EligibilityBreakdown(
        total_chunks=len(chunks),
        eligible_chunks=len(eligible_chunks),
        skipped_upstream_971_chunks=skipped_971_chunks,
        truncated_upstream_1148_chunks=truncated_1148_chunks,
        partial_read_excluded_chunks=partial_read_chunks,
        eligible_gold_tools=eligible_gold_tools,
        total_corpus_gold_tools=total_corpus_gold_tools,
        eligible_missed_tools=eligible_missed_tools,
        missed_tools_971=missed_tools_971,
        missed_tools_1148=missed_tools_1148,
        missed_tools_partial_read=missed_tools_partial_read,
        total_missed_tools=total_missed,
        upstream_971_1148_missed_tools=upstream_missed,
        upstream_971_1148_missed_share=upstream_share,
    )

    arms: list[ArmSummary] = []
    all_decisions: list[CandidateDecision] = []
    arms_failing_precision: list[str] = []
    for arm_name in ARM_NAMES:
        summary, arm_decisions = _evaluate_arm(
            arm_name,
            eligible_chunks,
            baseline_tp=eligible_baseline_tp,
            baseline_fp=eligible_baseline_fp,
            eligible_gold_tools=eligible_gold_tools,
            majority_upstream_explained=majority_upstream_explained,
            timeout_budget_s=timeout_budget_s,
            max_extra_calls_per_chunk=max_extra_calls_per_chunk,
        )
        arms.append(summary)
        all_decisions.extend(arm_decisions)
        if arm_name != ARM_BASELINE and summary.precision_below_baseline:
            arms_failing_precision.append(arm_name)

    abandon_reasons: list[str] = []
    if arms_failing_precision:
        abandon_reasons.append(_ABANDON_REASON_PRECISION)
    if majority_upstream_explained:
        abandon_reasons.append(_ABANDON_REASON_UPSTREAM)

    abandonment = AbandonmentDecision(
        abandon_recommended=bool(abandon_reasons),
        majority_upstream_explained=majority_upstream_explained,
        upstream_971_1148_missed_share=upstream_share,
        arms_failing_precision=tuple(arms_failing_precision),
        reasons=tuple(abandon_reasons),
    )

    return ToolRecallEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=real_llm_executed,
        model_name=model_name,
        seed=seed,
        timeout_budget_s=timeout_budget_s,
        max_extra_calls_per_chunk=max_extra_calls_per_chunk,
        eligibility=eligibility,
        abandonment=abandonment,
        arms=tuple(arms),
        chunk_records=tuple(chunk_records),
        decisions=tuple(all_decisions),
    )


def _parse_gold_tool(raw: Any, *, chunk_id: str) -> GoldTool:
    """Parse one gold tool entry from a string or mapping."""
    if isinstance(raw, str):
        name = raw.strip()
        if not name:
            raise ValueError(f"empty gold tool name in chunk {chunk_id!r}")
        return GoldTool(name=name)
    if not isinstance(raw, dict):
        raise ValueError(f"gold tool in chunk {chunk_id!r} must be a string or object")
    name = str(raw.get("name", "")).strip()
    if not name:
        raise ValueError(f"gold tool missing name in chunk {chunk_id!r}")
    category = str(raw.get("category", CATEGORY_SYSTEM_TOOL))
    if category not in TOOL_CATEGORIES:
        raise ValueError(f"unknown tool category {category!r} in chunk {chunk_id!r}")
    context = str(raw.get("context", CONTEXT_THREAT_ACTIVITY))
    if context not in CONTEXT_VALUES:
        raise ValueError(f"unknown context {context!r} in chunk {chunk_id!r}")
    raw_aliases = raw.get("aliases", [])
    if not isinstance(raw_aliases, list):
        raise ValueError(f"gold tool aliases in chunk {chunk_id!r} must be a list")
    aliases = tuple(str(a).strip() for a in raw_aliases if str(a).strip())
    return GoldTool(name=name, category=category, context=context, aliases=aliases)


def _parse_cost(raw: Any, *, chunk_id: str, field_name: str) -> ExtraPhaseCost:
    """Parse an ExtraPhaseCost object from JSON."""
    if raw is None:
        return ExtraPhaseCost()
    if not isinstance(raw, dict):
        raise ValueError(f"{field_name} in chunk {chunk_id!r} must be an object")
    extra_calls = raw.get("extra_calls", 1)
    extra_duration_s = raw.get("extra_duration_s", 0.0)
    extra_tokens = raw.get("extra_tokens", 0)
    if not isinstance(extra_calls, int) or isinstance(extra_calls, bool) or extra_calls < 0:
        raise ValueError(f"{field_name}.extra_calls in chunk {chunk_id!r} must be a non-negative int")
    if (
        not isinstance(extra_duration_s, (int, float))
        or isinstance(extra_duration_s, bool)
        or not math.isfinite(float(extra_duration_s))
        or float(extra_duration_s) < 0
    ):
        raise ValueError(
            f"{field_name}.extra_duration_s in chunk {chunk_id!r} must be finite and >= 0"
        )
    if not isinstance(extra_tokens, int) or isinstance(extra_tokens, bool) or extra_tokens < 0:
        raise ValueError(f"{field_name}.extra_tokens in chunk {chunk_id!r} must be a non-negative int")
    return ExtraPhaseCost(
        extra_calls=extra_calls,
        extra_duration_s=float(extra_duration_s),
        extra_tokens=extra_tokens,
    )


def _parse_candidate(raw: Any, *, chunk_id: str, field_name: str) -> ToolCandidate:
    """Parse one second-phase candidate tool object from JSON."""
    if not isinstance(raw, dict):
        raise ValueError(f"{field_name} item in chunk {chunk_id!r} must be an object")
    name = str(raw.get("name", "")).strip()
    if not name:
        raise ValueError(f"{field_name} candidate missing name in chunk {chunk_id!r}")
    category = str(raw.get("category", CATEGORY_UNKNOWN))
    if category not in TOOL_CATEGORIES:
        raise ValueError(f"unknown candidate category {category!r} in chunk {chunk_id!r}")
    passage_context = str(raw.get("passage_context", CONTEXT_THREAT_ACTIVITY))
    if passage_context not in CONTEXT_VALUES:
        raise ValueError(f"unknown passage_context {passage_context!r} in chunk {chunk_id!r}")
    justification_kind = str(raw.get("justification_kind", JUSTIFICATION_USAGE_QUOTE))
    if justification_kind not in JUSTIFICATION_VALUES:
        raise ValueError(
            f"unknown justification_kind {justification_kind!r} in chunk {chunk_id!r}"
        )
    return ToolCandidate(
        name=name,
        usage_quote=str(raw.get("usage_quote", "")),
        category=category,
        passage_context=passage_context,
        justification_kind=justification_kind,
        retyped_as_malware=bool(raw.get("retyped_as_malware", False)),
        alias_collision=bool(raw.get("alias_collision", False)),
        alias_target=str(raw.get("alias_target", "")),
        needs_review=bool(raw.get("needs_review", False)),
        note=str(raw.get("note", "")),
    )


def _parse_chunk(raw: Any, idx: int) -> ToolRecallChunk:
    """Parse one ToolRecallChunk mapping from JSON."""
    if not isinstance(raw, dict):
        raise ValueError(f"chunk entry at index {idx} must be a JSON object")
    doc_id = str(raw.get("doc_id", "")).strip()
    chunk_id = str(raw.get("chunk_id", "")).strip()
    if not doc_id or not chunk_id:
        raise ValueError(f"chunk entry at index {idx} must specify non-empty doc_id and chunk_id")
    text = raw.get("text", "")
    if not isinstance(text, str):
        raise ValueError(f"chunk {chunk_id!r} field 'text' must be a string")
    call_scope = str(raw.get("call_scope", "chunk"))
    if call_scope not in CALL_SCOPES:
        raise ValueError(f"chunk {chunk_id!r} has unknown call_scope {call_scope!r}")

    raw_gold = raw.get("gold_tools", [])
    if not isinstance(raw_gold, list):
        raise ValueError(f"chunk {chunk_id!r} field 'gold_tools' must be a list")
    gold_tools = tuple(_parse_gold_tool(item, chunk_id=chunk_id) for item in raw_gold)

    raw_base = raw.get("baseline_predictions", [])
    if not isinstance(raw_base, list):
        raise ValueError(f"chunk {chunk_id!r} field 'baseline_predictions' must be a list")
    baseline_predictions = tuple(str(item) for item in raw_base)

    raw_closed = raw.get("closed_candidates", [])
    if not isinstance(raw_closed, list):
        raise ValueError(f"chunk {chunk_id!r} field 'closed_candidates' must be a list")
    closed_candidates = tuple(
        _parse_candidate(item, chunk_id=chunk_id, field_name="closed_candidates")
        for item in raw_closed
    )

    raw_general = raw.get("general_candidates", [])
    if not isinstance(raw_general, list):
        raise ValueError(f"chunk {chunk_id!r} field 'general_candidates' must be a list")
    general_candidates = tuple(
        _parse_candidate(item, chunk_id=chunk_id, field_name="general_candidates")
        for item in raw_general
    )

    return ToolRecallChunk(
        doc_id=doc_id,
        chunk_id=chunk_id,
        text=text,
        call_scope=call_scope,
        fully_read=bool(raw.get("fully_read", True)),
        skipped_upstream_971=bool(raw.get("skipped_upstream_971", False)),
        truncated_upstream_1148=bool(raw.get("truncated_upstream_1148", False)),
        gold_tools=gold_tools,
        baseline_predictions=baseline_predictions,
        closed_candidates=closed_candidates,
        general_candidates=general_candidates,
        closed_cost=_parse_cost(raw.get("closed_cost"), chunk_id=chunk_id, field_name="closed_cost"),
        general_cost=_parse_cost(raw.get("general_cost"), chunk_id=chunk_id, field_name="general_cost"),
        note=str(raw.get("note", "")),
    )


def load_tool_recall_input(
    path: Path,
) -> tuple[tuple[ToolRecallChunk, ...], str, bool, str, int]:
    """Load offline tool-recall chunk records from a JSON file.

    Accepts either a top-level JSON list of chunk objects or a JSON object with
    ``chunks`` plus optional ``source``, ``real_llm_executed``, ``model_name``,
    and ``seed`` metadata.

    Raises:
        ValueError: On missing file, oversized payload, invalid JSON, or schema errors.
    """
    if not path.is_file():
        raise ValueError(f"input file does not exist: {path}")
    size = path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds {MAX_INPUT_BYTES} bytes: {size}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"failed to read JSON input {path}: {exc}") from exc

    source = path.name
    real_llm_executed = False
    model_name = DEFAULT_MODEL_NAME
    seed = DEFAULT_SEED

    if isinstance(payload, list):
        raw_chunks = payload
    elif isinstance(payload, dict):
        if "chunks" not in payload or not isinstance(payload["chunks"], list):
            raise ValueError("input JSON object must contain a list field 'chunks'")
        raw_chunks = payload["chunks"]
        if "source" in payload and str(payload["source"]).strip():
            source = str(payload["source"]).strip()
        if "real_llm_executed" in payload:
            real_llm_executed = bool(payload["real_llm_executed"])
        if "model_name" in payload and str(payload["model_name"]).strip():
            model_name = str(payload["model_name"]).strip()
        if "seed" in payload:
            raw_seed = payload["seed"]
            if not isinstance(raw_seed, int) or isinstance(raw_seed, bool):
                raise ValueError("input JSON field 'seed' must be an integer")
            seed = raw_seed
    else:
        raise ValueError("input JSON must be either a list of chunks or an object with 'chunks'")

    chunks = tuple(_parse_chunk(item, idx) for idx, item in enumerate(raw_chunks))
    return chunks, source, real_llm_executed, model_name, seed


def build_synthetic_tool_recall_fixtures() -> tuple[ToolRecallChunk, ...]:
    """Build deterministic offline synthetic fixtures exercising every #1378 safeguard.

    Covers:
    - ``wbadmin``, ``takeown``, ``rundll32``, ``whoami``, ``schtasks``, ``vssadmin``,
      ``powershell``, and ``bcdedit`` system tools;
    - ``Dropbox`` as a hijacked service (``hijacked_service``);
    - defensive-recommendation (``certutil``) and comparison (``netsh``) negative contexts;
    - malware-retyped item routed to #1383 (``DemoLoader``);
    - alias collision routed to #1384 (``WinSCP``);
    - observable-only justification rejection (``198.51.100.44``);
    - fabricated quote rejection (``phantomutil``);
    - dual-use software FPs triggering precision abandonment in ``general_second_pass``;
    - #971 skipped chunk and #1148 truncated chunks (chunk and document scopes);
    - eligible chunk refused by the default ``120.0s`` timeout budget.

    No real LLM calls are executed (``real_llm_executed=False``).
    """
    return (
        ToolRecallChunk(
            doc_id="doc-alpha",
            chunk_id="c1-sys-tools-core",
            call_scope="chunk",
            text=(
                "The operator executed wbadmin delete catalog to remove local backups, "
                "ran takeown /f C:\\ProgramData\\agent.dat before replacing the file, "
                "and invoked rundll32 payload.dll,EntryPoint to launch the loader."
            ),
            gold_tools=(
                GoldTool(name="wbadmin", category=CATEGORY_SYSTEM_TOOL),
                GoldTool(name="takeown", category=CATEGORY_SYSTEM_TOOL),
                GoldTool(name="rundll32", category=CATEGORY_SYSTEM_TOOL),
            ),
            baseline_predictions=("rundll32",),
            closed_candidates=(
                ToolCandidate(
                    name="wbadmin",
                    usage_quote="operator executed wbadmin delete catalog to remove local backups",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
                ToolCandidate(
                    name="takeown",
                    usage_quote="ran takeown /f C:\\ProgramData\\agent.dat before replacing the file",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
                ToolCandidate(
                    name="rundll32",
                    usage_quote="invoked rundll32 payload.dll,EntryPoint to launch the loader",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
            ),
            general_candidates=(
                ToolCandidate(
                    name="wbadmin",
                    usage_quote="operator executed wbadmin delete catalog to remove local backups",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
                ToolCandidate(
                    name="takeown",
                    usage_quote="ran takeown /f C:\\ProgramData\\agent.dat before replacing the file",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
                ToolCandidate(
                    name="rundll32",
                    usage_quote="invoked rundll32 payload.dll,EntryPoint to launch the loader",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
                ToolCandidate(
                    name="phantomutil",
                    usage_quote="operators launched phantomutil for remote staging",
                    category=CATEGORY_UNKNOWN,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    note="fabricated quote absent from source text",
                ),
            ),
            closed_cost=ExtraPhaseCost(extra_calls=1, extra_duration_s=28.0, extra_tokens=1900),
            general_cost=ExtraPhaseCost(extra_calls=1, extra_duration_s=34.0, extra_tokens=2600),
            note="core system tools missed by baseline plus duplicate and fabricated quote",
        ),
        ToolRecallChunk(
            doc_id="doc-alpha",
            chunk_id="c2-hijacked-and-contexts",
            call_scope="chunk",
            text=(
                "During reconnaissance the actor ran whoami /all to confirm privileges and "
                "staged archives inside Dropbox via a compromised token. Analysts should "
                "note putty was installed by IT for routine maintenance. Defenders should "
                "monitor certutil usage across endpoints. Unlike GroupB, which relied on "
                "netsh port proxies, this cluster used custom relays."
            ),
            gold_tools=(
                GoldTool(name="whoami", category=CATEGORY_SYSTEM_TOOL),
                GoldTool(name="Dropbox", category=CATEGORY_HIJACKED_SERVICE),
                GoldTool(
                    name="certutil",
                    category=CATEGORY_SYSTEM_TOOL,
                    context=CONTEXT_DEFENSIVE_RECOMMENDATION,
                ),
                GoldTool(
                    name="netsh",
                    category=CATEGORY_SYSTEM_TOOL,
                    context=CONTEXT_COMPARISON,
                ),
            ),
            baseline_predictions=("legacyprobe",),
            closed_candidates=(
                ToolCandidate(
                    name="whoami",
                    usage_quote="the actor ran whoami /all to confirm privileges",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
                ToolCandidate(
                    name="certutil",
                    usage_quote="Defenders should monitor certutil usage across endpoints",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_DEFENSIVE_RECOMMENDATION,
                ),
            ),
            general_candidates=(
                ToolCandidate(
                    name="whoami",
                    usage_quote="the actor ran whoami /all to confirm privileges",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
                ToolCandidate(
                    name="Dropbox",
                    usage_quote="staged archives inside Dropbox via a compromised token",
                    category=CATEGORY_HIJACKED_SERVICE,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    needs_review=True,
                ),
                ToolCandidate(
                    name="putty",
                    usage_quote="putty was installed by IT for routine maintenance",
                    category=CATEGORY_DUAL_USE_SOFTWARE,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    needs_review=True,
                    note="dual-use IT tool misclassified as threat activity (FP)",
                ),
                ToolCandidate(
                    name="certutil",
                    usage_quote="Defenders should monitor certutil usage across endpoints",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_DEFENSIVE_RECOMMENDATION,
                ),
                ToolCandidate(
                    name="netsh",
                    usage_quote="Unlike GroupB, which relied on netsh port proxies",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_COMPARISON,
                ),
            ),
            closed_cost=ExtraPhaseCost(extra_calls=1, extra_duration_s=25.0, extra_tokens=1700),
            general_cost=ExtraPhaseCost(extra_calls=1, extra_duration_s=31.0, extra_tokens=2400),
            note="hijacked Dropbox service, dual-use FP, defensive and comparison contexts",
        ),
        ToolRecallChunk(
            doc_id="doc-beta",
            chunk_id="c3-routing-and-observable",
            call_scope="chunk",
            text=(
                "Persistence used schtasks /create and vssadmin list shadows while the "
                "host contacted 198.51.100.44. DemoLoader acted as the custom implant, "
                "WinSCP appeared alongside an existing alias record, and an administrator "
                "later referenced rclone in a migration ticket."
            ),
            gold_tools=(
                GoldTool(name="schtasks", category=CATEGORY_SYSTEM_TOOL),
                GoldTool(name="vssadmin", category=CATEGORY_SYSTEM_TOOL),
            ),
            baseline_predictions=("vssadmin",),
            closed_candidates=(
                ToolCandidate(
                    name="schtasks",
                    usage_quote="Persistence used schtasks /create and vssadmin list shadows",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
                ToolCandidate(
                    name="198.51.100.44",
                    usage_quote="198.51.100.44",
                    category=CATEGORY_UNKNOWN,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    justification_kind=JUSTIFICATION_OBSERVABLE_ONLY,
                ),
                ToolCandidate(
                    name="DemoLoader",
                    usage_quote="DemoLoader acted as the custom implant",
                    category=CATEGORY_UNKNOWN,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    retyped_as_malware=True,
                ),
                ToolCandidate(
                    name="WinSCP",
                    usage_quote="WinSCP appeared alongside an existing alias record",
                    category=CATEGORY_DUAL_USE_SOFTWARE,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    alias_collision=True,
                    alias_target="existing_software_alias",
                ),
            ),
            general_candidates=(
                ToolCandidate(
                    name="schtasks",
                    usage_quote="Persistence used schtasks /create and vssadmin list shadows",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
                ToolCandidate(
                    name="198.51.100.44",
                    usage_quote="198.51.100.44",
                    category=CATEGORY_UNKNOWN,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    justification_kind=JUSTIFICATION_OBSERVABLE_ONLY,
                ),
                ToolCandidate(
                    name="DemoLoader",
                    usage_quote="DemoLoader acted as the custom implant",
                    category=CATEGORY_UNKNOWN,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    retyped_as_malware=True,
                ),
                ToolCandidate(
                    name="WinSCP",
                    usage_quote="WinSCP appeared alongside an existing alias record",
                    category=CATEGORY_DUAL_USE_SOFTWARE,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    alias_collision=True,
                    alias_target="existing_software_alias",
                ),
                ToolCandidate(
                    name="rclone",
                    usage_quote="an administrator later referenced rclone in a migration ticket",
                    category=CATEGORY_DUAL_USE_SOFTWARE,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                    needs_review=True,
                    note="dual-use migration reference misclassified as threat activity (FP)",
                ),
            ),
            closed_cost=ExtraPhaseCost(extra_calls=1, extra_duration_s=26.0, extra_tokens=1800),
            general_cost=ExtraPhaseCost(extra_calls=1, extra_duration_s=31.0, extra_tokens=2400),
            note="routes #1383/#1384 and rejects observable-only justification",
        ),
        ToolRecallChunk(
            doc_id="doc-beta",
            chunk_id="c4-timeout-refusal",
            call_scope="chunk",
            text=(
                "The script called powershell -enc to invoke bcdedit /set bootstatuspolicy "
                "ignoreallfailures after privilege escalation."
            ),
            gold_tools=(
                GoldTool(name="powershell", category=CATEGORY_SYSTEM_TOOL),
                GoldTool(name="bcdedit", category=CATEGORY_SYSTEM_TOOL),
            ),
            baseline_predictions=("powershell",),
            closed_candidates=(
                ToolCandidate(
                    name="bcdedit",
                    usage_quote="bcdedit /set bootstatuspolicy ignoreallfailures",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
            ),
            general_candidates=(
                ToolCandidate(
                    name="bcdedit",
                    usage_quote="bcdedit /set bootstatuspolicy ignoreallfailures",
                    category=CATEGORY_SYSTEM_TOOL,
                    passage_context=CONTEXT_THREAT_ACTIVITY,
                ),
            ),
            closed_cost=ExtraPhaseCost(extra_calls=1, extra_duration_s=55.0, extra_tokens=2200),
            general_cost=ExtraPhaseCost(extra_calls=1, extra_duration_s=62.0, extra_tokens=2900),
            note="exceeds default 120.0s timeout budget after earlier eligible chunks",
        ),
        ToolRecallChunk(
            doc_id="doc-beta",
            chunk_id="c5-skipped-971",
            call_scope="chunk",
            skipped_upstream_971=True,
            text="Short note referencing icacls permission reset.",
            gold_tools=(GoldTool(name="icacls", category=CATEGORY_SYSTEM_TOOL),),
            baseline_predictions=(),
            note="withheld upstream by #971 chunk_has_signals filter",
        ),
        ToolRecallChunk(
            doc_id="doc-beta",
            chunk_id="c6-truncated-1148",
            call_scope="chunk",
            truncated_upstream_1148=True,
            text="Truncated Stage-3 payload before bitsadmin download record closed.",
            gold_tools=(GoldTool(name="bitsadmin", category=CATEGORY_SYSTEM_TOOL),),
            baseline_predictions=(),
            note="cut off at provider_at_ceiling (#1148)",
        ),
        ToolRecallChunk(
            doc_id="doc-beta",
            chunk_id="doc-beta-3doc-truncated",
            call_scope="document",
            truncated_upstream_1148=True,
            text="Whole-document Stage-3d output cut off before wmic lateral execution.",
            gold_tools=(GoldTool(name="wmic", category=CATEGORY_SYSTEM_TOOL),),
            baseline_predictions=(),
            note="document-scope cut-off at provider_at_ceiling (#1148)",
        ),
    )


def _fmt_pct(value: float | None) -> str:
    """Format an optional ratio as a percentage string or n/a."""
    if value is None:
        return "n/a"
    return f"{value * 100:.1f}%"


def render_markdown_report(result: ToolRecallEvalResult) -> str:
    """Render a human-readable Markdown report from a ToolRecallEvalResult."""
    elig = result.eligibility
    abd = result.abandonment
    lines: list[str] = [
        "# Conditional Second-Pass Tool Recall Report (#1378)",
        "",
        f"- Schema: `{result.schema_version}`",
        f"- Source: `{result.source}`",
        f"- Real LLM executed: `{str(result.real_llm_executed).lower()}`",
        f"- Constant model / seed: `{result.model_name}` / `{result.seed}`",
        f"- Timeout budget: `{result.timeout_budget_s:.1f}s` "
        f"(max extra calls per eligible chunk: `{result.max_extra_calls_per_chunk}`)",
        "",
        "## Corpus eligibility and missed-tool attribution",
        "",
        f"- Total chunks: `{elig.total_chunks}` "
        f"(eligible: `{elig.eligible_chunks}`, "
        f"`skipped_upstream_971`: `{elig.skipped_upstream_971_chunks}`, "
        f"`truncated_upstream_1148`: `{elig.truncated_upstream_1148_chunks}`, "
        f"`partial_read_excluded`: `{elig.partial_read_excluded_chunks}`)",
        f"- Threat-activity gold tools: `{elig.eligible_gold_tools}` eligible / "
        f"`{elig.total_corpus_gold_tools}` total",
        f"- Missed tools: `{elig.total_missed_tools}` total "
        f"(eligible: `{elig.eligible_missed_tools}`, "
        f"`#971`: `{elig.missed_tools_971}`, "
        f"`#1148`: `{elig.missed_tools_1148}`, "
        f"partial read: `{elig.missed_tools_partial_read}`)",
        f"- `#971` + `#1148` share of missed tools: "
        f"`{_fmt_pct(elig.upstream_971_1148_missed_share)}` "
        f"(`{elig.upstream_971_1148_missed_tools}/{elig.total_missed_tools}`)",
        "",
        "## Abandonment criteria verdict (#1378)",
        "",
        f"- `abandon_recommended`: `{str(abd.abandon_recommended).lower()}`",
        f"- `majority_upstream_explained`: `{str(abd.majority_upstream_explained).lower()}`",
        f"- Arms failing baseline precision: "
        f"`{', '.join(abd.arms_failing_precision) if abd.arms_failing_precision else 'none'}`",
        f"- Reasons: `{', '.join(abd.reasons) if abd.reasons else 'none'}`",
        "",
        "## Arm comparison (eligible fully-read chunks only)",
        "",
        "| Arm | Provenance | Added TP/FP | Added Precision | Total Precision | Total Recall | "
        "Duplicates | Review | #1383 | #1384 | Obs-Only Rej. | Quote Rej. | Ctx Rej. | "
        "Extra Calls | Duration (s) | Tokens | Budget Refused | Abandon? |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for arm in result.arms:
        quote_rej = arm.rejected_quote_missing + arm.rejected_quote_not_in_source
        lines.append(
            f"| `{arm.arm_name}` | `{arm.provenance_source}` | "
            f"{arm.added_tp}/{arm.added_fp} | {_fmt_pct(arm.added_precision)} | "
            f"{_fmt_pct(arm.total_precision)} | {_fmt_pct(arm.total_recall)} | "
            f"{arm.duplicates} | {arm.review_count} | {arm.routed_to_1383} | "
            f"{arm.routed_to_1384} | {arm.rejected_observable_only} | {quote_rej} | "
            f"{arm.rejected_non_threat_context} | {arm.extra_calls} | "
            f"{arm.extra_duration_s:.1f} | {arm.extra_tokens} | "
            f"{arm.refused_by_timeout_budget} | `{str(arm.abandon_recommended).lower()}` |"
        )
    lines.append("")
    if not result.real_llm_executed:
        lines.append(
            "> **Note:** Offline fixture only (`real_llm_executed=false`). These counts "
            "verify harness logic, routing, and abandonment criteria rather than live LLM accuracy."
        )
        lines.append("")
    return "\n".join(lines)
