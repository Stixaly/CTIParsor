"""Deterministic economic LLM verification policies and unverified-claim accounting (#668).

This module defines pure-stdlib planning and accounting primitives for deciding
which extracted CTI claims receive LLM verification under a verification budget,
without ever silently promoting an unverified claim to ``verified``.

``MODE_FULL`` (100% LLM verification) remains the default mode. Economic modes
(``MODE_DETERMINISTIC_SAMPLE`` and ``MODE_IMPACT_PRIORITY``) are opt-in and
produce reproducible, revision-scoped plans whose unverified claims carry an
explicit ``STATUS_UNVERIFIED_BUDGET`` status and export disposition.

This module does not call an LLM and does not modify Stage 3 or Stage 3d runtime
wiring.
"""
from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

MODE_FULL = "full"
MODE_DETERMINISTIC_SAMPLE = "deterministic_sample"
MODE_IMPACT_PRIORITY = "impact_priority"
VALID_MODES: tuple[str, ...] = (
    MODE_FULL,
    MODE_DETERMINISTIC_SAMPLE,
    MODE_IMPACT_PRIORITY,
)

STATUS_VERIFIED = "verified"
STATUS_REJECTED = "rejected"
STATUS_UNVERIFIED_BUDGET = "unverified_budget"
VALID_STATUSES: tuple[str, ...] = (
    STATUS_VERIFIED,
    STATUS_REJECTED,
    STATUS_UNVERIFIED_BUDGET,
)

EXPORT_HOLD_FOR_REVIEW = "hold_for_review"
EXPORT_INCLUDE_UNVERIFIED = "export_marked_unverified"
EXPORT_EXCLUDE = "exclude_from_export"
VALID_UNVERIFIED_EXPORT_POLICIES: tuple[str, ...] = (
    EXPORT_HOLD_FOR_REVIEW,
    EXPORT_INCLUDE_UNVERIFIED,
    EXPORT_EXCLUDE,
)

EXPORT_VERIFIED = "export_verified"
EXPORT_EXCLUDE_REJECTED = "exclude_rejected"

DEFAULT_HIGH_IMPACT_REL_TYPES: frozenset[str] = frozenset(
    {
        "attributed-to",
        "targets",
        "uses",
        "exploits",
        "delivers",
        "exfiltrates-to",
    }
)


def _validate_non_empty_str(name: str, value: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _validate_unit_float(name: str, value: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number in [0.0, 1.0]")
    if value < 0.0 or value > 1.0:
        raise ValueError(f"{name} must be in [0.0, 1.0], got {value!r}")


def _hash_rank_key(document_sha256: str, pipeline_revision: str, claim_id: str) -> str:
    payload = f"{document_sha256}\0{pipeline_revision}\0{claim_id}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class VerificationClaim:
    """Candidate CTI relationship claim eligible for LLM verification."""

    claim_id: str
    source_value: str
    relationship_type: str
    target_value: str
    source_type: str
    target_type: str
    confidence: float
    evidence_count: int
    has_direct_quote: bool
    is_high_impact: bool = False

    def __post_init__(self) -> None:
        """Validate claim fields before planning or scoring."""
        _validate_non_empty_str("claim_id", self.claim_id)
        _validate_non_empty_str("source_value", self.source_value)
        _validate_non_empty_str("relationship_type", self.relationship_type)
        _validate_non_empty_str("target_value", self.target_value)
        _validate_non_empty_str("source_type", self.source_type)
        _validate_non_empty_str("target_type", self.target_type)
        _validate_unit_float("confidence", self.confidence)
        if isinstance(self.evidence_count, bool) or not isinstance(self.evidence_count, int):
            raise ValueError("evidence_count must be an integer")
        if self.evidence_count < 0:
            raise ValueError(f"evidence_count must be >= 0, got {self.evidence_count}")
        if not isinstance(self.has_direct_quote, bool):
            raise ValueError("has_direct_quote must be a boolean")
        if not isinstance(self.is_high_impact, bool):
            raise ValueError("is_high_impact must be a boolean")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the claim to a JSON-compatible dictionary."""
        return {
            "claim_id": self.claim_id,
            "source_value": self.source_value,
            "relationship_type": self.relationship_type,
            "target_value": self.target_value,
            "source_type": self.source_type,
            "target_type": self.target_type,
            "confidence": float(self.confidence),
            "evidence_count": self.evidence_count,
            "has_direct_quote": self.has_direct_quote,
            "is_high_impact": self.is_high_impact,
        }


@dataclass(frozen=True)
class VerificationBudgetPolicy:
    """Policy controlling how claims are selected for verification and exported if unverified."""

    mode: str = MODE_FULL
    sample_rate: float = 1.0
    max_verifications: int | None = None
    unverified_export_policy: str = EXPORT_HOLD_FOR_REVIEW
    high_impact_rel_types: frozenset[str] = field(default_factory=lambda: DEFAULT_HIGH_IMPACT_REL_TYPES)

    def __post_init__(self) -> None:
        """Validate mode, sampling budget, export policy, and high-impact relation types."""
        if self.mode not in VALID_MODES:
            raise ValueError(f"mode must be one of {VALID_MODES}, got {self.mode!r}")
        _validate_unit_float("sample_rate", self.sample_rate)
        if self.max_verifications is not None:
            if isinstance(self.max_verifications, bool) or not isinstance(self.max_verifications, int):
                raise ValueError("max_verifications must be an integer or None")
            if self.max_verifications < 0:
                raise ValueError(f"max_verifications must be >= 0, got {self.max_verifications}")
        if self.unverified_export_policy not in VALID_UNVERIFIED_EXPORT_POLICIES:
            raise ValueError(
                f"unverified_export_policy must be one of {VALID_UNVERIFIED_EXPORT_POLICIES}, "
                f"got {self.unverified_export_policy!r}"
            )
        if not isinstance(self.high_impact_rel_types, frozenset):
            raise ValueError("high_impact_rel_types must be a frozenset of strings")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the policy to a JSON-compatible dictionary."""
        return {
            "mode": self.mode,
            "sample_rate": float(self.sample_rate),
            "max_verifications": self.max_verifications,
            "unverified_export_policy": self.unverified_export_policy,
            "high_impact_rel_types": sorted(self.high_impact_rel_types),
        }


@dataclass(frozen=True)
class VerificationDecision:
    """Per-claim verification selection, status, and export disposition."""

    claim_id: str
    selected_for_llm: bool
    verification_status: str
    export_disposition: str
    selection_reason: str
    impact_score: float

    def __post_init__(self) -> None:
        """Enforce status validity and prevent silent promotion of unselected claims."""
        _validate_non_empty_str("claim_id", self.claim_id)
        if not isinstance(self.selected_for_llm, bool):
            raise ValueError("selected_for_llm must be a boolean")
        if self.verification_status not in VALID_STATUSES:
            raise ValueError(
                f"verification_status must be one of {VALID_STATUSES}, got {self.verification_status!r}"
            )
        if not self.selected_for_llm and self.verification_status in {STATUS_VERIFIED, STATUS_REJECTED}:
            raise ValueError(
                f"Claim {self.claim_id!r} was not selected for LLM verification and cannot be "
                f"marked {self.verification_status!r}"
            )
        _validate_non_empty_str("export_disposition", self.export_disposition)
        _validate_non_empty_str("selection_reason", self.selection_reason)
        if isinstance(self.impact_score, bool) or not isinstance(self.impact_score, (int, float)):
            raise ValueError("impact_score must be a finite number")
        if not math.isfinite(self.impact_score):
            raise ValueError(f"impact_score must be finite, got {self.impact_score!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the verification decision to a JSON-compatible dictionary."""
        return {
            "claim_id": self.claim_id,
            "selected_for_llm": self.selected_for_llm,
            "verification_status": self.verification_status,
            "export_disposition": self.export_disposition,
            "selection_reason": self.selection_reason,
            "impact_score": float(self.impact_score),
        }


@dataclass(frozen=True)
class VerificationPlan:
    """Deterministic verification plan scoped to a document hash and pipeline revision."""

    mode: str
    document_sha256: str
    pipeline_revision: str
    total_claims: int
    selected_count: int
    unverified_count: int
    decisions: tuple[VerificationDecision, ...]

    def __post_init__(self) -> None:
        """Validate plan counts and mode consistency."""
        if self.mode not in VALID_MODES:
            raise ValueError(f"mode must be one of {VALID_MODES}, got {self.mode!r}")
        _validate_non_empty_str("document_sha256", self.document_sha256)
        _validate_non_empty_str("pipeline_revision", self.pipeline_revision)
        if self.total_claims != len(self.decisions):
            raise ValueError(
                f"total_claims ({self.total_claims}) must equal len(decisions) ({len(self.decisions)})"
            )
        actual_selected = sum(1 for decision in self.decisions if decision.selected_for_llm)
        actual_unverified = self.total_claims - actual_selected
        if self.selected_count != actual_selected:
            raise ValueError(
                f"selected_count ({self.selected_count}) must equal selected decisions ({actual_selected})"
            )
        if self.unverified_count != actual_unverified:
            raise ValueError(
                f"unverified_count ({self.unverified_count}) must equal unselected decisions ({actual_unverified})"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the verification plan to a JSON-compatible dictionary."""
        return {
            "mode": self.mode,
            "document_sha256": self.document_sha256,
            "pipeline_revision": self.pipeline_revision,
            "total_claims": self.total_claims,
            "selected_count": self.selected_count,
            "unverified_count": self.unverified_count,
            "decisions": [decision.to_dict() for decision in self.decisions],
        }


def compute_claim_impact_score(claim: VerificationClaim, policy: VerificationBudgetPolicy) -> float:
    """Compute a deterministic verification-priority score in ``[0.0, 1.0]``.

    Higher scores indicate claims with greater need for LLM verification:
    high-impact relationship types, explicitly flagged high-impact claims,
    lower confidence scores, claims without a direct supporting quote, and
    claims backed by at most one piece of evidence.
    """
    high_impact_rel_types = {rel.lower() for rel in policy.high_impact_rel_types}
    score = 0.0
    if claim.relationship_type.lower() in high_impact_rel_types:
        score += 0.30
    if claim.is_high_impact:
        score += 0.25
    score += 0.25 * (1.0 - float(claim.confidence))
    if not claim.has_direct_quote:
        score += 0.12
    if claim.evidence_count <= 1:
        score += 0.08
    return round(min(1.0, max(0.0, score)), 6)


def plan_verification(
    claims: Sequence[VerificationClaim],
    *,
    document_sha256: str,
    pipeline_revision: str,
    policy: VerificationBudgetPolicy | None = None,
) -> VerificationPlan:
    """Build a deterministic verification plan for ``claims``.

    - ``MODE_FULL`` (default) selects 100% of claims.
    - ``MODE_DETERMINISTIC_SAMPLE`` ranks claims by SHA-256 of
      ``(document_sha256, pipeline_revision, claim.claim_id)`` so identical
      inputs and revisions yield the exact same subset regardless of input order.
    - ``MODE_IMPACT_PRIORITY`` ranks claims by descending impact score with the
      same deterministic SHA-256 tie-breaker.

    Planned decisions start in ``STATUS_UNVERIFIED_BUDGET`` until an explicit
    LLM verdict is applied via :func:`apply_verification_outcomes`.
    """
    _validate_non_empty_str("document_sha256", document_sha256)
    _validate_non_empty_str("pipeline_revision", pipeline_revision)
    active_policy = policy if policy is not None else VerificationBudgetPolicy()

    seen_ids: set[str] = set()
    scored_items: list[tuple[VerificationClaim, float, str]] = []
    for claim in claims:
        if claim.claim_id in seen_ids:
            raise ValueError(f"Duplicate claim_id in verification plan: {claim.claim_id!r}")
        seen_ids.add(claim.claim_id)
        score = compute_claim_impact_score(claim, active_policy)
        tie_hash = _hash_rank_key(document_sha256, pipeline_revision, claim.claim_id)
        scored_items.append((claim, score, tie_hash))

    total = len(scored_items)
    if active_policy.mode == MODE_FULL:
        selected_ids = {claim.claim_id for claim, _score, _hash in scored_items}
        selected_reason = "full_verification"
    else:
        quota = math.ceil(total * active_policy.sample_rate) if total > 0 else 0
        if active_policy.max_verifications is not None:
            quota = min(quota, active_policy.max_verifications)
        if active_policy.mode == MODE_DETERMINISTIC_SAMPLE:
            ranked = sorted(scored_items, key=lambda item: (item[2], item[0].claim_id))
            selected_reason = "deterministic_sample"
        else:
            ranked = sorted(scored_items, key=lambda item: (-item[1], item[2], item[0].claim_id))
            selected_reason = "impact_priority"
        selected_ids = {claim.claim_id for claim, _score, _hash in ranked[:quota]}

    decisions = tuple(
        VerificationDecision(
            claim_id=claim.claim_id,
            selected_for_llm=claim.claim_id in selected_ids,
            verification_status=STATUS_UNVERIFIED_BUDGET,
            export_disposition=active_policy.unverified_export_policy,
            selection_reason=selected_reason if claim.claim_id in selected_ids else "unselected_budget",
            impact_score=score,
        )
        for claim, score, _tie_hash in sorted(scored_items, key=lambda item: item[0].claim_id)
    )
    selected_count = len(selected_ids)
    return VerificationPlan(
        mode=active_policy.mode,
        document_sha256=document_sha256,
        pipeline_revision=pipeline_revision,
        total_claims=total,
        selected_count=selected_count,
        unverified_count=total - selected_count,
        decisions=decisions,
    )


def apply_verification_outcomes(
    plan: VerificationPlan,
    llm_verdicts: Mapping[str, bool],
    policy: VerificationBudgetPolicy,
) -> tuple[VerificationDecision, ...]:
    """Apply LLM verifier outcomes to a plan with zero silent promotion.

    - Selected claims with verdict ``True`` become ``STATUS_VERIFIED`` with
      ``export_disposition="export_verified"``.
    - Selected claims with verdict ``False`` become ``STATUS_REJECTED`` with
      ``export_disposition="exclude_rejected"``.
    - Selected claims missing a verdict remain ``STATUS_UNVERIFIED_BUDGET`` with
      ``export_disposition=policy.unverified_export_policy``.
    - Unselected claims ALWAYS remain ``STATUS_UNVERIFIED_BUDGET`` with
      ``export_disposition=policy.unverified_export_policy``, even if a verdict
      key is unexpectedly present in ``llm_verdicts``.
    """
    outcomes: list[VerificationDecision] = []
    for decision in plan.decisions:
        if not decision.selected_for_llm:
            outcomes.append(
                VerificationDecision(
                    claim_id=decision.claim_id,
                    selected_for_llm=False,
                    verification_status=STATUS_UNVERIFIED_BUDGET,
                    export_disposition=policy.unverified_export_policy,
                    selection_reason=decision.selection_reason,
                    impact_score=decision.impact_score,
                )
            )
            continue

        if decision.claim_id not in llm_verdicts:
            outcomes.append(
                VerificationDecision(
                    claim_id=decision.claim_id,
                    selected_for_llm=True,
                    verification_status=STATUS_UNVERIFIED_BUDGET,
                    export_disposition=policy.unverified_export_policy,
                    selection_reason=f"{decision.selection_reason}:missing_verdict",
                    impact_score=decision.impact_score,
                )
            )
            continue

        verdict = llm_verdicts[decision.claim_id]
        if not isinstance(verdict, bool):
            raise ValueError(
                f"LLM verdict for claim {decision.claim_id!r} must be a bool, got {type(verdict).__name__}"
            )
        if verdict:
            outcomes.append(
                VerificationDecision(
                    claim_id=decision.claim_id,
                    selected_for_llm=True,
                    verification_status=STATUS_VERIFIED,
                    export_disposition=EXPORT_VERIFIED,
                    selection_reason=decision.selection_reason,
                    impact_score=decision.impact_score,
                )
            )
        else:
            outcomes.append(
                VerificationDecision(
                    claim_id=decision.claim_id,
                    selected_for_llm=True,
                    verification_status=STATUS_REJECTED,
                    export_disposition=EXPORT_EXCLUDE_REJECTED,
                    selection_reason=decision.selection_reason,
                    impact_score=decision.impact_score,
                )
            )
    return tuple(outcomes)
