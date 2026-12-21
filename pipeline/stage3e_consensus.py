"""
Stage 3e — cross-model consensus (anti-hallucination).

Runs the same chunk through a SECOND LLM provider and uses agreement as a trust
signal.  This is a stronger, cheaper alternative to single-model self-verification
(Stage 3d): a model is a poor judge of its own hallucination, but two *different*
models disagreeing is a real signal.

Reconciliation operates on relationships only — the highest-hallucination-risk
output — keyed exactly like ``_merge_results`` in stage3_llm:
    (source_value.lower(), relationship_type, target_value.lower())

Opt-in via ENABLE_CONSENSUS=true; the second provider is CONSENSUS_PROVIDER.

Issue #962, variante 6 — CONSENSUS_DISAGREE_REVIEW (default false): a
disagreement (only the primary proposed the relationship) sends the claim to
review (ADR-0082, rel_review) instead of the -0.20 penalty.  Measured alone on
the verifier bench (evaluation/verify3d_forms.py) against the neutral witness.
"""
from __future__ import annotations

import os

from api.logging_config import get_logger
from models.schemas import EvidenceLabel
from pipeline.env_flags import env_bool
from pipeline.stage3_llm import LLMEnrichmentResult

logger = get_logger(__name__)

# Confidence adjustments applied during reconciliation.
_AGREE_BOOST   = 0.10   # both models proposed the relationship
_SINGLE_PENALTY = 0.20  # only the primary model proposed it

# Issue #962 — the reason a disagreement-sent-to-review carries.  It reuses an
# entry of the shared vocabulary (decisions.REL_HELD_REASONS): the consensus
# answer was silent on this claim.  A dedicated reason ("consensus disagreed
# with the claim") belongs to decisions.py, outside this feature's claims —
# see ADR-0138.
_DISAGREE_REVIEW = env_bool("CONSENSUS_DISAGREE_REVIEW", default=False)
CONSENSUS_HELD_REASON = "verification answer silent on this claim"


def disagree_review_enabled() -> bool:
    """CONSENSUS_DISAGREE_REVIEW read at CALL time (issue #1269).  The
    module-level constant above is only the import-time default:
    stage3_settings()'s Stage 3 fingerprint reads the environment
    dynamically, so the execution must read the same value the same way."""
    return env_bool("CONSENSUS_DISAGREE_REVIEW", default=_DISAGREE_REVIEW)


def consensus_disabled_reason() -> str | None:
    """The sentence the warning gives when consensus was asked for and refused
    (#998), None otherwise, including when it was not asked for."""
    if not env_bool("ENABLE_CONSENSUS"):
        return None
    second = os.getenv("CONSENSUS_PROVIDER", "").strip().lower()
    primary = os.getenv("LLM_PROVIDER", "anthropic").strip().lower()
    if second == "none":
        # No second provider named: the same as ENABLE_CONSENSUS=false.
        return None
    if not second:
        return "ENABLE_CONSENSUS=true but CONSENSUS_PROVIDER is unset — disabled."
    if second == primary:
        return (f"CONSENSUS_PROVIDER == LLM_PROVIDER ({second}) — consensus needs two "
                "different models; disabled.")
    return None


def consensus_enabled() -> bool:
    """True when cross-model consensus is switched on and a 2nd provider is set."""
    if not env_bool("ENABLE_CONSENSUS"):
        return False
    if os.getenv("CONSENSUS_PROVIDER", "").strip().lower() == "none":
        return False
    reason = consensus_disabled_reason()
    if reason is not None:
        logger.warning(f"[Stage 3e] {reason}")
        return False
    return True


def consensus_provider() -> str:
    """The provider named by CONSENSUS_PROVIDER, in lower case. Empty when it is not set."""
    return os.getenv("CONSENSUS_PROVIDER", "").strip().lower()


def reconcile(
    primary: LLMEnrichmentResult,
    secondary: LLMEnrichmentResult,
    *,
    disagree_review: bool | None = None,
) -> LLMEnrichmentResult:
    """Keep all of ``primary`` but re-grade its relationships using ``secondary``.

    - A relationship both models proposed gets a confidence boost.  A `gap`
      proposal from the secondary (it could not find the claim in the text) is
      not agreement: when every secondary proposal for the triplet is `gap`, the
      relationship is left as it is (issue #399).
    - A relationship only the primary proposed loses confidence and, if it was
      labelled "observed", is downgraded to "reported" so it can no longer
      auto-promote in the review UI on a single model's word.
    - Issue #962, `disagree_review` (CONSENSUS_DISAGREE_REVIEW): instead of the
      penalty, the disagreed claim moves to ``rel_review`` (ADR-0082) with its
      confidence untouched — kept out of the bundle until an analyst decides.
      None falls back to the env flag (default false: the -0.20 penalty).
    """
    from pipeline import llm_stats
    from pipeline.stage3_llm import RelationshipReview

    review = disagree_review_enabled() if disagree_review is None else disagree_review
    sec_labels: dict[tuple[str, str, str], list[EvidenceLabel]] = {}
    for r in secondary.relationships:
        key = (r.source_value.lower(), r.relationship_type, r.target_value.lower())
        sec_labels.setdefault(key, []).append(r.evidence_label)

    agreed = 0
    kept = []
    held = list(primary.rel_review)
    for rel in primary.relationships:
        key = (rel.source_value.lower(), rel.relationship_type, rel.target_value.lower())
        proposed = sec_labels.get(key)
        if proposed is None:
            if review:
                # A disagreement is a real signal, not a score: the claim waits
                # for an analyst instead of shipping penalised.
                llm_stats.bump("consensus_disagree_review")
                held.append(RelationshipReview(**rel.model_dump(), reason=CONSENSUS_HELD_REASON))
                continue
            rel.confidence = max(0.0, rel.confidence - _SINGLE_PENALTY)
            if rel.evidence_label == EvidenceLabel.OBSERVED:
                rel.evidence_label = EvidenceLabel.REPORTED
        elif all(label == EvidenceLabel.GAP for label in proposed):
            # Neutral: the secondary only says it cannot find the claim.
            pass
        else:
            rel.confidence = min(1.0, rel.confidence + _AGREE_BOOST)
            agreed += 1
        kept.append(rel)

    logger.info(
        "[Stage 3e] consensus: %d/%d relationships corroborated by %s%s",
        agreed, len(primary.relationships), consensus_provider() or "secondary",
        f", {len(held) - len(primary.rel_review)} sent to review (disagreement)" if review else "",
    )
    return primary.model_copy(update={"relationships": kept, "rel_review": held})
