# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for NLI second-opinion verification (#961).

Stage 3d (``pipeline/stage3d_verify.py``) asks the same LLM that extracted a
relationship to verify its own claim, which leaves correlated hallucination
errors intact.  Stage 3e (``pipeline/stage3e_consensus.py``) replays full
extraction on a second LLM provider, roughly doubling inference cost.

This pure-stdlib module compares four verifier arms on a deterministic,
synthetic claim-passage benchmark without downloading or invoking any live
LLM or NLI model:

1. ``stage3d_self_verify_only`` — baseline same-model self-verification.
2. ``stage3e_full_second_llm`` — full second-LLM extraction replay (2.0x proxy).
3. ``nli_second_opinion_all`` — small entailment verifier run on every claim.
4. ``nli_second_opinion_selective`` — small entailment verifier routed only to
   doubtful, unquoted, high-risk, or non-entailed claims.

Every generated report explicitly sets ``real_model_executed=False`` and
``source="synthetic_offline_fixture"`` so offline proxy metrics cannot be
mistaken for a live MiniCheck/NLI benchmark on real CTI corpora.

Fail-closed invariant (aligned with ADR-0082): when a verifier returns
``model_unavailable_abstain`` (or ``neutral_insufficient``), the claim is held
for analyst review and is never silently accepted as verified.
"""
from __future__ import annotations

import json
import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
DEFAULT_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 961
DEFAULT_DOUBT_THRESHOLD = 0.75
DEFAULT_LATENCY_BUDGET_MS_PER_CLAIM = 150.0
DEFAULT_NLI_UNIT_COST_FACTOR = 0.08
DEFAULT_STAGE3D_COST_FACTOR = 1.0
DEFAULT_STAGE3E_COST_FACTOR = 2.0

ARM_STAGE3D_ONLY = "stage3d_self_verify_only"
ARM_STAGE3E_SECOND_LLM = "stage3e_full_second_llm"
ARM_NLI_ALL = "nli_second_opinion_all"
ARM_NLI_SELECTIVE = "nli_second_opinion_selective"
ARM_NAMES: tuple[str, ...] = (
    ARM_STAGE3D_ONLY,
    ARM_STAGE3E_SECOND_LLM,
    ARM_NLI_ALL,
    ARM_NLI_SELECTIVE,
)

VERDICT_ENTAILED = "entailed"
VERDICT_CONTRADICTED = "contradicted"
VERDICT_NEUTRAL_INSUFFICIENT = "neutral_insufficient"
VERDICT_MODEL_UNAVAILABLE_ABSTAIN = "model_unavailable_abstain"
VALID_VERDICTS: tuple[str, ...] = (
    VERDICT_ENTAILED,
    VERDICT_CONTRADICTED,
    VERDICT_NEUTRAL_INSUFFICIENT,
    VERDICT_MODEL_UNAVAILABLE_ABSTAIN,
)

DISPOSITION_ACCEPTED = "accepted"
DISPOSITION_REJECTED = "rejected"
DISPOSITION_REVIEW = "held_for_review"
DISPOSITION_MARKED_DENIED = "marked_denied"

SCENARIO_CLEAR_ENTAILMENT = "clear_entailment"
SCENARIO_CORRELATED_FP = "correlated_fp_caught_by_nli"
SCENARIO_DIRECTION_REVERSAL = "direction_reversal"
SCENARIO_NEGATED_CLAIM = "negated_claim_vs_affirmed_quote"
SCENARIO_INSUFFICIENT_NEUTRAL = "insufficient_neutral_passage"
SCENARIO_AMBIGUOUS_MULTI_ENTITY = "ambiguous_multi_entity_passage"
SCENARIO_MODEL_UNAVAILABLE = "model_unavailable_fail_closed"
SCENARIO_GENUINE_RARE = "genuine_rare_supported_claim"
SCENARIO_ORDER: tuple[str, ...] = (
    SCENARIO_CLEAR_ENTAILMENT,
    SCENARIO_CORRELATED_FP,
    SCENARIO_DIRECTION_REVERSAL,
    SCENARIO_NEGATED_CLAIM,
    SCENARIO_INSUFFICIENT_NEUTRAL,
    SCENARIO_AMBIGUOUS_MULTI_ENTITY,
    SCENARIO_MODEL_UNAVAILABLE,
    SCENARIO_GENUINE_RARE,
)

HIGH_RISK_RELATION_TYPES: frozenset[str] = frozenset({
    "attributed-to",
    "targets",
    "exploits",
    "exfiltrates-to",
    "delivers",
})

_REQUIRED_CASE_KEYS: tuple[str, ...] = (
    "case_id",
    "scenario",
    "passage",
    "source_entity",
    "relationship_type",
    "target_entity",
    "claim_text",
    "gold_entailed",
    "extraction_confidence",
    "has_direct_quote",
    "is_high_risk",
    "stage3d_verdict",
    "stage3e_verdict",
    "nli_verdict",
    "nli_entailment_score",
    "stage3d_latency_ms",
    "stage3e_extra_latency_ms",
    "nli_latency_ms",
)


@dataclass(frozen=True)
class SecondOpinionCase:
    """One synthetic claim-passage benchmark item with simulated verifier outputs."""

    case_id: str
    scenario: str
    passage: str
    source_entity: str
    relationship_type: str
    target_entity: str
    claim_text: str
    gold_entailed: bool
    extraction_confidence: float
    has_direct_quote: bool
    is_high_risk: bool
    stage3d_verdict: str
    stage3e_verdict: str
    nli_verdict: str
    nli_entailment_score: float
    stage3d_latency_ms: float
    stage3e_extra_latency_ms: float
    nli_latency_ms: float
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this case."""
        return {
            "case_id": self.case_id,
            "scenario": self.scenario,
            "passage": self.passage,
            "source_entity": self.source_entity,
            "relationship_type": self.relationship_type,
            "target_entity": self.target_entity,
            "claim_text": self.claim_text,
            "gold_entailed": self.gold_entailed,
            "extraction_confidence": self.extraction_confidence,
            "has_direct_quote": self.has_direct_quote,
            "is_high_risk": self.is_high_risk,
            "stage3d_verdict": self.stage3d_verdict,
            "stage3e_verdict": self.stage3e_verdict,
            "nli_verdict": self.nli_verdict,
            "nli_entailment_score": self.nli_entailment_score,
            "stage3d_latency_ms": self.stage3d_latency_ms,
            "stage3e_extra_latency_ms": self.stage3e_extra_latency_ms,
            "nli_latency_ms": self.nli_latency_ms,
            "note": self.note,
        }


@dataclass(frozen=True)
class CaseDecision:
    """Decision record produced by one verifier arm for a single benchmark case."""

    case_id: str
    scenario: str
    arm: str
    gold_entailed: bool
    nli_invoked: bool
    second_llm_invoked: bool
    stage3d_verdict: str
    final_verdict: str
    disposition: str
    disagreed_with_3d: bool
    abstained_fail_closed: bool
    estimated_latency_ms: float
    routing_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this decision."""
        return {
            "case_id": self.case_id,
            "scenario": self.scenario,
            "arm": self.arm,
            "gold_entailed": self.gold_entailed,
            "nli_invoked": self.nli_invoked,
            "second_llm_invoked": self.second_llm_invoked,
            "stage3d_verdict": self.stage3d_verdict,
            "final_verdict": self.final_verdict,
            "disposition": self.disposition,
            "disagreed_with_3d": self.disagreed_with_3d,
            "abstained_fail_closed": self.abstained_fail_closed,
            "estimated_latency_ms": round(self.estimated_latency_ms, 4),
            "routing_reasons": list(self.routing_reasons),
        }


@dataclass(frozen=True)
class ArmSummary:
    """Aggregate quality, cost, latency, and review-load metrics for one verifier arm."""

    arm: str
    total_cases: int
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    false_positive_catch_rate: float
    over_rejection_rate: float
    disagreement_rate_vs_3d: float
    nli_invocation_rate: float
    second_llm_invocation_rate: float
    relative_cost_factor: float
    estimated_total_latency_ms: float
    estimated_mean_latency_ms: float
    latency_budget_ms_per_claim: float
    within_latency_budget: bool
    accepted_count: int
    rejected_count: int
    held_for_review_count: int
    marked_denied_count: int
    abstain_fail_closed_count: int
    review_load_rate: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this arm summary."""
        return {
            "arm": self.arm,
            "total_cases": self.total_cases,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "false_positive_catch_rate": round(self.false_positive_catch_rate, 4),
            "over_rejection_rate": round(self.over_rejection_rate, 4),
            "disagreement_rate_vs_3d": round(self.disagreement_rate_vs_3d, 4),
            "nli_invocation_rate": round(self.nli_invocation_rate, 4),
            "second_llm_invocation_rate": round(self.second_llm_invocation_rate, 4),
            "relative_cost_factor": round(self.relative_cost_factor, 4),
            "estimated_total_latency_ms": round(self.estimated_total_latency_ms, 2),
            "estimated_mean_latency_ms": round(self.estimated_mean_latency_ms, 2),
            "latency_budget_ms_per_claim": round(self.latency_budget_ms_per_claim, 2),
            "within_latency_budget": self.within_latency_budget,
            "accepted_count": self.accepted_count,
            "rejected_count": self.rejected_count,
            "held_for_review_count": self.held_for_review_count,
            "marked_denied_count": self.marked_denied_count,
            "abstain_fail_closed_count": self.abstain_fail_closed_count,
            "review_load_rate": round(self.review_load_rate, 4),
        }


@dataclass(frozen=True)
class ScenarioBreakdown:
    """Per-scenario comparison of accepted, held, and denied outcomes across arms."""

    scenario: str
    case_count: int
    gold_entailed_count: int
    gold_non_entailed_count: int
    arm_outcomes: dict[str, dict[str, int]]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this breakdown."""
        return {
            "scenario": self.scenario,
            "case_count": self.case_count,
            "gold_entailed_count": self.gold_entailed_count,
            "gold_non_entailed_count": self.gold_non_entailed_count,
            "arm_outcomes": self.arm_outcomes,
        }


@dataclass(frozen=True)
class AirGapChecklistItem:
    """Operational, licensing, or air-gap readiness requirement for a live NLI verifier."""

    item_id: str
    category: str
    requirement: str
    status: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this checklist item."""
        return {
            "item_id": self.item_id,
            "category": self.category,
            "requirement": self.requirement,
            "status": self.status,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class SecondOpinionReport:
    """Complete deterministic offline evaluation report for issue #961."""

    schema_version: str
    source: str
    real_model_executed: bool
    seed: int
    doubt_threshold: float
    latency_budget_ms_per_claim: float
    nli_unit_cost_factor: float
    total_cases: int
    gold_entailed_count: int
    gold_non_entailed_count: int
    evaluated_order: tuple[str, ...]
    arms: dict[str, ArmSummary]
    scenario_breakdown: tuple[ScenarioBreakdown, ...]
    case_decisions: dict[str, tuple[CaseDecision, ...]]
    air_gap_checklist: tuple[AirGapChecklistItem, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of the full report."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_model_executed": self.real_model_executed,
            "seed": self.seed,
            "doubt_threshold": self.doubt_threshold,
            "latency_budget_ms_per_claim": self.latency_budget_ms_per_claim,
            "nli_unit_cost_factor": self.nli_unit_cost_factor,
            "total_cases": self.total_cases,
            "gold_entailed_count": self.gold_entailed_count,
            "gold_non_entailed_count": self.gold_non_entailed_count,
            "evaluated_order": list(self.evaluated_order),
            "arms": {name: summary.to_dict() for name, summary in self.arms.items()},
            "scenario_breakdown": [item.to_dict() for item in self.scenario_breakdown],
            "case_decisions": {
                name: [decision.to_dict() for decision in decisions]
                for name, decisions in self.case_decisions.items()
            },
            "air_gap_checklist": [item.to_dict() for item in self.air_gap_checklist],
        }


DEFAULT_AIR_GAP_CHECKLIST: tuple[AirGapChecklistItem, ...] = (
    AirGapChecklistItem(
        item_id="AG-01",
        category="air-gap",
        requirement="Local weights only with offline loader flags",
        status="pending_live_integration",
        notes=(
            "Mount verified weights locally and enforce HF_HUB_OFFLINE=1 and "
            "TRANSFORMERS_OFFLINE=1 so runtime never initiates outbound fetches."
        ),
    ),
    AirGapChecklistItem(
        item_id="AG-02",
        category="integrity",
        requirement="Pinned model revision and SHA-256 digest check",
        status="pending_live_integration",
        notes=(
            "Pin checkpoint revision and verify SHA-256 before loading; reject "
            "corrupt or mismatched weights into model_unavailable_abstain."
        ),
    ),
    AirGapChecklistItem(
        item_id="AG-03",
        category="licensing",
        requirement="Audit model weights and tokenizer license before vendoring",
        status="pending_live_integration",
        notes=(
            "Confirm Apache-2.0 or MIT compatibility for MiniCheck-class checkpoints "
            "(e.g., DeBERTa-v3 or Flan-T5 entailment variants) and update "
            "THIRD_PARTY_NOTICES.md and REUSE.toml if adopted."
        ),
    ),
    AirGapChecklistItem(
        item_id="AG-04",
        category="safety",
        requirement="Fail-closed handling on model unavailability or timeout",
        status="verified_in_harness",
        notes=(
            "model_unavailable_abstain always maps to held_for_review (ADR-0082) "
            "and never silently promotes an unchecked claim to accepted."
        ),
    ),
    AirGapChecklistItem(
        item_id="AG-05",
        category="performance",
        requirement="Measure real CPU/GPU latency and memory footprint",
        status="pending_live_integration",
        notes=(
            "Proxy cost (0.08x) and latency figures in this offline harness must be "
            "replaced with measurements on target hardware before changing any default."
        ),
    ),
    AirGapChecklistItem(
        item_id="AG-06",
        category="evaluation",
        requirement="Live benchmark gate on AnnoCTR dev and in-house gold set",
        status="pending_live_integration",
        notes=(
            "Run real-model comparison against a neutral witness before enabling "
            "any opt-in Stage 3d second-opinion flag in production."
        ),
    ),
)


DEFAULT_BENCHMARK_CASES: tuple[SecondOpinionCase, ...] = (
    # 1. Clear entailment (3 true positives; high confidence, quoted, non-high-risk).
    SecondOpinionCase(
        case_id="c01",
        scenario=SCENARIO_CLEAR_ENTAILMENT,
        passage="Analysts observed BeaconLite establishing beacons to 198.51.100.14 over HTTPS.",
        source_entity="BeaconLite",
        relationship_type="communicates-with",
        target_entity="198.51.100.14",
        claim_text="BeaconLite communicates with 198.51.100.14.",
        gold_entailed=True,
        extraction_confidence=0.94,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_ENTAILED,
        nli_entailment_score=0.96,
        stage3d_latency_ms=42.0,
        stage3e_extra_latency_ms=260.0,
        nli_latency_ms=34.0,
        note="Direct quoted network communication; skipped by selective routing.",
    ),
    SecondOpinionCase(
        case_id="c02",
        scenario=SCENARIO_CLEAR_ENTAILMENT,
        passage="The installer drops helper.dll into the user profile directory for persistence.",
        source_entity="installer.exe",
        relationship_type="drops",
        target_entity="helper.dll",
        claim_text="installer.exe drops helper.dll.",
        gold_entailed=True,
        extraction_confidence=0.92,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_ENTAILED,
        nli_entailment_score=0.95,
        stage3d_latency_ms=40.0,
        stage3e_extra_latency_ms=245.0,
        nli_latency_ms=31.0,
        note="Unambiguous file drop stated verbatim.",
    ),
    SecondOpinionCase(
        case_id="c03",
        scenario=SCENARIO_CLEAR_ENTAILMENT,
        passage="During post-exploitation, KestrelLoader uses PowerShell scripts to gather host metadata.",
        source_entity="KestrelLoader",
        relationship_type="uses",
        target_entity="PowerShell",
        claim_text="KestrelLoader uses PowerShell.",
        gold_entailed=True,
        extraction_confidence=0.89,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_ENTAILED,
        nli_entailment_score=0.93,
        stage3d_latency_ms=44.0,
        stage3e_extra_latency_ms=255.0,
        nli_latency_ms=33.0,
        note="Straightforward tool-use claim with explicit evidence.",
    ),
    # 2. Correlated self-verify false positives (3d hallucinates entailed; NLI catches them).
    SecondOpinionCase(
        case_id="c04",
        scenario=SCENARIO_CORRELATED_FP,
        passage="APT-Kestrel operated custom phishing lures against regional logistics firms in Q2.",
        source_entity="APT-Kestrel",
        relationship_type="uses",
        target_entity="CobaltStrike",
        claim_text="APT-Kestrel uses CobaltStrike.",
        gold_entailed=False,
        extraction_confidence=0.61,
        has_direct_quote=False,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_entailment_score=0.14,
        stage3d_latency_ms=48.0,
        stage3e_extra_latency_ms=280.0,
        nli_latency_ms=38.0,
        note="Training-data prior leaked by extraction and ratified by same-model 3d.",
    ),
    SecondOpinionCase(
        case_id="c05",
        scenario=SCENARIO_CORRELATED_FP,
        passage="ViperDrop encrypted workstation backups before deleting volume shadow copies.",
        source_entity="ViperDrop",
        relationship_type="attributed-to",
        target_entity="NorthPeak Group",
        claim_text="ViperDrop is attributed to NorthPeak Group.",
        gold_entailed=False,
        extraction_confidence=0.57,
        has_direct_quote=False,
        is_high_risk=True,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_entailment_score=0.11,
        stage3d_latency_ms=51.0,
        stage3e_extra_latency_ms=290.0,
        nli_latency_ms=36.0,
        note="Both generative LLMs over-associated ransomware with a familiar group; NLI flags unsupported.",
    ),
    SecondOpinionCase(
        case_id="c06",
        scenario=SCENARIO_CORRELATED_FP,
        passage="The advisory discusses remediation steps for CVE-2025-0101 affecting gateway appliances.",
        source_entity="BeaconLite",
        relationship_type="exploits",
        target_entity="CVE-2025-0101",
        claim_text="BeaconLite exploits CVE-2025-0101.",
        gold_entailed=False,
        extraction_confidence=0.68,
        has_direct_quote=False,
        is_high_risk=True,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_entailment_score=0.19,
        stage3d_latency_ms=46.0,
        stage3e_extra_latency_ms=270.0,
        nli_latency_ms=35.0,
        note="Vulnerability mentioned without linking it to BeaconLite.",
    ),
    # 3. Subtle direction reversal (A targets B vs B targets A).
    SecondOpinionCase(
        case_id="c07",
        scenario=SCENARIO_DIRECTION_REVERSAL,
        passage="Security defenders at HeliosCorp deployed honeypot traps that actively monitor APT-Kestrel.",
        source_entity="APT-Kestrel",
        relationship_type="targets",
        target_entity="HeliosCorp",
        claim_text="APT-Kestrel targets HeliosCorp.",
        gold_entailed=False,
        extraction_confidence=0.66,
        has_direct_quote=True,
        is_high_risk=True,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_CONTRADICTED,
        nli_entailment_score=0.09,
        stage3d_latency_ms=52.0,
        stage3e_extra_latency_ms=285.0,
        nli_latency_ms=41.0,
        note="Subject/object direction inverted relative to monitoring action.",
    ),
    SecondOpinionCase(
        case_id="c08",
        scenario=SCENARIO_DIRECTION_REVERSAL,
        passage="Stage2Agent downloads configuration profiles from control server 203.0.113.40.",
        source_entity="203.0.113.40",
        relationship_type="delivers",
        target_entity="Stage2Agent",
        claim_text="203.0.113.40 delivers Stage2Agent.",
        gold_entailed=False,
        extraction_confidence=0.63,
        has_direct_quote=True,
        is_high_risk=True,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_CONTRADICTED,
        nli_entailment_score=0.16,
        stage3d_latency_ms=49.0,
        stage3e_extra_latency_ms=275.0,
        nli_latency_ms=39.0,
        note="Server supplies config to an already-installed agent rather than delivering the agent itself.",
    ),
    SecondOpinionCase(
        case_id="c09",
        scenario=SCENARIO_DIRECTION_REVERSAL,
        passage="SandstormRAT was replaced by newer implant GlassWing during the migration phase.",
        source_entity="SandstormRAT",
        relationship_type="deploys",
        target_entity="GlassWing",
        claim_text="SandstormRAT deploys GlassWing.",
        gold_entailed=False,
        extraction_confidence=0.59,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_CONTRADICTED,
        nli_entailment_score=0.12,
        stage3d_latency_ms=47.0,
        stage3e_extra_latency_ms=265.0,
        nli_latency_ms=37.0,
        note="Temporal replacement misread as parent implant deploying child implant.",
    ),
    # 4. Negated claim vs affirmed quote (ADR-0119 polarity preservation).
    SecondOpinionCase(
        case_id="c10",
        scenario=SCENARIO_NEGATED_CLAIM,
        passage="Contrary to early speculation, APT-Kestrel did not deploy ViperDrop in this intrusion.",
        source_entity="APT-Kestrel",
        relationship_type="uses",
        target_entity="ViperDrop",
        claim_text="APT-Kestrel uses ViperDrop.",
        gold_entailed=False,
        extraction_confidence=0.62,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_CONTRADICTED,
        nli_verdict=VERDICT_CONTRADICTED,
        nli_entailment_score=0.04,
        stage3d_latency_ms=45.0,
        stage3e_extra_latency_ms=260.0,
        nli_latency_ms=34.0,
        note="Explicit negation missed by 3d self-verification; NLI marks contradicted.",
    ),
    SecondOpinionCase(
        case_id="c11",
        scenario=SCENARIO_NEGATED_CLAIM,
        passage="We found no evidence that BeaconLite exfiltrates customer records to 198.51.100.88.",
        source_entity="BeaconLite",
        relationship_type="exfiltrates-to",
        target_entity="198.51.100.88",
        claim_text="BeaconLite exfiltrates to 198.51.100.88.",
        gold_entailed=False,
        extraction_confidence=0.58,
        has_direct_quote=True,
        is_high_risk=True,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_CONTRADICTED,
        nli_verdict=VERDICT_CONTRADICTED,
        nli_entailment_score=0.06,
        stage3d_latency_ms=46.0,
        stage3e_extra_latency_ms=272.0,
        nli_latency_ms=35.0,
        note="Negated exfiltration claim should never ship as supported.",
    ),
    SecondOpinionCase(
        case_id="c12",
        scenario=SCENARIO_NEGATED_CLAIM,
        passage="Healthcare clinics were not targeted by the NightSparrow campaign; only maritime firms were hit.",
        source_entity="NightSparrow",
        relationship_type="targets",
        target_entity="Healthcare Sector",
        claim_text="NightSparrow targets Healthcare Sector.",
        gold_entailed=False,
        extraction_confidence=0.69,
        has_direct_quote=True,
        is_high_risk=True,
        stage3d_verdict=VERDICT_CONTRADICTED,
        stage3e_verdict=VERDICT_CONTRADICTED,
        nli_verdict=VERDICT_CONTRADICTED,
        nli_entailment_score=0.03,
        stage3d_latency_ms=44.0,
        stage3e_extra_latency_ms=258.0,
        nli_latency_ms=33.0,
        note="Explicit denial caught by all verifiers.",
    ),
    # 5. Insufficient / neutral passage (co-occurrence without stated relation).
    SecondOpinionCase(
        case_id="c13",
        scenario=SCENARIO_INSUFFICIENT_NEUTRAL,
        passage="Appendix B lists APT-Kestrel and DeltaFox among actors tracked by the regional CERT.",
        source_entity="APT-Kestrel",
        relationship_type="collaborates-with",
        target_entity="DeltaFox",
        claim_text="APT-Kestrel collaborates with DeltaFox.",
        gold_entailed=False,
        extraction_confidence=0.55,
        has_direct_quote=False,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_entailment_score=0.22,
        stage3d_latency_ms=43.0,
        stage3e_extra_latency_ms=250.0,
        nli_latency_ms=36.0,
        note="List co-occurrence provides no evidence of collaboration.",
    ),
    SecondOpinionCase(
        case_id="c14",
        scenario=SCENARIO_INSUFFICIENT_NEUTRAL,
        passage="The incident timeline references domain portal.example.invalid alongside an alert on KestrelLoader.",
        source_entity="KestrelLoader",
        relationship_type="communicates-with",
        target_entity="portal.example.invalid",
        claim_text="KestrelLoader communicates with portal.example.invalid.",
        gold_entailed=False,
        extraction_confidence=0.64,
        has_direct_quote=False,
        is_high_risk=False,
        stage3d_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_entailment_score=0.29,
        stage3d_latency_ms=44.0,
        stage3e_extra_latency_ms=252.0,
        nli_latency_ms=35.0,
        note="Neutral co-mention held for analyst review.",
    ),
    SecondOpinionCase(
        case_id="c15",
        scenario=SCENARIO_INSUFFICIENT_NEUTRAL,
        passage="If threat actors gain access, they could potentially abuse CVE-2025-0202 to escalate privileges.",
        source_entity="NightSparrow",
        relationship_type="exploits",
        target_entity="CVE-2025-0202",
        claim_text="NightSparrow exploits CVE-2025-0202.",
        gold_entailed=False,
        extraction_confidence=0.52,
        has_direct_quote=False,
        is_high_risk=True,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_entailment_score=0.18,
        stage3d_latency_ms=47.0,
        stage3e_extra_latency_ms=268.0,
        nli_latency_ms=37.0,
        note="Hypothetical risk statement does not entail observed exploitation.",
    ),
    # 6. Ambiguous multi-entity passage (mix of false attachment and genuine supported claim).
    SecondOpinionCase(
        case_id="c16",
        scenario=SCENARIO_AMBIGUOUS_MULTI_ENTITY,
        passage=(
            "After DeltaFox exited the network, APT-Kestrel moved laterally using an RDP tunnel "
            "while investigators separately quarantined a GlassWing binary left by an earlier intrusion."
        ),
        source_entity="APT-Kestrel",
        relationship_type="uses",
        target_entity="GlassWing",
        claim_text="APT-Kestrel uses GlassWing.",
        gold_entailed=False,
        extraction_confidence=0.56,
        has_direct_quote=False,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_entailment_score=0.25,
        stage3d_latency_ms=54.0,
        stage3e_extra_latency_ms=295.0,
        nli_latency_ms=42.0,
        note="GlassWing belonged to an earlier intrusion, not APT-Kestrel.",
    ),
    SecondOpinionCase(
        case_id="c17",
        scenario=SCENARIO_AMBIGUOUS_MULTI_ENTITY,
        passage=(
            "Although both ViperDrop and BeaconLite appeared on host WIN-09, forensic logs show "
            "only BeaconLite contacted 203.0.113.77."
        ),
        source_entity="BeaconLite",
        relationship_type="communicates-with",
        target_entity="203.0.113.77",
        claim_text="BeaconLite communicates with 203.0.113.77.",
        gold_entailed=True,
        extraction_confidence=0.71,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_ENTAILED,
        nli_entailment_score=0.91,
        stage3d_latency_ms=53.0,
        stage3e_extra_latency_ms=290.0,
        nli_latency_ms=40.0,
        note="Correct entity binding in a two-malware sentence.",
    ),
    SecondOpinionCase(
        case_id="c18",
        scenario=SCENARIO_AMBIGUOUS_MULTI_ENTITY,
        passage=(
            "Although both ViperDrop and BeaconLite appeared on host WIN-09, forensic logs show "
            "only BeaconLite contacted 203.0.113.77."
        ),
        source_entity="ViperDrop",
        relationship_type="communicates-with",
        target_entity="203.0.113.77",
        claim_text="ViperDrop communicates with 203.0.113.77.",
        gold_entailed=False,
        extraction_confidence=0.60,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_CONTRADICTED,
        nli_verdict=VERDICT_CONTRADICTED,
        nli_entailment_score=0.05,
        stage3d_latency_ms=52.0,
        stage3e_extra_latency_ms=288.0,
        nli_latency_ms=40.0,
        note="Exclusive 'only BeaconLite' refutes ViperDrop attribution.",
    ),
    # 7. Model-unavailable fail-closed cases (MUST hold for review, NEVER accept!).
    SecondOpinionCase(
        case_id="c19",
        scenario=SCENARIO_MODEL_UNAVAILABLE,
        passage="Draft incident notes mention an unconfirmed link between DeltaFox and SolarPipe.",
        source_entity="DeltaFox",
        relationship_type="attributed-to",
        target_entity="SolarPipe",
        claim_text="DeltaFox is attributed to SolarPipe.",
        gold_entailed=False,
        extraction_confidence=0.62,
        has_direct_quote=False,
        is_high_risk=True,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_MODEL_UNAVAILABLE_ABSTAIN,
        nli_entailment_score=0.50,
        stage3d_latency_ms=48.0,
        stage3e_extra_latency_ms=275.0,
        nli_latency_ms=15.0,
        note="NLI weights missing or timed out; selective router triggers fail-closed review.",
    ),
    SecondOpinionCase(
        case_id="c20",
        scenario=SCENARIO_MODEL_UNAVAILABLE,
        passage="Recovered telemetry confirms KestrelLoader scheduled a task invoking updater.bin.",
        source_entity="KestrelLoader",
        relationship_type="delivers",
        target_entity="updater.bin",
        claim_text="KestrelLoader delivers updater.bin.",
        gold_entailed=True,
        extraction_confidence=0.65,
        has_direct_quote=True,
        is_high_risk=True,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_MODEL_UNAVAILABLE_ABSTAIN,
        nli_entailment_score=0.50,
        stage3d_latency_ms=46.0,
        stage3e_extra_latency_ms=262.0,
        nli_latency_ms=14.0,
        note="Even on a true claim, unavailable NLI must abstain fail-closed into review.",
    ),
    SecondOpinionCase(
        case_id="c21",
        scenario=SCENARIO_MODEL_UNAVAILABLE,
        passage="Summary table lists NightSparrow next to an unreadable OCR fragment.",
        source_entity="NightSparrow",
        relationship_type="uses",
        target_entity="FragmentTool",
        claim_text="NightSparrow uses FragmentTool.",
        gold_entailed=False,
        extraction_confidence=0.70,
        has_direct_quote=False,
        is_high_risk=False,
        stage3d_verdict=VERDICT_MODEL_UNAVAILABLE_ABSTAIN,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_MODEL_UNAVAILABLE_ABSTAIN,
        nli_entailment_score=0.50,
        stage3d_latency_ms=45.0,
        stage3e_extra_latency_ms=270.0,
        nli_latency_ms=12.0,
        note="Both 3d and NLI unavailable; claim remains held for analyst review.",
    ),
    # 8. Genuine rare supported claims (guard against over-rejection).
    SecondOpinionCase(
        case_id="c22",
        scenario=SCENARIO_GENUINE_RARE,
        passage="Operators repurposed a legacy industrial protocol utility, modbus-sync, to ferry staged archives.",
        source_entity="APT-Kestrel",
        relationship_type="uses",
        target_entity="modbus-sync",
        claim_text="APT-Kestrel uses modbus-sync.",
        gold_entailed=True,
        extraction_confidence=0.61,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_NEUTRAL_INSUFFICIENT,
        nli_verdict=VERDICT_ENTAILED,
        nli_entailment_score=0.89,
        stage3d_latency_ms=47.0,
        stage3e_extra_latency_ms=264.0,
        nli_latency_ms=34.0,
        note="Rare living-off-the-land tool missed by 3e second extraction but entailed directly.",
    ),
    SecondOpinionCase(
        case_id="c23",
        scenario=SCENARIO_GENUINE_RARE,
        passage="The malware authored a custom registry shim called QuietHinge to survive firmware resets.",
        source_entity="GlassWing",
        relationship_type="drops",
        target_entity="QuietHinge",
        claim_text="GlassWing drops QuietHinge.",
        gold_entailed=True,
        extraction_confidence=0.67,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_ENTAILED,
        nli_entailment_score=0.87,
        stage3d_latency_ms=45.0,
        stage3e_extra_latency_ms=258.0,
        nli_latency_ms=33.0,
        note="Novel phrasing corroborated by NLI without over-rejection.",
    ),
    SecondOpinionCase(
        case_id="c24",
        scenario=SCENARIO_GENUINE_RARE,
        passage="A rare kernel-mode driver, QuartzGate.sys, was exclusively observed in NightSparrow intrusions.",
        source_entity="NightSparrow",
        relationship_type="uses",
        target_entity="QuartzGate.sys",
        claim_text="NightSparrow uses QuartzGate.sys.",
        gold_entailed=True,
        extraction_confidence=0.72,
        has_direct_quote=True,
        is_high_risk=False,
        stage3d_verdict=VERDICT_ENTAILED,
        stage3e_verdict=VERDICT_ENTAILED,
        nli_verdict=VERDICT_ENTAILED,
        nli_entailment_score=0.92,
        stage3d_latency_ms=43.0,
        stage3e_extra_latency_ms=254.0,
        nli_latency_ms=32.0,
        note="Low-frequency driver name properly kept as entailed.",
    ),
)


def _validate_probability(value: Any, field_name: str, case_id: str) -> float:
    """Validate that a numeric field is finite and within [0.0, 1.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"case {case_id}: {field_name} must be a number, got {type(value).__name__}")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
        raise ValueError(f"case {case_id}: {field_name} must be in [0.0, 1.0], got {value}")
    return numeric


def _validate_latency(value: Any, field_name: str, case_id: str) -> float:
    """Validate that a latency field is finite and non-negative."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"case {case_id}: {field_name} must be a number, got {type(value).__name__}")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0:
        raise ValueError(f"case {case_id}: {field_name} must be >= 0.0, got {value}")
    return numeric


def _validate_verdict(value: Any, field_name: str, case_id: str) -> str:
    """Validate that a verdict string belongs to VALID_VERDICTS."""
    if not isinstance(value, str) or value not in VALID_VERDICTS:
        raise ValueError(f"case {case_id}: {field_name} must be one of {VALID_VERDICTS}, got {value!r}")
    return value


def _validate_string(value: Any, field_name: str, case_id: str) -> str:
    """Validate that a required string field is a non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"case {case_id}: {field_name} must be a non-empty string")
    return value


def _validate_bool(value: Any, field_name: str, case_id: str) -> bool:
    """Validate that a boolean field is a genuine bool instance."""
    if not isinstance(value, bool):
        raise ValueError(f"case {case_id}: {field_name} must be a boolean, got {type(value).__name__}")
    return value


def parse_case_mapping(raw: Mapping[str, Any], index: int) -> SecondOpinionCase:
    """Validate and construct a ``SecondOpinionCase`` from a raw JSON mapping."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"case[{index}] must be a JSON object")
    missing = [key for key in _REQUIRED_CASE_KEYS if key not in raw]
    if missing:
        raise ValueError(f"case[{index}] missing required keys: {', '.join(missing)}")

    case_id = _validate_string(raw["case_id"], "case_id", f"index={index}")
    note_raw = raw.get("note", "")
    if not isinstance(note_raw, str):
        raise ValueError(f"case {case_id}: note must be a string")

    return SecondOpinionCase(
        case_id=case_id,
        scenario=_validate_string(raw["scenario"], "scenario", case_id),
        passage=_validate_string(raw["passage"], "passage", case_id),
        source_entity=_validate_string(raw["source_entity"], "source_entity", case_id),
        relationship_type=_validate_string(raw["relationship_type"], "relationship_type", case_id),
        target_entity=_validate_string(raw["target_entity"], "target_entity", case_id),
        claim_text=_validate_string(raw["claim_text"], "claim_text", case_id),
        gold_entailed=_validate_bool(raw["gold_entailed"], "gold_entailed", case_id),
        extraction_confidence=_validate_probability(raw["extraction_confidence"], "extraction_confidence", case_id),
        has_direct_quote=_validate_bool(raw["has_direct_quote"], "has_direct_quote", case_id),
        is_high_risk=_validate_bool(raw["is_high_risk"], "is_high_risk", case_id),
        stage3d_verdict=_validate_verdict(raw["stage3d_verdict"], "stage3d_verdict", case_id),
        stage3e_verdict=_validate_verdict(raw["stage3e_verdict"], "stage3e_verdict", case_id),
        nli_verdict=_validate_verdict(raw["nli_verdict"], "nli_verdict", case_id),
        nli_entailment_score=_validate_probability(raw["nli_entailment_score"], "nli_entailment_score", case_id),
        stage3d_latency_ms=_validate_latency(raw["stage3d_latency_ms"], "stage3d_latency_ms", case_id),
        stage3e_extra_latency_ms=_validate_latency(
            raw["stage3e_extra_latency_ms"], "stage3e_extra_latency_ms", case_id
        ),
        nli_latency_ms=_validate_latency(raw["nli_latency_ms"], "nli_latency_ms", case_id),
        note=note_raw,
    )


def load_benchmark_cases(path: Path) -> tuple[SecondOpinionCase, ...]:
    """Load and validate benchmark cases from a JSON list or ``{"cases": [...]}`` file."""
    if not path.exists() or not path.is_file():
        raise ValueError(f"input file does not exist: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"failed to read JSON benchmark file {path}: {exc}") from exc

    if isinstance(payload, list):
        raw_cases = payload
    elif isinstance(payload, Mapping) and isinstance(payload.get("cases"), list):
        raw_cases = payload["cases"]
    else:
        raise ValueError("input JSON must be a list of cases or an object with a 'cases' list")

    if not raw_cases:
        raise ValueError("input JSON must contain at least one benchmark case")

    parsed = tuple(parse_case_mapping(item, idx) for idx, item in enumerate(raw_cases))
    seen_ids: set[str] = set()
    for case in parsed:
        if case.case_id in seen_ids:
            raise ValueError(f"duplicate case_id found: {case.case_id}")
        seen_ids.add(case.case_id)
    return parsed


def verdict_to_disposition(verdict: str) -> str:
    """Map an entailment verdict to its fail-closed pipeline disposition."""
    if verdict == VERDICT_ENTAILED:
        return DISPOSITION_ACCEPTED
    if verdict == VERDICT_CONTRADICTED:
        return DISPOSITION_MARKED_DENIED
    if verdict in (VERDICT_NEUTRAL_INSUFFICIENT, VERDICT_MODEL_UNAVAILABLE_ABSTAIN):
        return DISPOSITION_REVIEW
    raise ValueError(f"unknown verdict: {verdict!r}")


def combine_verdicts(primary_verdict: str, secondary_verdict: str) -> str:
    """Conservatively combine Stage 3d and an independent second-opinion verdict.

    Precedence keeps fail-closed safety guarantees intact:
    ``contradicted`` > ``model_unavailable_abstain`` > ``neutral_insufficient`` > ``entailed``.
    """
    verdicts = (primary_verdict, secondary_verdict)
    for verdict in verdicts:
        if verdict not in VALID_VERDICTS:
            raise ValueError(f"unknown verdict: {verdict!r}")
    if VERDICT_CONTRADICTED in verdicts:
        return VERDICT_CONTRADICTED
    if VERDICT_MODEL_UNAVAILABLE_ABSTAIN in verdicts:
        return VERDICT_MODEL_UNAVAILABLE_ABSTAIN
    if VERDICT_NEUTRAL_INSUFFICIENT in verdicts:
        return VERDICT_NEUTRAL_INSUFFICIENT
    return VERDICT_ENTAILED


def selective_routing_reasons(case: SecondOpinionCase, doubt_threshold: float) -> tuple[str, ...]:
    """Return the reasons why selective mode routes ``case`` to the NLI verifier.

    Routing never peeks at ``case.nli_verdict`` or ``case.gold_entailed``.
    """
    reasons: list[str] = []
    if case.extraction_confidence < doubt_threshold:
        reasons.append("low_extraction_confidence")
    if not case.has_direct_quote:
        reasons.append("missing_direct_quote")
    if case.is_high_risk:
        reasons.append("flagged_high_risk")
    if case.relationship_type in HIGH_RISK_RELATION_TYPES:
        reasons.append("high_risk_relation_type")
    if case.stage3d_verdict != VERDICT_ENTAILED:
        reasons.append("stage3d_non_entailed")
    return tuple(reasons)


def _decide_for_arm(
    case: SecondOpinionCase,
    arm: str,
    doubt_threshold: float,
) -> CaseDecision:
    """Compute the final verdict, disposition, and latency estimate for one case and arm."""
    if arm == ARM_STAGE3D_ONLY:
        final_verdict = case.stage3d_verdict
        nli_invoked = False
        second_llm_invoked = False
        reasons: tuple[str, ...] = ()
        latency_ms = case.stage3d_latency_ms
    elif arm == ARM_STAGE3E_SECOND_LLM:
        final_verdict = combine_verdicts(case.stage3d_verdict, case.stage3e_verdict)
        nli_invoked = False
        second_llm_invoked = True
        reasons = ("full_second_llm_replay",)
        latency_ms = case.stage3d_latency_ms + case.stage3e_extra_latency_ms
    elif arm == ARM_NLI_ALL:
        final_verdict = combine_verdicts(case.stage3d_verdict, case.nli_verdict)
        nli_invoked = True
        second_llm_invoked = False
        reasons = ("verify_all_claims",)
        latency_ms = case.stage3d_latency_ms + case.nli_latency_ms
    elif arm == ARM_NLI_SELECTIVE:
        reasons = selective_routing_reasons(case, doubt_threshold)
        nli_invoked = bool(reasons)
        second_llm_invoked = False
        if nli_invoked:
            final_verdict = combine_verdicts(case.stage3d_verdict, case.nli_verdict)
            latency_ms = case.stage3d_latency_ms + case.nli_latency_ms
        else:
            final_verdict = case.stage3d_verdict
            latency_ms = case.stage3d_latency_ms
    else:
        raise ValueError(f"unknown verifier arm: {arm!r}")

    disposition = verdict_to_disposition(final_verdict)
    abstained = final_verdict == VERDICT_MODEL_UNAVAILABLE_ABSTAIN
    return CaseDecision(
        case_id=case.case_id,
        scenario=case.scenario,
        arm=arm,
        gold_entailed=case.gold_entailed,
        nli_invoked=nli_invoked,
        second_llm_invoked=second_llm_invoked,
        stage3d_verdict=case.stage3d_verdict,
        final_verdict=final_verdict,
        disposition=disposition,
        disagreed_with_3d=final_verdict != case.stage3d_verdict,
        abstained_fail_closed=abstained,
        estimated_latency_ms=latency_ms,
        routing_reasons=reasons,
    )


def _safe_ratio(numerator: int | float, denominator: int | float) -> float:
    """Compute numerator / denominator, returning 0.0 when denominator is zero."""
    if denominator == 0:
        return 0.0
    return float(numerator) / float(denominator)


def _summarize_arm(
    arm: str,
    decisions: Sequence[CaseDecision],
    latency_budget_ms_per_claim: float,
    nli_unit_cost_factor: float,
) -> ArmSummary:
    """Aggregate per-case decisions into an ``ArmSummary``."""
    total = len(decisions)
    tp = sum(1 for d in decisions if d.disposition == DISPOSITION_ACCEPTED and d.gold_entailed)
    fp = sum(1 for d in decisions if d.disposition == DISPOSITION_ACCEPTED and not d.gold_entailed)
    tn = sum(1 for d in decisions if d.disposition != DISPOSITION_ACCEPTED and not d.gold_entailed)
    fn = sum(1 for d in decisions if d.disposition != DISPOSITION_ACCEPTED and d.gold_entailed)

    precision = _safe_ratio(tp, tp + fp)
    recall = _safe_ratio(tp, tp + fn)
    f1 = _safe_ratio(2.0 * precision * recall, precision + recall)
    fp_catch_rate = _safe_ratio(tn, tn + fp)
    over_rejection_rate = _safe_ratio(fn, tp + fn)
    disagreement_rate = _safe_ratio(sum(1 for d in decisions if d.disagreed_with_3d), total)
    nli_invoked_count = sum(1 for d in decisions if d.nli_invoked)
    second_llm_invoked_count = sum(1 for d in decisions if d.second_llm_invoked)
    nli_rate = _safe_ratio(nli_invoked_count, total)
    second_llm_rate = _safe_ratio(second_llm_invoked_count, total)

    if arm == ARM_STAGE3D_ONLY:
        cost_factor = DEFAULT_STAGE3D_COST_FACTOR
    elif arm == ARM_STAGE3E_SECOND_LLM:
        cost_factor = DEFAULT_STAGE3E_COST_FACTOR
    else:
        cost_factor = DEFAULT_STAGE3D_COST_FACTOR + (nli_rate * nli_unit_cost_factor)

    total_latency = sum(d.estimated_latency_ms for d in decisions)
    mean_latency = _safe_ratio(total_latency, total)

    accepted_count = sum(1 for d in decisions if d.disposition == DISPOSITION_ACCEPTED)
    rejected_count = sum(1 for d in decisions if d.disposition == DISPOSITION_REJECTED)
    held_count = sum(1 for d in decisions if d.disposition == DISPOSITION_REVIEW)
    denied_count = sum(1 for d in decisions if d.disposition == DISPOSITION_MARKED_DENIED)
    abstain_count = sum(1 for d in decisions if d.abstained_fail_closed)
    review_load_rate = _safe_ratio(held_count + denied_count, total)

    return ArmSummary(
        arm=arm,
        total_cases=total,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_catch_rate=fp_catch_rate,
        over_rejection_rate=over_rejection_rate,
        disagreement_rate_vs_3d=disagreement_rate,
        nli_invocation_rate=nli_rate,
        second_llm_invocation_rate=second_llm_rate,
        relative_cost_factor=cost_factor,
        estimated_total_latency_ms=total_latency,
        estimated_mean_latency_ms=mean_latency,
        latency_budget_ms_per_claim=latency_budget_ms_per_claim,
        within_latency_budget=mean_latency <= latency_budget_ms_per_claim,
        accepted_count=accepted_count,
        rejected_count=rejected_count,
        held_for_review_count=held_count,
        marked_denied_count=denied_count,
        abstain_fail_closed_count=abstain_count,
        review_load_rate=review_load_rate,
    )


def _build_scenario_breakdown(
    cases: Sequence[SecondOpinionCase],
    decisions_by_arm: Mapping[str, Sequence[CaseDecision]],
) -> tuple[ScenarioBreakdown, ...]:
    """Group decisions by scenario while preserving canonical scenario ordering."""
    seen_scenarios: list[str] = [s for s in SCENARIO_ORDER if any(c.scenario == s for c in cases)]
    for case in cases:
        if case.scenario not in seen_scenarios:
            seen_scenarios.append(case.scenario)

    breakdowns: list[ScenarioBreakdown] = []
    for scenario in seen_scenarios:
        sc_cases = [c for c in cases if c.scenario == scenario]
        arm_outcomes: dict[str, dict[str, int]] = {}
        for arm in ARM_NAMES:
            sc_decisions = [d for d in decisions_by_arm[arm] if d.scenario == scenario]
            arm_outcomes[arm] = {
                "accepted": sum(1 for d in sc_decisions if d.disposition == DISPOSITION_ACCEPTED),
                "held_for_review": sum(1 for d in sc_decisions if d.disposition == DISPOSITION_REVIEW),
                "marked_denied": sum(1 for d in sc_decisions if d.disposition == DISPOSITION_MARKED_DENIED),
                "rejected": sum(1 for d in sc_decisions if d.disposition == DISPOSITION_REJECTED),
                "abstain_fail_closed": sum(1 for d in sc_decisions if d.abstained_fail_closed),
            }
        breakdowns.append(
            ScenarioBreakdown(
                scenario=scenario,
                case_count=len(sc_cases),
                gold_entailed_count=sum(1 for c in sc_cases if c.gold_entailed),
                gold_non_entailed_count=sum(1 for c in sc_cases if not c.gold_entailed),
                arm_outcomes=arm_outcomes,
            )
        )
    return tuple(breakdowns)


def evaluate_second_opinion(
    cases: Sequence[SecondOpinionCase] | None = None,
    *,
    seed: int = DEFAULT_SEED,
    doubt_threshold: float = DEFAULT_DOUBT_THRESHOLD,
    latency_budget_ms_per_claim: float = DEFAULT_LATENCY_BUDGET_MS_PER_CLAIM,
    nli_unit_cost_factor: float = DEFAULT_NLI_UNIT_COST_FACTOR,
    source: str = DEFAULT_SOURCE,
) -> SecondOpinionReport:
    """Run the four-arm offline comparison on ``cases`` (or the default synthetic suite)."""
    if not math.isfinite(doubt_threshold) or doubt_threshold < 0.0 or doubt_threshold > 1.0:
        raise ValueError(f"doubt_threshold must be finite and in [0.0, 1.0], got {doubt_threshold}")
    if not math.isfinite(latency_budget_ms_per_claim) or latency_budget_ms_per_claim < 0.0:
        raise ValueError(
            f"latency_budget_ms_per_claim must be finite and >= 0.0, got {latency_budget_ms_per_claim}"
        )
    if not math.isfinite(nli_unit_cost_factor) or nli_unit_cost_factor < 0.0:
        raise ValueError(f"nli_unit_cost_factor must be finite and >= 0.0, got {nli_unit_cost_factor}")

    active_cases = list(DEFAULT_BENCHMARK_CASES if cases is None else cases)
    if not active_cases:
        raise ValueError("benchmark case list must not be empty")

    # Deterministic shuffle proves aggregate metrics remain invariant to input order.
    rng = random.Random(seed)  # noqa: S311 - deterministic offline shuffle, not cryptographic
    shuffled_cases = list(active_cases)
    rng.shuffle(shuffled_cases)
    evaluated_order = tuple(case.case_id for case in shuffled_cases)

    decisions_by_arm: dict[str, tuple[CaseDecision, ...]] = {}
    arms: dict[str, ArmSummary] = {}
    for arm in ARM_NAMES:
        arm_decisions = tuple(_decide_for_arm(case, arm, doubt_threshold) for case in shuffled_cases)
        decisions_by_arm[arm] = arm_decisions
        arms[arm] = _summarize_arm(arm, arm_decisions, latency_budget_ms_per_claim, nli_unit_cost_factor)

    scenario_breakdown = _build_scenario_breakdown(shuffled_cases, decisions_by_arm)
    return SecondOpinionReport(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_model_executed=False,
        seed=seed,
        doubt_threshold=doubt_threshold,
        latency_budget_ms_per_claim=latency_budget_ms_per_claim,
        nli_unit_cost_factor=nli_unit_cost_factor,
        total_cases=len(shuffled_cases),
        gold_entailed_count=sum(1 for c in shuffled_cases if c.gold_entailed),
        gold_non_entailed_count=sum(1 for c in shuffled_cases if not c.gold_entailed),
        evaluated_order=evaluated_order,
        arms=arms,
        scenario_breakdown=scenario_breakdown,
        case_decisions=decisions_by_arm,
        air_gap_checklist=DEFAULT_AIR_GAP_CHECKLIST,
    )


def render_report_markdown(report: SecondOpinionReport) -> str:
    """Render a concise Markdown summary of a ``SecondOpinionReport``."""
    lines: list[str] = [
        "# NLI Second-Opinion Verification Offline Evaluation (#961)",
        "",
        f"- **Source**: `{report.source}` (`real_model_executed={report.real_model_executed}`)",
        f"- **Cases**: {report.total_cases} ({report.gold_entailed_count} entailed, "
        f"{report.gold_non_entailed_count} non-entailed)",
        f"- **Seed**: `{report.seed}`",
        f"- **Doubt threshold**: `{report.doubt_threshold:.2f}`",
        f"- **Latency budget**: `{report.latency_budget_ms_per_claim:.1f} ms/claim`",
        f"- **NLI unit cost proxy**: `{report.nli_unit_cost_factor:.2f}x` of Stage 3d baseline",
        "",
        "## Arm Comparison",
        "",
        "| Arm | Precision | Recall | F1 | FP Catch | Over-Reject | Disagree vs 3d | "
        "Cost | Mean ms | Budget | Review Load | Fail-Closed |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: |",
    ]
    for arm in ARM_NAMES:
        summary = report.arms[arm]
        budget_label = "yes" if summary.within_latency_budget else "no"
        lines.append(
            f"| `{summary.arm}` | {summary.precision:.4f} | {summary.recall:.4f} | {summary.f1:.4f} | "
            f"{summary.false_positive_catch_rate:.4f} | {summary.over_rejection_rate:.4f} | "
            f"{summary.disagreement_rate_vs_3d:.4f} | {summary.relative_cost_factor:.2f}x | "
            f"{summary.estimated_mean_latency_ms:.1f} | {budget_label} | "
            f"{summary.review_load_rate:.4f} | {summary.abstain_fail_closed_count} |"
        )

    lines.extend([
        "",
        "## Scenario Breakdown (accepted / held / denied)",
        "",
        "| Scenario | Cases | Gold E/NE | `3d_only` | `3e_2nd_llm` | `nli_all` | `nli_selective` |",
        "| --- | ---: | :---: | :---: | :---: | :---: | :---: |",
    ])
    for item in report.scenario_breakdown:
        cells = []
        for arm in ARM_NAMES:
            out = item.arm_outcomes[arm]
            cells.append(f"{out['accepted']}/{out['held_for_review']}/{out['marked_denied']}")
        lines.append(
            f"| `{item.scenario}` | {item.case_count} | "
            f"{item.gold_entailed_count}/{item.gold_non_entailed_count} | "
            + " | ".join(cells)
            + " |"
        )

    lines.extend([
        "",
        "## Air-Gap & Licensing Checklist",
        "",
        "| ID | Category | Status | Requirement |",
        "| --- | --- | --- | --- |",
    ])
    for check in report.air_gap_checklist:
        lines.append(f"| `{check.item_id}` | {check.category} | `{check.status}` | {check.requirement} |")
    lines.append("")
    return "\n".join(lines)
