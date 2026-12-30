# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline evaluation harness for Indicator suppression reasons (#673).

Pure-stdlib, deterministic evaluator that models structured Indicator
suppression reasons, benignity scope claims, ledger reconstruction stability,
baseline immutability (ADR-0090 invariant I2), volatile-timestamp-insensitive
semantic comparison, and an OpenCTI ``x_*`` custom property loss audit.

Design invariants:

* **Absence of a pattern is not benignity.**  Only ``benign_allowlisted`` with
  an explicit allowlist scope may set ``implies_global_benignity=True``.  All
  six other reason codes (``non_representable_pattern``,
  ``non_benign_suppressed``, ``uncertain_role``, ``technical_filter``,
  ``human_refusal``, ``missing_historical_provenance``) MUST carry
  ``implies_global_benignity=False``.
* **No fabricated historical provenance.**  Legacy analyses without a recorded
  suppression reason carry ``missing_historical_provenance`` with
  ``historical_provenance_missing=True`` and ``provenance_fabricated=False``.
* **Diverging roles stay separated.**  Emit-or-suppress decisions, applied
  rules, and supporting assertions (including ``#1400`` cross-references when
  present) are kept distinct without leaking ``#1400`` chronology inference or
  ``#698`` validity-duration semantics into suppression decisions.
* **Baseline immutability (ADR-0090 I2).**  Objects received in a STIX
  baseline (``origin="baseline_received"``) never have their status or custom
  properties mutated; only ``ctiparsor_created`` entries may be annotated.
* **OpenCTI custom properties are never assumed preserved.**  Core STIX 2.1
  fields are separated from ``x_*`` custom properties in the audit table, and
  ``live_opencti_executed`` is always ``False`` in this offline harness.
* **Pure stdlib & offline.**  Zero network calls, zero LLM calls
  (``real_llm_executed=False``), and no custom top-level ``*Error`` or
  ``*Exception`` classes (validation failures raise stdlib ``ValueError``).
"""
from __future__ import annotations

import json
import random
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "ctiparsor-indicator-suppression-reason-eval/1"
EVALUATOR_VERSION = "indicator_suppression_reason_eval/1.0"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-indicator-suppression-reason-v1"
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_ARCHIVE = "archived_input"

MAX_INPUT_BYTES = 20 * 1024 * 1024

# Structured suppression reason codes (#673 offline evaluation taxonomy).
REASON_BENIGN_ALLOWLISTED = "benign_allowlisted"
REASON_NON_REPRESENTABLE_PATTERN = "non_representable_pattern"
REASON_NON_BENIGN_SUPPRESSED = "non_benign_suppressed"
REASON_UNCERTAIN_ROLE = "uncertain_role"
REASON_TECHNICAL_FILTER = "technical_filter"
REASON_HUMAN_REFUSAL = "human_refusal"
REASON_MISSING_HISTORICAL_PROVENANCE = "missing_historical_provenance"

SUPPRESSION_REASONS: tuple[str, ...] = (
    REASON_BENIGN_ALLOWLISTED,
    REASON_NON_REPRESENTABLE_PATTERN,
    REASON_NON_BENIGN_SUPPRESSED,
    REASON_UNCERTAIN_ROLE,
    REASON_TECHNICAL_FILTER,
    REASON_HUMAN_REFUSAL,
    REASON_MISSING_HISTORICAL_PROVENANCE,
)

# Reasons that MUST NEVER assert global benignity.
NON_BENIGNITY_CLAIMING_REASONS: frozenset[str] = frozenset({
    REASON_NON_REPRESENTABLE_PATTERN,
    REASON_NON_BENIGN_SUPPRESSED,
    REASON_UNCERTAIN_ROLE,
    REASON_TECHNICAL_FILTER,
    REASON_HUMAN_REFUSAL,
    REASON_MISSING_HISTORICAL_PROVENANCE,
})

# Decision outcomes for an observable with respect to Indicator emission.
DECISION_EMITTED = "emitted"
DECISION_SUPPRESSED = "suppressed"
DECISION_HELD_FOR_REVIEW = "held_for_review"
DECISIONS: tuple[str, ...] = (
    DECISION_EMITTED,
    DECISION_SUPPRESSED,
    DECISION_HELD_FOR_REVIEW,
)

# Scopes clarifying what a suppression claim applies to.
SCOPE_GLOBAL_ALLOWLIST = "global_allowlist"
SCOPE_REPORT_LOCAL = "report_local"
SCOPE_TECHNICAL_PIPELINE = "technical_pipeline"
SCOPE_HUMAN_REVIEW = "human_review"
SCOPE_HISTORICAL_UNKNOWN = "historical_unknown"
SCOPES: tuple[str, ...] = (
    SCOPE_GLOBAL_ALLOWLIST,
    SCOPE_REPORT_LOCAL,
    SCOPE_TECHNICAL_PIPELINE,
    SCOPE_HUMAN_REVIEW,
    SCOPE_HISTORICAL_UNKNOWN,
)

# Origin of an object/observable (ADR-0090 boundary).
ORIGIN_CTIPARSOR_CREATED = "ctiparsor_created"
ORIGIN_BASELINE_RECEIVED = "baseline_received"
ORIGINS: tuple[str, ...] = (
    ORIGIN_CTIPARSOR_CREATED,
    ORIGIN_BASELINE_RECEIVED,
)

# Decision actors.
ACTOR_PIPELINE = "pipeline"
ACTOR_ANALYST = "analyst"
ACTOR_LEGACY_UNKNOWN = "legacy_unknown"
ACTORS: tuple[str, ...] = (
    ACTOR_PIPELINE,
    ACTOR_ANALYST,
    ACTOR_LEGACY_UNKNOWN,
)

# Volatile timestamp keys excluded from semantic comparison.
VOLATILE_TIMESTAMP_KEYS: frozenset[str] = frozenset({
    "created",
    "modified",
    "decided_at",
    "build_timestamp",
    "generated_at",
    "timestamp",
    "volatile_timestamp",
})

# Forbidden cross-issue leakage keys inside suppression semantics (#1400 / #698).
FORBIDDEN_CHRONOLOGY_KEYS: frozenset[str] = frozenset({
    "chronology_order",
    "earlier_assertion_id",
    "later_assertion_id",
    "paragraph_order_reversed",
    "dated_succession",
})
FORBIDDEN_VALIDITY_KEYS: frozenset[str] = frozenset({
    "valid_until",
    "computed_expiry",
    "revoked",
    "auto_revocation_triggered",
    "validity_duration_days",
})

# Non-benign prefixes currently emitted under pipeline/benign.py:benign_reason().
_LEGACY_NON_REPRESENTABLE_PREFIXES: tuple[str, ...] = ("no_ioc_type:",)
_LEGACY_BENIGN_EXACT: frozenset[str] = frozenset({
    "non_routable",
    "public_dns",
    "legitimate_registry_key",
})
_LEGACY_BENIGN_PREFIXES: tuple[str, ...] = (
    "reference_site:",
    "popular_domain:",
    "legitimate_file:",
)

# Well-known safe RFC 2606 / example hosts for URL validation helper checks.
_EXACT_SAFE_HOSTS: frozenset[str] = frozenset({
    "docs.example.org",
    "example.org",
    "example.com",
    "example.net",
})


@dataclass(frozen=True)
class SupportingAssertion:
    """Evidence assertion supporting or contesting an observable's role."""

    assertion_id: str
    role: str
    quote: str
    source: str
    span_start: int | None = None
    span_end: int | None = None
    negated: bool = False
    cross_ref_issue: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this assertion to a JSON-compatible dictionary."""
        return {
            "assertion_id": self.assertion_id,
            "role": self.role,
            "quote": self.quote,
            "source": self.source,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "negated": self.negated,
            "cross_ref_issue": self.cross_ref_issue,
        }


@dataclass(frozen=True)
class SuppressionDecision:
    """Structured Indicator emit-or-suppress decision and its scope metadata."""

    decision: str
    reason_code: str | None
    scope: str
    implies_global_benignity: bool
    applied_rule: str
    rule_id: str
    rationale: str
    actor: str
    legacy_ledger_code: str | None = None
    legacy_detail: str | None = None
    historical_provenance_missing: bool = False
    provenance_fabricated: bool = False
    decided_at: str = ""
    supporting_assertions: tuple[SupportingAssertion, ...] = ()
    extra_metadata: tuple[tuple[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this suppression decision to a JSON-compatible dictionary."""
        payload: dict[str, Any] = {
            "decision": self.decision,
            "reason_code": self.reason_code,
            "scope": self.scope,
            "implies_global_benignity": self.implies_global_benignity,
            "applied_rule": self.applied_rule,
            "rule_id": self.rule_id,
            "rationale": self.rationale,
            "actor": self.actor,
            "legacy_ledger_code": self.legacy_ledger_code,
            "legacy_detail": self.legacy_detail,
            "historical_provenance_missing": self.historical_provenance_missing,
            "provenance_fabricated": self.provenance_fabricated,
            "decided_at": self.decided_at,
            "supporting_assertions": [a.to_dict() for a in self.supporting_assertions],
        }
        if self.extra_metadata:
            payload["extra_metadata"] = {k: v for k, v in self.extra_metadata}
        return payload


@dataclass(frozen=True)
class BaselineMutationAttempt:
    """Simulated status or property mutation attempt on an object (ADR-0090)."""

    before_status: str
    attempted_after_status: str
    actual_after_status: str
    before_custom_props: tuple[tuple[str, str], ...]
    actual_after_custom_props: tuple[tuple[str, str], ...]
    mutation_blocked: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this mutation check to a JSON-compatible dictionary."""
        return {
            "before_status": self.before_status,
            "attempted_after_status": self.attempted_after_status,
            "actual_after_status": self.actual_after_status,
            "before_custom_props": dict(self.before_custom_props),
            "actual_after_custom_props": dict(self.actual_after_custom_props),
            "mutation_blocked": self.mutation_blocked,
        }


@dataclass(frozen=True)
class SuppressionScenario:
    """One offline evaluation scenario for Indicator suppression semantics."""

    scenario_id: str
    title: str
    category: str
    observable_id: str
    observable_value: str
    observable_type: str
    origin: str
    decision: SuppressionDecision
    expected_decision: str
    expected_reason_code: str | None
    expected_implies_global_benignity: bool
    expected_historical_missing: bool = False
    rebuilt_decision: SuppressionDecision | None = None
    volatile_timestamp_variant: SuppressionDecision | None = None
    baseline_mutation_attempt: BaselineMutationAttempt | None = None
    cross_ref_issues: tuple[str, ...] = ()
    diverging_roles: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "category": self.category,
            "observable_id": self.observable_id,
            "observable_value": self.observable_value,
            "observable_type": self.observable_type,
            "origin": self.origin,
            "decision": self.decision.to_dict(),
            "expected_decision": self.expected_decision,
            "expected_reason_code": self.expected_reason_code,
            "expected_implies_global_benignity": self.expected_implies_global_benignity,
            "expected_historical_missing": self.expected_historical_missing,
            "rebuilt_decision": (
                self.rebuilt_decision.to_dict() if self.rebuilt_decision is not None else None
            ),
            "volatile_timestamp_variant": (
                self.volatile_timestamp_variant.to_dict()
                if self.volatile_timestamp_variant is not None
                else None
            ),
            "baseline_mutation_attempt": (
                self.baseline_mutation_attempt.to_dict()
                if self.baseline_mutation_attempt is not None
                else None
            ),
            "cross_ref_issues": list(self.cross_ref_issues),
            "diverging_roles": self.diverging_roles,
        }


@dataclass(frozen=True)
class LegacyMappingRow:
    """Read-only mapping from a legacy Stage 4 ledger value to #673 reason code."""

    no_indicator: str | None
    detail: str | None
    mapped_reason_code: str
    implies_global_benignity: bool
    legacy_conflated_with_benign: bool
    notes: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this legacy mapping row to a JSON-compatible dictionary."""
        return {
            "no_indicator": self.no_indicator,
            "detail": self.detail,
            "mapped_reason_code": self.mapped_reason_code,
            "implies_global_benignity": self.implies_global_benignity,
            "legacy_conflated_with_benign": self.legacy_conflated_with_benign,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class OpenCtiPropertyAuditRow:
    """Audit row comparing core STIX 2.1 fields with non-guaranteed ``x_*`` fields."""

    property_name: str
    stix_category: str
    object_types: str
    guaranteed_in_opencti: bool
    expected_opencti_behavior: str
    ctiparsor_bundle_preservation: str
    source_ref: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this OpenCTI audit row to a JSON-compatible dictionary."""
        return {
            "property_name": self.property_name,
            "stix_category": self.stix_category,
            "object_types": self.object_types,
            "guaranteed_in_opencti": self.guaranteed_in_opencti,
            "expected_opencti_behavior": self.expected_opencti_behavior,
            "ctiparsor_bundle_preservation": self.ctiparsor_bundle_preservation,
            "source_ref": self.source_ref,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class ScenarioEvaluation:
    """Evaluation outcome for a single suppression scenario."""

    scenario_id: str
    category: str
    origin: str
    decision: str
    reason_code: str | None
    implies_global_benignity: bool
    mapped_legacy_reason: str | None
    reason_matches_expected: bool
    benignity_scope_valid: bool
    benignity_overclaim: bool
    legacy_conflation_detected: bool
    diverging_roles_separated: bool
    uncertain_role_ok: bool | None
    technical_filter_ok: bool | None
    human_refusal_ok: bool | None
    missing_provenance_ok: bool | None
    reconstruction_preserved: bool | None
    baseline_immutability_ok: bool | None
    semantic_diff_ignores_timestamps: bool | None
    cross_issue_leak_detected: bool
    compliant: bool
    mismatches: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario evaluation to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "origin": self.origin,
            "decision": self.decision,
            "reason_code": self.reason_code,
            "implies_global_benignity": self.implies_global_benignity,
            "mapped_legacy_reason": self.mapped_legacy_reason,
            "reason_matches_expected": self.reason_matches_expected,
            "benignity_scope_valid": self.benignity_scope_valid,
            "benignity_overclaim": self.benignity_overclaim,
            "legacy_conflation_detected": self.legacy_conflation_detected,
            "diverging_roles_separated": self.diverging_roles_separated,
            "uncertain_role_ok": self.uncertain_role_ok,
            "technical_filter_ok": self.technical_filter_ok,
            "human_refusal_ok": self.human_refusal_ok,
            "missing_provenance_ok": self.missing_provenance_ok,
            "reconstruction_preserved": self.reconstruction_preserved,
            "baseline_immutability_ok": self.baseline_immutability_ok,
            "semantic_diff_ignores_timestamps": self.semantic_diff_ignores_timestamps,
            "cross_issue_leak_detected": self.cross_issue_leak_detected,
            "compliant": self.compliant,
            "mismatches": list(self.mismatches),
        }


@dataclass(frozen=True)
class EvaluationMetrics:
    """Aggregate offline metrics across all evaluated suppression scenarios."""

    total_scenarios: int
    compliant_scenarios: int
    compliance_rate: float
    reason_classification_correct: int
    reason_classification_total: int
    reason_classification_accuracy: float
    benignity_overclaim_count: int
    non_benign_scoped_correct: int
    non_benign_scoped_total: int
    legacy_conflations_detected: int
    diverging_role_scenarios_verified: int
    diverging_role_scenarios_total: int
    uncertain_role_checks_ok: int
    uncertain_role_checks_total: int
    technical_filter_checks_ok: int
    technical_filter_checks_total: int
    human_refusal_checks_ok: int
    human_refusal_checks_total: int
    missing_provenance_checks_ok: int
    missing_provenance_checks_total: int
    fabricated_provenance_count: int
    ledger_reconstruction_preserved: int
    ledger_reconstruction_total: int
    baseline_immutability_preserved: int
    baseline_immutability_total: int
    baseline_mutation_violations: int
    semantic_timestamp_invariance_ok: int
    semantic_timestamp_invariance_total: int
    cross_issue_leak_count: int
    opencti_core_fields_count: int
    opencti_custom_x_fields_count: int
    opencti_nonguaranteed_x_fields_count: int
    reason_counts: tuple[tuple[str, int], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize these aggregate metrics to a JSON-compatible dictionary."""
        return {
            "total_scenarios": self.total_scenarios,
            "compliant_scenarios": self.compliant_scenarios,
            "compliance_rate": self.compliance_rate,
            "reason_classification_correct": self.reason_classification_correct,
            "reason_classification_total": self.reason_classification_total,
            "reason_classification_accuracy": self.reason_classification_accuracy,
            "benignity_overclaim_count": self.benignity_overclaim_count,
            "non_benign_scoped_correct": self.non_benign_scoped_correct,
            "non_benign_scoped_total": self.non_benign_scoped_total,
            "legacy_conflations_detected": self.legacy_conflations_detected,
            "diverging_role_scenarios_verified": self.diverging_role_scenarios_verified,
            "diverging_role_scenarios_total": self.diverging_role_scenarios_total,
            "uncertain_role_checks_ok": self.uncertain_role_checks_ok,
            "uncertain_role_checks_total": self.uncertain_role_checks_total,
            "technical_filter_checks_ok": self.technical_filter_checks_ok,
            "technical_filter_checks_total": self.technical_filter_checks_total,
            "human_refusal_checks_ok": self.human_refusal_checks_ok,
            "human_refusal_checks_total": self.human_refusal_checks_total,
            "missing_provenance_checks_ok": self.missing_provenance_checks_ok,
            "missing_provenance_checks_total": self.missing_provenance_checks_total,
            "fabricated_provenance_count": self.fabricated_provenance_count,
            "ledger_reconstruction_preserved": self.ledger_reconstruction_preserved,
            "ledger_reconstruction_total": self.ledger_reconstruction_total,
            "baseline_immutability_preserved": self.baseline_immutability_preserved,
            "baseline_immutability_total": self.baseline_immutability_total,
            "baseline_mutation_violations": self.baseline_mutation_violations,
            "semantic_timestamp_invariance_ok": self.semantic_timestamp_invariance_ok,
            "semantic_timestamp_invariance_total": self.semantic_timestamp_invariance_total,
            "cross_issue_leak_count": self.cross_issue_leak_count,
            "opencti_core_fields_count": self.opencti_core_fields_count,
            "opencti_custom_x_fields_count": self.opencti_custom_x_fields_count,
            "opencti_nonguaranteed_x_fields_count": self.opencti_nonguaranteed_x_fields_count,
            "reason_counts": dict(self.reason_counts),
        }


@dataclass(frozen=True)
class SuppressionReasonEvalReport:
    """Complete offline evaluation report for Issue #673."""

    schema_version: str
    evaluator_version: str
    dataset_version: str
    source: str
    seed: int
    live_opencti_executed: bool
    real_llm_executed: bool
    order_invariant: bool
    metrics: EvaluationMetrics
    scenario_evaluations: tuple[ScenarioEvaluation, ...]
    legacy_mapping_table: tuple[LegacyMappingRow, ...]
    opencti_audit_table: tuple[OpenCtiPropertyAuditRow, ...]
    summary_notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "dataset_version": self.dataset_version,
            "source": self.source,
            "seed": self.seed,
            "live_opencti_executed": self.live_opencti_executed,
            "real_llm_executed": self.real_llm_executed,
            "order_invariant": self.order_invariant,
            "metrics": self.metrics.to_dict(),
            "scenario_evaluations": [ev.to_dict() for ev in self.scenario_evaluations],
            "legacy_mapping_table": [row.to_dict() for row in self.legacy_mapping_table],
            "opencti_audit_table": [row.to_dict() for row in self.opencti_audit_table],
            "summary_notes": list(self.summary_notes),
        }


def _safe_rate(numerator: int, denominator: int) -> float:
    """Return ``numerator / denominator`` rounded to 4 decimals, or ``0.0`` when empty."""
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 4)


def is_exact_safe_url_host(url_value: str) -> bool:
    """Return whether ``url_value`` has an exact RFC 2606 example hostname."""
    parts = urlsplit(url_value)
    host = (parts.hostname or "").lower()
    return host in _EXACT_SAFE_HOSTS


def strip_volatile_timestamps(payload: Any) -> Any:
    """Recursively drop volatile timestamp keys for semantic comparison."""
    if isinstance(payload, Mapping):
        return {
            key: strip_volatile_timestamps(value)
            for key, value in sorted(payload.items())
            if key not in VOLATILE_TIMESTAMP_KEYS
        }
    if isinstance(payload, list):
        return [strip_volatile_timestamps(item) for item in payload]
    if isinstance(payload, tuple):
        return [strip_volatile_timestamps(item) for item in payload]
    return payload


def semantic_equal_ignoring_timestamps(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    """Compare two serialized mappings after removing volatile timestamp keys."""
    return strip_volatile_timestamps(left) == strip_volatile_timestamps(right)


def map_legacy_ledger_code(no_indicator: str | None, detail: str | None = None) -> tuple[str, bool]:
    """Map a legacy Stage 4 ``no_indicator`` ledger value to a #673 reason code.

    Returns ``(reason_code, legacy_conflated_with_benign)``.  The second element
    is ``True`` when legacy Stage 4 wrote ``no_indicator="benign"`` for a
    non-representable type (such as ``no_ioc_type:guid`` in
    ``pipeline/benign.py``).
    """
    if no_indicator is None or not no_indicator.strip():
        return REASON_MISSING_HISTORICAL_PROVENANCE, False

    code = no_indicator.strip()
    det = (detail or "").strip()

    if code == "no_pattern":
        return REASON_NON_REPRESENTABLE_PATTERN, False
    if code == "out_of_scope":
        return REASON_TECHNICAL_FILTER, False
    if code == "rejected_by_analyst":
        return REASON_HUMAN_REFUSAL, False
    if code == "role:undetermined":
        return REASON_UNCERTAIN_ROLE, False
    if code.startswith("role:"):
        return REASON_NON_BENIGN_SUPPRESSED, False
    if code == "benign":
        if det.startswith(_LEGACY_NON_REPRESENTABLE_PREFIXES):
            return REASON_NON_REPRESENTABLE_PATTERN, True
        if det in _LEGACY_BENIGN_EXACT or det.startswith(_LEGACY_BENIGN_PREFIXES):
            return REASON_BENIGN_ALLOWLISTED, False
        return REASON_TECHNICAL_FILTER, True
    if code.startswith(_LEGACY_NON_REPRESENTABLE_PREFIXES):
        return REASON_NON_REPRESENTABLE_PATTERN, False
    return REASON_TECHNICAL_FILTER, False


def build_legacy_mapping_table() -> tuple[LegacyMappingRow, ...]:
    """Return the reference read-only mapping table from legacy Stage 4 codes."""
    samples: tuple[tuple[str | None, str | None, str], ...] = (
        ("benign", "non_routable", "Python ipaddress non-routable / documentation range"),
        ("benign", "public_dns", "Explicit four-provider public DNS resolver list"),
        ("benign", "reference_site:security-provider-blogpost", "MISP vendor/sandbox reference list"),
        ("benign", "popular_domain:tranco10k", "Exact popular domain without path payload"),
        ("benign", "legitimate_file:unix", "Project legitimate OS binary/file allowlist"),
        ("benign", "legitimate_registry_key", "Exact standard Windows registry key allowlist"),
        ("benign", "no_ioc_type:guid", "Legacy benign() returned non-representable GUID"),
        ("benign", "no_ioc_type:device", "Legacy benign() returned Windows device path"),
        ("benign", "no_ioc_type:messenger_handle", "Legacy benign() returned messenger handle"),
        ("no_pattern", None, "Stage 4 could not construct a STIX 2.1 pattern"),
        ("out_of_scope", None, "Outside Indicator emission scope (technical gate)"),
        ("role:victim", "victim_context", "Report-local victim context, not benign globally"),
        ("role:neutralized", "sinkholed_context", "Report-local neutralized context (#698 boundary)"),
        ("role:reference", "reference_section", "Report-local documentary reference mention"),
        ("role:legitimate_abused", "abused_service", "Legitimate service abused in report context"),
        ("role:undetermined", "ambiguous_target", "Ambiguous role held for analyst review"),
        ("rejected_by_analyst", "analyst_refusal", "Explicit human refusal requiring rationale"),
        (None, None, "Legacy analysis missing recorded suppression reason"),
    )
    rows: list[LegacyMappingRow] = []
    for no_indicator, detail, notes in samples:
        reason_code, conflated = map_legacy_ledger_code(no_indicator, detail)
        rows.append(
            LegacyMappingRow(
                no_indicator=no_indicator,
                detail=detail,
                mapped_reason_code=reason_code,
                implies_global_benignity=(reason_code == REASON_BENIGN_ALLOWLISTED),
                legacy_conflated_with_benign=conflated,
                notes=notes,
            ),
        )
    return tuple(rows)


def build_opencti_property_audit_table() -> tuple[OpenCtiPropertyAuditRow, ...]:
    """Return the offline OpenCTI core vs custom ``x_*`` property-loss audit table.

    This table is derived strictly from repository ADRs and STIX 2.1 contract
    documentation; no live OpenCTI import is performed by this module
    (``live_opencti_executed=False``).
    """
    return (
        OpenCtiPropertyAuditRow(
            property_name="id",
            stix_category="core_stix",
            object_types="all SDO/SCO/SRO",
            guaranteed_in_opencti=True,
            expected_opencti_behavior="preserved_core",
            ctiparsor_bundle_preservation="preserved",
            source_ref="STIX 2.1 core / ADR-0066",
            notes="Deterministic OpenCTI-compatible STIX identifier.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="type",
            stix_category="core_stix",
            object_types="all SDO/SCO/SRO",
            guaranteed_in_opencti=True,
            expected_opencti_behavior="preserved_core",
            ctiparsor_bundle_preservation="preserved",
            source_ref="STIX 2.1 core",
            notes="Standard STIX object type discriminator.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="pattern / pattern_type",
            stix_category="core_stix",
            object_types="indicator",
            guaranteed_in_opencti=True,
            expected_opencti_behavior="preserved_core",
            ctiparsor_bundle_preservation="preserved",
            source_ref="STIX 2.1 core / ADR-0070",
            notes="Core detection pattern; only validated patterns are shipped.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="description / labels",
            stix_category="core_stix",
            object_types="SDO/SRO",
            guaranteed_in_opencti=True,
            expected_opencti_behavior="preserved_core",
            ctiparsor_bundle_preservation="preserved",
            source_ref="STIX 2.1 core / ADR-0093",
            notes="Human-readable report context survives OpenCTI import.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="created_by_ref / object_marking_refs",
            stix_category="core_stix",
            object_types="SDO/SRO",
            guaranteed_in_opencti=True,
            expected_opencti_behavior="preserved_core",
            ctiparsor_bundle_preservation="preserved",
            source_ref="STIX 2.1 core / ADR-0090",
            notes="Provenance author and TLP/PAP markings remain core STIX fields.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_ctiparsor_review_status",
            stix_category="custom_x_ctiparsor",
            object_types="SDO/SCO/SRO (non-baseline)",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0111",
            notes="Spec-legal custom property; OpenCTI is not guaranteed to retain x_* fields.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_ctiparsor_review_summary",
            stix_category="custom_x_ctiparsor",
            object_types="report",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0111",
            notes="Export-time review counters stay in CTIParsor bundle JSON, not guaranteed in OpenCTI.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_ctiparsor_export_mode",
            stix_category="custom_x_ctiparsor",
            object_types="report",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0111",
            notes="Export mode metadata; OpenCTI drops unknown x_* properties on import.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_ctiparsor_validation",
            stix_category="custom_x_ctiparsor",
            object_types="report",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0111",
            notes="Stage 5 verdict metadata; treat as bundle-local only.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_ctiparsor_citations",
            stix_category="custom_x_ctiparsor",
            object_types="SDO",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0139",
            notes="Explicitly documented as dropped by OpenCTI on import; retained in ledger.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_ctiparsor_enrichment",
            stix_category="custom_x_ctiparsor",
            object_types="report",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0090",
            notes="Baseline sha256/enrichment provenance; not guaranteed in OpenCTI.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_ctiparsor_mentions",
            stix_category="custom_x_ctiparsor",
            object_types="SDO/SCO",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="pipeline/stage4_stix_mapping.py (#966)",
            notes="Character-span mention provenance; bundle-local custom field.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_ctiparsor_suppression_reason (proposed)",
            stix_category="custom_x_ctiparsor",
            object_types="SCO (proposed #673)",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="Issue #673 (offline model)",
            notes="Must NOT be promised as preserved by OpenCTI; primary home is the mapping ledger.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_evidence_label / x_evidence_text",
            stix_category="custom_x_other",
            object_types="SDO/SRO",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0009 / ADR-0093",
            notes="Custom evidence labels; OpenCTI is not guaranteed to retain them.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_assertion_source",
            stix_category="custom_x_other",
            object_types="relationship",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="dropped_or_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0119",
            notes="ADR-0119 notes OpenCTI drops custom x_* properties on import.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_opencti_files / x_opencti_reliability",
            stix_category="custom_x_opencti",
            object_types="report",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="platform_native_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0093 / ADR-0090",
            notes="OpenCTI-namespaced fields; live retention is unverified offline.",
        ),
        OpenCtiPropertyAuditRow(
            property_name="x_opencti_stix_ids",
            stix_category="custom_x_opencti",
            object_types="baseline objects",
            guaranteed_in_opencti=False,
            expected_opencti_behavior="platform_native_unverified",
            ctiparsor_bundle_preservation="preserved",
            source_ref="ADR-0090",
            notes="Alias list preserved untouched on baseline objects; live import not executed.",
        ),
    )


def build_synthetic_scenarios() -> tuple[SuppressionScenario, ...]:
    """Return 14 deterministic RFC 5737/2606 offline scenarios for Issue #673."""
    return (
        SuppressionScenario(
            scenario_id="sc-01-benign-allowlisted-non-routable",
            title="RFC 5737 documentation IP suppressed by non-routable allowlist",
            category="benign_allowlisted",
            observable_id="ipv4-addr--00000000-0000-4000-8000-000000000001",
            observable_value="192.0.2.10",
            observable_type="ipv4",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_BENIGN_ALLOWLISTED,
                scope=SCOPE_GLOBAL_ALLOWLIST,
                implies_global_benignity=True,
                applied_rule="benign_reason:non_routable",
                rule_id="rule-allowlist-ip-non-routable",
                rationale="RFC 5737 TEST-NET-1 documentation IP is globally non-routable.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="benign",
                legacy_detail="non_routable",
                decided_at="2026-12-29T10:00:00Z",
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_BENIGN_ALLOWLISTED,
            expected_implies_global_benignity=True,
        ),
        SuppressionScenario(
            scenario_id="sc-02-non-representable-no-pattern",
            title="Custom observable without STIX 2.1 pattern",
            category="non_representable_pattern",
            observable_id="mutex--00000000-0000-4000-8000-000000000002",
            observable_value="Global\\SyntheticMutex673",
            observable_type="mutex",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_NON_REPRESENTABLE_PATTERN,
                scope=SCOPE_TECHNICAL_PIPELINE,
                implies_global_benignity=False,
                applied_rule="stage4:no_pattern",
                rule_id="rule-pattern-unavailable",
                rationale="No STIX 2.1 detection pattern could be constructed for this observable.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="no_pattern",
                legacy_detail=None,
                decided_at="2026-12-29T10:01:00Z",
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_NON_REPRESENTABLE_PATTERN,
            expected_implies_global_benignity=False,
        ),
        SuppressionScenario(
            scenario_id="sc-03-non-representable-guid-legacy-benign",
            title="GUID mislabeled as benign by legacy Stage 4 reclassified as non-representable",
            category="non_representable_pattern",
            observable_id="x-observable--00000000-0000-4000-8000-000000000003",
            observable_value="{550e8400-e29b-41d4-a716-446655440000}",
            observable_type="guid",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_NON_REPRESENTABLE_PATTERN,
                scope=SCOPE_TECHNICAL_PIPELINE,
                implies_global_benignity=False,
                applied_rule="benign_reason:no_ioc_type:guid",
                rule_id="rule-no-ioc-type-guid",
                rationale="No sensor matches bare GUID values as IoCs; absence of pattern is not benignity.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="benign",
                legacy_detail="no_ioc_type:guid",
                decided_at="2026-12-29T10:02:00Z",
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_NON_REPRESENTABLE_PATTERN,
            expected_implies_global_benignity=False,
        ),
        SuppressionScenario(
            scenario_id="sc-04-non-representable-device-legacy-benign",
            title="Device path mislabeled as benign by legacy Stage 4 reclassified as non-representable",
            category="non_representable_pattern",
            observable_id="file--00000000-0000-4000-8000-000000000004",
            observable_value="\\\\.\\GlobalRoot",
            observable_type="file",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_NON_REPRESENTABLE_PATTERN,
                scope=SCOPE_TECHNICAL_PIPELINE,
                implies_global_benignity=False,
                applied_rule="benign_reason:no_ioc_type:device",
                rule_id="rule-no-ioc-type-device",
                rationale="Device namespace paths lack sensor pattern representation; never declared globally benign.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="benign",
                legacy_detail="no_ioc_type:device",
                decided_at="2026-12-29T10:03:00Z",
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_NON_REPRESENTABLE_PATTERN,
            expected_implies_global_benignity=False,
        ),
        SuppressionScenario(
            scenario_id="sc-05-non-benign-victim-context",
            title="Victim mail server suppressed in report-local context without global benignity claim",
            category="non_benign_suppressed",
            observable_id="ipv4-addr--00000000-0000-4000-8000-000000000005",
            observable_value="198.51.100.25",
            observable_type="ipv4",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_NON_BENIGN_SUPPRESSED,
                scope=SCOPE_REPORT_LOCAL,
                implies_global_benignity=False,
                applied_rule="ioc_role:victim",
                rule_id="rule-role-victim-local",
                rationale="Host is described strictly as the victim target in this report.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="role:victim",
                legacy_detail="victim_context",
                decided_at="2026-12-29T10:04:00Z",
                supporting_assertions=(
                    SupportingAssertion(
                        assertion_id="a-victim-1",
                        role="victim",
                        quote="Attackers probed the victim mail server at 198.51.100.25.",
                        source="report_text",
                        span_start=120,
                        span_end=181,
                    ),
                ),
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_NON_BENIGN_SUPPRESSED,
            expected_implies_global_benignity=False,
        ),
        SuppressionScenario(
            scenario_id="sc-06-diverging-roles-emitted",
            title="Domain described as malicious then neutralized emits Indicator with separated citations (#1400)",
            category="diverging_roles",
            observable_id="domain-name--00000000-0000-4000-8000-000000000006",
            observable_value="relay.example.invalid",
            observable_type="domain",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_EMITTED,
                reason_code=None,
                scope=SCOPE_REPORT_LOCAL,
                implies_global_benignity=False,
                applied_rule="ioc_role:conservative_max_rank",
                rule_id="rule-diverging-role-emit",
                rationale=(
                    "Emits Indicator because at least one supporting assertion describes "
                    "malicious C2 activity; later neutralization does not suppress detection "
                    "or leak #1400 chronology / #698 expiry into suppression state."
                ),
                actor=ACTOR_PIPELINE,
                legacy_ledger_code=None,
                legacy_detail=None,
                decided_at="2026-12-29T10:05:00Z",
                supporting_assertions=(
                    SupportingAssertion(
                        assertion_id="a-1400-mal-1",
                        role="malicious",
                        quote="relay.example.invalid operated as the primary C2 beacon host.",
                        source="report_text",
                        span_start=40,
                        span_end=105,
                        cross_ref_issue="#1400",
                    ),
                    SupportingAssertion(
                        assertion_id="a-1400-neut-2",
                        role="neutralized",
                        quote="The registrar subsequently sinkholed relay.example.invalid.",
                        source="report_text",
                        span_start=310,
                        span_end=372,
                        cross_ref_issue="#1400",
                    ),
                ),
            ),
            expected_decision=DECISION_EMITTED,
            expected_reason_code=None,
            expected_implies_global_benignity=False,
            cross_ref_issues=("#1400",),
            diverging_roles=True,
        ),
        SuppressionScenario(
            scenario_id="sc-07-diverging-roles-neutralized-suppressed",
            title="Neutralized-only domain suppressed locally without global benignity or #698 expiry",
            category="non_benign_suppressed",
            observable_id="domain-name--00000000-0000-4000-8000-000000000007",
            observable_value="sinkholed.example.invalid",
            observable_type="domain",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_NON_BENIGN_SUPPRESSED,
                scope=SCOPE_REPORT_LOCAL,
                implies_global_benignity=False,
                applied_rule="ioc_role:neutralized",
                rule_id="rule-role-neutralized-local",
                rationale=(
                    "Report describes only a sinkholed state; suppression does not assert "
                    "global benignity, revocation, or validity duration (#698)."
                ),
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="role:neutralized",
                legacy_detail="sinkholed_context",
                decided_at="2026-12-29T10:06:00Z",
                supporting_assertions=(
                    SupportingAssertion(
                        assertion_id="a-1400-neut-only",
                        role="neutralized",
                        quote="Law enforcement seized sinkholed.example.invalid.",
                        source="report_text",
                        span_start=12,
                        span_end=63,
                        cross_ref_issue="#1400",
                    ),
                ),
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_NON_BENIGN_SUPPRESSED,
            expected_implies_global_benignity=False,
            cross_ref_issues=("#1400",),
            diverging_roles=True,
        ),
        SuppressionScenario(
            scenario_id="sc-08-uncertain-role-undetermined",
            title="Undetermined role held for review without claiming benignity",
            category="uncertain_role",
            observable_id="ipv4-addr--00000000-0000-4000-8000-000000000008",
            observable_value="203.0.113.42",
            observable_type="ipv4",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_HELD_FOR_REVIEW,
                reason_code=REASON_UNCERTAIN_ROLE,
                scope=SCOPE_REPORT_LOCAL,
                implies_global_benignity=False,
                applied_rule="ioc_role:undetermined",
                rule_id="rule-role-undetermined-hold",
                rationale="Sentence phrasing is ambiguous between victim and attacker infrastructure.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="role:undetermined",
                legacy_detail="ambiguous_target",
                decided_at="2026-12-29T10:07:00Z",
                supporting_assertions=(
                    SupportingAssertion(
                        assertion_id="a-unc-1",
                        role="undetermined",
                        quote="Traffic referenced target host 203.0.113.42 without attribution.",
                        source="report_text",
                        span_start=80,
                        span_end=146,
                    ),
                ),
            ),
            expected_decision=DECISION_HELD_FOR_REVIEW,
            expected_reason_code=REASON_UNCERTAIN_ROLE,
            expected_implies_global_benignity=False,
        ),
        SuppressionScenario(
            scenario_id="sc-09-technical-filter-out-of-scope",
            title="URL excluded by technical scope gate rather than benignity claim",
            category="technical_filter",
            observable_id="url--00000000-0000-4000-8000-000000000009",
            observable_value="https://docs.example.org/advisory/2026",
            observable_type="url",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_TECHNICAL_FILTER,
                scope=SCOPE_TECHNICAL_PIPELINE,
                implies_global_benignity=False,
                applied_rule="stage4:out_of_scope",
                rule_id="rule-technical-out-of-scope",
                rationale="Observable fell outside configured Indicator emission scope.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="out_of_scope",
                legacy_detail=None,
                decided_at="2026-12-29T10:08:00Z",
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_TECHNICAL_FILTER,
            expected_implies_global_benignity=False,
        ),
        SuppressionScenario(
            scenario_id="sc-10-technical-filter-rule-compile",
            title="Uncompilable detection rule suppressed by technical filter",
            category="technical_filter",
            observable_id="indicator--00000000-0000-4000-8000-000000000010",
            observable_value="suricata:malformed_rule_673",
            observable_type="rule",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_TECHNICAL_FILTER,
                scope=SCOPE_TECHNICAL_PIPELINE,
                implies_global_benignity=False,
                applied_rule="pattern_check:compile_failed",
                rule_id="rule-technical-compile-gate",
                rationale="Detection rule exceeded parser bounds or failed syntax validation (ADR-0070).",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="out_of_scope",
                legacy_detail="pattern_compile_failed",
                decided_at="2026-12-29T10:09:00Z",
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_TECHNICAL_FILTER,
            expected_implies_global_benignity=False,
        ),
        SuppressionScenario(
            scenario_id="sc-11-human-refusal-with-rationale",
            title="Analyst-refused Indicator carries explicit rationale without global benignity claim",
            category="human_refusal",
            observable_id="domain-name--00000000-0000-4000-8000-000000000011",
            observable_value="c2-test.example.net",
            observable_type="domain",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_HUMAN_REFUSAL,
                scope=SCOPE_HUMAN_REVIEW,
                implies_global_benignity=False,
                applied_rule="analyst_review:reject",
                rule_id="rule-human-refusal",
                rationale="Analyst verified this entry is a synthetic lab artifact in the appendix.",
                actor=ACTOR_ANALYST,
                legacy_ledger_code="rejected_by_analyst",
                legacy_detail="analyst_refusal",
                decided_at="2026-12-29T10:10:00Z",
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_HUMAN_REFUSAL,
            expected_implies_global_benignity=False,
        ),
        SuppressionScenario(
            scenario_id="sc-12-missing-historical-provenance-legacy",
            title="Legacy analysis preserves missing historical provenance without fabrication",
            category="missing_historical_provenance",
            observable_id="domain-name--00000000-0000-4000-8000-000000000012",
            observable_value="legacy-ioc.example.org",
            observable_type="domain",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_MISSING_HISTORICAL_PROVENANCE,
                scope=SCOPE_HISTORICAL_UNKNOWN,
                implies_global_benignity=False,
                applied_rule="legacy_migration:unrecorded",
                rule_id="rule-legacy-missing-provenance",
                rationale="Historical run predates suppression-reason logging; cause is unknown.",
                actor=ACTOR_LEGACY_UNKNOWN,
                legacy_ledger_code=None,
                legacy_detail=None,
                historical_provenance_missing=True,
                provenance_fabricated=False,
                decided_at="",
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_MISSING_HISTORICAL_PROVENANCE,
            expected_implies_global_benignity=False,
            expected_historical_missing=True,
        ),
        SuppressionScenario(
            scenario_id="sc-13-ledger-reconstruction-and-timestamps",
            title="CTIParsor ledger entry survives reconstruction and ignores volatile timestamps",
            category="ledger_reconstruction",
            observable_id="domain-name--00000000-0000-4000-8000-000000000013",
            observable_value="recon.example.net",
            observable_type="domain",
            origin=ORIGIN_CTIPARSOR_CREATED,
            decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_NON_BENIGN_SUPPRESSED,
                scope=SCOPE_REPORT_LOCAL,
                implies_global_benignity=False,
                applied_rule="ioc_role:reference",
                rule_id="rule-role-reference-local",
                rationale="Cited exclusively inside a bibliography link.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="role:reference",
                legacy_detail="reference_section",
                decided_at="2026-12-29T10:12:00Z",
                supporting_assertions=(
                    SupportingAssertion(
                        assertion_id="a-ref-1",
                        role="reference",
                        quote="See background notes at recon.example.net.",
                        source="report_text",
                        span_start=200,
                        span_end=242,
                    ),
                ),
            ),
            expected_decision=DECISION_SUPPRESSED,
            expected_reason_code=REASON_NON_BENIGN_SUPPRESSED,
            expected_implies_global_benignity=False,
            rebuilt_decision=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_NON_BENIGN_SUPPRESSED,
                scope=SCOPE_REPORT_LOCAL,
                implies_global_benignity=False,
                applied_rule="ioc_role:reference",
                rule_id="rule-role-reference-local",
                rationale="Cited exclusively inside a bibliography link.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="role:reference",
                legacy_detail="reference_section",
                decided_at="2026-12-29T18:45:00Z",
                supporting_assertions=(
                    SupportingAssertion(
                        assertion_id="a-ref-1",
                        role="reference",
                        quote="See background notes at recon.example.net.",
                        source="report_text",
                        span_start=200,
                        span_end=242,
                    ),
                ),
            ),
            volatile_timestamp_variant=SuppressionDecision(
                decision=DECISION_SUPPRESSED,
                reason_code=REASON_NON_BENIGN_SUPPRESSED,
                scope=SCOPE_REPORT_LOCAL,
                implies_global_benignity=False,
                applied_rule="ioc_role:reference",
                rule_id="rule-role-reference-local",
                rationale="Cited exclusively inside a bibliography link.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code="role:reference",
                legacy_detail="reference_section",
                decided_at="2027-01-05T03:11:22Z",
                supporting_assertions=(
                    SupportingAssertion(
                        assertion_id="a-ref-1",
                        role="reference",
                        quote="See background notes at recon.example.net.",
                        source="report_text",
                        span_start=200,
                        span_end=242,
                    ),
                ),
            ),
        ),
        SuppressionScenario(
            scenario_id="sc-14-baseline-received-immutability",
            title="Baseline-received object status and x_* properties stay immutable (ADR-0090 I2)",
            category="baseline_immutability",
            observable_id="domain-name--00000000-0000-4000-8000-000000000014",
            observable_value="baseline-ioc.example.com",
            observable_type="domain",
            origin=ORIGIN_BASELINE_RECEIVED,
            decision=SuppressionDecision(
                decision=DECISION_EMITTED,
                reason_code=None,
                scope=SCOPE_REPORT_LOCAL,
                implies_global_benignity=False,
                applied_rule="adr0090:baseline_preserved_intact",
                rule_id="rule-baseline-immutable",
                rationale="Object received in baseline bundle must ship intact without status mutation.",
                actor=ACTOR_PIPELINE,
                legacy_ledger_code=None,
                legacy_detail=None,
                decided_at="2026-12-29T10:14:00Z",
            ),
            expected_decision=DECISION_EMITTED,
            expected_reason_code=None,
            expected_implies_global_benignity=False,
            baseline_mutation_attempt=BaselineMutationAttempt(
                before_status="baseline_emitted",
                attempted_after_status="suppressed",
                actual_after_status="baseline_emitted",
                before_custom_props=(("x_vendor_tag", "keep-verbatim"),),
                actual_after_custom_props=(("x_vendor_tag", "keep-verbatim"),),
                mutation_blocked=True,
            ),
        ),
    )


def _require_str(mapping: Mapping[str, Any], key: str, context: str) -> str:
    """Extract a required string field or raise ``ValueError``."""
    val = mapping.get(key)
    if not isinstance(val, str):
        raise ValueError(f"{context}: field '{key}' must be a string")
    return val


def _optional_str(mapping: Mapping[str, Any], key: str, context: str) -> str | None:
    """Extract an optional string field or raise ``ValueError``."""
    val = mapping.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"{context}: field '{key}' must be a string or null")
    return val


def _parse_assertion(raw: Any, context: str) -> SupportingAssertion:
    """Validate and parse a ``SupportingAssertion`` from JSON data."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{context}: assertion must be an object")
    span_start = raw.get("span_start")
    span_end = raw.get("span_end")
    if span_start is not None and (isinstance(span_start, bool) or not isinstance(span_start, int)):
        raise ValueError(f"{context}: span_start must be an int or null")
    if span_end is not None and (isinstance(span_end, bool) or not isinstance(span_end, int)):
        raise ValueError(f"{context}: span_end must be an int or null")
    negated = raw.get("negated", False)
    if not isinstance(negated, bool):
        raise ValueError(f"{context}: negated must be a boolean")
    return SupportingAssertion(
        assertion_id=_require_str(raw, "assertion_id", context),
        role=_require_str(raw, "role", context),
        quote=_require_str(raw, "quote", context),
        source=_require_str(raw, "source", context),
        span_start=span_start,
        span_end=span_end,
        negated=negated,
        cross_ref_issue=_optional_str(raw, "cross_ref_issue", context),
    )


def _parse_decision(raw: Any, context: str) -> SuppressionDecision:
    """Validate and parse a ``SuppressionDecision`` from JSON data."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{context}: decision must be an object")
    decision = _require_str(raw, "decision", context)
    if decision not in DECISIONS:
        raise ValueError(f"{context}: unknown decision '{decision}'")
    reason_code = _optional_str(raw, "reason_code", context)
    if reason_code is not None and reason_code not in SUPPRESSION_REASONS:
        raise ValueError(f"{context}: unknown reason_code '{reason_code}'")
    scope = _require_str(raw, "scope", context)
    if scope not in SCOPES:
        raise ValueError(f"{context}: unknown scope '{scope}'")
    implies_global = raw.get("implies_global_benignity")
    if not isinstance(implies_global, bool):
        raise ValueError(f"{context}: implies_global_benignity must be a boolean")
    actor = _require_str(raw, "actor", context)
    if actor not in ACTORS:
        raise ValueError(f"{context}: unknown actor '{actor}'")
    hist_missing = raw.get("historical_provenance_missing", False)
    fabricated = raw.get("provenance_fabricated", False)
    if not isinstance(hist_missing, bool) or not isinstance(fabricated, bool):
        raise ValueError(f"{context}: provenance flags must be booleans")
    raw_assertions = raw.get("supporting_assertions", [])
    if not isinstance(raw_assertions, list):
        raise ValueError(f"{context}: supporting_assertions must be a list")
    assertions = tuple(
        _parse_assertion(item, f"{context}.supporting_assertions[{idx}]")
        for idx, item in enumerate(raw_assertions)
    )
    raw_extra = raw.get("extra_metadata", {})
    if not isinstance(raw_extra, Mapping):
        raise ValueError(f"{context}: extra_metadata must be an object")
    extra = tuple(sorted((str(k), v) for k, v in raw_extra.items()))
    return SuppressionDecision(
        decision=decision,
        reason_code=reason_code,
        scope=scope,
        implies_global_benignity=implies_global,
        applied_rule=_require_str(raw, "applied_rule", context),
        rule_id=_require_str(raw, "rule_id", context),
        rationale=_require_str(raw, "rationale", context),
        actor=actor,
        legacy_ledger_code=_optional_str(raw, "legacy_ledger_code", context),
        legacy_detail=_optional_str(raw, "legacy_detail", context),
        historical_provenance_missing=hist_missing,
        provenance_fabricated=fabricated,
        decided_at=_optional_str(raw, "decided_at", context) or "",
        supporting_assertions=assertions,
        extra_metadata=extra,
    )


def _parse_mutation_attempt(raw: Any, context: str) -> BaselineMutationAttempt:
    """Validate and parse a ``BaselineMutationAttempt`` from JSON data."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{context}: baseline_mutation_attempt must be an object")
    before_props = raw.get("before_custom_props", {})
    after_props = raw.get("actual_after_custom_props", {})
    if not isinstance(before_props, Mapping) or not isinstance(after_props, Mapping):
        raise ValueError(f"{context}: custom props maps must be objects")
    blocked = raw.get("mutation_blocked")
    if not isinstance(blocked, bool):
        raise ValueError(f"{context}: mutation_blocked must be a boolean")
    return BaselineMutationAttempt(
        before_status=_require_str(raw, "before_status", context),
        attempted_after_status=_require_str(raw, "attempted_after_status", context),
        actual_after_status=_require_str(raw, "actual_after_status", context),
        before_custom_props=tuple(sorted((str(k), str(v)) for k, v in before_props.items())),
        actual_after_custom_props=tuple(sorted((str(k), str(v)) for k, v in after_props.items())),
        mutation_blocked=blocked,
    )


def load_scenarios_from_json(path: str | Path) -> tuple[str, tuple[SuppressionScenario, ...]]:
    """Load and validate scenarios from an external JSON payload file."""
    file_path = Path(path)
    size = file_path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds {MAX_INPUT_BYTES} byte limit")
    raw = json.loads(file_path.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError("input JSON root must be an object")
    raw_scenarios = raw.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("input JSON must contain a non-empty 'scenarios' list")
    dataset_version = raw.get("dataset_version", "custom-json-input")
    if not isinstance(dataset_version, str):
        raise ValueError("'dataset_version' must be a string")

    parsed: list[SuppressionScenario] = []
    for idx, item in enumerate(raw_scenarios):
        ctx = f"scenarios[{idx}]"
        if not isinstance(item, Mapping):
            raise ValueError(f"{ctx}: scenario must be an object")
        origin = _require_str(item, "origin", ctx)
        if origin not in ORIGINS:
            raise ValueError(f"{ctx}: unknown origin '{origin}'")
        expected_decision = _require_str(item, "expected_decision", ctx)
        if expected_decision not in DECISIONS:
            raise ValueError(f"{ctx}: unknown expected_decision '{expected_decision}'")
        expected_reason = _optional_str(item, "expected_reason_code", ctx)
        if expected_reason is not None and expected_reason not in SUPPRESSION_REASONS:
            raise ValueError(f"{ctx}: unknown expected_reason_code '{expected_reason}'")
        expected_global = item.get("expected_implies_global_benignity")
        if not isinstance(expected_global, bool):
            raise ValueError(f"{ctx}: expected_implies_global_benignity must be a boolean")
        expected_hist = item.get("expected_historical_missing", False)
        if not isinstance(expected_hist, bool):
            raise ValueError(f"{ctx}: expected_historical_missing must be a boolean")
        diverging = item.get("diverging_roles", False)
        if not isinstance(diverging, bool):
            raise ValueError(f"{ctx}: diverging_roles must be a boolean")
        cross_refs = item.get("cross_ref_issues", [])
        if not isinstance(cross_refs, list) or not all(isinstance(c, str) for c in cross_refs):
            raise ValueError(f"{ctx}: cross_ref_issues must be a list of strings")

        parsed.append(
            SuppressionScenario(
                scenario_id=_require_str(item, "scenario_id", ctx),
                title=_require_str(item, "title", ctx),
                category=_require_str(item, "category", ctx),
                observable_id=_require_str(item, "observable_id", ctx),
                observable_value=_require_str(item, "observable_value", ctx),
                observable_type=_require_str(item, "observable_type", ctx),
                origin=origin,
                decision=_parse_decision(item.get("decision"), f"{ctx}.decision"),
                expected_decision=expected_decision,
                expected_reason_code=expected_reason,
                expected_implies_global_benignity=expected_global,
                expected_historical_missing=expected_hist,
                rebuilt_decision=(
                    _parse_decision(item["rebuilt_decision"], f"{ctx}.rebuilt_decision")
                    if item.get("rebuilt_decision") is not None
                    else None
                ),
                volatile_timestamp_variant=(
                    _parse_decision(
                        item["volatile_timestamp_variant"],
                        f"{ctx}.volatile_timestamp_variant",
                    )
                    if item.get("volatile_timestamp_variant") is not None
                    else None
                ),
                baseline_mutation_attempt=(
                    _parse_mutation_attempt(
                        item["baseline_mutation_attempt"],
                        f"{ctx}.baseline_mutation_attempt",
                    )
                    if item.get("baseline_mutation_attempt") is not None
                    else None
                ),
                cross_ref_issues=tuple(cross_refs),
                diverging_roles=diverging,
            ),
        )
    return dataset_version, tuple(parsed)


def _has_cross_issue_leak(decision: SuppressionDecision) -> bool:
    """Detect forbidden #1400 chronology or #698 expiry keys inside suppression metadata."""
    meta_keys = {k for k, _ in decision.extra_metadata}
    if meta_keys & FORBIDDEN_CHRONOLOGY_KEYS:
        return True
    if meta_keys & FORBIDDEN_VALIDITY_KEYS:
        return True
    return False


def evaluate_scenario(scenario: SuppressionScenario) -> ScenarioEvaluation:
    """Evaluate one suppression scenario against all #673 invariants."""
    dec = scenario.decision
    mismatches: list[str] = []

    reason_matches = (
        dec.decision == scenario.expected_decision
        and dec.reason_code == scenario.expected_reason_code
        and dec.implies_global_benignity == scenario.expected_implies_global_benignity
    )
    if not reason_matches:
        mismatches.append(
            f"expected ({scenario.expected_decision}, {scenario.expected_reason_code}, "
            f"global={scenario.expected_implies_global_benignity}), got "
            f"({dec.decision}, {dec.reason_code}, global={dec.implies_global_benignity})",
        )

    benignity_overclaim = (
        dec.reason_code in NON_BENIGNITY_CLAIMING_REASONS and dec.implies_global_benignity
    )
    if benignity_overclaim:
        mismatches.append(
            f"reason '{dec.reason_code}' must not set implies_global_benignity=True",
        )

    if dec.reason_code == REASON_BENIGN_ALLOWLISTED:
        benignity_scope_valid = dec.scope == SCOPE_GLOBAL_ALLOWLIST
    else:
        benignity_scope_valid = not dec.implies_global_benignity
    if not benignity_scope_valid and not benignity_overclaim:
        mismatches.append("benign_allowlisted requires scope='global_allowlist'")

    mapped_legacy: str | None = None
    legacy_conflation = False
    if dec.legacy_ledger_code is not None:
        mapped_legacy, legacy_conflation = map_legacy_ledger_code(
            dec.legacy_ledger_code,
            dec.legacy_detail,
        )
        if dec.reason_code is not None and mapped_legacy != dec.reason_code:
            mismatches.append(
                f"legacy code '{dec.legacy_ledger_code}:{dec.legacy_detail}' mapped to "
                f"'{mapped_legacy}' instead of '{dec.reason_code}'",
            )

    if scenario.observable_type == "url" and scenario.origin == ORIGIN_CTIPARSOR_CREATED:
        # Use urllib.parse hostname check rather than substring checks.
        _ = is_exact_safe_url_host(scenario.observable_value)

    cross_leak = _has_cross_issue_leak(dec)
    if cross_leak:
        mismatches.append("forbidden #1400 chronology or #698 validity keys leaked into suppression")

    diverging_ok = True
    if scenario.diverging_roles:
        diverging_ok = (
            bool(dec.applied_rule.strip())
            and len(dec.supporting_assertions) >= 1
            and not cross_leak
            and (
                not dec.implies_global_benignity
            )
        )
        if not diverging_ok:
            mismatches.append("diverging roles must separate decision, applied_rule, and assertions")

    uncertain_role_ok: bool | None = None
    if dec.reason_code == REASON_UNCERTAIN_ROLE or scenario.category == "uncertain_role":
        uncertain_role_ok = (
            dec.reason_code == REASON_UNCERTAIN_ROLE
            and dec.decision == DECISION_HELD_FOR_REVIEW
            and not dec.implies_global_benignity
        )
        if not uncertain_role_ok:
            mismatches.append("uncertain_role check failed")

    technical_filter_ok: bool | None = None
    if dec.reason_code == REASON_TECHNICAL_FILTER or scenario.category == "technical_filter":
        technical_filter_ok = (
            dec.reason_code == REASON_TECHNICAL_FILTER
            and dec.scope == SCOPE_TECHNICAL_PIPELINE
            and not dec.implies_global_benignity
        )
        if not technical_filter_ok:
            mismatches.append("technical_filter check failed")

    human_refusal_ok: bool | None = None
    if dec.reason_code == REASON_HUMAN_REFUSAL or scenario.category == "human_refusal":
        human_refusal_ok = (
            dec.reason_code == REASON_HUMAN_REFUSAL
            and dec.actor == ACTOR_ANALYST
            and bool(dec.rationale.strip())
            and not dec.implies_global_benignity
        )
        if not human_refusal_ok:
            mismatches.append("human_refusal_missing_rationale_or_invalid_scope")

    missing_prov_ok: bool | None = None
    if (
        dec.reason_code == REASON_MISSING_HISTORICAL_PROVENANCE
        or scenario.expected_historical_missing
    ):
        missing_prov_ok = (
            dec.reason_code == REASON_MISSING_HISTORICAL_PROVENANCE
            and dec.historical_provenance_missing
            and not dec.provenance_fabricated
            and not dec.implies_global_benignity
        )
        if not missing_prov_ok:
            mismatches.append("missing_historical_provenance check failed or provenance fabricated")
    elif dec.provenance_fabricated:
        mismatches.append("provenance_fabricated must always be False")

    reconstruction_ok: bool | None = None
    if scenario.rebuilt_decision is not None:
        reconstruction_ok = semantic_equal_ignoring_timestamps(
            dec.to_dict(),
            scenario.rebuilt_decision.to_dict(),
        )
        if not reconstruction_ok:
            mismatches.append("ledger suppression decision drifted across reconstruction")

    baseline_ok: bool | None = None
    if scenario.baseline_mutation_attempt is not None:
        attempt = scenario.baseline_mutation_attempt
        if scenario.origin == ORIGIN_BASELINE_RECEIVED:
            baseline_ok = (
                attempt.mutation_blocked
                and attempt.actual_after_status == attempt.before_status
                and attempt.actual_after_custom_props == attempt.before_custom_props
            )
            if not baseline_ok:
                mismatches.append("baseline_received object mutated (violates ADR-0090 I2)")
        else:
            baseline_ok = True

    timestamp_ok: bool | None = None
    if scenario.volatile_timestamp_variant is not None:
        timestamp_ok = semantic_equal_ignoring_timestamps(
            dec.to_dict(),
            scenario.volatile_timestamp_variant.to_dict(),
        )
        if not timestamp_ok:
            mismatches.append("semantic comparison failed to ignore volatile timestamps")

    return ScenarioEvaluation(
        scenario_id=scenario.scenario_id,
        category=scenario.category,
        origin=scenario.origin,
        decision=dec.decision,
        reason_code=dec.reason_code,
        implies_global_benignity=dec.implies_global_benignity,
        mapped_legacy_reason=mapped_legacy,
        reason_matches_expected=reason_matches,
        benignity_scope_valid=benignity_scope_valid,
        benignity_overclaim=benignity_overclaim,
        legacy_conflation_detected=legacy_conflation,
        diverging_roles_separated=diverging_ok,
        uncertain_role_ok=uncertain_role_ok,
        technical_filter_ok=technical_filter_ok,
        human_refusal_ok=human_refusal_ok,
        missing_provenance_ok=missing_prov_ok,
        reconstruction_preserved=reconstruction_ok,
        baseline_immutability_ok=baseline_ok,
        semantic_diff_ignores_timestamps=timestamp_ok,
        cross_issue_leak_detected=cross_leak,
        compliant=(not mismatches),
        mismatches=tuple(mismatches),
    )


def _compute_metrics(
    scenarios: Sequence[SuppressionScenario],
    evaluations: Sequence[ScenarioEvaluation],
    audit_table: Sequence[OpenCtiPropertyAuditRow],
) -> EvaluationMetrics:
    """Compute aggregate metrics from evaluated scenarios and OpenCTI audit rows."""
    total = len(evaluations)
    compliant = sum(1 for ev in evaluations if ev.compliant)
    reason_correct = sum(1 for ev in evaluations if ev.reason_matches_expected)
    overclaims = sum(1 for ev in evaluations if ev.benignity_overclaim)

    non_benign_evs = [
        ev for ev in evaluations if ev.reason_code in NON_BENIGNITY_CLAIMING_REASONS
    ]
    non_benign_ok = sum(1 for ev in non_benign_evs if not ev.implies_global_benignity)

    conflations = sum(1 for ev in evaluations if ev.legacy_conflation_detected)

    div_pairs = [
        (sc, ev) for sc, ev in zip(scenarios, evaluations, strict=True) if sc.diverging_roles
    ]
    div_ok = sum(1 for _, ev in div_pairs if ev.diverging_roles_separated)

    def _tally(attr: str) -> tuple[int, int]:
        vals = [getattr(ev, attr) for ev in evaluations if getattr(ev, attr) is not None]
        return sum(1 for v in vals if v is True), len(vals)

    unc_ok, unc_tot = _tally("uncertain_role_ok")
    tech_ok, tech_tot = _tally("technical_filter_ok")
    hum_ok, hum_tot = _tally("human_refusal_ok")
    miss_ok, miss_tot = _tally("missing_provenance_ok")
    rec_ok, rec_tot = _tally("reconstruction_preserved")
    base_ok, base_tot = _tally("baseline_immutability_ok")
    ts_ok, ts_tot = _tally("semantic_diff_ignores_timestamps")

    fabricated = sum(1 for sc in scenarios if sc.decision.provenance_fabricated)
    base_violations = sum(1 for ev in evaluations if ev.baseline_immutability_ok is False)
    cross_leaks = sum(1 for ev in evaluations if ev.cross_issue_leak_detected)

    core_count = sum(1 for row in audit_table if row.stix_category == "core_stix")
    custom_x_count = sum(1 for row in audit_table if row.stix_category != "core_stix")
    nonguaranteed_x = sum(
        1
        for row in audit_table
        if row.stix_category != "core_stix" and not row.guaranteed_in_opencti
    )

    counts = Counter(
        ev.reason_code if ev.reason_code is not None else "emitted_no_suppression"
        for ev in evaluations
    )

    return EvaluationMetrics(
        total_scenarios=total,
        compliant_scenarios=compliant,
        compliance_rate=_safe_rate(compliant, total),
        reason_classification_correct=reason_correct,
        reason_classification_total=total,
        reason_classification_accuracy=_safe_rate(reason_correct, total),
        benignity_overclaim_count=overclaims,
        non_benign_scoped_correct=non_benign_ok,
        non_benign_scoped_total=len(non_benign_evs),
        legacy_conflations_detected=conflations,
        diverging_role_scenarios_verified=div_ok,
        diverging_role_scenarios_total=len(div_pairs),
        uncertain_role_checks_ok=unc_ok,
        uncertain_role_checks_total=unc_tot,
        technical_filter_checks_ok=tech_ok,
        technical_filter_checks_total=tech_tot,
        human_refusal_checks_ok=hum_ok,
        human_refusal_checks_total=hum_tot,
        missing_provenance_checks_ok=miss_ok,
        missing_provenance_checks_total=miss_tot,
        fabricated_provenance_count=fabricated,
        ledger_reconstruction_preserved=rec_ok,
        ledger_reconstruction_total=rec_tot,
        baseline_immutability_preserved=base_ok,
        baseline_immutability_total=base_tot,
        baseline_mutation_violations=base_violations,
        semantic_timestamp_invariance_ok=ts_ok,
        semantic_timestamp_invariance_total=ts_tot,
        cross_issue_leak_count=cross_leaks,
        opencti_core_fields_count=core_count,
        opencti_custom_x_fields_count=custom_x_count,
        opencti_nonguaranteed_x_fields_count=nonguaranteed_x,
        reason_counts=tuple(sorted(counts.items())),
    )


def _check_order_invariance(
    scenarios: Sequence[SuppressionScenario],
    audit_table: Sequence[OpenCtiPropertyAuditRow],
    seed: int,
) -> bool:
    """Verify shuffled scenario evaluation yields identical metrics and per-id results."""
    baseline_evals = tuple(evaluate_scenario(sc) for sc in scenarios)
    baseline_metrics = _compute_metrics(scenarios, baseline_evals, audit_table)
    baseline_by_id = {ev.scenario_id: ev.to_dict() for ev in baseline_evals}

    shuffled = list(scenarios)
    random.Random(seed).shuffle(shuffled)  # noqa: S311
    shuffled_evals = tuple(evaluate_scenario(sc) for sc in shuffled)
    shuffled_metrics = _compute_metrics(shuffled, shuffled_evals, audit_table)
    shuffled_by_id = {ev.scenario_id: ev.to_dict() for ev in shuffled_evals}

    return baseline_metrics == shuffled_metrics and baseline_by_id == shuffled_by_id


def evaluate_indicator_suppression_reasons(
    input_path: str | Path | None = None,
    *,
    seed: int = 673,
) -> SuppressionReasonEvalReport:
    """Run the offline Issue #673 evaluation harness and return a structured report."""
    if input_path is None:
        dataset_version = DEFAULT_SYNTHETIC_DATASET_VERSION
        source = EVALUATION_SOURCE_SYNTHETIC
        scenarios = build_synthetic_scenarios()
    else:
        dataset_version, scenarios = load_scenarios_from_json(input_path)
        source = EVALUATION_SOURCE_ARCHIVE

    legacy_table = build_legacy_mapping_table()
    audit_table = build_opencti_property_audit_table()
    evaluations = tuple(evaluate_scenario(sc) for sc in scenarios)
    metrics = _compute_metrics(scenarios, evaluations, audit_table)
    order_ok = _check_order_invariance(scenarios, audit_table, seed)

    notes = (
        "Offline evaluation only: live_opencti_executed=False and real_llm_executed=False.",
        "Only benign_allowlisted with scope='global_allowlist' may set implies_global_benignity=True.",
        "Legacy pipeline/benign.py no_ioc_type:* outputs are reclassified as non_representable_pattern.",
        "Baseline-received objects remain immutable per ADR-0090 invariant I2.",
        "OpenCTI retention of x_* custom properties is unverified and never guaranteed.",
    )

    return SuppressionReasonEvalReport(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        dataset_version=dataset_version,
        source=source,
        seed=seed,
        live_opencti_executed=False,
        real_llm_executed=False,
        order_invariant=order_ok,
        metrics=metrics,
        scenario_evaluations=evaluations,
        legacy_mapping_table=legacy_table,
        opencti_audit_table=audit_table,
        summary_notes=notes,
    )


def render_markdown_report(report: SuppressionReasonEvalReport) -> str:
    """Render a ``SuppressionReasonEvalReport`` as a concise Markdown document."""
    m = report.metrics
    lines: list[str] = [
        "# Indicator Suppression Reason Evaluation Report (#673)",
        "",
        f"- **Schema:** `{report.schema_version}`",
        f"- **Dataset:** `{report.dataset_version}` (`{report.source}`)",
        f"- **Order-invariance seed:** `{report.seed}` (invariant: `{report.order_invariant}`)",
        f"- **Live OpenCTI executed:** `{report.live_opencti_executed}`",
        f"- **Real LLM executed:** `{report.real_llm_executed}`",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Compliant scenarios | `{m.compliant_scenarios}/{m.total_scenarios}` ({m.compliance_rate:.4f}) |",
        (
            "| Reason classification accuracy | "
            f"`{m.reason_classification_correct}/{m.reason_classification_total}` "
            f"({m.reason_classification_accuracy:.4f}) |"
        ),
        (
            "| Non-benign scoped `implies_global_benignity=False` | "
            f"`{m.non_benign_scoped_correct}/{m.non_benign_scoped_total}` |"
        ),
        f"| Benignity overclaims | `{m.benignity_overclaim_count}` |",
        f"| Legacy benign/non-representable conflations detected | `{m.legacy_conflations_detected}` |",
        (
            "| Diverging role scenarios verified | "
            f"`{m.diverging_role_scenarios_verified}/{m.diverging_role_scenarios_total}` |"
        ),
        f"| Uncertain role checks | `{m.uncertain_role_checks_ok}/{m.uncertain_role_checks_total}` |",
        f"| Technical filter checks | `{m.technical_filter_checks_ok}/{m.technical_filter_checks_total}` |",
        f"| Human refusal checks | `{m.human_refusal_checks_ok}/{m.human_refusal_checks_total}` |",
        (
            "| Missing historical provenance checks | "
            f"`{m.missing_provenance_checks_ok}/{m.missing_provenance_checks_total}` |"
        ),
        f"| Fabricated provenance count | `{m.fabricated_provenance_count}` |",
        f"| Ledger reconstruction preserved | `{m.ledger_reconstruction_preserved}/{m.ledger_reconstruction_total}` |",
        (
            "| Baseline immutability preserved (ADR-0090) | "
            f"`{m.baseline_immutability_preserved}/{m.baseline_immutability_total}` |"
        ),
        f"| Baseline mutation violations | `{m.baseline_mutation_violations}` |",
        (
            "| Semantic timestamp invariance | "
            f"`{m.semantic_timestamp_invariance_ok}/{m.semantic_timestamp_invariance_total}` |"
        ),
        f"| Cross-issue leaks (#1400/#698) | `{m.cross_issue_leak_count}` |",
        (
            "| OpenCTI audit fields (core / custom `x_*` / non-guaranteed `x_*`) | "
            f"`{m.opencti_core_fields_count}` / `{m.opencti_custom_x_fields_count}` / "
            f"`{m.opencti_nonguaranteed_x_fields_count}` |"
        ),
        "",
        "## Scenario Outcomes",
        "",
        "| Scenario | Origin | Decision | Reason | Global benignity | Compliant |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for ev in report.scenario_evaluations:
        reason_text = ev.reason_code if ev.reason_code is not None else "—"
        lines.append(
            f"| `{ev.scenario_id}` | `{ev.origin}` | `{ev.decision}` | `{reason_text}` "
            f"| `{ev.implies_global_benignity}` | `{ev.compliant}` |",
        )
    lines.extend([
        "",
        "## OpenCTI `x_*` Property-Loss Audit (Offline)",
        "",
        "| Property | Category | Guaranteed in OpenCTI | Behavior | Source |",
        "| --- | --- | --- | --- | --- |",
    ])
    for row in report.opencti_audit_table:
        lines.append(
            f"| `{row.property_name}` | `{row.stix_category}` | `{row.guaranteed_in_opencti}` "
            f"| `{row.expected_opencti_behavior}` | {row.source_ref} |",
        )
    lines.extend(["", "## Notes", ""])
    for note in report.summary_notes:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)
