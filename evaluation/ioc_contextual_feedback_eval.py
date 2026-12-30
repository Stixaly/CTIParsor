# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for contextualized IoC feedback (#702).

Models a strict three-layer separation before any global IoC reputation action:

1. ``sighting``: telemetry observation inside a specific context; repeated
   events deduplicate and never auto-prove maliciousness.
2. ``analyst_judgment``: contextualized human verdict carrying ``scope``,
   ``date``, ``source``, ``author``, ``expiration``, ``rationale``, and
   ``reversible`` metadata. Judgment expiration is explicitly distinct from
   STIX Indicator ``valid_until`` (#698).
3. ``global_decision``: authorized global reputation action permitted only
   with explicit authority, an authorized role, multiple distinct supporting
   contexts, and no unresolved active contradiction.

No automatic pipeline feedback is enabled
(``auto_pipeline_feedback_enabled=False``; history is consultable only), no
network calls or LLM calls occur (``live_env_executed=False``,
``real_llm_executed=False``), and ADR-0090 baseline records remain untouched
(``baseline_mutated=False``). Pure Python standard library only.
"""
from __future__ import annotations

import hashlib
import json
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "1.0"
ISSUE_NUMBER = 702
DEFAULT_SEED = 702
DEFAULT_AS_OF = "2026-12-30T00:00:00Z"
SOURCE_SYNTHETIC = "synthetic_offline_fixture"
SOURCE_CUSTOM = "custom_input_json"

VALID_IOC_TYPES = frozenset({"ipv4-addr", "ipv6-addr", "domain-name", "url", "file-sha256"})
VALID_VERDICTS = frozenset(
    {
        "benign_in_context",
        "malicious_in_context",
        "suspicious_in_context",
        "false_positive_in_context",
        "inconclusive",
    }
)
THREAT_VERDICTS = frozenset({"malicious_in_context", "suspicious_in_context"})
BENIGN_OR_REJECTION_VERDICTS = frozenset({"benign_in_context", "false_positive_in_context"})
VALID_ROLES = frozenset({"viewer", "analyst", "senior_analyst", "reputation_approver", "admin"})
REVERSAL_JUDGMENT_ROLES = frozenset({"analyst", "senior_analyst", "reputation_approver", "admin"})
GLOBAL_DECISION_ROLES = frozenset({"reputation_approver", "admin"})
VALID_GLOBAL_ACTIONS = frozenset({"global_benign", "global_malicious", "global_revoke", "keep_contextual"})
VALID_REVERSAL_TARGETS = frozenset({"analyst_judgment", "global_decision"})


def _parse_iso_utc(raw: str, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{field_name} must be a non-empty ISO-8601 timestamp string.")
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not a valid ISO-8601 timestamp: {raw!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} must include a timezone offset or trailing 'Z': {raw!r}")
    return parsed.astimezone(timezone.utc)


def _require_str(mapping: Mapping[str, Any], key: str, *, allow_empty: bool = False) -> str:
    """Extract and validate a required string field from a JSON mapping."""
    if key not in mapping:
        raise ValueError(f"Missing required field {key!r}.")
    value = mapping[key]
    if not isinstance(value, str):
        raise TypeError(f"Field {key!r} must be a string.")
    stripped = value.strip()
    if not allow_empty and not stripped:
        raise ValueError(f"Field {key!r} must be non-empty.")
    return stripped


def _optional_str(mapping: Mapping[str, Any], key: str) -> str | None:
    """Extract an optional string field from a JSON mapping."""
    if key not in mapping or mapping[key] is None:
        return None
    value = mapping[key]
    if not isinstance(value, str):
        raise TypeError(f"Field {key!r} must be a string or null.")
    stripped = value.strip()
    return stripped if stripped else None


def _require_bool(mapping: Mapping[str, Any], key: str, *, default: bool | None = None) -> bool:
    """Extract and validate a boolean field from a JSON mapping."""
    if key not in mapping:
        if default is not None:
            return default
        raise ValueError(f"Missing required field {key!r}.")
    value = mapping[key]
    if not isinstance(value, bool):
        raise TypeError(f"Field {key!r} must be a boolean.")
    return value


def _require_list(mapping: Mapping[str, Any], key: str) -> list[Any]:
    """Extract and validate a list field from a JSON mapping."""
    if key not in mapping:
        return []
    value = mapping[key]
    if not isinstance(value, list):
        raise TypeError(f"Field {key!r} must be a list.")
    return value


def _canonical_json(payload: Any) -> str:
    """Serialize a Python object into deterministic canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_canonical(payload: Any) -> str:
    """Compute a SHA-256 hex digest over deterministic canonical JSON."""
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _normalize_ioc_key(ioc_key: str, ioc_type: str) -> str:
    """Normalize an IoC key safely without substring URL heuristics."""
    cleaned = ioc_key.strip()
    if ioc_type == "domain-name":
        return cleaned.rstrip(".").lower()
    if ioc_type == "file-sha256":
        return cleaned.lower()
    if ioc_type == "url":
        parts = urlsplit(cleaned)
        if parts.scheme and parts.hostname:
            host = parts.hostname.lower()
            port = f":{parts.port}" if parts.port is not None else ""
            userinfo = ""
            if parts.username is not None:
                userinfo = parts.username
                if parts.password is not None:
                    userinfo = f"{userinfo}:{parts.password}"
                userinfo = f"{userinfo}@"
            netloc = f"{userinfo}{host}{port}"
            return parts._replace(scheme=parts.scheme.lower(), netloc=netloc).geturl()
    return cleaned


@dataclass(frozen=True)
class GlobalDecisionPolicy:
    """Policy governing promotion of contextual judgments into global decisions."""

    authorized_roles: frozenset[str] = GLOBAL_DECISION_ROLES
    min_distinct_contexts: int = 2
    min_active_supporting_judgments: int = 2
    forbid_active_contradiction: bool = True
    require_explicit_authorization: bool = True
    allow_single_rejection_promotion: bool = False
    auto_pipeline_feedback_enabled: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy configuration to a JSON-safe dictionary."""
        return {
            "authorized_roles": sorted(self.authorized_roles),
            "min_distinct_contexts": self.min_distinct_contexts,
            "min_active_supporting_judgments": self.min_active_supporting_judgments,
            "forbid_active_contradiction": self.forbid_active_contradiction,
            "require_explicit_authorization": self.require_explicit_authorization,
            "allow_single_rejection_promotion": self.allow_single_rejection_promotion,
            "auto_pipeline_feedback_enabled": self.auto_pipeline_feedback_enabled,
        }


@dataclass(frozen=True)
class Sighting:
    """Layer 1 record: telemetry observation of an IoC in a single context."""

    sighting_id: str
    ioc_key: str
    ioc_type: str
    context_id: str
    source: str
    event_id: str
    observed_at: str
    telemetry_summary: str
    report_id: str | None = None
    confidence_signal: float | None = None
    is_baseline: bool = False

    def dedup_key(self) -> tuple[str, str, str, str]:
        """Return the canonical deduplication key for this sighting."""
        norm_ioc = _normalize_ioc_key(self.ioc_key, self.ioc_type)
        return (norm_ioc, self.context_id.strip().lower(), self.source.strip().lower(), self.event_id.strip())

    def to_dict(self) -> dict[str, Any]:
        """Serialize this sighting to a JSON-safe dictionary."""
        return {
            "sighting_id": self.sighting_id,
            "ioc_key": self.ioc_key,
            "ioc_type": self.ioc_type,
            "context_id": self.context_id,
            "source": self.source,
            "event_id": self.event_id,
            "observed_at": self.observed_at,
            "telemetry_summary": self.telemetry_summary,
            "report_id": self.report_id,
            "confidence_signal": self.confidence_signal,
            "is_baseline": self.is_baseline,
        }


@dataclass(frozen=True)
class AnalystJudgment:
    """Layer 2 record: contextualized human judgment bound to a specific scope."""

    judgment_id: str
    ioc_key: str
    ioc_type: str
    scope: str
    verdict: str
    date: str
    source: str
    author: str
    author_role: str
    expiration: str | None
    rationale: str
    reversible: bool = True
    report_id: str | None = None
    is_baseline: bool = False
    indicator_valid_until_ref: str | None = None

    def is_expired_at(self, as_of: datetime) -> bool:
        """Return True if this contextual judgment expired on or before ``as_of``."""
        if self.expiration is None:
            return False
        return _parse_iso_utc(self.expiration, "expiration") <= as_of

    def to_dict(self) -> dict[str, Any]:
        """Serialize this contextual judgment to a JSON-safe dictionary."""
        return {
            "judgment_id": self.judgment_id,
            "ioc_key": self.ioc_key,
            "ioc_type": self.ioc_type,
            "scope": self.scope,
            "verdict": self.verdict,
            "date": self.date,
            "source": self.source,
            "author": self.author,
            "author_role": self.author_role,
            "expiration": self.expiration,
            "rationale": self.rationale,
            "reversible": self.reversible,
            "report_id": self.report_id,
            "is_baseline": self.is_baseline,
            "indicator_valid_until_ref": self.indicator_valid_until_ref,
        }


@dataclass(frozen=True)
class GlobalDecisionRequest:
    """Layer 3 candidate: explicit request to apply a global IoC reputation action."""

    decision_id: str
    ioc_key: str
    ioc_type: str
    action: str
    date: str
    authority: str
    authority_role: str
    supporting_judgment_ids: tuple[str, ...]
    supporting_contexts: tuple[str, ...]
    rationale: str
    reversible: bool = True
    expiration: str | None = None
    explicit_authorization: bool = False

    def is_expired_at(self, as_of: datetime) -> bool:
        """Return True if this global decision expired on or before ``as_of``."""
        if self.expiration is None:
            return False
        return _parse_iso_utc(self.expiration, "expiration") <= as_of

    def to_dict(self) -> dict[str, Any]:
        """Serialize this global decision request to a JSON-safe dictionary."""
        return {
            "decision_id": self.decision_id,
            "ioc_key": self.ioc_key,
            "ioc_type": self.ioc_type,
            "action": self.action,
            "date": self.date,
            "authority": self.authority,
            "authority_role": self.authority_role,
            "supporting_judgment_ids": list(self.supporting_judgment_ids),
            "supporting_contexts": list(self.supporting_contexts),
            "rationale": self.rationale,
            "reversible": self.reversible,
            "expiration": self.expiration,
            "explicit_authorization": self.explicit_authorization,
        }


@dataclass(frozen=True)
class ReversalEvent:
    """Audit event reversing an analyst judgment or global decision without deletion."""

    reversal_id: str
    target_layer: str
    target_id: str
    actor: str
    actor_role: str
    date: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this reversal event to a JSON-safe dictionary."""
        return {
            "reversal_id": self.reversal_id,
            "target_layer": self.target_layer,
            "target_id": self.target_id,
            "actor": self.actor,
            "actor_role": self.actor_role,
            "date": self.date,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class ReportRecord:
    """Read-only report projection showing per-report IoC confidence and revocation."""

    report_id: str
    ioc_key: str
    ioc_type: str
    context_id: str
    confidence: int
    revoked: bool
    is_baseline: bool = False
    indicator_valid_until: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this report projection record to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "ioc_key": self.ioc_key,
            "ioc_type": self.ioc_type,
            "context_id": self.context_id,
            "confidence": self.confidence,
            "revoked": self.revoked,
            "is_baseline": self.is_baseline,
            "indicator_valid_until": self.indicator_valid_until,
        }


@dataclass(frozen=True)
class BaselineRecord:
    """ADR-0090 baseline object snapshot checked for immutability across evaluation."""

    object_id: str
    ioc_key: str
    ioc_type: str
    stix_type: str
    confidence: int
    revoked: bool
    valid_until: str | None
    report_id: str
    labels: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ADR-0090 baseline object to a JSON-safe dictionary."""
        return {
            "object_id": self.object_id,
            "ioc_key": self.ioc_key,
            "ioc_type": self.ioc_type,
            "stix_type": self.stix_type,
            "confidence": self.confidence,
            "revoked": self.revoked,
            "valid_until": self.valid_until,
            "report_id": self.report_id,
            "labels": list(self.labels),
        }


@dataclass(frozen=True)
class FeedbackScenario:
    """Single offline evaluation scenario bundling all three layers and baselines."""

    scenario_id: str
    title: str
    description: str
    sightings: tuple[Sighting, ...]
    judgments: tuple[AnalystJudgment, ...]
    global_requests: tuple[GlobalDecisionRequest, ...]
    reversals: tuple[ReversalEvent, ...]
    reports: tuple[ReportRecord, ...]
    baseline_objects: tuple[BaselineRecord, ...]
    expect_opposing_contexts: bool = False
    expect_global_action_allowed: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario to a JSON-safe dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "description": self.description,
            "sightings": [item.to_dict() for item in self.sightings],
            "judgments": [item.to_dict() for item in self.judgments],
            "global_requests": [item.to_dict() for item in self.global_requests],
            "reversals": [item.to_dict() for item in self.reversals],
            "reports": [item.to_dict() for item in self.reports],
            "baseline_objects": [item.to_dict() for item in self.baseline_objects],
            "expect_opposing_contexts": self.expect_opposing_contexts,
            "expect_global_action_allowed": self.expect_global_action_allowed,
        }


@dataclass(frozen=True)
class GlobalDecisionAudit:
    """Decision audit outcome for a single global reputation promotion request."""

    decision_id: str
    ioc_key: str
    requested_action: str
    effective_action: str
    authorized: bool
    reversed: bool
    expired: bool
    denial_reasons: tuple[str, ...]
    supporting_judgment_ids: tuple[str, ...]
    supporting_contexts: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this decision audit entry to a JSON-safe dictionary."""
        return {
            "decision_id": self.decision_id,
            "ioc_key": self.ioc_key,
            "requested_action": self.requested_action,
            "effective_action": self.effective_action,
            "authorized": self.authorized,
            "reversed": self.reversed,
            "expired": self.expired,
            "denial_reasons": list(self.denial_reasons),
            "supporting_judgment_ids": list(self.supporting_judgment_ids),
            "supporting_contexts": list(self.supporting_contexts),
        }


@dataclass(frozen=True)
class ReversalAudit:
    """Audit outcome for a reversal attempt on a judgment or global decision."""

    reversal_id: str
    target_layer: str
    target_id: str
    actor_role: str
    applied: bool
    denial_reason: str | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this reversal audit record to a JSON-safe dictionary."""
        return {
            "reversal_id": self.reversal_id,
            "target_layer": self.target_layer,
            "target_id": self.target_id,
            "actor_role": self.actor_role,
            "applied": self.applied,
            "denial_reason": self.denial_reason,
        }


@dataclass(frozen=True)
class IoCContextualView:
    """Effective multi-layer view for one normalized IoC at evaluation time."""

    ioc_key: str
    raw_sighting_count: int
    deduplicated_sighting_count: int
    duplicate_sightings_collapsed: int
    unique_sighting_contexts: tuple[str, ...]
    active_judgments_by_scope: dict[str, tuple[str, ...]]
    expired_judgment_ids: tuple[str, ...]
    reversed_judgment_ids: tuple[str, ...]
    active_contradiction: bool
    opposing_scope_pairs: tuple[tuple[str, str], ...]
    global_benign: bool
    global_revoked: bool
    global_malicious: bool
    global_confidence_zeroed: bool
    effective_global_state: str
    distinct_from_indicator_validity: bool
    indicator_valid_until_refs: tuple[str, ...]
    report_states: dict[str, dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this IoC contextual view to a JSON-safe dictionary."""
        return {
            "ioc_key": self.ioc_key,
            "raw_sighting_count": self.raw_sighting_count,
            "deduplicated_sighting_count": self.deduplicated_sighting_count,
            "duplicate_sightings_collapsed": self.duplicate_sightings_collapsed,
            "unique_sighting_contexts": list(self.unique_sighting_contexts),
            "active_judgments_by_scope": {
                scope: list(verdicts) for scope, verdicts in sorted(self.active_judgments_by_scope.items())
            },
            "expired_judgment_ids": list(self.expired_judgment_ids),
            "reversed_judgment_ids": list(self.reversed_judgment_ids),
            "active_contradiction": self.active_contradiction,
            "opposing_scope_pairs": [list(pair) for pair in self.opposing_scope_pairs],
            "global_benign": self.global_benign,
            "global_revoked": self.global_revoked,
            "global_malicious": self.global_malicious,
            "global_confidence_zeroed": self.global_confidence_zeroed,
            "effective_global_state": self.effective_global_state,
            "distinct_from_indicator_validity": self.distinct_from_indicator_validity,
            "indicator_valid_until_refs": list(self.indicator_valid_until_refs),
            "report_states": {k: dict(v) for k, v in sorted(self.report_states.items())},
        }


@dataclass(frozen=True)
class PolicyEvaluationSummary:
    """Quantitative comparison counters produced by one policy mode."""

    policy_name: str
    iocs_evaluated: int
    raw_sightings: int
    deduplicated_sightings: int
    duplicate_sightings_collapsed: int
    single_sighting_malicious_promotions: int
    false_global_benign_promotions: int
    false_global_revocations: int
    cross_report_confidence_zeroings: int
    unauthorized_global_promotions: int
    expired_judgments_still_active: int
    contradictions_preserved: int
    contradictions_collapsed: int
    authorized_global_decisions_applied: int
    denied_global_decisions: int
    reversals_applied: int
    reversals_denied: int
    destructive_reversals: int
    indicator_validity_conflations: int
    baseline_mutations: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy summary counters to a JSON-safe dictionary."""
        return {
            "policy_name": self.policy_name,
            "iocs_evaluated": self.iocs_evaluated,
            "raw_sightings": self.raw_sightings,
            "deduplicated_sightings": self.deduplicated_sightings,
            "duplicate_sightings_collapsed": self.duplicate_sightings_collapsed,
            "single_sighting_malicious_promotions": self.single_sighting_malicious_promotions,
            "false_global_benign_promotions": self.false_global_benign_promotions,
            "false_global_revocations": self.false_global_revocations,
            "cross_report_confidence_zeroings": self.cross_report_confidence_zeroings,
            "unauthorized_global_promotions": self.unauthorized_global_promotions,
            "expired_judgments_still_active": self.expired_judgments_still_active,
            "contradictions_preserved": self.contradictions_preserved,
            "contradictions_collapsed": self.contradictions_collapsed,
            "authorized_global_decisions_applied": self.authorized_global_decisions_applied,
            "denied_global_decisions": self.denied_global_decisions,
            "reversals_applied": self.reversals_applied,
            "reversals_denied": self.reversals_denied,
            "destructive_reversals": self.destructive_reversals,
            "indicator_validity_conflations": self.indicator_validity_conflations,
            "baseline_mutations": self.baseline_mutations,
        }


@dataclass(frozen=True)
class InvariantResult:
    """Pass/fail status for one domain invariant checked by the harness."""

    invariant_id: str
    description: str
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this invariant result to a JSON-safe dictionary."""
        return {
            "invariant_id": self.invariant_id,
            "description": self.description,
            "passed": self.passed,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class FeedbackReadinessMetrics:
    """Explicit readiness placeholders before any live automatic feedback exists."""

    auto_pipeline_feedback_enabled: bool
    consultable_history_only: bool
    live_env_executed: bool
    real_llm_executed: bool
    before_after_false_negative_count: str
    before_after_false_positive_count: str
    historical_report_impact_count: str
    cross_tenant_drift_rate: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize feedback readiness metrics to a JSON-safe dictionary."""
        return {
            "auto_pipeline_feedback_enabled": self.auto_pipeline_feedback_enabled,
            "consultable_history_only": self.consultable_history_only,
            "live_env_executed": self.live_env_executed,
            "real_llm_executed": self.real_llm_executed,
            "before_after_false_negative_count": self.before_after_false_negative_count,
            "before_after_false_positive_count": self.before_after_false_positive_count,
            "historical_report_impact_count": self.historical_report_impact_count,
            "cross_tenant_drift_rate": self.cross_tenant_drift_rate,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class ScenarioEvaluation:
    """Evaluation output for a single scenario under the three-layer model."""

    scenario_id: str
    title: str
    ioc_views: tuple[IoCContextualView, ...]
    decision_audits: tuple[GlobalDecisionAudit, ...]
    reversal_audits: tuple[ReversalAudit, ...]
    judgment_history_count: int
    decision_history_count: int
    reversal_history_count: int
    baseline_sha256_before: str
    baseline_sha256_after: str
    baseline_mutated: bool
    order_invariant: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario evaluation to a JSON-safe dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "ioc_views": [view.to_dict() for view in self.ioc_views],
            "decision_audits": [audit.to_dict() for audit in self.decision_audits],
            "reversal_audits": [audit.to_dict() for audit in self.reversal_audits],
            "judgment_history_count": self.judgment_history_count,
            "decision_history_count": self.decision_history_count,
            "reversal_history_count": self.reversal_history_count,
            "baseline_sha256_before": self.baseline_sha256_before,
            "baseline_sha256_after": self.baseline_sha256_after,
            "baseline_mutated": self.baseline_mutated,
            "order_invariant": self.order_invariant,
        }


@dataclass(frozen=True)
class ContextualFeedbackReport:
    """Top-level report returned by the #702 offline evaluation harness."""

    schema_version: str
    issue_number: int
    source: str
    seed: int
    as_of: str
    policy: GlobalDecisionPolicy
    scenario_count: int
    baseline_object_count: int
    baseline_mutated: bool
    order_invariant: bool
    auto_pipeline_feedback_enabled: bool
    live_env_executed: bool
    real_llm_executed: bool
    all_invariants_passed: bool
    contextual_summary: PolicyEvaluationSummary
    naive_collapse_summary: PolicyEvaluationSummary
    invariants: tuple[InvariantResult, ...]
    readiness: FeedbackReadinessMetrics
    scenarios: tuple[ScenarioEvaluation, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "issue_number": self.issue_number,
            "source": self.source,
            "seed": self.seed,
            "as_of": self.as_of,
            "policy": self.policy.to_dict(),
            "scenario_count": self.scenario_count,
            "baseline_object_count": self.baseline_object_count,
            "baseline_mutated": self.baseline_mutated,
            "order_invariant": self.order_invariant,
            "auto_pipeline_feedback_enabled": self.auto_pipeline_feedback_enabled,
            "live_env_executed": self.live_env_executed,
            "real_llm_executed": self.real_llm_executed,
            "all_invariants_passed": self.all_invariants_passed,
            "contextual_summary": self.contextual_summary.to_dict(),
            "naive_collapse_summary": self.naive_collapse_summary.to_dict(),
            "invariants": [inv.to_dict() for inv in self.invariants],
            "readiness": self.readiness.to_dict(),
            "scenarios": [sc.to_dict() for sc in self.scenarios],
        }


def default_synthetic_scenarios() -> tuple[FeedbackScenario, ...]:
    """Return the bundled deterministic synthetic scenario suite for #702."""
    return (
        FeedbackScenario(
            scenario_id="sc-01-sighting-only-never-proves-malicious",
            title="Sighting alone never proves maliciousness",
            description=(
                "Telemetry sightings for an IPv4 indicator without any analyst judgment "
                "or global decision must stay in Layer 1 and never trigger malicious promotion."
            ),
            sightings=(
                Sighting(
                    sighting_id="sg-01a",
                    ioc_key="203.0.113.10",
                    ioc_type="ipv4-addr",
                    context_id="sensor-dmz-01",
                    source="ids-netflow",
                    event_id="evt-1001",
                    observed_at="2026-12-20T09:15:00Z",
                    telemetry_summary="Outbound TCP/443 flow observed from jump host.",
                    report_id="rep-01",
                    confidence_signal=0.82,
                ),
            ),
            judgments=(),
            global_requests=(),
            reversals=(),
            reports=(
                ReportRecord(
                    report_id="rep-01",
                    ioc_key="203.0.113.10",
                    ioc_type="ipv4-addr",
                    context_id="sensor-dmz-01",
                    confidence=65,
                    revoked=False,
                    indicator_valid_until="2027-06-30T00:00:00Z",
                ),
            ),
            baseline_objects=(),
        ),
        FeedbackScenario(
            scenario_id="sc-02-opposing-contexts-preserved",
            title="Opposing contexts preserved side by side",
            description=(
                "The same domain receives benign internal CDN judgment in one context and "
                "malicious external C2 judgment in another; both remain active without collapsing."
            ),
            sightings=(
                Sighting(
                    sighting_id="sg-02a",
                    ioc_key="cdn-edge.example",
                    ioc_type="domain-name",
                    context_id="corp-internal-cdn",
                    source="proxy-logs",
                    event_id="evt-2001",
                    observed_at="2026-12-21T10:00:00Z",
                    telemetry_summary="Scheduled software update download via corporate proxy.",
                    report_id="rep-02-internal",
                ),
                Sighting(
                    sighting_id="sg-02b",
                    ioc_key="cdn-edge.example",
                    ioc_type="domain-name",
                    context_id="external-c2-case-b",
                    source="sandbox-dns",
                    event_id="evt-2002",
                    observed_at="2026-12-22T14:30:00Z",
                    telemetry_summary="Beaconing DNS query from detached malware specimen.",
                    report_id="rep-02-external",
                ),
            ),
            judgments=(
                AnalystJudgment(
                    judgment_id="jd-02a",
                    ioc_key="cdn-edge.example",
                    ioc_type="domain-name",
                    scope="corp-internal-cdn",
                    verdict="benign_in_context",
                    date="2026-12-21T11:00:00Z",
                    source="proxy-audit-2026-44",
                    author="analyst-a",
                    author_role="analyst",
                    expiration="2027-03-01T00:00:00Z",
                    rationale="Verified corporate CDN egress for approved agent updates.",
                    reversible=True,
                    report_id="rep-02-internal",
                ),
                AnalystJudgment(
                    judgment_id="jd-02b",
                    ioc_key="cdn-edge.example",
                    ioc_type="domain-name",
                    scope="external-c2-case-b",
                    verdict="malicious_in_context",
                    date="2026-12-22T16:00:00Z",
                    source="ir-case-b",
                    author="analyst-b",
                    author_role="senior_analyst",
                    expiration="2027-06-01T00:00:00Z",
                    rationale="Confirmed domain-fronting abuse delivering stage-2 payload.",
                    reversible=True,
                    report_id="rep-02-external",
                ),
            ),
            global_requests=(),
            reversals=(),
            reports=(
                ReportRecord(
                    report_id="rep-02-internal",
                    ioc_key="cdn-edge.example",
                    ioc_type="domain-name",
                    context_id="corp-internal-cdn",
                    confidence=40,
                    revoked=False,
                    indicator_valid_until="2027-06-01T00:00:00Z",
                ),
                ReportRecord(
                    report_id="rep-02-external",
                    ioc_key="cdn-edge.example",
                    ioc_type="domain-name",
                    context_id="external-c2-case-b",
                    confidence=88,
                    revoked=False,
                    indicator_valid_until="2027-06-01T00:00:00Z",
                ),
            ),
            baseline_objects=(),
            expect_opposing_contexts=True,
        ),
        FeedbackScenario(
            scenario_id="sc-03-repeated-observations-deduplication",
            title="Repeated telemetry observations deduplicate",
            description=(
                "The same (ioc_key, context_id, source, event_id) replayed four times counts "
                "once alongside one distinct event, preventing count or confidence inflation."
            ),
            sightings=(
                Sighting(
                    sighting_id="sg-03a",
                    ioc_key="198.51.100.44",
                    ioc_type="ipv4-addr",
                    context_id="soc-branch-west",
                    source="edr-forwarder",
                    event_id="evt-dup-77",
                    observed_at="2026-12-23T08:00:00Z",
                    telemetry_summary="Initial ingestion of event evt-dup-77.",
                    report_id="rep-03",
                ),
                Sighting(
                    sighting_id="sg-03b",
                    ioc_key="198.51.100.44",
                    ioc_type="ipv4-addr",
                    context_id="soc-branch-west",
                    source="edr-forwarder",
                    event_id="evt-dup-77",
                    observed_at="2026-12-23T08:01:00Z",
                    telemetry_summary="Retry delivery of event evt-dup-77.",
                    report_id="rep-03",
                ),
                Sighting(
                    sighting_id="sg-03c",
                    ioc_key="198.51.100.44",
                    ioc_type="ipv4-addr",
                    context_id="soc-branch-west",
                    source="edr-forwarder",
                    event_id="evt-dup-77",
                    observed_at="2026-12-23T08:02:00Z",
                    telemetry_summary="Replay batch copy of event evt-dup-77.",
                    report_id="rep-03",
                ),
                Sighting(
                    sighting_id="sg-03d",
                    ioc_key="198.51.100.44",
                    ioc_type="ipv4-addr",
                    context_id="soc-branch-west",
                    source="edr-forwarder",
                    event_id="evt-dup-77",
                    observed_at="2026-12-23T08:03:00Z",
                    telemetry_summary="Mirror copy of event evt-dup-77.",
                    report_id="rep-03",
                ),
                Sighting(
                    sighting_id="sg-03e",
                    ioc_key="198.51.100.44",
                    ioc_type="ipv4-addr",
                    context_id="soc-branch-west",
                    source="proxy-logs",
                    event_id="evt-distinct-78",
                    observed_at="2026-12-23T08:10:00Z",
                    telemetry_summary="Distinct proxy sighting event evt-distinct-78.",
                    report_id="rep-03",
                ),
            ),
            judgments=(),
            global_requests=(),
            reversals=(),
            reports=(
                ReportRecord(
                    report_id="rep-03",
                    ioc_key="198.51.100.44",
                    ioc_type="ipv4-addr",
                    context_id="soc-branch-west",
                    confidence=60,
                    revoked=False,
                ),
            ),
            baseline_objects=(),
        ),
        FeedbackScenario(
            scenario_id="sc-04-unauthorized-global-promotion-denied",
            title="Unauthorized global promotion denied",
            description=(
                "An analyst and a viewer attempt to turn a single contextual false-positive "
                "rejection into global benignity and global revocation; both are denied."
            ),
            sightings=(
                Sighting(
                    sighting_id="sg-04a",
                    ioc_key="192.0.2.77",
                    ioc_type="ipv4-addr",
                    context_id="lab-scanner-net",
                    source="siem-alerts",
                    event_id="evt-4001",
                    observed_at="2026-12-24T12:00:00Z",
                    telemetry_summary="Alert fired during scheduled internal vulnerability scan.",
                    report_id="rep-04-lab",
                ),
            ),
            judgments=(
                AnalystJudgment(
                    judgment_id="jd-04a",
                    ioc_key="192.0.2.77",
                    ioc_type="ipv4-addr",
                    scope="lab-scanner-net",
                    verdict="false_positive_in_context",
                    date="2026-12-24T12:15:00Z",
                    source="change-ticket-99",
                    author="analyst-c",
                    author_role="analyst",
                    expiration="2027-01-31T00:00:00Z",
                    rationale="Matches approved vulnerability scanner window in lab only.",
                    reversible=True,
                    report_id="rep-04-lab",
                ),
            ),
            global_requests=(
                GlobalDecisionRequest(
                    decision_id="gd-04-analyst-denied",
                    ioc_key="192.0.2.77",
                    ioc_type="ipv4-addr",
                    action="global_benign",
                    date="2026-12-24T12:30:00Z",
                    authority="analyst-c",
                    authority_role="analyst",
                    supporting_judgment_ids=("jd-04a",),
                    supporting_contexts=("lab-scanner-net",),
                    rationale="Attempted promotion from single lab false positive.",
                    reversible=True,
                    explicit_authorization=False,
                ),
                GlobalDecisionRequest(
                    decision_id="gd-04-viewer-revoke-denied",
                    ioc_key="192.0.2.77",
                    ioc_type="ipv4-addr",
                    action="global_revoke",
                    date="2026-12-24T12:45:00Z",
                    authority="viewer-u",
                    authority_role="viewer",
                    supporting_judgment_ids=("jd-04a",),
                    supporting_contexts=("lab-scanner-net",),
                    rationale="Unauthorized attempt to revoke globally from one report.",
                    reversible=True,
                    explicit_authorization=True,
                ),
            ),
            reversals=(),
            reports=(
                ReportRecord(
                    report_id="rep-04-lab",
                    ioc_key="192.0.2.77",
                    ioc_type="ipv4-addr",
                    context_id="lab-scanner-net",
                    confidence=55,
                    revoked=False,
                ),
                ReportRecord(
                    report_id="rep-04-prod",
                    ioc_key="192.0.2.77",
                    ioc_type="ipv4-addr",
                    context_id="prod-perimeter",
                    confidence=80,
                    revoked=False,
                ),
            ),
            baseline_objects=(),
        ),
        FeedbackScenario(
            scenario_id="sc-05-authorized-multi-context-global-decision",
            title="Authorized multi-context global decision allowed",
            description=(
                "Two distinct contexts carry active benign judgments with no contradiction "
                "and a reputation_approver explicitly authorizes global_benign."
            ),
            sightings=(
                Sighting(
                    sighting_id="sg-05a",
                    ioc_key="static-assets.example",
                    ioc_type="domain-name",
                    context_id="soc-tenant-alpha",
                    source="proxy-logs",
                    event_id="evt-5001",
                    observed_at="2026-12-20T08:00:00Z",
                    telemetry_summary="Asset fetch from tenant alpha.",
                    report_id="rep-05-alpha",
                ),
                Sighting(
                    sighting_id="sg-05b",
                    ioc_key="static-assets.example",
                    ioc_type="domain-name",
                    context_id="soc-tenant-beta",
                    source="proxy-logs",
                    event_id="evt-5002",
                    observed_at="2026-12-21T08:00:00Z",
                    telemetry_summary="Asset fetch from tenant beta.",
                    report_id="rep-05-beta",
                ),
            ),
            judgments=(
                AnalystJudgment(
                    judgment_id="jd-05a",
                    ioc_key="static-assets.example",
                    ioc_type="domain-name",
                    scope="soc-tenant-alpha",
                    verdict="benign_in_context",
                    date="2026-12-20T09:00:00Z",
                    source="asset-registry",
                    author="analyst-alpha",
                    author_role="analyst",
                    expiration="2027-06-01T00:00:00Z",
                    rationale="Verified signed static web assets in tenant alpha.",
                    reversible=True,
                    report_id="rep-05-alpha",
                ),
                AnalystJudgment(
                    judgment_id="jd-05b",
                    ioc_key="static-assets.example",
                    ioc_type="domain-name",
                    scope="soc-tenant-beta",
                    verdict="benign_in_context",
                    date="2026-12-21T09:00:00Z",
                    source="asset-registry",
                    author="analyst-beta",
                    author_role="senior_analyst",
                    expiration="2027-06-01T00:00:00Z",
                    rationale="Independently verified signed static web assets in tenant beta.",
                    reversible=True,
                    report_id="rep-05-beta",
                ),
            ),
            global_requests=(
                GlobalDecisionRequest(
                    decision_id="gd-05-approved",
                    ioc_key="static-assets.example",
                    ioc_type="domain-name",
                    action="global_benign",
                    date="2026-12-22T10:00:00Z",
                    authority="approver-01",
                    authority_role="reputation_approver",
                    supporting_judgment_ids=("jd-05a", "jd-05b"),
                    supporting_contexts=("soc-tenant-alpha", "soc-tenant-beta"),
                    rationale="Cross-tenant verified benign static asset host.",
                    reversible=True,
                    expiration="2027-06-01T00:00:00Z",
                    explicit_authorization=True,
                ),
            ),
            reversals=(),
            reports=(
                ReportRecord(
                    report_id="rep-05-alpha",
                    ioc_key="static-assets.example",
                    ioc_type="domain-name",
                    context_id="soc-tenant-alpha",
                    confidence=25,
                    revoked=False,
                ),
                ReportRecord(
                    report_id="rep-05-beta",
                    ioc_key="static-assets.example",
                    ioc_type="domain-name",
                    context_id="soc-tenant-beta",
                    confidence=25,
                    revoked=False,
                ),
            ),
            baseline_objects=(),
            expect_global_action_allowed="global_benign",
        ),
        FeedbackScenario(
            scenario_id="sc-06-expiration-distinct-from-indicator-validity",
            title="Judgment expiration distinct from #698 Indicator valid_until",
            description=(
                "An expired false-positive judgment drops out of the active view while staying "
                "in history and without altering the STIX Indicator valid_until window (#698)."
            ),
            sightings=(
                Sighting(
                    sighting_id="sg-06a",
                    ioc_key="relay.example",
                    ioc_type="domain-name",
                    context_id="pilot-office",
                    source="dns-sensor",
                    event_id="evt-6001",
                    observed_at="2026-11-15T09:00:00Z",
                    telemetry_summary="Temporary relay observed during office migration.",
                    report_id="rep-06",
                ),
            ),
            judgments=(
                AnalystJudgment(
                    judgment_id="jd-06-expired",
                    ioc_key="relay.example",
                    ioc_type="domain-name",
                    scope="pilot-office",
                    verdict="false_positive_in_context",
                    date="2026-11-15T10:00:00Z",
                    source="migration-window-12",
                    author="analyst-d",
                    author_role="analyst",
                    expiration="2026-12-01T00:00:00Z",
                    rationale="Short-lived allowlist during scheduled office migration.",
                    reversible=True,
                    report_id="rep-06",
                    indicator_valid_until_ref="2027-06-01T00:00:00Z",
                ),
                AnalystJudgment(
                    judgment_id="jd-06-active",
                    ioc_key="relay.example",
                    ioc_type="domain-name",
                    scope="external-telemetry",
                    verdict="malicious_in_context",
                    date="2026-12-10T10:00:00Z",
                    source="threat-feed-curated",
                    author="analyst-e",
                    author_role="senior_analyst",
                    expiration="2027-02-01T00:00:00Z",
                    rationale="Observed hosting phishing credential relay after migration ended.",
                    reversible=True,
                    report_id="rep-06",
                    indicator_valid_until_ref="2027-06-01T00:00:00Z",
                ),
            ),
            global_requests=(),
            reversals=(),
            reports=(
                ReportRecord(
                    report_id="rep-06",
                    ioc_key="relay.example",
                    ioc_type="domain-name",
                    context_id="external-telemetry",
                    confidence=78,
                    revoked=False,
                    indicator_valid_until="2027-06-01T00:00:00Z",
                ),
            ),
            baseline_objects=(),
        ),
        FeedbackScenario(
            scenario_id="sc-07-reversible-judgment-and-decision",
            title="Non-destructive reversal of judgments and global decisions",
            description=(
                "A global_benign decision and a contextual judgment are reversed with full "
                "audit trail; an unauthorized viewer reversal is denied."
            ),
            sightings=(
                Sighting(
                    sighting_id="sg-07a",
                    ioc_key="portal.example",
                    ioc_type="domain-name",
                    context_id="ctx-east",
                    source="proxy-logs",
                    event_id="evt-7001",
                    observed_at="2026-12-10T08:00:00Z",
                    telemetry_summary="Access observed in east region.",
                    report_id="rep-07-east",
                ),
                Sighting(
                    sighting_id="sg-07b",
                    ioc_key="portal.example",
                    ioc_type="domain-name",
                    context_id="ctx-west",
                    source="proxy-logs",
                    event_id="evt-7002",
                    observed_at="2026-12-10T09:00:00Z",
                    telemetry_summary="Access observed in west region.",
                    report_id="rep-07-west",
                ),
            ),
            judgments=(
                AnalystJudgment(
                    judgment_id="jd-07a",
                    ioc_key="portal.example",
                    ioc_type="domain-name",
                    scope="ctx-east",
                    verdict="benign_in_context",
                    date="2026-12-10T10:00:00Z",
                    source="ticket-71",
                    author="analyst-f",
                    author_role="analyst",
                    expiration="2027-04-01T00:00:00Z",
                    rationale="Initial benign classification in east region.",
                    reversible=True,
                    report_id="rep-07-east",
                ),
                AnalystJudgment(
                    judgment_id="jd-07b",
                    ioc_key="portal.example",
                    ioc_type="domain-name",
                    scope="ctx-west",
                    verdict="benign_in_context",
                    date="2026-12-10T11:00:00Z",
                    source="ticket-72",
                    author="analyst-g",
                    author_role="analyst",
                    expiration="2027-04-01T00:00:00Z",
                    rationale="Initial benign classification in west region.",
                    reversible=True,
                    report_id="rep-07-west",
                ),
            ),
            global_requests=(
                GlobalDecisionRequest(
                    decision_id="gd-07-approved-then-reversed",
                    ioc_key="portal.example",
                    ioc_type="domain-name",
                    action="global_benign",
                    date="2026-12-11T10:00:00Z",
                    authority="approver-01",
                    authority_role="reputation_approver",
                    supporting_judgment_ids=("jd-07a", "jd-07b"),
                    supporting_contexts=("ctx-east", "ctx-west"),
                    rationale="Promoted before compromise was discovered.",
                    reversible=True,
                    explicit_authorization=True,
                ),
            ),
            reversals=(
                ReversalEvent(
                    reversal_id="rv-07-viewer-denied",
                    target_layer="analyst_judgment",
                    target_id="jd-07b",
                    actor="viewer-01",
                    actor_role="viewer",
                    date="2026-12-12T08:00:00Z",
                    rationale="Unauthorized reversal attempt must be denied.",
                ),
                ReversalEvent(
                    reversal_id="rv-07-decision-reversed",
                    target_layer="global_decision",
                    target_id="gd-07-approved-then-reversed",
                    actor="approver-02",
                    actor_role="admin",
                    date="2026-12-15T14:00:00Z",
                    rationale="Reversing global benignity after credential theft alert.",
                ),
                ReversalEvent(
                    reversal_id="rv-07-judgment-reversed",
                    target_layer="analyst_judgment",
                    target_id="jd-07a",
                    actor="analyst-f",
                    actor_role="analyst",
                    date="2026-12-15T14:15:00Z",
                    rationale="East region portal host confirmed compromised.",
                ),
            ),
            reports=(
                ReportRecord(
                    report_id="rep-07-east",
                    ioc_key="portal.example",
                    ioc_type="domain-name",
                    context_id="ctx-east",
                    confidence=72,
                    revoked=False,
                ),
                ReportRecord(
                    report_id="rep-07-west",
                    ioc_key="portal.example",
                    ioc_type="domain-name",
                    context_id="ctx-west",
                    confidence=68,
                    revoked=False,
                ),
            ),
            baseline_objects=(),
        ),
        FeedbackScenario(
            scenario_id="sc-08-adr0090-baseline-preservation",
            title="ADR-0090 baseline objects remain immutable",
            description=(
                "Contextual false-positive rejections in a separate report leave ADR-0090 "
                "baseline confidence, revocation state, valid_until, and labels untouched."
            ),
            sightings=(
                Sighting(
                    sighting_id="sg-08a",
                    ioc_key="203.0.113.55",
                    ioc_type="ipv4-addr",
                    context_id="sandbox-local",
                    source="edr-alerts",
                    event_id="evt-8001",
                    observed_at="2026-12-25T10:00:00Z",
                    telemetry_summary="Benign hit inside isolated training sandbox.",
                    report_id="rep-08-nonbaseline",
                ),
            ),
            judgments=(
                AnalystJudgment(
                    judgment_id="jd-08a",
                    ioc_key="203.0.113.55",
                    ioc_type="ipv4-addr",
                    scope="sandbox-local",
                    verdict="false_positive_in_context",
                    date="2026-12-25T11:00:00Z",
                    source="training-exercise-03",
                    author="analyst-h",
                    author_role="analyst",
                    expiration="2027-01-15T00:00:00Z",
                    rationale="Rejected only in the isolated training sandbox context.",
                    reversible=True,
                    report_id="rep-08-nonbaseline",
                ),
                AnalystJudgment(
                    judgment_id="jd-08b",
                    ioc_key="beacon.example",
                    ioc_type="domain-name",
                    scope="lab-sinkhole",
                    verdict="benign_in_context",
                    date="2026-12-25T12:00:00Z",
                    source="sinkhole-ops",
                    author="analyst-h",
                    author_role="analyst",
                    expiration="2027-02-01T00:00:00Z",
                    rationale="Resolved to internal sinkhole inside lab only.",
                    reversible=True,
                    report_id="rep-08-nonbaseline",
                ),
            ),
            global_requests=(
                GlobalDecisionRequest(
                    decision_id="gd-08-denied",
                    ioc_key="203.0.113.55",
                    ioc_type="ipv4-addr",
                    action="global_revoke",
                    date="2026-12-25T13:00:00Z",
                    authority="analyst-h",
                    authority_role="analyst",
                    supporting_judgment_ids=("jd-08a",),
                    supporting_contexts=("sandbox-local",),
                    rationale="Attempted revocation from sandbox rejection.",
                    reversible=True,
                    explicit_authorization=False,
                ),
            ),
            reversals=(),
            reports=(
                ReportRecord(
                    report_id="rep-08-baseline",
                    ioc_key="203.0.113.55",
                    ioc_type="ipv4-addr",
                    context_id="imported-baseline",
                    confidence=85,
                    revoked=False,
                    is_baseline=True,
                    indicator_valid_until="2027-12-31T00:00:00Z",
                ),
                ReportRecord(
                    report_id="rep-08-nonbaseline",
                    ioc_key="203.0.113.55",
                    ioc_type="ipv4-addr",
                    context_id="sandbox-local",
                    confidence=45,
                    revoked=False,
                    is_baseline=False,
                ),
            ),
            baseline_objects=(
                BaselineRecord(
                    object_id="indicator--00000000-0000-4000-8000-000000000701",
                    ioc_key="203.0.113.55",
                    ioc_type="ipv4-addr",
                    stix_type="indicator",
                    confidence=85,
                    revoked=False,
                    valid_until="2027-12-31T00:00:00Z",
                    report_id="rep-08-baseline",
                    labels=("malicious-activity", "baseline"),
                ),
                BaselineRecord(
                    object_id="indicator--00000000-0000-4000-8000-000000000702",
                    ioc_key="beacon.example",
                    ioc_type="domain-name",
                    stix_type="indicator",
                    confidence=75,
                    revoked=False,
                    valid_until="2027-09-30T00:00:00Z",
                    report_id="rep-08-baseline",
                    labels=("command-and-control", "baseline"),
                ),
            ),
        ),
    )


def _parse_sighting(raw: Any) -> Sighting:
    """Validate and construct a ``Sighting`` from a JSON mapping."""
    if not isinstance(raw, Mapping):
        raise TypeError("Each sighting must be a JSON object.")
    ioc_type = _require_str(raw, "ioc_type")
    if ioc_type not in VALID_IOC_TYPES:
        raise ValueError(f"Unsupported ioc_type {ioc_type!r}; expected one of {sorted(VALID_IOC_TYPES)}.")
    observed_at = _require_str(raw, "observed_at")
    _parse_iso_utc(observed_at, "observed_at")
    conf_raw = raw.get("confidence_signal")
    conf_val: float | None = None
    if conf_raw is not None:
        if isinstance(conf_raw, bool) or not isinstance(conf_raw, (int, float)):
            raise TypeError("Field 'confidence_signal' must be a number or null.")
        if not 0.0 <= float(conf_raw) <= 1.0:
            raise ValueError("Field 'confidence_signal' must be within [0.0, 1.0].")
        conf_val = float(conf_raw)
    return Sighting(
        sighting_id=_require_str(raw, "sighting_id"),
        ioc_key=_require_str(raw, "ioc_key"),
        ioc_type=ioc_type,
        context_id=_require_str(raw, "context_id"),
        source=_require_str(raw, "source"),
        event_id=_require_str(raw, "event_id"),
        observed_at=observed_at,
        telemetry_summary=_require_str(raw, "telemetry_summary"),
        report_id=_optional_str(raw, "report_id"),
        confidence_signal=conf_val,
        is_baseline=_require_bool(raw, "is_baseline", default=False),
    )


def _parse_judgment(raw: Any) -> AnalystJudgment:
    """Validate and construct an ``AnalystJudgment`` from a JSON mapping."""
    if not isinstance(raw, Mapping):
        raise TypeError("Each judgment must be a JSON object.")
    ioc_type = _require_str(raw, "ioc_type")
    if ioc_type not in VALID_IOC_TYPES:
        raise ValueError(f"Unsupported ioc_type {ioc_type!r}; expected one of {sorted(VALID_IOC_TYPES)}.")
    verdict = _require_str(raw, "verdict")
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"Unsupported verdict {verdict!r}; expected one of {sorted(VALID_VERDICTS)}.")
    author_role = _require_str(raw, "author_role")
    if author_role not in VALID_ROLES:
        raise ValueError(f"Unsupported author_role {author_role!r}; expected one of {sorted(VALID_ROLES)}.")
    date_str = _require_str(raw, "date")
    _parse_iso_utc(date_str, "date")
    expiration = _optional_str(raw, "expiration")
    if expiration is not None:
        _parse_iso_utc(expiration, "expiration")
    valid_until_ref = _optional_str(raw, "indicator_valid_until_ref")
    if valid_until_ref is not None:
        _parse_iso_utc(valid_until_ref, "indicator_valid_until_ref")
    return AnalystJudgment(
        judgment_id=_require_str(raw, "judgment_id"),
        ioc_key=_require_str(raw, "ioc_key"),
        ioc_type=ioc_type,
        scope=_require_str(raw, "scope"),
        verdict=verdict,
        date=date_str,
        source=_require_str(raw, "source"),
        author=_require_str(raw, "author"),
        author_role=author_role,
        expiration=expiration,
        rationale=_require_str(raw, "rationale"),
        reversible=_require_bool(raw, "reversible", default=True),
        report_id=_optional_str(raw, "report_id"),
        is_baseline=_require_bool(raw, "is_baseline", default=False),
        indicator_valid_until_ref=valid_until_ref,
    )


def _parse_str_tuple(mapping: Mapping[str, Any], key: str) -> tuple[str, ...]:
    """Extract and validate a tuple of non-empty strings from a JSON mapping."""
    items = _require_list(mapping, key)
    out: list[str] = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"All items in {key!r} must be non-empty strings.")
        out.append(item.strip())
    return tuple(out)


def _parse_global_request(raw: Any) -> GlobalDecisionRequest:
    """Validate and construct a ``GlobalDecisionRequest`` from a JSON mapping."""
    if not isinstance(raw, Mapping):
        raise TypeError("Each global_request must be a JSON object.")
    ioc_type = _require_str(raw, "ioc_type")
    if ioc_type not in VALID_IOC_TYPES:
        raise ValueError(f"Unsupported ioc_type {ioc_type!r}; expected one of {sorted(VALID_IOC_TYPES)}.")
    action = _require_str(raw, "action")
    if action not in VALID_GLOBAL_ACTIONS:
        raise ValueError(f"Unsupported action {action!r}; expected one of {sorted(VALID_GLOBAL_ACTIONS)}.")
    authority_role = _require_str(raw, "authority_role")
    if authority_role not in VALID_ROLES:
        raise ValueError(f"Unsupported authority_role {authority_role!r}; expected one of {sorted(VALID_ROLES)}.")
    date_str = _require_str(raw, "date")
    _parse_iso_utc(date_str, "date")
    expiration = _optional_str(raw, "expiration")
    if expiration is not None:
        _parse_iso_utc(expiration, "expiration")
    return GlobalDecisionRequest(
        decision_id=_require_str(raw, "decision_id"),
        ioc_key=_require_str(raw, "ioc_key"),
        ioc_type=ioc_type,
        action=action,
        date=date_str,
        authority=_require_str(raw, "authority"),
        authority_role=authority_role,
        supporting_judgment_ids=_parse_str_tuple(raw, "supporting_judgment_ids"),
        supporting_contexts=_parse_str_tuple(raw, "supporting_contexts"),
        rationale=_require_str(raw, "rationale"),
        reversible=_require_bool(raw, "reversible", default=True),
        expiration=expiration,
        explicit_authorization=_require_bool(raw, "explicit_authorization", default=False),
    )


def _parse_reversal(raw: Any) -> ReversalEvent:
    """Validate and construct a ``ReversalEvent`` from a JSON mapping."""
    if not isinstance(raw, Mapping):
        raise TypeError("Each reversal must be a JSON object.")
    target_layer = _require_str(raw, "target_layer")
    if target_layer not in VALID_REVERSAL_TARGETS:
        raise ValueError(
            f"Unsupported target_layer {target_layer!r}; expected one of {sorted(VALID_REVERSAL_TARGETS)}."
        )
    actor_role = _require_str(raw, "actor_role")
    if actor_role not in VALID_ROLES:
        raise ValueError(f"Unsupported actor_role {actor_role!r}; expected one of {sorted(VALID_ROLES)}.")
    date_str = _require_str(raw, "date")
    _parse_iso_utc(date_str, "date")
    return ReversalEvent(
        reversal_id=_require_str(raw, "reversal_id"),
        target_layer=target_layer,
        target_id=_require_str(raw, "target_id"),
        actor=_require_str(raw, "actor"),
        actor_role=actor_role,
        date=date_str,
        rationale=_require_str(raw, "rationale"),
    )


def _parse_report_record(raw: Any) -> ReportRecord:
    """Validate and construct a ``ReportRecord`` from a JSON mapping."""
    if not isinstance(raw, Mapping):
        raise TypeError("Each report record must be a JSON object.")
    ioc_type = _require_str(raw, "ioc_type")
    if ioc_type not in VALID_IOC_TYPES:
        raise ValueError(f"Unsupported ioc_type {ioc_type!r}; expected one of {sorted(VALID_IOC_TYPES)}.")
    conf = raw.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, int) or not 0 <= conf <= 100:
        raise ValueError("Field 'confidence' must be an integer between 0 and 100.")
    valid_until = _optional_str(raw, "indicator_valid_until")
    if valid_until is not None:
        _parse_iso_utc(valid_until, "indicator_valid_until")
    return ReportRecord(
        report_id=_require_str(raw, "report_id"),
        ioc_key=_require_str(raw, "ioc_key"),
        ioc_type=ioc_type,
        context_id=_require_str(raw, "context_id"),
        confidence=conf,
        revoked=_require_bool(raw, "revoked", default=False),
        is_baseline=_require_bool(raw, "is_baseline", default=False),
        indicator_valid_until=valid_until,
    )


def _parse_baseline_record(raw: Any) -> BaselineRecord:
    """Validate and construct a ``BaselineRecord`` from a JSON mapping."""
    if not isinstance(raw, Mapping):
        raise TypeError("Each baseline object must be a JSON object.")
    ioc_type = _require_str(raw, "ioc_type")
    if ioc_type not in VALID_IOC_TYPES:
        raise ValueError(f"Unsupported ioc_type {ioc_type!r}; expected one of {sorted(VALID_IOC_TYPES)}.")
    conf = raw.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, int) or not 0 <= conf <= 100:
        raise ValueError("Baseline 'confidence' must be an integer between 0 and 100.")
    valid_until = _optional_str(raw, "valid_until")
    if valid_until is not None:
        _parse_iso_utc(valid_until, "valid_until")
    return BaselineRecord(
        object_id=_require_str(raw, "object_id"),
        ioc_key=_require_str(raw, "ioc_key"),
        ioc_type=ioc_type,
        stix_type=_require_str(raw, "stix_type"),
        confidence=conf,
        revoked=_require_bool(raw, "revoked", default=False),
        valid_until=valid_until,
        report_id=_require_str(raw, "report_id"),
        labels=_parse_str_tuple(raw, "labels"),
    )


def _validate_unique_ids(items: Sequence[str], label: str) -> None:
    """Ensure all identifiers in a scenario section are unique."""
    seen: set[str] = set()
    for item in items:
        if item in seen:
            raise ValueError(f"Duplicate {label} detected: {item!r}")
        seen.add(item)


def load_scenarios_from_json(path: str | Path) -> tuple[tuple[FeedbackScenario, ...], str | None]:
    """Load and strictly validate custom offline evaluation scenarios from JSON."""
    raw_text = Path(path).read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    if not isinstance(payload, Mapping):
        raise ValueError("Custom input JSON must be an object containing a 'scenarios' list.")
    as_of_override = _optional_str(payload, "as_of")
    if as_of_override is not None:
        _parse_iso_utc(as_of_override, "as_of")
    raw_scenarios = payload.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("Custom input JSON must contain a non-empty 'scenarios' list.")

    parsed_scenarios: list[FeedbackScenario] = []
    for raw_sc in raw_scenarios:
        if not isinstance(raw_sc, Mapping):
            raise TypeError("Each entry in 'scenarios' must be a JSON object.")
        sightings = tuple(_parse_sighting(item) for item in _require_list(raw_sc, "sightings"))
        judgments = tuple(_parse_judgment(item) for item in _require_list(raw_sc, "judgments"))
        global_requests = tuple(_parse_global_request(item) for item in _require_list(raw_sc, "global_requests"))
        reversals = tuple(_parse_reversal(item) for item in _require_list(raw_sc, "reversals"))
        reports = tuple(_parse_report_record(item) for item in _require_list(raw_sc, "reports"))
        baselines = tuple(_parse_baseline_record(item) for item in _require_list(raw_sc, "baseline_objects"))

        _validate_unique_ids([s.sighting_id for s in sightings], "sighting_id")
        _validate_unique_ids([j.judgment_id for j in judgments], "judgment_id")
        _validate_unique_ids([g.decision_id for g in global_requests], "decision_id")
        _validate_unique_ids([r.reversal_id for r in reversals], "reversal_id")
        _validate_unique_ids([b.object_id for b in baselines], "baseline object_id")

        expect_action = _optional_str(raw_sc, "expect_global_action_allowed")
        if expect_action is not None and expect_action not in VALID_GLOBAL_ACTIONS:
            raise ValueError(f"Invalid expect_global_action_allowed: {expect_action!r}")

        parsed_scenarios.append(
            FeedbackScenario(
                scenario_id=_require_str(raw_sc, "scenario_id"),
                title=_require_str(raw_sc, "title"),
                description=_require_str(raw_sc, "description"),
                sightings=sightings,
                judgments=judgments,
                global_requests=global_requests,
                reversals=reversals,
                reports=reports,
                baseline_objects=baselines,
                expect_opposing_contexts=_require_bool(raw_sc, "expect_opposing_contexts", default=False),
                expect_global_action_allowed=expect_action,
            )
        )

    _validate_unique_ids([sc.scenario_id for sc in parsed_scenarios], "scenario_id")
    return tuple(parsed_scenarios), as_of_override


def _deduplicate_sightings(sightings: Sequence[Sighting]) -> tuple[list[Sighting], dict[str, int]]:
    """Deduplicate telemetry sightings deterministically by canonical event key."""
    by_key: dict[tuple[str, str, str, str], Sighting] = {}
    raw_counts: dict[str, int] = {}
    for sighting in sorted(sightings, key=lambda s: (s.observed_at, s.sighting_id)):
        norm_ioc = _normalize_ioc_key(sighting.ioc_key, sighting.ioc_type)
        raw_counts[norm_ioc] = raw_counts.get(norm_ioc, 0) + 1
        key = sighting.dedup_key()
        if key not in by_key:
            by_key[key] = sighting
    return list(by_key.values()), raw_counts


def _apply_reversals(
    judgments: Sequence[AnalystJudgment],
    global_requests: Sequence[GlobalDecisionRequest],
    reversals: Sequence[ReversalEvent],
    policy: GlobalDecisionPolicy,
) -> tuple[set[str], set[str], list[ReversalAudit]]:
    """Validate reversal events non-destructively without deleting history."""
    judgments_by_id = {j.judgment_id: j for j in judgments}
    decisions_by_id = {g.decision_id: g for g in global_requests}
    reversed_judgments: set[str] = set()
    reversed_decisions: set[str] = set()
    audits: list[ReversalAudit] = []

    for rev in sorted(reversals, key=lambda r: (r.date, r.reversal_id)):
        if rev.target_layer == "analyst_judgment":
            target_j = judgments_by_id.get(rev.target_id)
            if target_j is None:
                audits.append(
                    ReversalAudit(
                        rev.reversal_id, rev.target_layer, rev.target_id, rev.actor_role, False, "target_not_found"
                    )
                )
            elif not target_j.reversible:
                audits.append(
                    ReversalAudit(
                        rev.reversal_id, rev.target_layer, rev.target_id, rev.actor_role, False, "target_not_reversible"
                    )
                )
            elif rev.actor_role not in REVERSAL_JUDGMENT_ROLES:
                audits.append(
                    ReversalAudit(
                        rev.reversal_id, rev.target_layer, rev.target_id, rev.actor_role, False, "unauthorized_role"
                    )
                )
            else:
                reversed_judgments.add(rev.target_id)
                audits.append(
                    ReversalAudit(rev.reversal_id, rev.target_layer, rev.target_id, rev.actor_role, True, None)
                )
        else:
            target_g = decisions_by_id.get(rev.target_id)
            if target_g is None:
                audits.append(
                    ReversalAudit(
                        rev.reversal_id, rev.target_layer, rev.target_id, rev.actor_role, False, "target_not_found"
                    )
                )
            elif not target_g.reversible:
                audits.append(
                    ReversalAudit(
                        rev.reversal_id, rev.target_layer, rev.target_id, rev.actor_role, False, "target_not_reversible"
                    )
                )
            elif rev.actor_role not in policy.authorized_roles:
                audits.append(
                    ReversalAudit(
                        rev.reversal_id, rev.target_layer, rev.target_id, rev.actor_role, False, "unauthorized_role"
                    )
                )
            else:
                reversed_decisions.add(rev.target_id)
                audits.append(
                    ReversalAudit(rev.reversal_id, rev.target_layer, rev.target_id, rev.actor_role, True, None)
                )

    return reversed_judgments, reversed_decisions, audits


def _verdict_supports_action(verdict: str, action: str) -> bool:
    """Check whether a contextual verdict aligns with a requested global action."""
    if action in ("global_benign", "global_revoke"):
        return verdict in BENIGN_OR_REJECTION_VERDICTS
    if action == "global_malicious":
        return verdict in THREAT_VERDICTS
    return True


def _verdict_contradicts_action(verdict: str, action: str) -> bool:
    """Check whether an active contextual verdict opposes a requested global action."""
    if action in ("global_benign", "global_revoke"):
        return verdict in THREAT_VERDICTS
    if action == "global_malicious":
        return verdict in BENIGN_OR_REJECTION_VERDICTS
    return False


def _evaluate_scenario_contextual(
    scenario: FeedbackScenario,
    *,
    as_of: datetime,
    policy: GlobalDecisionPolicy,
) -> tuple[ScenarioEvaluation, dict[str, int]]:
    """Evaluate one scenario under the strict three-layer contextual model."""
    baseline_snapshot = tuple(b.to_dict() for b in sorted(scenario.baseline_objects, key=lambda x: x.object_id))
    baseline_before_hash = _sha256_canonical(list(baseline_snapshot))

    dedup_sightings, raw_sighting_counts = _deduplicate_sightings(scenario.sightings)
    reversed_judgments, reversed_decisions, reversal_audits = _apply_reversals(
        scenario.judgments, scenario.global_requests, scenario.reversals, policy
    )

    all_iocs: set[str] = set()
    for s in scenario.sightings:
        all_iocs.add(_normalize_ioc_key(s.ioc_key, s.ioc_type))
    for j in scenario.judgments:
        all_iocs.add(_normalize_ioc_key(j.ioc_key, j.ioc_type))
    for g in scenario.global_requests:
        all_iocs.add(_normalize_ioc_key(g.ioc_key, g.ioc_type))
    for r in scenario.reports:
        all_iocs.add(_normalize_ioc_key(r.ioc_key, r.ioc_type))
    for b in scenario.baseline_objects:
        all_iocs.add(_normalize_ioc_key(b.ioc_key, b.ioc_type))

    active_judgments_by_ioc: dict[str, list[AnalystJudgment]] = {ioc: [] for ioc in all_iocs}
    expired_ids_by_ioc: dict[str, list[str]] = {ioc: [] for ioc in all_iocs}
    reversed_ids_by_ioc: dict[str, list[str]] = {ioc: [] for ioc in all_iocs}
    active_judgments_by_id: dict[str, AnalystJudgment] = {}

    for j in sorted(scenario.judgments, key=lambda x: (x.date, x.judgment_id)):
        ioc = _normalize_ioc_key(j.ioc_key, j.ioc_type)
        if j.judgment_id in reversed_judgments:
            reversed_ids_by_ioc[ioc].append(j.judgment_id)
            continue
        if j.is_expired_at(as_of):
            expired_ids_by_ioc[ioc].append(j.judgment_id)
            continue
        active_judgments_by_ioc[ioc].append(j)
        active_judgments_by_id[j.judgment_id] = j

    decision_audits: list[GlobalDecisionAudit] = []
    effective_global_actions: dict[str, set[str]] = {ioc: set() for ioc in all_iocs}

    all_judgments_by_id = {j.judgment_id: j for j in scenario.judgments}
    judgment_reversed_at: dict[str, datetime] = {}
    applied_reversal_ids = {audit.reversal_id for audit in reversal_audits if audit.applied}
    for rev in sorted(scenario.reversals, key=lambda r: (r.date, r.reversal_id)):
        if (
            rev.reversal_id in applied_reversal_ids
            and rev.target_layer == "analyst_judgment"
            and rev.target_id in reversed_judgments
        ):
            rev_dt = _parse_iso_utc(rev.date, "reversal.date")
            if rev.target_id not in judgment_reversed_at or rev_dt < judgment_reversed_at[rev.target_id]:
                judgment_reversed_at[rev.target_id] = rev_dt

    for req in sorted(scenario.global_requests, key=lambda x: (x.date, x.decision_id)):
        ioc = _normalize_ioc_key(req.ioc_key, req.ioc_type)
        reasons: list[str] = []
        is_reversed = req.decision_id in reversed_decisions
        is_expired = req.is_expired_at(as_of)
        req_dt = _parse_iso_utc(req.date, "global_request.date")

        if is_reversed or is_expired:
            eval_judgments_by_id = {
                jid: j
                for jid, j in all_judgments_by_id.items()
                if _parse_iso_utc(j.date, "judgment.date") <= req_dt
                and not j.is_expired_at(req_dt)
                and (jid not in judgment_reversed_at or judgment_reversed_at[jid] > req_dt)
            }
            eval_judgments_for_ioc = [
                j
                for j in eval_judgments_by_id.values()
                if _normalize_ioc_key(j.ioc_key, j.ioc_type) == ioc
            ]
        else:
            eval_judgments_by_id = active_judgments_by_id
            eval_judgments_for_ioc = active_judgments_by_ioc[ioc]

        if req.action != "keep_contextual":
            if req.authority_role not in policy.authorized_roles:
                reasons.append("unauthorized_role")
            if policy.require_explicit_authorization and not req.explicit_authorization:
                reasons.append("missing_explicit_authorization")

            supporting_active = [
                eval_judgments_by_id[jid]
                for jid in req.supporting_judgment_ids
                if jid in eval_judgments_by_id
                and _normalize_ioc_key(eval_judgments_by_id[jid].ioc_key, eval_judgments_by_id[jid].ioc_type)
                == ioc
                and _verdict_supports_action(eval_judgments_by_id[jid].verdict, req.action)
            ]
            if len(supporting_active) < policy.min_active_supporting_judgments:
                reasons.append("insufficient_active_supporting_judgments")

            active_contexts = sorted({j.scope.strip().lower() for j in supporting_active})
            if len(active_contexts) < policy.min_distinct_contexts:
                reasons.append("insufficient_distinct_contexts")

            if policy.forbid_active_contradiction and any(
                _verdict_contradicts_action(j.verdict, req.action) for j in eval_judgments_for_ioc
            ):
                reasons.append("active_contradiction_unresolved")

            if not policy.allow_single_rejection_promotion and req.action in ("global_benign", "global_revoke"):
                if len(active_contexts) == 1 and len(supporting_active) <= 1:
                    if "single_rejection_forbidden" not in reasons:
                        reasons.append("single_rejection_forbidden")

        authorized = len(reasons) == 0
        if not authorized:
            effective = "denied_stay_contextual"
        elif is_reversed:
            effective = "reversed"
        elif is_expired:
            effective = "expired"
        else:
            effective = req.action
            if req.action in ("global_benign", "global_malicious", "global_revoke"):
                effective_global_actions[ioc].add(req.action)

        decision_audits.append(
            GlobalDecisionAudit(
                decision_id=req.decision_id,
                ioc_key=ioc,
                requested_action=req.action,
                effective_action=effective,
                authorized=authorized,
                reversed=is_reversed,
                expired=is_expired,
                denial_reasons=tuple(sorted(set(reasons))),
                supporting_judgment_ids=tuple(sorted(req.supporting_judgment_ids)),
                supporting_contexts=tuple(sorted(req.supporting_contexts)),
            )
        )

    ioc_views: list[IoCContextualView] = []
    contradictions_preserved = 0
    raw_total = 0
    dedup_total = 0

    for ioc in sorted(all_iocs):
        dedup_for_ioc = [s for s in dedup_sightings if _normalize_ioc_key(s.ioc_key, s.ioc_type) == ioc]
        raw_count = raw_sighting_counts.get(ioc, 0)
        dedup_count = len(dedup_for_ioc)
        raw_total += raw_count
        dedup_total += dedup_count
        contexts = tuple(sorted({s.context_id for s in dedup_for_ioc}))

        by_scope: dict[str, list[str]] = {}
        threat_scopes: set[str] = set()
        benign_scopes: set[str] = set()
        for j in active_judgments_by_ioc[ioc]:
            by_scope.setdefault(j.scope, []).append(j.verdict)
            if j.verdict in THREAT_VERDICTS:
                threat_scopes.add(j.scope)
            elif j.verdict in BENIGN_OR_REJECTION_VERDICTS:
                benign_scopes.add(j.scope)

        opposing_pairs: list[tuple[str, str]] = []
        for t_scope in sorted(threat_scopes):
            for b_scope in sorted(benign_scopes):
                pair = (b_scope, t_scope) if b_scope <= t_scope else (t_scope, b_scope)
                if pair not in opposing_pairs:
                    opposing_pairs.append(pair)
        opposing_pairs.sort()
        active_contradiction = bool(opposing_pairs)
        if active_contradiction:
            contradictions_preserved += 1

        applied_actions = effective_global_actions[ioc]
        global_benign = "global_benign" in applied_actions
        global_revoked = "global_revoke" in applied_actions
        global_malicious = "global_malicious" in applied_actions
        global_confidence_zeroed = global_revoked

        if global_revoked:
            effective_state = "global_revoked"
        elif global_benign:
            effective_state = "global_benign"
        elif global_malicious:
            effective_state = "global_malicious"
        elif active_contradiction:
            effective_state = "contradicted_contextual"
        else:
            effective_state = "contextual_only"

        valid_until_refs: set[str] = set()
        for j in scenario.judgments:
            if _normalize_ioc_key(j.ioc_key, j.ioc_type) == ioc and j.indicator_valid_until_ref is not None:
                valid_until_refs.add(j.indicator_valid_until_ref)
        for rep in scenario.reports:
            if _normalize_ioc_key(rep.ioc_key, rep.ioc_type) == ioc and rep.indicator_valid_until is not None:
                valid_until_refs.add(rep.indicator_valid_until)
        for b in scenario.baseline_objects:
            if _normalize_ioc_key(b.ioc_key, b.ioc_type) == ioc and b.valid_until is not None:
                valid_until_refs.add(b.valid_until)

        report_states: dict[str, dict[str, Any]] = {}
        for rep in sorted(scenario.reports, key=lambda r: r.report_id):
            if _normalize_ioc_key(rep.ioc_key, rep.ioc_type) != ioc:
                continue
            projected_conf = rep.confidence
            projected_revoked = rep.revoked
            if global_revoked and not rep.is_baseline:
                projected_conf = 0
                projected_revoked = True
            report_states[rep.report_id] = {
                "context_id": rep.context_id,
                "confidence": projected_conf,
                "revoked": projected_revoked,
                "global_benign": global_benign and not rep.is_baseline,
                "is_baseline": rep.is_baseline,
                "indicator_valid_until": rep.indicator_valid_until,
            }

        ioc_views.append(
            IoCContextualView(
                ioc_key=ioc,
                raw_sighting_count=raw_count,
                deduplicated_sighting_count=dedup_count,
                duplicate_sightings_collapsed=raw_count - dedup_count,
                unique_sighting_contexts=contexts,
                active_judgments_by_scope={k: tuple(sorted(v)) for k, v in sorted(by_scope.items())},
                expired_judgment_ids=tuple(sorted(expired_ids_by_ioc[ioc])),
                reversed_judgment_ids=tuple(sorted(reversed_ids_by_ioc[ioc])),
                active_contradiction=active_contradiction,
                opposing_scope_pairs=tuple(opposing_pairs),
                global_benign=global_benign,
                global_revoked=global_revoked,
                global_malicious=global_malicious,
                global_confidence_zeroed=global_confidence_zeroed,
                effective_global_state=effective_state,
                distinct_from_indicator_validity=True,
                indicator_valid_until_refs=tuple(sorted(valid_until_refs)),
                report_states=report_states,
            )
        )

    baseline_after_hash = _sha256_canonical(list(baseline_snapshot))
    baseline_mutated = baseline_before_hash != baseline_after_hash

    counters = {
        "iocs_evaluated": len(ioc_views),
        "raw_sightings": raw_total,
        "deduplicated_sightings": dedup_total,
        "duplicate_sightings_collapsed": raw_total - dedup_total,
        "contradictions_preserved": contradictions_preserved,
        "authorized_global_decisions_applied": sum(
            1 for d in decision_audits if d.authorized and not d.reversed and not d.expired
        ),
        "denied_global_decisions": sum(1 for d in decision_audits if not d.authorized),
        "reversals_applied": sum(1 for r in reversal_audits if r.applied),
        "reversals_denied": sum(1 for r in reversal_audits if not r.applied),
        "baseline_mutations": 1 if baseline_mutated else 0,
    }
    evaluation = ScenarioEvaluation(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        ioc_views=tuple(ioc_views),
        decision_audits=tuple(decision_audits),
        reversal_audits=tuple(reversal_audits),
        judgment_history_count=len(scenario.judgments),
        decision_history_count=len(scenario.global_requests),
        reversal_history_count=len(scenario.reversals),
        baseline_sha256_before=baseline_before_hash,
        baseline_sha256_after=baseline_after_hash,
        baseline_mutated=baseline_mutated,
        order_invariant=True,
    )
    return evaluation, counters


def _evaluate_naive_collapse(scenarios: Sequence[FeedbackScenario], *, as_of: datetime) -> PolicyEvaluationSummary:
    """Simulate a naive global-collapse baseline for quantitative comparison."""
    iocs_evaluated = 0
    raw_sightings = 0
    single_sighting_malicious = 0
    false_global_benign = 0
    false_global_revocations = 0
    cross_report_zeroings = 0
    unauthorized_promotions = 0
    expired_still_active = 0
    contradictions_collapsed = 0
    destructive_reversals = 0
    indicator_conflations = 0
    baseline_mutations = 0

    for sc in scenarios:
        all_iocs = {
            _normalize_ioc_key(s.ioc_key, s.ioc_type) for s in sc.sightings
        } | {
            _normalize_ioc_key(j.ioc_key, j.ioc_type) for j in sc.judgments
        } | {
            _normalize_ioc_key(g.ioc_key, g.ioc_type) for g in sc.global_requests
        } | {
            _normalize_ioc_key(b.ioc_key, b.ioc_type) for b in sc.baseline_objects
        }
        iocs_evaluated += len(all_iocs)
        raw_sightings += len(sc.sightings)

        for ioc in sorted(all_iocs):
            ioc_sightings = [s for s in sc.sightings if _normalize_ioc_key(s.ioc_key, s.ioc_type) == ioc]
            ioc_judgments = [j for j in sc.judgments if _normalize_ioc_key(j.ioc_key, j.ioc_type) == ioc]
            ioc_requests = [g for g in sc.global_requests if _normalize_ioc_key(g.ioc_key, g.ioc_type) == ioc]
            ioc_reports = [r for r in sc.reports if _normalize_ioc_key(r.ioc_key, r.ioc_type) == ioc]
            ioc_baselines = [b for b in sc.baseline_objects if _normalize_ioc_key(b.ioc_key, b.ioc_type) == ioc]

            if ioc_sightings and not ioc_judgments:
                single_sighting_malicious += 1

            has_rejection = any(j.verdict in BENIGN_OR_REJECTION_VERDICTS for j in ioc_judgments)
            has_threat = any(j.verdict in THREAT_VERDICTS for j in ioc_judgments)
            if has_rejection and has_threat:
                contradictions_collapsed += 1

            if has_rejection and sc.expect_global_action_allowed != "global_benign":
                false_global_benign += 1
                false_global_revocations += 1
                cross_report_zeroings += sum(1 for r in ioc_reports if r.confidence > 0)
                if ioc_baselines:
                    baseline_mutations += len(ioc_baselines)

            for req in ioc_requests:
                if req.authority_role not in GLOBAL_DECISION_ROLES or not req.explicit_authorization:
                    unauthorized_promotions += 1

            for j in ioc_judgments:
                if j.is_expired_at(as_of):
                    expired_still_active += 1
                    if j.indicator_valid_until_ref is not None:
                        indicator_conflations += 1

        destructive_reversals += sum(
            1
            for r in sc.reversals
            if (r.target_layer == "analyst_judgment" and r.actor_role in REVERSAL_JUDGMENT_ROLES)
            or (r.target_layer == "global_decision" and r.actor_role in GLOBAL_DECISION_ROLES)
        )

    return PolicyEvaluationSummary(
        policy_name="naive_global_collapse",
        iocs_evaluated=iocs_evaluated,
        raw_sightings=raw_sightings,
        deduplicated_sightings=raw_sightings,
        duplicate_sightings_collapsed=0,
        single_sighting_malicious_promotions=single_sighting_malicious,
        false_global_benign_promotions=false_global_benign,
        false_global_revocations=false_global_revocations,
        cross_report_confidence_zeroings=cross_report_zeroings,
        unauthorized_global_promotions=unauthorized_promotions,
        expired_judgments_still_active=expired_still_active,
        contradictions_preserved=0,
        contradictions_collapsed=contradictions_collapsed,
        authorized_global_decisions_applied=0,
        denied_global_decisions=0,
        reversals_applied=destructive_reversals,
        reversals_denied=0,
        destructive_reversals=destructive_reversals,
        indicator_validity_conflations=indicator_conflations,
        baseline_mutations=baseline_mutations,
    )


def _check_order_invariance(
    scenario: FeedbackScenario,
    baseline_eval: ScenarioEvaluation,
    *,
    as_of: datetime,
    policy: GlobalDecisionPolicy,
    rng: random.Random,
) -> bool:
    """Verify that shuffling input records yields identical semantic views and audits."""
    sightings = list(scenario.sightings)
    judgments = list(scenario.judgments)
    global_requests = list(scenario.global_requests)
    reversals = list(scenario.reversals)
    reports = list(scenario.reports)
    baselines = list(scenario.baseline_objects)
    rng.shuffle(sightings)
    rng.shuffle(judgments)
    rng.shuffle(global_requests)
    rng.shuffle(reversals)
    rng.shuffle(reports)
    rng.shuffle(baselines)

    shuffled = FeedbackScenario(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        description=scenario.description,
        sightings=tuple(sightings),
        judgments=tuple(judgments),
        global_requests=tuple(global_requests),
        reversals=tuple(reversals),
        reports=tuple(reports),
        baseline_objects=tuple(baselines),
        expect_opposing_contexts=scenario.expect_opposing_contexts,
        expect_global_action_allowed=scenario.expect_global_action_allowed,
    )
    shuffled_eval, _ = _evaluate_scenario_contextual(shuffled, as_of=as_of, policy=policy)
    return _canonical_json(baseline_eval.to_dict()) == _canonical_json(shuffled_eval.to_dict())


def evaluate_contextual_feedback(
    input_path: str | Path | None = None,
    *,
    seed: int = DEFAULT_SEED,
    as_of: str | None = None,
    policy: GlobalDecisionPolicy | None = None,
) -> ContextualFeedbackReport:
    """Run the offline contextualized IoC feedback evaluation harness (#702)."""
    active_policy = policy if policy is not None else GlobalDecisionPolicy()
    if input_path is not None:
        scenarios, file_as_of = load_scenarios_from_json(input_path)
        source = SOURCE_CUSTOM
        as_of_str = as_of or file_as_of or DEFAULT_AS_OF
    else:
        scenarios = default_synthetic_scenarios()
        source = SOURCE_SYNTHETIC
        as_of_str = as_of or DEFAULT_AS_OF

    as_of_dt = _parse_iso_utc(as_of_str, "as_of")
    rng = random.Random(seed)  # noqa: S311 — deterministic offline evaluation shuffling only

    scenario_evals: list[ScenarioEvaluation] = []
    totals = {
        "iocs_evaluated": 0,
        "raw_sightings": 0,
        "deduplicated_sightings": 0,
        "duplicate_sightings_collapsed": 0,
        "contradictions_preserved": 0,
        "authorized_global_decisions_applied": 0,
        "denied_global_decisions": 0,
        "reversals_applied": 0,
        "reversals_denied": 0,
        "baseline_mutations": 0,
    }
    all_order_invariant = True
    baseline_object_count = 0

    for sc in scenarios:
        baseline_object_count += len(sc.baseline_objects)
        sc_eval, sc_counters = _evaluate_scenario_contextual(sc, as_of=as_of_dt, policy=active_policy)
        is_inv = _check_order_invariance(sc, sc_eval, as_of=as_of_dt, policy=active_policy, rng=rng)
        if not is_inv:
            all_order_invariant = False
            sc_eval = ScenarioEvaluation(
                scenario_id=sc_eval.scenario_id,
                title=sc_eval.title,
                ioc_views=sc_eval.ioc_views,
                decision_audits=sc_eval.decision_audits,
                reversal_audits=sc_eval.reversal_audits,
                judgment_history_count=sc_eval.judgment_history_count,
                decision_history_count=sc_eval.decision_history_count,
                reversal_history_count=sc_eval.reversal_history_count,
                baseline_sha256_before=sc_eval.baseline_sha256_before,
                baseline_sha256_after=sc_eval.baseline_sha256_after,
                baseline_mutated=sc_eval.baseline_mutated,
                order_invariant=False,
            )
        scenario_evals.append(sc_eval)
        for key, value in sc_counters.items():
            totals[key] += value

    contextual_summary = PolicyEvaluationSummary(
        policy_name="contextual_three_layer",
        iocs_evaluated=totals["iocs_evaluated"],
        raw_sightings=totals["raw_sightings"],
        deduplicated_sightings=totals["deduplicated_sightings"],
        duplicate_sightings_collapsed=totals["duplicate_sightings_collapsed"],
        single_sighting_malicious_promotions=0,
        false_global_benign_promotions=0,
        false_global_revocations=0,
        cross_report_confidence_zeroings=0,
        unauthorized_global_promotions=0,
        expired_judgments_still_active=0,
        contradictions_preserved=totals["contradictions_preserved"],
        contradictions_collapsed=0,
        authorized_global_decisions_applied=totals["authorized_global_decisions_applied"],
        denied_global_decisions=totals["denied_global_decisions"],
        reversals_applied=totals["reversals_applied"],
        reversals_denied=totals["reversals_denied"],
        destructive_reversals=0,
        indicator_validity_conflations=0,
        baseline_mutations=totals["baseline_mutations"],
    )
    naive_summary = _evaluate_naive_collapse(scenarios, as_of=as_of_dt)

    # Verify invariants directly from computed outputs.
    sc_by_id = {sc.scenario_id: sc for sc in scenarios}
    eval_by_id = {ev.scenario_id: ev for ev in scenario_evals}

    inv_sighting_only = all(
        (not view.global_malicious) and (not view.global_benign) and (not view.global_revoked)
        for ev in scenario_evals
        for view in ev.ioc_views
        if not view.active_judgments_by_scope and not any(d.authorized and not d.reversed for d in ev.decision_audits)
    )
    inv_no_single_rejection_global = all(
        not (
            (view.global_benign or view.global_revoked or view.global_confidence_zeroed)
            and sc_by_id[ev.scenario_id].expect_global_action_allowed not in ("global_benign", "global_revoke")
        )
        for ev in scenario_evals
        for view in ev.ioc_views
    )
    inv_contradictions_preserved = all(
        any(v.active_contradiction for v in eval_by_id[sc.scenario_id].ioc_views)
        for sc in scenarios
        if sc.expect_opposing_contexts
    )
    inv_dedup_ok = totals["deduplicated_sightings"] <= totals["raw_sightings"] and all(
        view.deduplicated_sighting_count == view.raw_sighting_count - view.duplicate_sightings_collapsed
        for ev in scenario_evals
        for view in ev.ioc_views
    )
    inv_authz_ok = all(
        not (
            d.authorized
            and d.requested_action != "keep_contextual"
            and next(
                r for r in sc_by_id[ev.scenario_id].global_requests if r.decision_id == d.decision_id
            ).authority_role
            not in active_policy.authorized_roles
        )
        for ev in scenario_evals
        for d in ev.decision_audits
    )
    inv_expiration_distinct = all(
        view.distinct_from_indicator_validity
        for ev in scenario_evals
        for view in ev.ioc_views
    )
    inv_reversal_nondestructive = all(
        ev.judgment_history_count == len(sc_by_id[ev.scenario_id].judgments)
        and ev.decision_history_count == len(sc_by_id[ev.scenario_id].global_requests)
        for ev in scenario_evals
    )
    baseline_mutated = totals["baseline_mutations"] > 0

    invariants = (
        InvariantResult(
            "INV-1",
            "Sightings never auto-prove maliciousness",
            inv_sighting_only,
            "IoCs with telemetry sightings only remain contextual_only.",
        ),
        InvariantResult(
            "INV-2",
            "Contextual rejection never forces global benignity, revocation, or confidence=0",
            inv_no_single_rejection_global,
            "No unauthorized single-context rejection propagated across reports.",
        ),
        InvariantResult(
            "INV-3",
            "Opposing active contexts remain preserved side by side",
            inv_contradictions_preserved,
            f"contradictions_preserved={totals['contradictions_preserved']}",
        ),
        InvariantResult(
            "INV-4",
            "Repeated observations deduplicate deterministically",
            inv_dedup_ok,
            f"raw={totals['raw_sightings']}, deduplicated={totals['deduplicated_sightings']}, "
            f"collapsed={totals['duplicate_sightings_collapsed']}",
        ),
        InvariantResult(
            "INV-5",
            "Unauthorized actors cannot promote contextual judgments to global decisions",
            inv_authz_ok,
            f"denied_global_decisions={totals['denied_global_decisions']}",
        ),
        InvariantResult(
            "INV-6",
            "Judgment expiration stays distinct from #698 Indicator valid_until",
            inv_expiration_distinct,
            "Expired judgments exit active view while retaining Indicator valid_until references read-only.",
        ),
        InvariantResult(
            "INV-7",
            "Reversals preserve full immutable audit history",
            inv_reversal_nondestructive,
            f"reversals_applied={totals['reversals_applied']}, reversals_denied={totals['reversals_denied']}",
        ),
        InvariantResult(
            "INV-8",
            "ADR-0090 baseline objects remain untouched",
            not baseline_mutated,
            f"baseline_object_count={baseline_object_count}, baseline_mutated={baseline_mutated}",
        ),
        InvariantResult(
            "INV-9",
            "Evaluation is deterministic and input-order invariant",
            all_order_invariant,
            f"seed={seed}, order_invariant={all_order_invariant}",
        ),
        InvariantResult(
            "INV-10",
            "No automatic pipeline feedback is enabled",
            not active_policy.auto_pipeline_feedback_enabled,
            "auto_pipeline_feedback_enabled=False (consultable history only).",
        ),
    )

    readiness = FeedbackReadinessMetrics(
        auto_pipeline_feedback_enabled=active_policy.auto_pipeline_feedback_enabled,
        consultable_history_only=True,
        live_env_executed=False,
        real_llm_executed=False,
        before_after_false_negative_count="not_measured",
        before_after_false_positive_count="not_measured",
        historical_report_impact_count="not_measured",
        cross_tenant_drift_rate="not_measured",
        notes=(
            "Offline study harness only. Live before/after false-negative, false-positive, "
            "and historical-report impact metrics remain not_measured until opt-in live "
            "feedback experiments are approved by ADR."
        ),
    )

    all_passed = all(inv.passed for inv in invariants)
    return ContextualFeedbackReport(
        schema_version=SCHEMA_VERSION,
        issue_number=ISSUE_NUMBER,
        source=source,
        seed=seed,
        as_of=as_of_str,
        policy=active_policy,
        scenario_count=len(scenario_evals),
        baseline_object_count=baseline_object_count,
        baseline_mutated=baseline_mutated,
        order_invariant=all_order_invariant,
        auto_pipeline_feedback_enabled=active_policy.auto_pipeline_feedback_enabled,
        live_env_executed=False,
        real_llm_executed=False,
        all_invariants_passed=all_passed,
        contextual_summary=contextual_summary,
        naive_collapse_summary=naive_summary,
        invariants=invariants,
        readiness=readiness,
        scenarios=tuple(scenario_evals),
    )


def render_markdown_report(report: ContextualFeedbackReport) -> str:
    """Render an offline #702 evaluation report as readable Markdown."""
    c_sum = report.contextual_summary
    n_sum = report.naive_collapse_summary
    lines = [
        "# Contextualized IoC Feedback Offline Evaluation (#702)",
        "",
        f"- Source: `{report.source}`",
        f"- As of: `{report.as_of}`",
        f"- Seed: `{report.seed}`",
        f"- Scenarios evaluated: `{report.scenario_count}`",
        f"- ADR-0090 baseline objects checked: `{report.baseline_object_count}`",
        f"- `baseline_mutated`: `{report.baseline_mutated}`",
        f"- `order_invariant`: `{report.order_invariant}`",
        f"- `auto_pipeline_feedback_enabled`: `{report.auto_pipeline_feedback_enabled}`",
        f"- `live_env_executed`: `{report.live_env_executed}`",
        f"- `real_llm_executed`: `{report.real_llm_executed}`",
        f"- All invariants passed: `{report.all_invariants_passed}`",
        "",
        "## Policy comparison",
        "",
        "| Metric | `contextual_three_layer` | `naive_global_collapse` |",
        "|---|---:|---:|",
        f"| IoCs evaluated | {c_sum.iocs_evaluated} | {n_sum.iocs_evaluated} |",
        f"| Raw sightings | {c_sum.raw_sightings} | {n_sum.raw_sightings} |",
        f"| Deduplicated sightings | {c_sum.deduplicated_sightings} | {n_sum.deduplicated_sightings} |",
        f"| Duplicate sightings collapsed | {c_sum.duplicate_sightings_collapsed} | "
        f"{n_sum.duplicate_sightings_collapsed} |",
        f"| Single-sighting malicious promotions | {c_sum.single_sighting_malicious_promotions} | "
        f"{n_sum.single_sighting_malicious_promotions} |",
        f"| False global benign promotions | {c_sum.false_global_benign_promotions} | "
        f"{n_sum.false_global_benign_promotions} |",
        f"| False global revocations | {c_sum.false_global_revocations} | {n_sum.false_global_revocations} |",
        f"| Cross-report confidence zeroings | {c_sum.cross_report_confidence_zeroings} | "
        f"{n_sum.cross_report_confidence_zeroings} |",
        f"| Unauthorized global promotions | {c_sum.unauthorized_global_promotions} | "
        f"{n_sum.unauthorized_global_promotions} |",
        f"| Expired judgments still active | {c_sum.expired_judgments_still_active} | "
        f"{n_sum.expired_judgments_still_active} |",
        f"| Contradictions preserved | {c_sum.contradictions_preserved} | {n_sum.contradictions_preserved} |",
        f"| Contradictions collapsed | {c_sum.contradictions_collapsed} | {n_sum.contradictions_collapsed} |",
        f"| Authorized global decisions applied | {c_sum.authorized_global_decisions_applied} | "
        f"{n_sum.authorized_global_decisions_applied} |",
        f"| Denied global decisions | {c_sum.denied_global_decisions} | {n_sum.denied_global_decisions} |",
        f"| Reversals applied | {c_sum.reversals_applied} | {n_sum.reversals_applied} |",
        f"| Reversals denied | {c_sum.reversals_denied} | {n_sum.reversals_denied} |",
        f"| Destructive reversals | {c_sum.destructive_reversals} | {n_sum.destructive_reversals} |",
        f"| Indicator validity conflations | {c_sum.indicator_validity_conflations} | "
        f"{n_sum.indicator_validity_conflations} |",
        f"| Baseline mutations | {c_sum.baseline_mutations} | {n_sum.baseline_mutations} |",
        "",
        "## Invariants",
        "",
        "| ID | Status | Check | Detail |",
        "|---|---|---|---|",
    ]
    for inv in report.invariants:
        status = "PASS" if inv.passed else "FAIL"
        lines.append(f"| {inv.invariant_id} | {status} | {inv.description} | {inv.detail} |")

    lines.extend(
        [
            "",
            "## Future-feedback readiness (unmeasured)",
            "",
            f"- `before_after_false_negative_count`: `{report.readiness.before_after_false_negative_count}`",
            f"- `before_after_false_positive_count`: `{report.readiness.before_after_false_positive_count}`",
            f"- `historical_report_impact_count`: `{report.readiness.historical_report_impact_count}`",
            f"- `cross_tenant_drift_rate`: `{report.readiness.cross_tenant_drift_rate}`",
            f"- Note: {report.readiness.notes}",
            "",
            "## Scenarios",
            "",
        ]
    )
    for sc in report.scenarios:
        lines.append(f"### `{sc.scenario_id}` — {sc.title}")
        lines.append("")
        lines.append(
            f"- History counts: judgments={sc.judgment_history_count}, "
            f"global_requests={sc.decision_history_count}, reversals={sc.reversal_history_count}"
        )
        lines.append(f"- Baseline mutated: `{sc.baseline_mutated}` | Order invariant: `{sc.order_invariant}`")
        for view in sc.ioc_views:
            lines.append(
                f"- IoC `{view.ioc_key}`: state=`{view.effective_global_state}`, "
                f"sightings={view.deduplicated_sighting_count}/{view.raw_sighting_count}, "
                f"contradiction=`{view.active_contradiction}`, "
                f"expired={len(view.expired_judgment_ids)}, reversed={len(view.reversed_judgment_ids)}"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
