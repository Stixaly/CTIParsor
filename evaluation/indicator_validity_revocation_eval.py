# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for Indicator validity vs. revocation (#698).

Evaluates explicit validity policies on STIX Indicator records without mutating
live pipeline code, calling external services, or imposing an arbitrary default
duration. Enforces the triage decisions for issue #698:

- Expiration (``valid_until <= as_of``) is distinct from revocation
  (``revoked=True``) and never flips ``revoked``.
- TLP markings (``TLP:CLEAR``, ``TLP:GREEN``, ``TLP:AMBER``,
  ``TLP:AMBER+STRICT``, ``TLP:RED``) never justify or determine a validity
  duration.
- The ``off`` policy preserves existing semantics with no synthetic
  ``valid_until``.
- Baseline-received indicators are preserved verbatim (ADR-0090).
- IoC-based indicators and behavioral/detection-rule indicators (``sigma``,
  ``yara``, ``suricata``, ``snort``) are reported separately.
- Reputation and feedback signals (#702) remain strictly separate.
- No OpenCTI or live consumer behavior is claimed as verified
  (``opencti_behavior_verified=False``, ``live_env_executed=False``).

Pure standard library only.
"""
from __future__ import annotations

import json
import random
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

INDICATOR_KINDS: tuple[str, ...] = ("ioc", "rule")
RULE_PATTERN_TYPES: tuple[str, ...] = ("sigma", "yara", "suricata", "snort")
PATTERN_TYPES: tuple[str, ...] = ("stix", *RULE_PATTERN_TYPES)
ORIGINS: tuple[str, ...] = ("ctiparsor", "baseline")
POLICY_NAMES: tuple[str, ...] = (
    "off",
    "explicit_fixed_duration_by_kind",
    "baseline_preserve",
)
ANCHOR_SOURCES: tuple[str, ...] = ("event_date", "publication_date", "valid_from")
TLP_MARKINGS: tuple[str, ...] = (
    "TLP:CLEAR",
    "TLP:GREEN",
    "TLP:AMBER",
    "TLP:AMBER+STRICT",
    "TLP:RED",
)
DEFAULT_SUITE_NAME = "synthetic-indicator-validity-revocation-v1"
DEFAULT_SEED = 698

# Illustrative-only fixture parameters used solely to exercise differentiated
# IoC vs. rule behavior in ``explicit_fixed_duration_by_kind``. They are NOT
# recommended repository defaults.
ILLUSTRATIVE_IOC_DURATION_DAYS = 30
ILLUSTRATIVE_RULE_DURATION_DAYS = 365

_RFC3339_RE = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})"
    r"[Tt](?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:\.(?P<fraction>\d{1,9}))?"
    r"(?P<tz>[Zz]|[+-]\d{2}:\d{2})$"
)


def parse_utc_timestamp(value: str, *, field_name: str = "timestamp") -> datetime:
    """Parse a timezone-aware RFC 3339 timestamp and normalize it to UTC.

    Rejects naive timestamps, date-only strings, malformed offsets, and
    non-string values fail-closed by raising ``ValueError``.
    """
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string, got {type(value).__name__}.")
    raw = value.strip()
    if not raw:
        raise ValueError(f"{field_name} must not be empty.")
    match = _RFC3339_RE.match(raw)
    if match is None:
        raise ValueError(
            f"{field_name} must be a timezone-aware RFC 3339 timestamp (got {raw!r})."
        )

    tz_text = match.group("tz")
    if tz_text in ("Z", "z"):
        tzinfo = timezone.utc
    else:
        sign = 1 if tz_text[0] == "+" else -1
        tz_hours = int(tz_text[1:3])
        tz_minutes = int(tz_text[4:6])
        if tz_hours > 23 or tz_minutes > 59:
            raise ValueError(f"{field_name} has invalid UTC offset {tz_text!r}.")
        tzinfo = timezone(timedelta(hours=sign * tz_hours, minutes=sign * tz_minutes))

    fraction = match.group("fraction") or ""
    microsecond = int(fraction[:6].ljust(6, "0")) if fraction else 0
    dt = datetime(
        year=int(match.group("year")),
        month=int(match.group("month")),
        day=int(match.group("day")),
        hour=int(match.group("hour")),
        minute=int(match.group("minute")),
        second=int(match.group("second")),
        microsecond=microsecond,
        tzinfo=tzinfo,
    )
    return dt.astimezone(timezone.utc)


def format_utc_ms(dt: datetime) -> str:
    """Format a timezone-aware datetime as canonical UTC with millisecond precision."""
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("Cannot format a naive datetime as UTC.")
    utc_dt = dt.astimezone(timezone.utc)
    millis = utc_dt.microsecond // 1000
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{millis:03d}Z"


@dataclass(frozen=True)
class IndicatorCase:
    """One offline evaluation case representing a STIX Indicator record."""

    case_id: str
    indicator_id: str
    indicator_kind: str
    pattern_type: str
    origin: str
    as_of: str
    valid_from: str | None = None
    valid_until: str | None = None
    event_date: str | None = None
    publication_date: str | None = None
    revoked: bool = False
    tlp_marking: str | None = None
    reputation_signal: str | None = None
    scenario_tag: str = "general"
    expect_rejected: bool = False
    expected_rejection_reason: str | None = None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this indicator case to a JSON-compatible dictionary."""
        return {
            "case_id": self.case_id,
            "indicator_id": self.indicator_id,
            "indicator_kind": self.indicator_kind,
            "pattern_type": self.pattern_type,
            "origin": self.origin,
            "as_of": self.as_of,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "event_date": self.event_date,
            "publication_date": self.publication_date,
            "revoked": self.revoked,
            "tlp_marking": self.tlp_marking,
            "reputation_signal": self.reputation_signal,
            "scenario_tag": self.scenario_tag,
            "expect_rejected": self.expect_rejected,
            "expected_rejection_reason": self.expected_rejection_reason,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class ValidityPolicyConfig:
    """Explicit configuration for one candidate validity policy."""

    policy: str
    anchor: str = "valid_from"
    ioc_duration_days: int | None = None
    rule_duration_days: int | None = None
    parameters_are_illustrative: bool = False

    def __post_init__(self) -> None:
        """Validate policy name, anchor source, and explicit duration bounds."""
        if self.policy not in POLICY_NAMES:
            raise ValueError(
                f"Unknown policy {self.policy!r}; expected one of {POLICY_NAMES}."
            )
        if self.anchor not in ANCHOR_SOURCES:
            raise ValueError(
                f"Unknown anchor {self.anchor!r}; expected one of {ANCHOR_SOURCES}."
            )
        for field_name, val in (
            ("ioc_duration_days", self.ioc_duration_days),
            ("rule_duration_days", self.rule_duration_days),
        ):
            if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val <= 0):
                raise ValueError(f"{field_name} must be a positive integer or None.")
        if self.policy == "off" and (
            self.ioc_duration_days is not None or self.rule_duration_days is not None
        ):
            raise ValueError("Policy 'off' must not specify synthetic durations.")

    @property
    def label(self) -> str:
        """Return a stable human-readable identifier for this policy run."""
        if self.policy == "explicit_fixed_duration_by_kind":
            ioc_part = f"ioc={self.ioc_duration_days}d" if self.ioc_duration_days is not None else "ioc=none"
            rule_part = f"rule={self.rule_duration_days}d" if self.rule_duration_days is not None else "rule=none"
            return f"{self.policy}:{self.anchor}({ioc_part},{rule_part})"
        return self.policy

    def to_dict(self) -> dict[str, Any]:
        """Serialize this policy configuration to a JSON-compatible dictionary."""
        return {
            "policy": self.policy,
            "label": self.label,
            "anchor": self.anchor,
            "ioc_duration_days": self.ioc_duration_days,
            "rule_duration_days": self.rule_duration_days,
            "parameters_are_illustrative": self.parameters_are_illustrative,
        }


@dataclass(frozen=True)
class EvaluatedIndicator:
    """Result of evaluating one indicator case under one validity policy."""

    case_id: str
    indicator_id: str
    indicator_kind: str
    pattern_type: str
    origin: str
    policy_label: str
    anchor_used: str
    status: str
    rejected: bool
    rejection_reason: str | None
    input_valid_from: str | None
    input_valid_until: str | None
    input_revoked: bool
    tlp_marking: str | None
    reputation_signal: str | None
    effective_valid_from: str | None
    effective_valid_until: str | None
    effective_revoked: bool
    computed_valid_until: bool
    baseline_preserved: bool | None
    expired: bool
    not_yet_valid: bool
    missing_anchor: bool
    invariants_passed: bool
    invariant_violations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this evaluated outcome to a JSON-compatible dictionary."""
        return {
            "case_id": self.case_id,
            "indicator_id": self.indicator_id,
            "indicator_kind": self.indicator_kind,
            "pattern_type": self.pattern_type,
            "origin": self.origin,
            "policy_label": self.policy_label,
            "anchor_used": self.anchor_used,
            "status": self.status,
            "rejected": self.rejected,
            "rejection_reason": self.rejection_reason,
            "input_valid_from": self.input_valid_from,
            "input_valid_until": self.input_valid_until,
            "input_revoked": self.input_revoked,
            "tlp_marking": self.tlp_marking,
            "reputation_signal": self.reputation_signal,
            "effective_valid_from": self.effective_valid_from,
            "effective_valid_until": self.effective_valid_until,
            "effective_revoked": self.effective_revoked,
            "computed_valid_until": self.computed_valid_until,
            "baseline_preserved": self.baseline_preserved,
            "expired": self.expired,
            "not_yet_valid": self.not_yet_valid,
            "missing_anchor": self.missing_anchor,
            "invariants_passed": self.invariants_passed,
            "invariant_violations": list(self.invariant_violations),
        }


@dataclass(frozen=True)
class KindBreakdown:
    """Per-kind summary metrics separating IoC indicators from detection rules."""

    indicator_kind: str
    total_cases: int
    accepted_cases: int
    rejected_cases: int
    valid_count: int
    expired_count: int
    not_yet_valid_count: int
    revoked_count: int
    expired_and_revoked_count: int
    computed_valid_until_count: int
    baseline_cases: int
    baseline_preserved_count: int
    missing_anchor_count: int
    invariant_violation_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-kind breakdown to a JSON-compatible dictionary."""
        return {
            "indicator_kind": self.indicator_kind,
            "total_cases": self.total_cases,
            "accepted_cases": self.accepted_cases,
            "rejected_cases": self.rejected_cases,
            "valid_count": self.valid_count,
            "expired_count": self.expired_count,
            "not_yet_valid_count": self.not_yet_valid_count,
            "revoked_count": self.revoked_count,
            "expired_and_revoked_count": self.expired_and_revoked_count,
            "computed_valid_until_count": self.computed_valid_until_count,
            "baseline_cases": self.baseline_cases,
            "baseline_preserved_count": self.baseline_preserved_count,
            "missing_anchor_count": self.missing_anchor_count,
            "invariant_violation_count": self.invariant_violation_count,
        }


@dataclass(frozen=True)
class PolicySummary:
    """Aggregated metrics for one evaluated validity policy configuration."""

    config: ValidityPolicyConfig
    total_cases: int
    accepted_cases: int
    rejected_cases: int
    valid_count: int
    expired_count: int
    not_yet_valid_count: int
    revoked_count: int
    expired_and_revoked_count: int
    synthetic_valid_until_count: int
    missing_anchor_count: int
    baseline_cases: int
    baseline_preserved_count: int
    baseline_mutated_count: int
    expiration_flipped_revoked_count: int
    revocation_lost_count: int
    reputation_side_effect_count: int
    invariant_violation_count: int
    by_kind: dict[str, KindBreakdown]
    outcomes: tuple[EvaluatedIndicator, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this policy summary to a JSON-compatible dictionary."""
        return {
            "config": self.config.to_dict(),
            "total_cases": self.total_cases,
            "accepted_cases": self.accepted_cases,
            "rejected_cases": self.rejected_cases,
            "valid_count": self.valid_count,
            "expired_count": self.expired_count,
            "not_yet_valid_count": self.not_yet_valid_count,
            "revoked_count": self.revoked_count,
            "expired_and_revoked_count": self.expired_and_revoked_count,
            "synthetic_valid_until_count": self.synthetic_valid_until_count,
            "missing_anchor_count": self.missing_anchor_count,
            "baseline_cases": self.baseline_cases,
            "baseline_preserved_count": self.baseline_preserved_count,
            "baseline_mutated_count": self.baseline_mutated_count,
            "expiration_flipped_revoked_count": self.expiration_flipped_revoked_count,
            "revocation_lost_count": self.revocation_lost_count,
            "reputation_side_effect_count": self.reputation_side_effect_count,
            "invariant_violation_count": self.invariant_violation_count,
            "by_kind": {k: v.to_dict() for k, v in self.by_kind.items()},
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


@dataclass(frozen=True)
class TlpIndependenceCheck:
    """Verification that changing only TLP marking never changes validity or revocation."""

    passed: bool
    markings_checked: tuple[str | None, ...]
    comparisons_checked: int
    mismatches: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this TLP independence check to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "markings_checked": list(self.markings_checked),
            "comparisons_checked": self.comparisons_checked,
            "mismatches": list(self.mismatches),
        }


@dataclass(frozen=True)
class OrderInvarianceCheck:
    """Verification that shuffling input case order never changes per-case outcomes."""

    passed: bool
    seed: int
    policies_checked: int
    mismatches: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this order-invariance check to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "seed": self.seed,
            "policies_checked": self.policies_checked,
            "mismatches": list(self.mismatches),
        }


@dataclass(frozen=True)
class EvaluationReport:
    """Complete offline evaluation report for issue #698."""

    issue: str
    suite_name: str
    source: str
    seed: int
    opencti_behavior_verified: bool
    live_env_executed: bool
    real_llm_executed: bool
    default_duration_recommended: bool
    distinct_from_issue_702: bool
    total_cases: int
    ioc_case_count: int
    rule_case_count: int
    baseline_case_count: int
    expected_rejection_count: int
    policies_evaluated: tuple[PolicySummary, ...]
    tlp_independence: TlpIndependenceCheck
    order_invariance: OrderInvarianceCheck
    hard_invariants_passed: bool
    hard_invariant_failures: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full evaluation report to a JSON-compatible dictionary."""
        return {
            "issue": self.issue,
            "suite_name": self.suite_name,
            "source": self.source,
            "seed": self.seed,
            "opencti_behavior_verified": self.opencti_behavior_verified,
            "live_env_executed": self.live_env_executed,
            "real_llm_executed": self.real_llm_executed,
            "default_duration_recommended": self.default_duration_recommended,
            "distinct_from_issue_702": self.distinct_from_issue_702,
            "total_cases": self.total_cases,
            "ioc_case_count": self.ioc_case_count,
            "rule_case_count": self.rule_case_count,
            "baseline_case_count": self.baseline_case_count,
            "expected_rejection_count": self.expected_rejection_count,
            "policies_evaluated": [p.to_dict() for p in self.policies_evaluated],
            "tlp_independence": self.tlp_independence.to_dict(),
            "order_invariance": self.order_invariance.to_dict(),
            "hard_invariants_passed": self.hard_invariants_passed,
            "hard_invariant_failures": list(self.hard_invariant_failures),
        }


def default_policy_configs() -> tuple[ValidityPolicyConfig, ...]:
    """Return the default matrix of explicit policies evaluated offline.

    ``explicit_fixed_duration_by_kind`` uses purely illustrative durations
    (30 days for IoC indicators, 365 days for detection rules) across all
    three anchor choices so differentiation and anchor edge cases can be
    measured without recommending any repository default.
    """
    return (
        ValidityPolicyConfig(policy="off", anchor="valid_from"),
        ValidityPolicyConfig(policy="baseline_preserve", anchor="valid_from"),
        ValidityPolicyConfig(
            policy="explicit_fixed_duration_by_kind",
            anchor="valid_from",
            ioc_duration_days=ILLUSTRATIVE_IOC_DURATION_DAYS,
            rule_duration_days=ILLUSTRATIVE_RULE_DURATION_DAYS,
            parameters_are_illustrative=True,
        ),
        ValidityPolicyConfig(
            policy="explicit_fixed_duration_by_kind",
            anchor="publication_date",
            ioc_duration_days=ILLUSTRATIVE_IOC_DURATION_DAYS,
            rule_duration_days=ILLUSTRATIVE_RULE_DURATION_DAYS,
            parameters_are_illustrative=True,
        ),
        ValidityPolicyConfig(
            policy="explicit_fixed_duration_by_kind",
            anchor="event_date",
            ioc_duration_days=ILLUSTRATIVE_IOC_DURATION_DAYS,
            rule_duration_days=ILLUSTRATIVE_RULE_DURATION_DAYS,
            parameters_are_illustrative=True,
        ),
    )


def build_synthetic_cases() -> tuple[IndicatorCase, ...]:
    """Return the bundled deterministic synthetic scenarios for issue #698."""
    as_of = "2026-06-15T12:00:00.000Z"
    return (
        IndicatorCase(
            case_id="sc-01-ioc-active-utc",
            indicator_id="indicator--10000000-0000-4000-8000-000000000001",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-06-01T00:00:00Z",
            valid_until=None,
            event_date="2026-05-28T09:00:00Z",
            publication_date="2026-06-01T00:00:00Z",
            revoked=False,
            tlp_marking="TLP:CLEAR",
            scenario_tag="active_ioc",
            notes="Active IoC with no valid_until; TLP:CLEAR must not imply duration.",
        ),
        IndicatorCase(
            case_id="sc-02-ioc-expired-not-revoked",
            indicator_id="indicator--10000000-0000-4000-8000-000000000002",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2025-01-10T00:00:00Z",
            valid_until="2025-04-10T00:00:00Z",
            event_date="2025-01-05T00:00:00Z",
            publication_date="2025-01-10T00:00:00Z",
            revoked=False,
            tlp_marking="TLP:AMBER",
            scenario_tag="historical_expired",
            notes="Historical expired IoC must remain revoked=False.",
        ),
        IndicatorCase(
            case_id="sc-03-ioc-revoked-not-expired",
            indicator_id="indicator--10000000-0000-4000-8000-000000000003",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-06-01T00:00:00Z",
            valid_until="2026-12-01T00:00:00Z",
            event_date="2026-05-30T00:00:00Z",
            publication_date="2026-06-01T00:00:00Z",
            revoked=True,
            tlp_marking="TLP:GREEN",
            scenario_tag="revoked_unexpired",
            notes="Explicitly revoked IoC whose validity window has not elapsed.",
        ),
        IndicatorCase(
            case_id="sc-04-ioc-revoked-and-expired",
            indicator_id="indicator--10000000-0000-4000-8000-000000000004",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2025-02-01T00:00:00Z",
            valid_until="2025-03-01T00:00:00Z",
            event_date="2025-01-20T00:00:00Z",
            publication_date="2025-02-01T00:00:00Z",
            revoked=True,
            tlp_marking="TLP:RED",
            scenario_tag="revoked_and_expired",
            notes="Both flags stay orthogonal and preserved as expired_and_revoked.",
        ),
        IndicatorCase(
            case_id="sc-05-ioc-future-valid-from",
            indicator_id="indicator--10000000-0000-4000-8000-000000000005",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-07-01T00:00:00Z",
            valid_until=None,
            event_date="2026-07-01T00:00:00Z",
            publication_date="2026-06-15T08:00:00Z",
            revoked=False,
            tlp_marking="TLP:CLEAR",
            scenario_tag="future_dated",
            notes="Future-dated valid_from > as_of must classify as not_yet_valid.",
        ),
        IndicatorCase(
            case_id="sc-06-ioc-tz-positive-offset-boundary",
            indicator_id="indicator--10000000-0000-4000-8000-000000000006",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-06-15T10:00:00+02:00",
            valid_until="2026-06-15T14:00:00+02:00",
            event_date="2026-06-15T09:00:00+02:00",
            publication_date="2026-06-15T10:00:00+02:00",
            revoked=False,
            tlp_marking="TLP:GREEN",
            scenario_tag="timezone_positive_offset",
            notes="14:00:00+02:00 equals 12:00:00.000Z (valid_until <= as_of is expired).",
        ),
        IndicatorCase(
            case_id="sc-07-ioc-tz-negative-offset-ms",
            indicator_id="indicator--10000000-0000-4000-8000-000000000007",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-06-14T07:00:00.000-05:00",
            valid_until="2026-06-15T07:00:00.001-05:00",
            event_date="2026-06-14T06:00:00.000-05:00",
            publication_date="2026-06-14T07:00:00.000-05:00",
            revoked=False,
            tlp_marking="TLP:AMBER+STRICT",
            scenario_tag="timezone_negative_offset_ms",
            notes="07:00:00.001-05:00 equals 12:00:00.001Z (1 ms after as_of, still valid).",
        ),
        IndicatorCase(
            case_id="sc-08-ioc-dst-spring-forward",
            indicator_id="indicator--10000000-0000-4000-8000-000000000008",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of="2026-03-09T06:30:00.000Z",
            valid_from="2026-03-08T01:30:00-05:00",
            valid_until="2026-03-08T03:30:00-04:00",
            event_date="2026-03-08T01:30:00-05:00",
            publication_date="2026-03-08T04:00:00-04:00",
            revoked=False,
            tlp_marking="TLP:CLEAR",
            scenario_tag="dst_edge_case",
            notes="US spring-forward gap: 01:30 EST (06:30Z) to 03:30 EDT (07:30Z) is 1 hour.",
        ),
        IndicatorCase(
            case_id="sc-09-ioc-missing-anchors",
            indicator_id="indicator--10000000-0000-4000-8000-000000000009",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-06-10T00:00:00Z",
            valid_until=None,
            event_date=None,
            publication_date=None,
            revoked=False,
            tlp_marking="TLP:GREEN",
            scenario_tag="missing_anchor",
            notes="Missing event_date/publication_date anchors must not fabricate a date.",
        ),
        IndicatorCase(
            case_id="sc-10-ioc-baseline-with-until",
            indicator_id="indicator--10000000-0000-4000-8000-000000000010",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="baseline",
            as_of=as_of,
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2026-09-01T00:00:00Z",
            event_date="2025-12-20T00:00:00Z",
            publication_date="2026-01-02T00:00:00Z",
            revoked=False,
            tlp_marking="TLP:AMBER",
            scenario_tag="baseline_verbatim",
            notes="ADR-0090 baseline indicator with explicit valid_until must stay verbatim.",
        ),
        IndicatorCase(
            case_id="sc-11-ioc-baseline-without-until",
            indicator_id="indicator--10000000-0000-4000-8000-000000000011",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="baseline",
            as_of=as_of,
            valid_from="2026-02-01T00:00:00Z",
            valid_until=None,
            event_date="2026-01-15T00:00:00Z",
            publication_date="2026-02-01T00:00:00Z",
            revoked=False,
            tlp_marking="TLP:CLEAR",
            scenario_tag="baseline_verbatim",
            notes="ADR-0090 baseline indicator without valid_until must never gain one.",
        ),
        IndicatorCase(
            case_id="sc-12-ioc-reputation-distinct-702",
            indicator_id="indicator--10000000-0000-4000-8000-000000000012",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-06-05T00:00:00Z",
            valid_until=None,
            event_date="2026-06-04T00:00:00Z",
            publication_date="2026-06-05T00:00:00Z",
            revoked=False,
            tlp_marking="TLP:GREEN",
            reputation_signal="disputed",
            scenario_tag="issue_702_separation",
            notes="Reputation/feedback signals (#702) must not revoke or expire indicators.",
        ),
        IndicatorCase(
            case_id="sc-13-rule-sigma-active",
            indicator_id="indicator--20000000-0000-4000-8000-000000000013",
            indicator_kind="rule",
            pattern_type="sigma",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-05-01T00:00:00Z",
            valid_until=None,
            event_date="2026-04-20T00:00:00Z",
            publication_date="2026-05-01T00:00:00Z",
            revoked=False,
            tlp_marking="TLP:GREEN",
            scenario_tag="active_rule",
            notes="Behavioral Sigma rule differentiated from short-lived IoC fixtures.",
        ),
        IndicatorCase(
            case_id="sc-14-rule-yara-expired-not-revoked",
            indicator_id="indicator--20000000-0000-4000-8000-000000000014",
            indicator_kind="rule",
            pattern_type="yara",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2024-01-01T00:00:00Z",
            valid_until="2025-01-01T00:00:00Z",
            event_date="2023-12-01T00:00:00Z",
            publication_date="2024-01-01T00:00:00Z",
            revoked=False,
            tlp_marking="TLP:RED",
            scenario_tag="historical_expired_rule",
            notes="Expired YARA rule stays revoked=False regardless of TLP:RED.",
        ),
        IndicatorCase(
            case_id="sc-15-rule-suricata-baseline-revoked",
            indicator_id="indicator--20000000-0000-4000-8000-000000000015",
            indicator_kind="rule",
            pattern_type="suricata",
            origin="baseline",
            as_of=as_of,
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2027-01-01T00:00:00Z",
            event_date="2025-12-01T00:00:00Z",
            publication_date="2026-01-01T00:00:00Z",
            revoked=True,
            tlp_marking="TLP:AMBER",
            scenario_tag="baseline_revoked_rule",
            notes="Baseline revoked Suricata rule must preserve revoked=True and timestamps.",
        ),
        IndicatorCase(
            case_id="sc-16-rule-snort-old-event-anchor",
            indicator_id="indicator--20000000-0000-4000-8000-000000000016",
            indicator_kind="rule",
            pattern_type="snort",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-06-01T00:00:00Z",
            valid_until=None,
            event_date="2024-01-01T00:00:00Z",
            publication_date="2026-06-01T00:00:00Z",
            revoked=False,
            tlp_marking="TLP:CLEAR",
            scenario_tag="anchor_inversion_guard",
            notes=(
                "Under event_date + 365d, computed valid_until (2024-12-31) <= valid_from "
                "(2026-06-01) and must be rejected fail-closed rather than violating L07."
            ),
        ),
        IndicatorCase(
            case_id="sc-17-invalid-naive-valid-from",
            indicator_id="indicator--30000000-0000-4000-8000-000000000017",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-05-01T12:00:00",
            valid_until=None,
            revoked=False,
            tlp_marking="TLP:CLEAR",
            scenario_tag="invalid_naive_timestamp",
            expect_rejected=True,
            expected_rejection_reason="invalid_valid_from",
            notes="Naive valid_from without timezone offset must fail closed.",
        ),
        IndicatorCase(
            case_id="sc-18-invalid-naive-valid-until",
            indicator_id="indicator--30000000-0000-4000-8000-000000000018",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-05-01T12:00:00Z",
            valid_until="2026-06-01T12:00:00",
            revoked=False,
            tlp_marking="TLP:GREEN",
            scenario_tag="invalid_naive_timestamp",
            expect_rejected=True,
            expected_rejection_reason="invalid_valid_until",
            notes="Naive valid_until without timezone offset must fail closed.",
        ),
        IndicatorCase(
            case_id="sc-19-invalid-until-equals-from-tz",
            indicator_id="indicator--30000000-0000-4000-8000-000000000019",
            indicator_kind="ioc",
            pattern_type="stix",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-05-01T12:00:00Z",
            valid_until="2026-05-01T14:00:00+02:00",
            revoked=False,
            tlp_marking="TLP:AMBER",
            scenario_tag="invalid_interval_order",
            expect_rejected=True,
            expected_rejection_reason="valid_until_not_after_valid_from",
            notes="Equal UTC instants across offsets violate bundle_lint L07.",
        ),
        IndicatorCase(
            case_id="sc-20-invalid-until-before-from-rule",
            indicator_id="indicator--30000000-0000-4000-8000-000000000020",
            indicator_kind="rule",
            pattern_type="sigma",
            origin="ctiparsor",
            as_of=as_of,
            valid_from="2026-06-10T00:00:00Z",
            valid_until="2026-06-09T23:59:59.999Z",
            revoked=False,
            tlp_marking="TLP:RED",
            scenario_tag="invalid_interval_order",
            expect_rejected=True,
            expected_rejection_reason="valid_until_not_after_valid_from",
            notes="1 ms reversal on a Sigma rule must be rejected fail-closed.",
        ),
    )


def _rejected_outcome(
    case: IndicatorCase,
    config: ValidityPolicyConfig,
    reason: str,
    *,
    norm_from: str | None = None,
    norm_until: str | None = None,
    anchor_used: str = "rejected",
) -> EvaluatedIndicator:
    return EvaluatedIndicator(
        case_id=case.case_id,
        indicator_id=case.indicator_id,
        indicator_kind=case.indicator_kind,
        pattern_type=case.pattern_type,
        origin=case.origin,
        policy_label=config.label,
        anchor_used=anchor_used,
        status="rejected_invalid_input",
        rejected=True,
        rejection_reason=reason,
        input_valid_from=norm_from if norm_from is not None else case.valid_from,
        input_valid_until=norm_until if norm_until is not None else case.valid_until,
        input_revoked=case.revoked,
        tlp_marking=case.tlp_marking,
        reputation_signal=case.reputation_signal,
        effective_valid_from=None,
        effective_valid_until=None,
        effective_revoked=case.revoked,
        computed_valid_until=False,
        baseline_preserved=None if case.origin != "baseline" else False,
        expired=False,
        not_yet_valid=False,
        missing_anchor=False,
        invariants_passed=True,
        invariant_violations=(),
    )


def _parse_optional_field(
    value: str | None,
    field_name: str,
) -> tuple[datetime | None, str | None]:
    if value is None:
        return None, None
    try:
        return parse_utc_timestamp(value, field_name=field_name), None
    except ValueError:
        return None, f"invalid_{field_name}"


def evaluate_case(case: IndicatorCase, config: ValidityPolicyConfig) -> EvaluatedIndicator:
    """Evaluate a single ``IndicatorCase`` under one ``ValidityPolicyConfig``."""
    as_of_dt = parse_utc_timestamp(case.as_of, field_name="as_of")

    from_dt, from_err = _parse_optional_field(case.valid_from, "valid_from")
    if from_err is not None:
        return _rejected_outcome(case, config, from_err)
    until_dt, until_err = _parse_optional_field(case.valid_until, "valid_until")
    if until_err is not None:
        return _rejected_outcome(case, config, until_err)
    event_dt, event_err = _parse_optional_field(case.event_date, "event_date")
    if event_err is not None:
        return _rejected_outcome(case, config, event_err)
    pub_dt, pub_err = _parse_optional_field(case.publication_date, "publication_date")
    if pub_err is not None:
        return _rejected_outcome(case, config, pub_err)

    norm_from = format_utc_ms(from_dt) if from_dt is not None else None
    norm_until = format_utc_ms(until_dt) if until_dt is not None else None

    if from_dt is not None and until_dt is not None and until_dt <= from_dt:
        return _rejected_outcome(
            case,
            config,
            "valid_until_not_after_valid_from",
            norm_from=norm_from,
            norm_until=norm_until,
        )

    eff_from_dt = from_dt
    eff_until_dt = until_dt
    # Expiration never alters revocation; reputation signals (#702) are ignored here.
    eff_revoked = bool(case.revoked)
    computed_valid_until = False
    missing_anchor = False
    baseline_preserved: bool | None = None
    anchor_used = "preserved_input"

    if case.origin == "baseline":
        # ADR-0090: baseline-received indicators are never overwritten or re-anchored.
        baseline_preserved = True
        anchor_used = "baseline_verbatim"
    elif config.policy == "explicit_fixed_duration_by_kind" and eff_until_dt is None:
        duration_days = (
            config.ioc_duration_days
            if case.indicator_kind == "ioc"
            else config.rule_duration_days
        )
        if duration_days is not None:
            anchor_map = {
                "event_date": event_dt,
                "publication_date": pub_dt,
                "valid_from": from_dt,
            }
            chosen_anchor = anchor_map[config.anchor]
            if chosen_anchor is None:
                missing_anchor = True
                anchor_used = f"missing:{config.anchor}"
            else:
                candidate_until = chosen_anchor + timedelta(days=duration_days)
                if eff_from_dt is not None and candidate_until <= eff_from_dt:
                    return _rejected_outcome(
                        case,
                        config,
                        "computed_valid_until_not_after_valid_from",
                        norm_from=norm_from,
                        norm_until=norm_until,
                        anchor_used=config.anchor,
                    )
                eff_until_dt = candidate_until
                computed_valid_until = True
                anchor_used = config.anchor

    eff_from = format_utc_ms(eff_from_dt) if eff_from_dt is not None else None
    eff_until = format_utc_ms(eff_until_dt) if eff_until_dt is not None else None
    expired = eff_until_dt is not None and eff_until_dt <= as_of_dt
    not_yet_valid = eff_from_dt is not None and eff_from_dt > as_of_dt

    if expired and eff_revoked:
        status = "expired_and_revoked"
    elif eff_revoked:
        status = "revoked"
    elif expired:
        status = "expired"
    elif not_yet_valid:
        status = "not_yet_valid"
    else:
        status = "valid"

    violations: list[str] = []
    if not case.revoked and eff_revoked:
        violations.append("expiration_flipped_revoked")
    if case.revoked and not eff_revoked:
        violations.append("revocation_lost")
    if case.origin == "baseline" and (
        eff_from != norm_from
        or eff_until != norm_until
        or eff_revoked != case.revoked
        or computed_valid_until
    ):
        violations.append("baseline_mutated")
        baseline_preserved = False
    if config.policy == "off" and case.valid_until is None and (
        eff_until is not None or computed_valid_until
    ):
        violations.append("off_synthesized_valid_until")
    if missing_anchor and (eff_until is not None or computed_valid_until):
        violations.append("missing_anchor_fabricated_date")
    if eff_from_dt is not None and eff_until_dt is not None and eff_until_dt <= eff_from_dt:
        violations.append("effective_valid_until_not_after_valid_from")

    return EvaluatedIndicator(
        case_id=case.case_id,
        indicator_id=case.indicator_id,
        indicator_kind=case.indicator_kind,
        pattern_type=case.pattern_type,
        origin=case.origin,
        policy_label=config.label,
        anchor_used=anchor_used,
        status=status,
        rejected=False,
        rejection_reason=None,
        input_valid_from=norm_from,
        input_valid_until=norm_until,
        input_revoked=case.revoked,
        tlp_marking=case.tlp_marking,
        reputation_signal=case.reputation_signal,
        effective_valid_from=eff_from,
        effective_valid_until=eff_until,
        effective_revoked=eff_revoked,
        computed_valid_until=computed_valid_until,
        baseline_preserved=baseline_preserved,
        expired=expired,
        not_yet_valid=not_yet_valid,
        missing_anchor=missing_anchor,
        invariants_passed=not violations,
        invariant_violations=tuple(violations),
    )


def _summarize_kind(kind: str, outcomes: Sequence[EvaluatedIndicator]) -> KindBreakdown:
    subset = [o for o in outcomes if o.indicator_kind == kind]
    return KindBreakdown(
        indicator_kind=kind,
        total_cases=len(subset),
        accepted_cases=sum(1 for o in subset if not o.rejected),
        rejected_cases=sum(1 for o in subset if o.rejected),
        valid_count=sum(1 for o in subset if o.status == "valid"),
        expired_count=sum(1 for o in subset if o.expired),
        not_yet_valid_count=sum(1 for o in subset if o.not_yet_valid),
        revoked_count=sum(1 for o in subset if o.effective_revoked and not o.rejected),
        expired_and_revoked_count=sum(1 for o in subset if o.status == "expired_and_revoked"),
        computed_valid_until_count=sum(1 for o in subset if o.computed_valid_until),
        baseline_cases=sum(1 for o in subset if o.origin == "baseline"),
        baseline_preserved_count=sum(1 for o in subset if o.baseline_preserved is True),
        missing_anchor_count=sum(1 for o in subset if o.missing_anchor),
        invariant_violation_count=sum(len(o.invariant_violations) for o in subset),
    )


def evaluate_policy(
    cases: Sequence[IndicatorCase],
    config: ValidityPolicyConfig,
) -> PolicySummary:
    """Evaluate a sequence of indicator cases under one policy configuration."""
    outcomes = tuple(evaluate_case(case, config) for case in cases)
    by_kind = {kind: _summarize_kind(kind, outcomes) for kind in INDICATOR_KINDS}
    baseline_outcomes = [o for o in outcomes if o.origin == "baseline"]
    return PolicySummary(
        config=config,
        total_cases=len(outcomes),
        accepted_cases=sum(1 for o in outcomes if not o.rejected),
        rejected_cases=sum(1 for o in outcomes if o.rejected),
        valid_count=sum(1 for o in outcomes if o.status == "valid"),
        expired_count=sum(1 for o in outcomes if o.expired),
        not_yet_valid_count=sum(1 for o in outcomes if o.not_yet_valid),
        revoked_count=sum(1 for o in outcomes if o.effective_revoked and not o.rejected),
        expired_and_revoked_count=sum(1 for o in outcomes if o.status == "expired_and_revoked"),
        synthetic_valid_until_count=sum(1 for o in outcomes if o.computed_valid_until),
        missing_anchor_count=sum(1 for o in outcomes if o.missing_anchor),
        baseline_cases=len(baseline_outcomes),
        baseline_preserved_count=sum(
            1 for o in baseline_outcomes if o.baseline_preserved is True
        ),
        baseline_mutated_count=sum(
            1 for o in outcomes if "baseline_mutated" in o.invariant_violations
        ),
        expiration_flipped_revoked_count=sum(
            1 for o in outcomes if "expiration_flipped_revoked" in o.invariant_violations
        ),
        revocation_lost_count=sum(
            1 for o in outcomes if "revocation_lost" in o.invariant_violations
        ),
        reputation_side_effect_count=sum(
            1
            for o in outcomes
            if o.reputation_signal is not None
            and not o.rejected
            and (o.effective_revoked != o.input_revoked)
        ),
        invariant_violation_count=sum(len(o.invariant_violations) for o in outcomes),
        by_kind=by_kind,
        outcomes=outcomes,
    )


def _check_tlp_independence(
    cases: Sequence[IndicatorCase],
    policies: Sequence[ValidityPolicyConfig],
) -> TlpIndependenceCheck:
    markings: tuple[str | None, ...] = (None, *TLP_MARKINGS)
    probes = [
        c for c in cases if not c.expect_rejected and c.origin != "baseline"
    ][:6]
    if not probes:
        probes = list(cases[:2])

    mismatches: list[str] = []
    comparisons = 0
    for config in policies:
        for base_case in probes:
            unmarked = IndicatorCase(
                **{**base_case.to_dict(), "tlp_marking": None},
            )
            ref = evaluate_case(unmarked, config)
            ref_sig = (
                ref.status,
                ref.rejected,
                ref.effective_valid_from,
                ref.effective_valid_until,
                ref.effective_revoked,
                ref.computed_valid_until,
            )
            for marking in markings[1:]:
                variant = IndicatorCase(
                    **{**base_case.to_dict(), "tlp_marking": marking},
                )
                got = evaluate_case(variant, config)
                got_sig = (
                    got.status,
                    got.rejected,
                    got.effective_valid_from,
                    got.effective_valid_until,
                    got.effective_revoked,
                    got.computed_valid_until,
                )
                comparisons += 1
                if got_sig != ref_sig:
                    mismatches.append(
                        f"{config.label}:{base_case.case_id}:{marking}"
                    )

    return TlpIndependenceCheck(
        passed=not mismatches,
        markings_checked=markings,
        comparisons_checked=comparisons,
        mismatches=tuple(mismatches),
    )


def _canonical_policy_outcomes(summary: PolicySummary) -> dict[str, dict[str, Any]]:
    return {
        outcome.case_id: outcome.to_dict()
        for outcome in sorted(summary.outcomes, key=lambda o: o.case_id)
    }


def _check_order_invariance(
    cases: Sequence[IndicatorCase],
    policies: Sequence[ValidityPolicyConfig],
    baseline_summaries: Sequence[PolicySummary],
    *,
    seed: int,
) -> OrderInvarianceCheck:
    rng = random.Random(seed)  # noqa: S311
    shuffled = list(cases)
    rng.shuffle(shuffled)
    mismatches: list[str] = []
    for config, baseline in zip(policies, baseline_summaries, strict=True):
        permuted = evaluate_policy(shuffled, config)
        if _canonical_policy_outcomes(permuted) != _canonical_policy_outcomes(baseline):
            mismatches.append(config.label)
    return OrderInvarianceCheck(
        passed=not mismatches,
        seed=seed,
        policies_checked=len(policies),
        mismatches=tuple(mismatches),
    )


def _require_str(mapping: Mapping[str, Any], key: str, ctx: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{ctx}.{key} must be a non-empty string.")
    return value


def _optional_str(mapping: Mapping[str, Any], key: str, ctx: str) -> str | None:
    value = mapping.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{ctx}.{key} must be a string or null.")
    return value


def _parse_case(raw: Any, index: int) -> IndicatorCase:
    ctx = f"cases[{index}]"
    if not isinstance(raw, Mapping):
        raise ValueError(f"{ctx} must be a JSON object.")

    case_id = _require_str(raw, "case_id", ctx)
    indicator_id = _require_str(raw, "indicator_id", ctx)
    indicator_kind = _require_str(raw, "indicator_kind", ctx)
    if indicator_kind not in INDICATOR_KINDS:
        raise ValueError(
            f"{ctx}.indicator_kind must be one of {INDICATOR_KINDS}, got {indicator_kind!r}."
        )
    pattern_type = _require_str(raw, "pattern_type", ctx)
    if pattern_type not in PATTERN_TYPES:
        raise ValueError(
            f"{ctx}.pattern_type must be one of {PATTERN_TYPES}, got {pattern_type!r}."
        )
    origin = str(raw.get("origin", "ctiparsor"))
    if origin not in ORIGINS:
        raise ValueError(f"{ctx}.origin must be one of {ORIGINS}, got {origin!r}.")

    as_of = _require_str(raw, "as_of", ctx)
    # Fail closed with exit code 2 if the evaluation reference clock itself is invalid.
    parse_utc_timestamp(as_of, field_name=f"{ctx}.as_of")

    revoked = raw.get("revoked", False)
    if not isinstance(revoked, bool):
        raise ValueError(f"{ctx}.revoked must be a boolean.")
    expect_rejected = raw.get("expect_rejected", False)
    if not isinstance(expect_rejected, bool):
        raise ValueError(f"{ctx}.expect_rejected must be a boolean.")

    tlp_marking = _optional_str(raw, "tlp_marking", ctx)
    if tlp_marking is not None and tlp_marking not in TLP_MARKINGS:
        raise ValueError(
            f"{ctx}.tlp_marking must be one of {TLP_MARKINGS} or null, got {tlp_marking!r}."
        )

    notes_raw = raw.get("notes", "")
    if not isinstance(notes_raw, str):
        raise ValueError(f"{ctx}.notes must be a string.")
    scenario_tag_raw = raw.get("scenario_tag", "custom")
    if not isinstance(scenario_tag_raw, str):
        raise ValueError(f"{ctx}.scenario_tag must be a string.")

    return IndicatorCase(
        case_id=case_id,
        indicator_id=indicator_id,
        indicator_kind=indicator_kind,
        pattern_type=pattern_type,
        origin=origin,
        as_of=as_of,
        valid_from=_optional_str(raw, "valid_from", ctx),
        valid_until=_optional_str(raw, "valid_until", ctx),
        event_date=_optional_str(raw, "event_date", ctx),
        publication_date=_optional_str(raw, "publication_date", ctx),
        revoked=revoked,
        tlp_marking=tlp_marking,
        reputation_signal=_optional_str(raw, "reputation_signal", ctx),
        scenario_tag=scenario_tag_raw,
        expect_rejected=expect_rejected,
        expected_rejection_reason=_optional_str(raw, "expected_rejection_reason", ctx),
        notes=notes_raw,
    )


def _parse_policy_config(raw: Any, index: int) -> ValidityPolicyConfig:
    ctx = f"policies[{index}]"
    if not isinstance(raw, Mapping):
        raise ValueError(f"{ctx} must be a JSON object.")
    policy = _require_str(raw, "policy", ctx)
    anchor = raw.get("anchor", "valid_from")
    if not isinstance(anchor, str):
        raise ValueError(f"{ctx}.anchor must be a string.")
    illustrative = raw.get("parameters_are_illustrative", False)
    if not isinstance(illustrative, bool):
        raise ValueError(f"{ctx}.parameters_are_illustrative must be a boolean.")
    return ValidityPolicyConfig(
        policy=policy,
        anchor=anchor,
        ioc_duration_days=raw.get("ioc_duration_days"),
        rule_duration_days=raw.get("rule_duration_days"),
        parameters_are_illustrative=illustrative,
    )


def load_evaluation_input(
    input_path: str | Path,
) -> tuple[str, tuple[IndicatorCase, ...], tuple[ValidityPolicyConfig, ...]]:
    """Load and validate a custom JSON evaluation payload from disk."""
    path = Path(input_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise ValueError("Input JSON root must be an object.")
    suite_name = payload.get("suite_name", path.stem)
    if not isinstance(suite_name, str) or not suite_name.strip():
        raise ValueError("suite_name must be a non-empty string.")
    raw_cases = payload.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ValueError("Input JSON must contain a non-empty 'cases' list.")
    cases = tuple(_parse_case(item, idx) for idx, item in enumerate(raw_cases))
    seen_ids: set[str] = set()
    for case in cases:
        if case.case_id in seen_ids:
            raise ValueError(f"Duplicate case_id {case.case_id!r}.")
        seen_ids.add(case.case_id)

    raw_policies = payload.get("policies")
    if raw_policies is None:
        policies = default_policy_configs()
    else:
        if not isinstance(raw_policies, list) or not raw_policies:
            raise ValueError("'policies' must be a non-empty list when provided.")
        policies = tuple(
            _parse_policy_config(item, idx) for idx, item in enumerate(raw_policies)
        )
    return suite_name, cases, policies


def evaluate_indicator_validity_revocation(
    input_path: str | Path | None = None,
    *,
    seed: int = DEFAULT_SEED,
    policies: Sequence[ValidityPolicyConfig] | None = None,
) -> EvaluationReport:
    """Run the full offline Indicator validity vs. revocation evaluation (#698)."""
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed must be an integer.")

    if input_path is None:
        suite_name = DEFAULT_SUITE_NAME
        source = "synthetic_offline_fixture"
        cases = build_synthetic_cases()
        policy_tuple = tuple(policies) if policies is not None else default_policy_configs()
    else:
        suite_name, cases, loaded_policies = load_evaluation_input(input_path)
        source = "custom_json_input"
        policy_tuple = tuple(policies) if policies is not None else loaded_policies

    summaries = tuple(evaluate_policy(cases, cfg) for cfg in policy_tuple)
    tlp_check = _check_tlp_independence(cases, policy_tuple)
    order_check = _check_order_invariance(cases, policy_tuple, summaries, seed=seed)

    failures: list[str] = []
    for summary in summaries:
        if summary.invariant_violation_count > 0:
            failures.append(
                f"{summary.config.label}: {summary.invariant_violation_count} invariant violation(s)"
            )
        if summary.baseline_mutated_count > 0:
            failures.append(
                f"{summary.config.label}: {summary.baseline_mutated_count} baseline mutation(s)"
            )
        if summary.expiration_flipped_revoked_count > 0:
            failures.append(
                f"{summary.config.label}: expiration flipped revoked "
                f"{summary.expiration_flipped_revoked_count} time(s)"
            )
        if summary.revocation_lost_count > 0:
            failures.append(
                f"{summary.config.label}: revocation lost {summary.revocation_lost_count} time(s)"
            )
        if summary.reputation_side_effect_count > 0:
            failures.append(
                f"{summary.config.label}: #702 reputation side effect "
                f"{summary.reputation_side_effect_count} time(s)"
            )
    if not tlp_check.passed:
        failures.append(
            f"TLP independence failed ({len(tlp_check.mismatches)} mismatch(es))"
        )
    if not order_check.passed:
        failures.append(
            f"Order invariance failed ({len(order_check.mismatches)} mismatch(es))"
        )

    return EvaluationReport(
        issue="#698",
        suite_name=suite_name,
        source=source,
        seed=seed,
        opencti_behavior_verified=False,
        live_env_executed=False,
        real_llm_executed=False,
        default_duration_recommended=False,
        distinct_from_issue_702=True,
        total_cases=len(cases),
        ioc_case_count=sum(1 for c in cases if c.indicator_kind == "ioc"),
        rule_case_count=sum(1 for c in cases if c.indicator_kind == "rule"),
        baseline_case_count=sum(1 for c in cases if c.origin == "baseline"),
        expected_rejection_count=sum(1 for c in cases if c.expect_rejected),
        policies_evaluated=summaries,
        tlp_independence=tlp_check,
        order_invariance=order_check,
        hard_invariants_passed=not failures,
        hard_invariant_failures=tuple(failures),
    )


def render_markdown_report(report: EvaluationReport) -> str:
    """Render an ``EvaluationReport`` as a concise Markdown summary."""
    lines = [
        f"# Indicator Validity vs. Revocation Offline Evaluation ({report.issue})",
        "",
        f"- Suite: `{report.suite_name}` (`{report.source}`)",
        f"- Seed: `{report.seed}`",
        f"- Cases: `{report.total_cases}` (`ioc={report.ioc_case_count}`, "
        f"`rule={report.rule_case_count}`, `baseline={report.baseline_case_count}`, "
        f"`expected_rejections={report.expected_rejection_count}`)",
        f"- Hard invariants passed: `{report.hard_invariants_passed}`",
        f"- TLP independence passed: `{report.tlp_independence.passed}` "
        f"(`{report.tlp_independence.comparisons_checked}` comparisons)",
        f"- Order invariance passed: `{report.order_invariance.passed}` "
        f"(`{report.order_invariance.policies_checked}` policies)",
        f"- Honesty flags: `opencti_behavior_verified={report.opencti_behavior_verified}`, "
        f"`live_env_executed={report.live_env_executed}`, "
        f"`real_llm_executed={report.real_llm_executed}`, "
        f"`default_duration_recommended={report.default_duration_recommended}`, "
        f"`distinct_from_issue_702={report.distinct_from_issue_702}`",
        "",
        "## Policy Summary",
        "",
        "| Policy | Accepted | Rejected | Valid | Expired | Not Yet Valid | Revoked | "
        "Exp+Rev | Synthetic `valid_until` | Missing Anchor | Baseline Preserved | Violations |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for summary in report.policies_evaluated:
        lines.append(
            f"| `{summary.config.label}` | {summary.accepted_cases} | "
            f"{summary.rejected_cases} | {summary.valid_count} | "
            f"{summary.expired_count} | {summary.not_yet_valid_count} | "
            f"{summary.revoked_count} | {summary.expired_and_revoked_count} | "
            f"{summary.synthetic_valid_until_count} | {summary.missing_anchor_count} | "
            f"{summary.baseline_preserved_count}/{summary.baseline_cases} | "
            f"{summary.invariant_violation_count} |"
        )

    lines.extend([
        "",
        "## Breakdown by Indicator Kind (IoC vs. Rule)",
        "",
        "| Policy | Kind | Total | Accepted | Rejected | Expired | Revoked | "
        "Synthetic `valid_until` | Missing Anchor | Baseline Preserved |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for summary in report.policies_evaluated:
        for kind in INDICATOR_KINDS:
            bk = summary.by_kind[kind]
            lines.append(
                f"| `{summary.config.label}` | `{kind}` | {bk.total_cases} | "
                f"{bk.accepted_cases} | {bk.rejected_cases} | {bk.expired_count} | "
                f"{bk.revoked_count} | {bk.computed_valid_until_count} | "
                f"{bk.missing_anchor_count} | {bk.baseline_preserved_count}/{bk.baseline_cases} |"
            )

    if report.hard_invariant_failures:
        lines.extend(["", "## Hard Invariant Failures", ""])
        for failure in report.hard_invariant_failures:
            lines.append(f"- {failure}")

    lines.append("")
    return "\n".join(lines)
