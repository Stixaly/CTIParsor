# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline read-only L1-L5 detection evidence matrix prototype (#1726).

This module is pure stdlib and evaluates defensive detection-rule evidence
without connecting to any live environment, LLM, or network endpoint. It
operates on either:

* the bundled synthetic fixtures returned by
  :func:`build_synthetic_detection_fixtures` (``real_env_connected=False``,
  ``real_llm_executed=False``), or
* a JSON input file loaded by :func:`load_detection_matrix_input`.

Design invariants:

* **Preserve existing artifact-level coverage scores.** Each record carries
  ``artifact_coverage_score`` strictly as a pass-through field. The matrix
  never modifies or re-weights existing coverage scores.
* **Five independent dimensions (L1-L5).** Every record stores explicit
  :class:`DimensionEvidence` entries for ``L1`` (shared ATT&CK ID), ``L2``
  (behavioral compatibility with rule logic; may be ``"yes"`` even when
  ``L1 == "no"``), ``L3`` (required log source, fields, and preconditions
  present), ``L4`` (rule installed and active in the scoped environment), and
  ``L5`` (attested controlled lab test result tied to the exact same
  ``rule_revision`` with positive detection and negative-control checks).
* **No cross-level inference.** ``L5`` is never inferred from ``L4`` inventory,
  ``L2`` is never inferred from ``L1``, and ``"unknown"`` is never conflated
  with ``"no"``.
* **Expiration check.** Any dimension whose dated evidence is older than
  ``valid_days`` relative to ``as_of_date`` reverts to ``"unknown"`` with
  ``expired=True``.
* **Revision-mismatch check.** Any ``L5`` test whose ``rule_revision_tested``
  does not equal the record's current ``rule_revision`` is invalidated back to
  ``"unknown"`` with ``revision_mismatch=True``.
* **Redacted/pseudonymized export.** :func:`redact_matrix_export` strips raw
  hostnames and environment labels and ensures environment identifiers stay
  pseudonymized.
* **No custom top-level exception classes.** Validation errors raise standard
  ``ValueError``.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-detection-evidence-matrix/1"
EVALUATOR_VERSION = "detection_evidence_matrix/1.0"
DEFAULT_AS_OF_DATE = "2026-11-15"
DEFAULT_POSITIVE_SCORE_THRESHOLD = 0.5

SOURCE_SYNTHETIC_FIXTURE = "synthetic_offline_fixture"
SOURCE_JSON_INPUT = "matrix_json_input"

STATE_YES = "yes"
STATE_NO = "no"
STATE_UNKNOWN = "unknown"
STATE_NOT_APPLICABLE = "not_applicable"
VALID_STATES: frozenset[str] = frozenset(
    {
        STATE_YES,
        STATE_NO,
        STATE_UNKNOWN,
        STATE_NOT_APPLICABLE,
    }
)

DIMENSION_NAMES: tuple[str, ...] = ("L1", "L2", "L3", "L4", "L5")

FORMAT_SIGMA = "sigma"
FORMAT_SURICATA = "suricata"
FORMAT_YARA = "yara"
VALID_RULE_FORMATS: frozenset[str] = frozenset(
    {
        FORMAT_SIGMA,
        FORMAT_SURICATA,
        FORMAT_YARA,
    }
)

VIEW_ARTIFACT_SCORE_ONLY = "artifact_score_only"
VIEW_SCORE_PLUS_DECLARED_PREREQS = "score_plus_declared_prereqs"
VIEW_DATED_EVIDENCE_MATRIX = "dated_evidence_matrix"
VIEW_NAMES: tuple[str, ...] = (
    VIEW_ARTIFACT_SCORE_ONLY,
    VIEW_SCORE_PLUS_DECLARED_PREREQS,
    VIEW_DATED_EVIDENCE_MATRIX,
)

ABLATION_NO_EXPIRATION_CHECK = "no_expiration_check"
ABLATION_NO_DEDUP = "no_dedup"
ABLATION_NO_INVENTORY = "no_inventory"
ABLATION_NAMES: tuple[str, ...] = (
    ABLATION_NO_EXPIRATION_CHECK,
    ABLATION_NO_DEDUP,
    ABLATION_NO_INVENTORY,
)

MEASURABLE = "measurable"
NOT_MEASURABLE = "not_measurable"

_PSEUDONYM_RE = re.compile(r"^env-[a-z0-9][a-z0-9-]*$")
_SENSITIVE_EXPORT_KEYS: frozenset[str] = frozenset(
    {
        "raw_hostname",
        "raw_env_label",
        "hostname",
        "host",
        "fqdn",
        "env_label",
        "environment_name",
        "ip_address",
        "username",
    }
)

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Synthetic offline fixtures only (real_env_connected=False, "
    "real_llm_executed=False): validates matrix semantics, invariants, "
    "views, and ablations rather than live detection effectiveness.",
    "Read-only prototype: does not integrate into production pipelines, APIs, "
    "or UI, and preserves existing artifact_coverage_score values unchanged.",
    "ADR-0016, ADR-0025, and ADR-0030 remain unchanged; no scoring rules, "
    "thresholds, or rule-synthesis defaults were altered by #1726.",
    "Redacted export strips raw hostnames and environment labels locally with "
    "zero network calls.",
)


def _require_mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    """Ensure ``value`` is a mapping, raising ``ValueError`` otherwise."""
    if not isinstance(value, Mapping):
        raise ValueError(f"{field_name} must be a JSON object")
    return value


def _require_nonempty_str(value: Any, field_name: str) -> str:
    """Ensure ``value`` is a non-empty string, raising ``ValueError`` otherwise."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value.strip()


def _parse_iso_date(value: Any, field_name: str) -> date:
    """Parse a strict ISO ``YYYY-MM-DD`` date string."""
    raw = _require_nonempty_str(value, field_name)
    try:
        parsed = date.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a valid YYYY-MM-DD date: {raw!r}") from exc
    if parsed.isoformat() != raw:
        raise ValueError(f"{field_name} must use YYYY-MM-DD format: {raw!r}")
    return parsed


def _optional_iso_date(value: Any, field_name: str) -> str | None:
    """Validate an optional ISO ``YYYY-MM-DD`` date string."""
    if value is None:
        return None
    return _parse_iso_date(value, field_name).isoformat()


def _optional_nonnegative_int(value: Any, field_name: str) -> int | None:
    """Validate an optional non-negative integer (rejecting booleans)."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer or null")
    return value


def _optional_bool(value: Any, field_name: str) -> bool | None:
    """Validate an optional boolean."""
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean or null")
    return value


def _optional_str(value: Any, field_name: str) -> str | None:
    """Validate an optional string (normalizing blank strings to ``None``)."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string or null")
    stripped = value.strip()
    return stripped if stripped else None


def _require_bool(value: Any, field_name: str) -> bool:
    """Validate a required boolean."""
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean")
    return value


def _require_state(value: Any, field_name: str) -> str:
    """Validate a dimension state against :data:`VALID_STATES`."""
    state = _require_nonempty_str(value, field_name)
    if state not in VALID_STATES:
        allowed = ", ".join(sorted(VALID_STATES))
        raise ValueError(f"{field_name} must be one of {{{allowed}}}, got {state!r}")
    return state


def _require_score(value: Any, field_name: str) -> float:
    """Validate ``artifact_coverage_score`` as a finite float in ``[0.0, 100.0]``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a number")
    score = float(value)
    if not math.isfinite(score) or score < 0.0 or score > 100.0:
        raise ValueError(f"{field_name} must be a finite number between 0.0 and 100.0")
    return score


def _safe_ratio(numerator: int, denominator: int) -> float | None:
    """Return ``numerator / denominator`` rounded to 6 decimals, or ``None``."""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 6)


def _pseudonymize_env_id(value: str) -> str:
    """Return a stable pseudonymized environment identifier."""
    stripped = value.strip().lower()
    if _PSEUDONYM_RE.match(stripped):
        return stripped
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return f"env-{digest}"


@dataclass(frozen=True)
class DimensionEvidence:
    """Explicit evidence entry for a single independent dimension (L1-L5)."""

    state: str
    justification: str
    evidence_date: str | None = None
    valid_days: int | None = None
    rule_revision_tested: str | None = None
    negative_control_passed: bool | None = None
    positive_detection_passed: bool | None = None
    false_alert_count: int | None = None
    expired: bool = False
    revision_mismatch: bool = False
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Validate dimension state, dates, and numeric fields."""
        _require_state(self.state, "DimensionEvidence.state")
        _require_nonempty_str(self.justification, "DimensionEvidence.justification")
        _optional_iso_date(self.evidence_date, "DimensionEvidence.evidence_date")
        _optional_nonnegative_int(self.valid_days, "DimensionEvidence.valid_days")
        _optional_str(
            self.rule_revision_tested,
            "DimensionEvidence.rule_revision_tested",
        )
        _optional_bool(
            self.negative_control_passed,
            "DimensionEvidence.negative_control_passed",
        )
        _optional_bool(
            self.positive_detection_passed,
            "DimensionEvidence.positive_detection_passed",
        )
        _optional_nonnegative_int(
            self.false_alert_count,
            "DimensionEvidence.false_alert_count",
        )
        _require_bool(self.expired, "DimensionEvidence.expired")
        _require_bool(self.revision_mismatch, "DimensionEvidence.revision_mismatch")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this dimension evidence entry to a JSON-compatible dict."""
        return {
            "state": self.state,
            "justification": self.justification,
            "evidence_date": self.evidence_date,
            "valid_days": self.valid_days,
            "rule_revision_tested": self.rule_revision_tested,
            "negative_control_passed": self.negative_control_passed,
            "positive_detection_passed": self.positive_detection_passed,
            "false_alert_count": self.false_alert_count,
            "expired": self.expired,
            "revision_mismatch": self.revision_mismatch,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class EvidenceRecord:
    """Single detection-evidence record keyed by procedure, rule, revision, env, date."""

    procedure_ref: str
    rule_id: str
    rule_revision: str
    rule_format: str
    pseudonymized_env: str
    as_of_date: str
    artifact_coverage_score: float
    l1: DimensionEvidence
    l2: DimensionEvidence
    l3: DimensionEvidence
    l4: DimensionEvidence
    l5: DimensionEvidence
    attack_id: str | None = None
    duplicate_of: str | None = None
    obsolete: bool = False
    adjudicated_l2: str | None = None
    raw_hostname: str | None = None
    raw_env_label: str | None = None
    source_tag: str = SOURCE_SYNTHETIC_FIXTURE
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Validate record key fields, rule format, score, and adjudication."""
        _require_nonempty_str(self.procedure_ref, "EvidenceRecord.procedure_ref")
        _require_nonempty_str(self.rule_id, "EvidenceRecord.rule_id")
        _require_nonempty_str(self.rule_revision, "EvidenceRecord.rule_revision")
        fmt = _require_nonempty_str(self.rule_format, "EvidenceRecord.rule_format")
        if fmt not in VALID_RULE_FORMATS:
            allowed = ", ".join(sorted(VALID_RULE_FORMATS))
            raise ValueError(f"rule_format must be one of {{{allowed}}}, got {fmt!r}")
        _require_nonempty_str(
            self.pseudonymized_env,
            "EvidenceRecord.pseudonymized_env",
        )
        _parse_iso_date(self.as_of_date, "EvidenceRecord.as_of_date")
        _require_score(
            self.artifact_coverage_score,
            "EvidenceRecord.artifact_coverage_score",
        )
        _require_bool(self.obsolete, "EvidenceRecord.obsolete")
        if self.adjudicated_l2 is not None and self.adjudicated_l2 not in {
            STATE_YES,
            STATE_NO,
        }:
            raise ValueError(
                "EvidenceRecord.adjudicated_l2 must be 'yes', 'no', or null"
            )

    @property
    def key(self) -> tuple[str, str, str, str, str]:
        """Return the canonical 5-tuple record key."""
        return (
            self.procedure_ref,
            self.rule_id,
            self.rule_revision,
            self.pseudonymized_env,
            self.as_of_date,
        )

    def get_dimension(self, name: str) -> DimensionEvidence:
        """Return the :class:`DimensionEvidence` for ``L1``..``L5``."""
        mapping = {
            "L1": self.l1,
            "L2": self.l2,
            "L3": self.l3,
            "L4": self.l4,
            "L5": self.l5,
        }
        if name not in mapping:
            raise ValueError(f"unknown dimension name: {name!r}")
        return mapping[name]

    def dimensions_dict(self) -> dict[str, DimensionEvidence]:
        """Return a fresh dict mapping ``L1``..``L5`` to their evidence entries."""
        return {
            "L1": self.l1,
            "L2": self.l2,
            "L3": self.l3,
            "L4": self.l4,
            "L5": self.l5,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize this evidence record to a JSON-compatible dictionary."""
        return {
            "key": {
                "procedure_ref": self.procedure_ref,
                "rule_id": self.rule_id,
                "rule_revision": self.rule_revision,
                "pseudonymized_env": self.pseudonymized_env,
                "as_of_date": self.as_of_date,
            },
            "procedure_ref": self.procedure_ref,
            "rule_id": self.rule_id,
            "rule_revision": self.rule_revision,
            "rule_format": self.rule_format,
            "pseudonymized_env": self.pseudonymized_env,
            "as_of_date": self.as_of_date,
            "artifact_coverage_score": self.artifact_coverage_score,
            "dimensions": {
                name: self.get_dimension(name).to_dict() for name in DIMENSION_NAMES
            },
            "attack_id": self.attack_id,
            "duplicate_of": self.duplicate_of,
            "obsolete": self.obsolete,
            "adjudicated_l2": self.adjudicated_l2,
            "raw_hostname": self.raw_hostname,
            "raw_env_label": self.raw_env_label,
            "source_tag": self.source_tag,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class ViewMetrics:
    """Computed metrics for a single comparison view or ablation."""

    view_name: str
    kind: str
    record_count: int
    deduped_record_count: int
    procedure_count: int
    positive_prediction_count: int
    contradicted_positive_count: int
    contradicted_positive_rate: float | None
    unsupported_positive_count: int
    unsupported_positive_rate: float | None
    unknown_share_by_dimension: tuple[tuple[str, float | None], ...]
    l2_true_positives: int
    l2_false_positives: int
    l2_false_negatives: int
    l2_precision: float | None
    l2_recall: float | None
    tested_procedure_count: int
    tested_procedure_share: float | None
    demonstrated_detection_count: int
    demonstrated_detection_share: float | None
    positive_detection_count: int
    negative_control_evaluated_count: int
    negative_control_false_alert_count: int
    by_format: tuple[tuple[str, tuple[tuple[str, Any], ...]], ...]
    measurable_flags: tuple[tuple[str, str], ...]

    def unknown_share_map(self) -> dict[str, float | None]:
        """Return ``unknown_share_by_dimension`` as a plain dict."""
        return dict(self.unknown_share_by_dimension)

    def by_format_map(self) -> dict[str, dict[str, Any]]:
        """Return per-format metric breakdowns as nested plain dicts."""
        return {fmt: dict(items) for fmt, items in self.by_format}

    def measurable_map(self) -> dict[str, str]:
        """Return metric measurability flags as a plain dict."""
        return dict(self.measurable_flags)

    def to_dict(self) -> dict[str, Any]:
        """Serialize view metrics to a JSON-compatible dictionary."""
        return {
            "view_name": self.view_name,
            "kind": self.kind,
            "record_count": self.record_count,
            "deduped_record_count": self.deduped_record_count,
            "procedure_count": self.procedure_count,
            "positive_prediction_count": self.positive_prediction_count,
            "contradicted_positive_count": self.contradicted_positive_count,
            "contradicted_positive_rate": self.contradicted_positive_rate,
            "unsupported_positive_count": self.unsupported_positive_count,
            "unsupported_positive_rate": self.unsupported_positive_rate,
            "unknown_share_by_dimension": self.unknown_share_map(),
            "l2_true_positives": self.l2_true_positives,
            "l2_false_positives": self.l2_false_positives,
            "l2_false_negatives": self.l2_false_negatives,
            "l2_precision": self.l2_precision,
            "l2_recall": self.l2_recall,
            "tested_procedure_count": self.tested_procedure_count,
            "tested_procedure_share": self.tested_procedure_share,
            "demonstrated_detection_count": self.demonstrated_detection_count,
            "demonstrated_detection_share": self.demonstrated_detection_share,
            "positive_detection_count": self.positive_detection_count,
            "negative_control_evaluated_count": self.negative_control_evaluated_count,
            "negative_control_false_alert_count": (
                self.negative_control_false_alert_count
            ),
            "by_format": self.by_format_map(),
            "measurable_flags": self.measurable_map(),
        }


@dataclass(frozen=True)
class MatrixEvaluationResult:
    """Complete offline evaluation result for the L1-L5 evidence matrix."""

    schema_version: str
    evaluator_version: str
    source: str
    as_of_date: str
    positive_score_threshold: float
    real_env_connected: bool
    real_llm_executed: bool
    records: tuple[EvidenceRecord, ...]
    views: tuple[ViewMetrics, ...]
    ablations: tuple[ViewMetrics, ...]
    format_counts: tuple[tuple[str, int], ...]
    limitations: tuple[str, ...]

    def get_view(self, name: str) -> ViewMetrics:
        """Return computed metrics for a named comparison view."""
        for view in self.views:
            if view.view_name == name:
                return view
        raise ValueError(f"unknown view: {name!r}")

    def get_ablation(self, name: str) -> ViewMetrics:
        """Return computed metrics for a named ablation."""
        for ablation in self.ablations:
            if ablation.view_name == name:
                return ablation
        raise ValueError(f"unknown ablation: {name!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full matrix evaluation result to a JSON-compatible dict."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "source": self.source,
            "as_of_date": self.as_of_date,
            "positive_score_threshold": self.positive_score_threshold,
            "real_env_connected": self.real_env_connected,
            "real_llm_executed": self.real_llm_executed,
            "format_counts": dict(self.format_counts),
            "records": [record.to_dict() for record in self.records],
            "views": {view.view_name: view.to_dict() for view in self.views},
            "ablations": {
                ablation.view_name: ablation.to_dict() for ablation in self.ablations
            },
            "limitations": list(self.limitations),
        }


def evaluate_dimension_effective(
    dim: DimensionEvidence,
    dimension_name: str,
    *,
    rule_revision: str,
    as_of_date: str,
    check_expiration: bool = True,
    check_revision: bool = True,
) -> DimensionEvidence:
    """Apply expiration and L5 revision-mismatch invariants to one dimension.

    Never infers a dimension from any other dimension, and never conflates
    ``"unknown"`` with ``"no"``.
    """
    as_of = _parse_iso_date(as_of_date, "as_of_date")
    state = dim.state
    expired = dim.expired
    revision_mismatch = dim.revision_mismatch
    notes = list(dim.notes)

    if check_expiration and dim.evidence_date is not None and dim.valid_days is not None:
        ev_date = _parse_iso_date(dim.evidence_date, f"{dimension_name}.evidence_date")
        age_days = (as_of - ev_date).days
        if age_days > dim.valid_days:
            if state != STATE_UNKNOWN:
                notes.append(
                    f"expired: original_state={state}, age_days={age_days}, "
                    f"valid_days={dim.valid_days}"
                )
            state = STATE_UNKNOWN
            expired = True

    if (
        check_revision
        and dimension_name == "L5"
        and dim.state in {STATE_YES, STATE_NO}
        and dim.rule_revision_tested != rule_revision
    ):
        notes.append(
            f"revision_mismatch: tested={dim.rule_revision_tested!r}, "
            f"current={rule_revision!r}, original_state={dim.state}"
        )
        state = STATE_UNKNOWN
        revision_mismatch = True

    return DimensionEvidence(
        state=state,
        justification=dim.justification,
        evidence_date=dim.evidence_date,
        valid_days=dim.valid_days,
        rule_revision_tested=dim.rule_revision_tested,
        negative_control_passed=dim.negative_control_passed,
        positive_detection_passed=dim.positive_detection_passed,
        false_alert_count=dim.false_alert_count,
        expired=expired,
        revision_mismatch=revision_mismatch,
        notes=tuple(notes),
    )


def apply_record_invariants(
    record: EvidenceRecord,
    *,
    as_of_date: str | None = None,
    check_expiration: bool = True,
    check_revision: bool = True,
) -> EvidenceRecord:
    """Return a copy of ``record`` with L1-L5 invariants applied.

    Preserves ``artifact_coverage_score`` strictly unchanged and keeps every
    dimension strictly independent.
    """
    effective_as_of = as_of_date if as_of_date is not None else record.as_of_date
    _parse_iso_date(effective_as_of, "as_of_date")
    return EvidenceRecord(
        procedure_ref=record.procedure_ref,
        rule_id=record.rule_id,
        rule_revision=record.rule_revision,
        rule_format=record.rule_format,
        pseudonymized_env=record.pseudonymized_env,
        as_of_date=effective_as_of,
        artifact_coverage_score=record.artifact_coverage_score,
        l1=evaluate_dimension_effective(
            record.l1,
            "L1",
            rule_revision=record.rule_revision,
            as_of_date=effective_as_of,
            check_expiration=check_expiration,
            check_revision=check_revision,
        ),
        l2=evaluate_dimension_effective(
            record.l2,
            "L2",
            rule_revision=record.rule_revision,
            as_of_date=effective_as_of,
            check_expiration=check_expiration,
            check_revision=check_revision,
        ),
        l3=evaluate_dimension_effective(
            record.l3,
            "L3",
            rule_revision=record.rule_revision,
            as_of_date=effective_as_of,
            check_expiration=check_expiration,
            check_revision=check_revision,
        ),
        l4=evaluate_dimension_effective(
            record.l4,
            "L4",
            rule_revision=record.rule_revision,
            as_of_date=effective_as_of,
            check_expiration=check_expiration,
            check_revision=check_revision,
        ),
        l5=evaluate_dimension_effective(
            record.l5,
            "L5",
            rule_revision=record.rule_revision,
            as_of_date=effective_as_of,
            check_expiration=check_expiration,
            check_revision=check_revision,
        ),
        attack_id=record.attack_id,
        duplicate_of=record.duplicate_of,
        obsolete=record.obsolete,
        adjudicated_l2=record.adjudicated_l2,
        raw_hostname=record.raw_hostname,
        raw_env_label=record.raw_env_label,
        source_tag=record.source_tag,
        notes=record.notes,
    )


def _deduplicate_records(records: Sequence[EvidenceRecord]) -> tuple[EvidenceRecord, ...]:
    """Filter duplicate/obsolete rules and collapse repeated identity keys."""
    kept: dict[tuple[str, str, str, str], EvidenceRecord] = {}
    for record in records:
        if record.obsolete or record.duplicate_of is not None:
            continue
        identity = (
            record.procedure_ref,
            record.rule_id,
            record.rule_revision,
            record.pseudonymized_env,
        )
        existing = kept.get(identity)
        if existing is None or record.as_of_date > existing.as_of_date:
            kept[identity] = record
    return tuple(kept.values())


def _is_l5_demonstrated_positive(l5: DimensionEvidence) -> bool:
    """Return True when ``L5`` is a valid positive detection with no failed control."""
    return (
        l5.state == STATE_YES
        and not l5.expired
        and not l5.revision_mismatch
        and l5.positive_detection_passed is not False
        and l5.negative_control_passed is not False
    )


def _false_alert_count_for(l5: DimensionEvidence) -> int:
    """Return negative-control false-alert count for an ``L5`` entry."""
    explicit = l5.false_alert_count or 0
    if l5.negative_control_passed is False:
        return max(explicit, 1)
    return explicit


def _mask_inventory(record: EvidenceRecord) -> EvidenceRecord:
    """Replace ``L4`` with ``unknown`` for the ``no_inventory`` ablation."""
    masked_l4 = DimensionEvidence(
        state=STATE_UNKNOWN,
        justification="masked by no_inventory ablation",
        notes=("ablation:no_inventory",),
    )
    return EvidenceRecord(
        procedure_ref=record.procedure_ref,
        rule_id=record.rule_id,
        rule_revision=record.rule_revision,
        rule_format=record.rule_format,
        pseudonymized_env=record.pseudonymized_env,
        as_of_date=record.as_of_date,
        artifact_coverage_score=record.artifact_coverage_score,
        l1=record.l1,
        l2=record.l2,
        l3=record.l3,
        l4=masked_l4,
        l5=record.l5,
        attack_id=record.attack_id,
        duplicate_of=record.duplicate_of,
        obsolete=record.obsolete,
        adjudicated_l2=record.adjudicated_l2,
        raw_hostname=record.raw_hostname,
        raw_env_label=record.raw_env_label,
        source_tag=record.source_tag,
        notes=record.notes,
    )


def _predict_positive(
    record: EvidenceRecord,
    view_name: str,
    threshold: float,
) -> bool:
    """Evaluate whether ``view_name`` emits a positive detection claim."""
    if view_name == VIEW_ARTIFACT_SCORE_ONLY:
        return record.artifact_coverage_score >= threshold
    if view_name == VIEW_SCORE_PLUS_DECLARED_PREREQS:
        return (
            record.artifact_coverage_score >= threshold
            and record.l3.state == STATE_YES
        )
    if view_name == ABLATION_NO_INVENTORY:
        return (
            record.l2.state == STATE_YES
            and record.l3.state == STATE_YES
            and _is_l5_demonstrated_positive(record.l5)
        )
    return (
        record.l2.state == STATE_YES
        and record.l3.state == STATE_YES
        and record.l4.state == STATE_YES
        and _is_l5_demonstrated_positive(record.l5)
    )


def _compute_view_metrics(
    *,
    view_name: str,
    kind: str,
    raw_records: Sequence[EvidenceRecord],
    truth_records: Sequence[EvidenceRecord],
    as_of_date: str,
    positive_score_threshold: float,
    check_expiration: bool,
    dedup: bool,
    mask_inventory: bool,
) -> ViewMetrics:
    """Compute all metrics for one view or ablation over ``raw_records``."""
    view_records = [
        apply_record_invariants(
            rec,
            as_of_date=as_of_date,
            check_expiration=check_expiration,
            check_revision=True,
        )
        for rec in raw_records
    ]
    if mask_inventory:
        view_records = [_mask_inventory(rec) for rec in view_records]

    truth_by_key = {rec.key: rec for rec in truth_records}
    if dedup:
        active_records = list(_deduplicate_records(view_records))
    else:
        active_records = view_records

    procedures = {rec.procedure_ref for rec in active_records}
    procedure_count = len(procedures)

    pos_count = 0
    contradicted_count = 0
    unsupported_count = 0
    l2_tp = 0
    l2_fp = 0
    l2_fn = 0
    pos_detection_count = 0
    neg_ctrl_eval_count = 0
    neg_ctrl_false_alerts = 0
    tested_procedures: set[str] = set()
    demonstrated_procedures: set[str] = set()

    format_buckets: dict[str, dict[str, int]] = {}

    for rec in active_records:
        truth = truth_by_key.get(rec.key, rec)
        predicted = _predict_positive(rec, view_name, positive_score_threshold)
        bucket = format_buckets.setdefault(
            rec.rule_format,
            {
                "record_count": 0,
                "positive_prediction_count": 0,
                "contradicted_positive_count": 0,
                "unsupported_positive_count": 0,
                "demonstrated_detection_count": 0,
                "negative_control_false_alert_count": 0,
            },
        )
        bucket["record_count"] += 1

        if predicted:
            pos_count += 1
            bucket["positive_prediction_count"] += 1
            is_contradicted = (
                truth.l2.state == STATE_NO
                or truth.l3.state == STATE_NO
                or truth.l4.state == STATE_NO
                or truth.l5.state == STATE_NO
                or truth.l5.negative_control_passed is False
            )
            if is_contradicted:
                contradicted_count += 1
                bucket["contradicted_positive_count"] += 1
            else:
                has_unknown = any(
                    truth.get_dimension(name).state == STATE_UNKNOWN
                    for name in ("L2", "L3", "L4", "L5")
                )
                l5_incomplete = (
                    truth.l5.state == STATE_YES
                    and truth.l5.negative_control_passed is None
                )
                if has_unknown or l5_incomplete:
                    unsupported_count += 1
                    bucket["unsupported_positive_count"] += 1

        if truth.adjudicated_l2 is not None:
            l2_pred = (
                predicted
                if view_name
                in {VIEW_ARTIFACT_SCORE_ONLY, VIEW_SCORE_PLUS_DECLARED_PREREQS}
                else rec.l2.state == STATE_YES
            )
            if l2_pred and truth.adjudicated_l2 == STATE_YES:
                l2_tp += 1
            elif l2_pred and truth.adjudicated_l2 == STATE_NO:
                l2_fp += 1
            elif not l2_pred and truth.adjudicated_l2 == STATE_YES:
                l2_fn += 1

        if rec.l5.state in {STATE_YES, STATE_NO}:
            tested_procedures.add(rec.procedure_ref)
        if _is_l5_demonstrated_positive(rec.l5):
            demonstrated_procedures.add(rec.procedure_ref)
            pos_detection_count += 1
            bucket["demonstrated_detection_count"] += 1
        if rec.l5.negative_control_passed is not None:
            neg_ctrl_eval_count += 1
        fa_count = _false_alert_count_for(rec.l5)
        neg_ctrl_false_alerts += fa_count
        bucket["negative_control_false_alert_count"] += fa_count

    unknown_shares: list[tuple[str, float | None]] = []
    measurable_flags: dict[str, str] = {}
    for name in DIMENSION_NAMES:
        applicable = [
            rec for rec in active_records if rec.get_dimension(name).state != STATE_NOT_APPLICABLE
        ]
        unknown_cnt = sum(
            1 for rec in applicable if rec.get_dimension(name).state == STATE_UNKNOWN
        )
        share = _safe_ratio(unknown_cnt, len(applicable))
        unknown_shares.append((name, share))
        measurable_flags[f"unknown_share_{name}"] = (
            MEASURABLE if share is not None else NOT_MEASURABLE
        )

    contradicted_rate = _safe_ratio(contradicted_count, pos_count)
    unsupported_rate = _safe_ratio(unsupported_count, pos_count)
    l2_precision = _safe_ratio(l2_tp, l2_tp + l2_fp)
    l2_recall = _safe_ratio(l2_tp, l2_tp + l2_fn)
    tested_share = _safe_ratio(len(tested_procedures), procedure_count)
    demonstrated_share = _safe_ratio(len(demonstrated_procedures), procedure_count)

    measurable_flags.update(
        {
            "contradicted_positive_rate": (
                MEASURABLE if contradicted_rate is not None else NOT_MEASURABLE
            ),
            "unsupported_positive_rate": (
                MEASURABLE if unsupported_rate is not None else NOT_MEASURABLE
            ),
            "l2_precision": MEASURABLE if l2_precision is not None else NOT_MEASURABLE,
            "l2_recall": MEASURABLE if l2_recall is not None else NOT_MEASURABLE,
            "tested_procedure_share": (
                MEASURABLE if tested_share is not None else NOT_MEASURABLE
            ),
            "demonstrated_detection_share": (
                MEASURABLE if demonstrated_share is not None else NOT_MEASURABLE
            ),
        }
    )

    by_format = tuple(
        (fmt, tuple(sorted(counts.items())))
        for fmt, counts in sorted(format_buckets.items())
    )

    return ViewMetrics(
        view_name=view_name,
        kind=kind,
        record_count=len(view_records),
        deduped_record_count=len(active_records),
        procedure_count=procedure_count,
        positive_prediction_count=pos_count,
        contradicted_positive_count=contradicted_count,
        contradicted_positive_rate=contradicted_rate,
        unsupported_positive_count=unsupported_count,
        unsupported_positive_rate=unsupported_rate,
        unknown_share_by_dimension=tuple(unknown_shares),
        l2_true_positives=l2_tp,
        l2_false_positives=l2_fp,
        l2_false_negatives=l2_fn,
        l2_precision=l2_precision,
        l2_recall=l2_recall,
        tested_procedure_count=len(tested_procedures),
        tested_procedure_share=tested_share,
        demonstrated_detection_count=len(demonstrated_procedures),
        demonstrated_detection_share=demonstrated_share,
        positive_detection_count=pos_detection_count,
        negative_control_evaluated_count=neg_ctrl_eval_count,
        negative_control_false_alert_count=neg_ctrl_false_alerts,
        by_format=by_format,
        measurable_flags=tuple(sorted(measurable_flags.items())),
    )


def evaluate_evidence_matrix(
    records: Sequence[EvidenceRecord],
    *,
    as_of_date: str | None = None,
    source: str = SOURCE_SYNTHETIC_FIXTURE,
    positive_score_threshold: float = DEFAULT_POSITIVE_SCORE_THRESHOLD,
    real_env_connected: bool = False,
    real_llm_executed: bool = False,
) -> MatrixEvaluationResult:
    """Evaluate L1-L5 evidence records across all 3 views and 3 ablations."""
    _require_score(positive_score_threshold, "positive_score_threshold")
    if as_of_date is not None:
        effective_as_of = _parse_iso_date(as_of_date, "as_of_date").isoformat()
    elif records:
        effective_as_of = records[0].as_of_date
    else:
        effective_as_of = DEFAULT_AS_OF_DATE

    effective_records = tuple(
        apply_record_invariants(
            rec,
            as_of_date=effective_as_of,
            check_expiration=True,
            check_revision=True,
        )
        for rec in records
    )

    views = tuple(
        _compute_view_metrics(
            view_name=view_name,
            kind="view",
            raw_records=records,
            truth_records=effective_records,
            as_of_date=effective_as_of,
            positive_score_threshold=positive_score_threshold,
            check_expiration=True,
            dedup=True,
            mask_inventory=False,
        )
        for view_name in VIEW_NAMES
    )

    ablation_specs = (
        (ABLATION_NO_EXPIRATION_CHECK, False, True, False),
        (ABLATION_NO_DEDUP, True, False, False),
        (ABLATION_NO_INVENTORY, True, True, True),
    )
    ablations = tuple(
        _compute_view_metrics(
            view_name=name,
            kind="ablation",
            raw_records=records,
            truth_records=effective_records,
            as_of_date=effective_as_of,
            positive_score_threshold=positive_score_threshold,
            check_expiration=check_exp,
            dedup=dedup,
            mask_inventory=mask_inv,
        )
        for name, check_exp, dedup, mask_inv in ablation_specs
    )

    counts: dict[str, int] = {}
    for rec in effective_records:
        counts[rec.rule_format] = counts.get(rec.rule_format, 0) + 1

    return MatrixEvaluationResult(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        source=source,
        as_of_date=effective_as_of,
        positive_score_threshold=positive_score_threshold,
        real_env_connected=real_env_connected,
        real_llm_executed=real_llm_executed,
        records=effective_records,
        views=views,
        ablations=ablations,
        format_counts=tuple(sorted(counts.items())),
        limitations=DEFAULT_LIMITATIONS,
    )


def _redact_mapping(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively strip sensitive keys and pseudonymize environment IDs."""
    cleaned: dict[str, Any] = {}
    for key, value in payload.items():
        if key in _SENSITIVE_EXPORT_KEYS:
            continue
        if key == "pseudonymized_env" and isinstance(value, str):
            cleaned[key] = _pseudonymize_env_id(value)
        elif isinstance(value, Mapping):
            cleaned[key] = _redact_mapping(value)
        elif isinstance(value, list):
            cleaned[key] = [
                _redact_mapping(item) if isinstance(item, Mapping) else item
                for item in value
            ]
        else:
            cleaned[key] = value
    return cleaned


def redact_matrix_export(
    result: MatrixEvaluationResult | Mapping[str, Any],
) -> dict[str, Any]:
    """Return a redacted, pseudonymized JSON-compatible export dictionary.

    Strips raw hostnames and environment labels locally with zero network calls.
    """
    raw = result.to_dict() if isinstance(result, MatrixEvaluationResult) else result
    redacted = _redact_mapping(raw)
    redacted["redacted_export"] = True
    return redacted


def _parse_dimension(raw: Any, field_name: str) -> DimensionEvidence:
    """Parse one :class:`DimensionEvidence` entry from a JSON mapping."""
    data = _require_mapping(raw, field_name)
    notes_raw = data.get("notes", ())
    if not isinstance(notes_raw, list) or not all(
        isinstance(item, str) for item in notes_raw
    ):
        raise ValueError(f"{field_name}.notes must be a list of strings")
    return DimensionEvidence(
        state=_require_state(data.get("state"), f"{field_name}.state"),
        justification=_require_nonempty_str(
            data.get("justification"),
            f"{field_name}.justification",
        ),
        evidence_date=_optional_iso_date(
            data.get("evidence_date"),
            f"{field_name}.evidence_date",
        ),
        valid_days=_optional_nonnegative_int(
            data.get("valid_days"),
            f"{field_name}.valid_days",
        ),
        rule_revision_tested=_optional_str(
            data.get("rule_revision_tested"),
            f"{field_name}.rule_revision_tested",
        ),
        negative_control_passed=_optional_bool(
            data.get("negative_control_passed"),
            f"{field_name}.negative_control_passed",
        ),
        positive_detection_passed=_optional_bool(
            data.get("positive_detection_passed"),
            f"{field_name}.positive_detection_passed",
        ),
        false_alert_count=_optional_nonnegative_int(
            data.get("false_alert_count"),
            f"{field_name}.false_alert_count",
        ),
        expired=_require_bool(data.get("expired", False), f"{field_name}.expired"),
        revision_mismatch=_require_bool(
            data.get("revision_mismatch", False),
            f"{field_name}.revision_mismatch",
        ),
        notes=tuple(notes_raw),
    )


def _parse_record(raw: Any, index: int, default_as_of: str) -> EvidenceRecord:
    """Parse one :class:`EvidenceRecord` from a JSON mapping."""
    prefix = f"records[{index}]"
    data = _require_mapping(raw, prefix)
    dims = _require_mapping(data.get("dimensions"), f"{prefix}.dimensions")
    expected_dims = set(DIMENSION_NAMES)
    actual_dims = set(dims.keys())
    if actual_dims != expected_dims:
        raise ValueError(
            f"{prefix}.dimensions must contain exact keys {sorted(expected_dims)}, "
            f"got {sorted(actual_dims)}"
        )
    notes_raw = data.get("notes", ())
    if not isinstance(notes_raw, list) or not all(
        isinstance(item, str) for item in notes_raw
    ):
        raise ValueError(f"{prefix}.notes must be a list of strings")

    return EvidenceRecord(
        procedure_ref=_require_nonempty_str(
            data.get("procedure_ref"),
            f"{prefix}.procedure_ref",
        ),
        rule_id=_require_nonempty_str(data.get("rule_id"), f"{prefix}.rule_id"),
        rule_revision=_require_nonempty_str(
            data.get("rule_revision"),
            f"{prefix}.rule_revision",
        ),
        rule_format=_require_nonempty_str(
            data.get("rule_format"),
            f"{prefix}.rule_format",
        ),
        pseudonymized_env=_require_nonempty_str(
            data.get("pseudonymized_env"),
            f"{prefix}.pseudonymized_env",
        ),
        as_of_date=_parse_iso_date(
            data.get("as_of_date", default_as_of),
            f"{prefix}.as_of_date",
        ).isoformat(),
        artifact_coverage_score=_require_score(
            data.get("artifact_coverage_score"),
            f"{prefix}.artifact_coverage_score",
        ),
        l1=_parse_dimension(dims["L1"], f"{prefix}.dimensions.L1"),
        l2=_parse_dimension(dims["L2"], f"{prefix}.dimensions.L2"),
        l3=_parse_dimension(dims["L3"], f"{prefix}.dimensions.L3"),
        l4=_parse_dimension(dims["L4"], f"{prefix}.dimensions.L4"),
        l5=_parse_dimension(dims["L5"], f"{prefix}.dimensions.L5"),
        attack_id=_optional_str(data.get("attack_id"), f"{prefix}.attack_id"),
        duplicate_of=_optional_str(data.get("duplicate_of"), f"{prefix}.duplicate_of"),
        obsolete=_require_bool(data.get("obsolete", False), f"{prefix}.obsolete"),
        adjudicated_l2=_optional_str(
            data.get("adjudicated_l2"),
            f"{prefix}.adjudicated_l2",
        ),
        raw_hostname=_optional_str(data.get("raw_hostname"), f"{prefix}.raw_hostname"),
        raw_env_label=_optional_str(
            data.get("raw_env_label"),
            f"{prefix}.raw_env_label",
        ),
        source_tag=_optional_str(data.get("source_tag"), f"{prefix}.source_tag")
        or SOURCE_JSON_INPUT,
        notes=tuple(notes_raw),
    )


def load_detection_matrix_input(
    path: str | Path,
) -> tuple[tuple[EvidenceRecord, ...], str, bool, bool]:
    """Load and validate detection evidence records from a JSON file.

    Returns ``(records, as_of_date, real_env_connected, real_llm_executed)``.
    """
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    raw_records: Any
    if isinstance(payload, list):
        default_as_of = DEFAULT_AS_OF_DATE
        raw_records = payload
        real_env_connected = False
        real_llm_executed = False
    else:
        obj = _require_mapping(payload, "input")
        default_as_of = (
            _parse_iso_date(obj["as_of_date"], "input.as_of_date").isoformat()
            if "as_of_date" in obj and obj["as_of_date"] is not None
            else DEFAULT_AS_OF_DATE
        )
        raw_records = obj.get("records")
        if not isinstance(raw_records, list):
            raise ValueError("input.records must be a JSON array")
        real_env_connected = _require_bool(
            obj.get("real_env_connected", False),
            "input.real_env_connected",
        )
        real_llm_executed = _require_bool(
            obj.get("real_llm_executed", False),
            "input.real_llm_executed",
        )

    records = tuple(
        _parse_record(item, idx, default_as_of)
        for idx, item in enumerate(raw_records)
    )
    return records, default_as_of, real_env_connected, real_llm_executed


def build_synthetic_detection_fixtures(
    as_of_date: str = DEFAULT_AS_OF_DATE,
) -> tuple[EvidenceRecord, ...]:
    """Build synthetic offline fixtures covering all #1726 scenarios and formats.

    Always offline (``real_env_connected=False``, ``real_llm_executed=False``).
    Covers attested L5 pass with negative control, L1=yes/L2=no mismatch,
    L2=yes without L1 tag, absent log source/field, inactive rule, expired
    evidence, revision-changed rule invalidating prior L5, duplicate/obsolete
    rules, L4 active with unknown L5, and Sigma/Suricata/YARA samples.
    """
    as_of = _parse_iso_date(as_of_date, "as_of_date").isoformat()
    return (
        # 1. Sigma: attested L5 pass with negative control
        EvidenceRecord(
            procedure_ref="proc-win-ps-encoded",
            rule_id="sig-001",
            rule_revision="rev-3",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-01",
            as_of_date=as_of,
            artifact_coverage_score=0.92,
            attack_id="T1059.001",
            adjudicated_l2=STATE_YES,
            raw_hostname="lab-win10-01.internal.example",
            raw_env_label="staging-corp-a",
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1059.001", "2026-10-20", 180),
            l2=DimensionEvidence(STATE_YES, "Matches encoded PowerShell invocation", "2026-10-20", 180),
            l3=DimensionEvidence(STATE_YES, "Windows Security 4688 and CommandLine available", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Rule active in SIEM rulepack v2026.11", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_YES,
                "Controlled lab replay detected encoded execution",
                "2026-11-05",
                60,
                rule_revision_tested="rev-3",
                negative_control_passed=True,
                positive_detection_passed=True,
                false_alert_count=0,
            ),
        ),
        # 2. Sigma: L1=yes / L2=no procedure mismatch
        EvidenceRecord(
            procedure_ref="proc-win-wmi-exec",
            rule_id="sig-002",
            rule_revision="rev-1",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-01",
            as_of_date=as_of,
            artifact_coverage_score=0.78,
            attack_id="T1047",
            adjudicated_l2=STATE_NO,
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1047", "2026-10-15", 180),
            l2=DimensionEvidence(STATE_NO, "Rule inspects MOF compile, not wmic process spawn", "2026-10-18", 180),
            l3=DimensionEvidence(STATE_YES, "Sysmon Event ID 1 present", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Rule active in SIEM", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_NO,
                "Controlled lab replay did not fire rule",
                "2026-11-04",
                60,
                rule_revision_tested="rev-1",
                negative_control_passed=True,
                positive_detection_passed=False,
                false_alert_count=0,
            ),
        ),
        # 3. Sigma: L2=yes without L1 tag
        EvidenceRecord(
            procedure_ref="proc-win-certutil-dl",
            rule_id="sig-003",
            rule_revision="rev-2",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-01",
            as_of_date=as_of,
            artifact_coverage_score=0.45,
            attack_id=None,
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_NO, "Rule carries no ATT&CK technique tag", "2026-10-22", 180),
            l2=DimensionEvidence(STATE_YES, "Detects certutil urlcache download syntax", "2026-10-22", 180),
            l3=DimensionEvidence(STATE_YES, "Process creation CommandLine indexed", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Rule active in SIEM", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_YES,
                "Lab replay triggered alert with clean negative control",
                "2026-11-06",
                60,
                rule_revision_tested="rev-2",
                negative_control_passed=True,
                positive_detection_passed=True,
                false_alert_count=0,
            ),
        ),
        # 4. Sigma: absent log source / unavailable field
        EvidenceRecord(
            procedure_ref="proc-win-lsass-dump",
            rule_id="sig-004",
            rule_revision="rev-1",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-02",
            as_of_date=as_of,
            artifact_coverage_score=0.81,
            attack_id="T1003.001",
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1003.001", "2026-10-12", 180),
            l2=DimensionEvidence(STATE_YES, "Matches Sysmon Event 10 GrantedAccess mask", "2026-10-12", 180),
            l3=DimensionEvidence(STATE_NO, "Sysmon Event ID 10 not collected in env-lab-02", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Rule deployed in SIEM", "2026-11-10", 30),
            l5=DimensionEvidence(STATE_UNKNOWN, "Not tested due to missing Event ID 10 telemetry"),
        ),
        # 5. Sigma: inactive rule
        EvidenceRecord(
            procedure_ref="proc-win-schtask-persist",
            rule_id="sig-005",
            rule_revision="rev-4",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-01",
            as_of_date=as_of,
            artifact_coverage_score=0.74,
            attack_id="T1053.005",
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1053.005", "2026-10-12", 180),
            l2=DimensionEvidence(STATE_YES, "Matches schtasks /create XML pattern", "2026-10-12", 180),
            l3=DimensionEvidence(STATE_YES, "Windows Security 4698 collected", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_NO, "Rule staged in repository but disabled in SIEM", "2026-11-10", 30),
            l5=DimensionEvidence(STATE_UNKNOWN, "No L5 test executed; never inferred from L4"),
        ),
        # 6. Sigma: expired evidence
        EvidenceRecord(
            procedure_ref="proc-win-rundll-proxy",
            rule_id="sig-006",
            rule_revision="rev-2",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-01",
            as_of_date=as_of,
            artifact_coverage_score=0.84,
            attack_id="T1218.011",
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1218.011", "2026-10-10", 180),
            l2=DimensionEvidence(STATE_YES, "Matches rundll32 ordinal execution", "2026-10-10", 180),
            l3=DimensionEvidence(STATE_YES, "Process creation telemetry available", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Rule active in SIEM", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_YES,
                "Prior lab test outside validity window",
                "2026-06-01",
                90,
                rule_revision_tested="rev-2",
                negative_control_passed=True,
                positive_detection_passed=True,
                false_alert_count=0,
            ),
        ),
        # 7. Sigma: revision-changed rule invalidating prior L5
        EvidenceRecord(
            procedure_ref="proc-win-reg-runkey",
            rule_id="sig-007",
            rule_revision="rev-2",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-01",
            as_of_date=as_of,
            artifact_coverage_score=0.80,
            attack_id="T1547.001",
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1547.001", "2026-10-15", 180),
            l2=DimensionEvidence(STATE_YES, "Matches HKCU Run key modification", "2026-10-15", 180),
            l3=DimensionEvidence(STATE_YES, "Sysmon Event ID 13 enabled", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "rev-2 active in SIEM", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_YES,
                "Attested only on earlier revision rev-1",
                "2026-11-02",
                60,
                rule_revision_tested="rev-1",
                negative_control_passed=True,
                positive_detection_passed=True,
                false_alert_count=0,
            ),
        ),
        # 8. Sigma: duplicate rule
        EvidenceRecord(
            procedure_ref="proc-win-ps-encoded",
            rule_id="sig-001-dup",
            rule_revision="rev-3",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-01",
            as_of_date=as_of,
            artifact_coverage_score=0.90,
            attack_id="T1059.001",
            duplicate_of="sig-001",
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_YES, "Duplicate copy of sig-001", "2026-10-20", 180),
            l2=DimensionEvidence(STATE_YES, "Same logic as sig-001", "2026-10-20", 180),
            l3=DimensionEvidence(STATE_YES, "Windows Security 4688 available", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Duplicate rule also deployed", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_YES,
                "Duplicate replay pass",
                "2026-11-05",
                60,
                rule_revision_tested="rev-3",
                negative_control_passed=True,
                positive_detection_passed=True,
                false_alert_count=0,
            ),
        ),
        # 9. Sigma: obsolete rule
        EvidenceRecord(
            procedure_ref="proc-win-old-macro",
            rule_id="sig-008-old",
            rule_revision="rev-0",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-01",
            as_of_date=as_of,
            artifact_coverage_score=0.62,
            attack_id="T1204.002",
            obsolete=True,
            adjudicated_l2=STATE_NO,
            l1=DimensionEvidence(STATE_YES, "Legacy ATT&CK tag T1204.002", "2026-09-01", 180),
            l2=DimensionEvidence(STATE_NO, "Superseded Office macro heuristic", "2026-09-01", 180),
            l3=DimensionEvidence(STATE_YES, "Process logs present", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_NO, "Deprecated rule retired", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_NO,
                "Legacy test failed to detect modern variant",
                "2026-11-01",
                60,
                rule_revision_tested="rev-0",
                negative_control_passed=True,
                positive_detection_passed=False,
                false_alert_count=0,
            ),
        ),
        # 10. Sigma: active L4 with unknown L5 (no inference check)
        EvidenceRecord(
            procedure_ref="proc-win-bitsadmin",
            rule_id="sig-009",
            rule_revision="rev-1",
            rule_format=FORMAT_SIGMA,
            pseudonymized_env="env-lab-01",
            as_of_date=as_of,
            artifact_coverage_score=0.76,
            attack_id="T1197",
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1197", "2026-10-20", 180),
            l2=DimensionEvidence(STATE_YES, "Matches bitsadmin /transfer", "2026-10-20", 180),
            l3=DimensionEvidence(STATE_YES, "CommandLine telemetry present", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Active in SIEM inventory", "2026-11-10", 30),
            l5=DimensionEvidence(STATE_UNKNOWN, "Awaiting scheduled lab attestation"),
        ),
        # 11. Suricata: attested L5 pass with negative control
        EvidenceRecord(
            procedure_ref="proc-net-dns-tunnel",
            rule_id="sur-101",
            rule_revision="sid-rev-5",
            rule_format=FORMAT_SURICATA,
            pseudonymized_env="env-lab-net-01",
            as_of_date=as_of,
            artifact_coverage_score=0.88,
            attack_id="T1071.004",
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1071.004", "2026-10-25", 180),
            l2=DimensionEvidence(STATE_YES, "Matches high-entropy DNS TXT query burst", "2026-10-25", 180),
            l3=DimensionEvidence(STATE_YES, "DNS sensor tap covers egress VLAN", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Rule active on Suricata sensor", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_YES,
                "PCAP replay alerted with zero benign false alerts",
                "2026-11-07",
                60,
                rule_revision_tested="sid-rev-5",
                negative_control_passed=True,
                positive_detection_passed=True,
                false_alert_count=0,
            ),
        ),
        # 12. Suricata: negative control false alerts
        EvidenceRecord(
            procedure_ref="proc-net-http-beacon",
            rule_id="sur-102",
            rule_revision="sid-rev-2",
            rule_format=FORMAT_SURICATA,
            pseudonymized_env="env-lab-net-01",
            as_of_date=as_of,
            artifact_coverage_score=0.71,
            attack_id="T1071.001",
            adjudicated_l2=STATE_NO,
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1071.001", "2026-10-25", 180),
            l2=DimensionEvidence(STATE_NO, "User-agent pattern overlaps benign updater", "2026-10-26", 180),
            l3=DimensionEvidence(STATE_YES, "HTTP inspection enabled", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Rule active on Suricata sensor", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_YES,
                "Positive replay matched but benign control triggered false alerts",
                "2026-11-07",
                60,
                rule_revision_tested="sid-rev-2",
                negative_control_passed=False,
                positive_detection_passed=True,
                false_alert_count=2,
            ),
        ),
        # 13. YARA: untagged L2=yes with attested L5 pass
        EvidenceRecord(
            procedure_ref="proc-file-loader-pe",
            rule_id="yara-201",
            rule_revision="yara-rev-1",
            rule_format=FORMAT_YARA,
            pseudonymized_env="env-lab-scan-01",
            as_of_date=as_of,
            artifact_coverage_score=0.86,
            attack_id=None,
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_NO, "No ATT&CK technique meta tag present", "2026-10-20", 180),
            l2=DimensionEvidence(STATE_YES, "Byte sequence matches unpacked loader stub", "2026-10-20", 180),
            l3=DimensionEvidence(STATE_YES, "File scanner collects unpacked PE buffers", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Rule loaded in YARA scanner bundle", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_YES,
                "Sample corpus scan matched positive and cleared benign controls",
                "2026-11-08",
                60,
                rule_revision_tested="yara-rev-1",
                negative_control_passed=True,
                positive_detection_passed=True,
                false_alert_count=0,
            ),
        ),
        # 14. YARA: absent source / unknown inventory
        EvidenceRecord(
            procedure_ref="proc-file-mem-shellcode",
            rule_id="yara-202",
            rule_revision="yara-rev-1",
            rule_format=FORMAT_YARA,
            pseudonymized_env="env-lab-scan-02",
            as_of_date=as_of,
            artifact_coverage_score=0.66,
            attack_id="T1055",
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_YES, "Shared ATT&CK tag T1055", "2026-10-20", 180),
            l2=DimensionEvidence(STATE_YES, "Matches reflective stub signature", "2026-10-20", 180),
            l3=DimensionEvidence(STATE_NO, "Memory dump scanning unavailable in env-lab-scan-02", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_UNKNOWN, "Scanner deployment status not inventoried"),
            l5=DimensionEvidence(STATE_UNKNOWN, "Not tested without memory scan source"),
        ),
        # 15. YARA: not_applicable L1 with attested L5 pass
        EvidenceRecord(
            procedure_ref="proc-file-custom-archive",
            rule_id="yara-203",
            rule_revision="yara-rev-2",
            rule_format=FORMAT_YARA,
            pseudonymized_env="env-lab-scan-01",
            as_of_date=as_of,
            artifact_coverage_score=0.83,
            attack_id=None,
            adjudicated_l2=STATE_YES,
            l1=DimensionEvidence(STATE_NOT_APPLICABLE, "Custom archive heuristic without ATT&CK ID"),
            l2=DimensionEvidence(STATE_YES, "Matches custom trailer format", "2026-10-22", 180),
            l3=DimensionEvidence(STATE_YES, "Mail attachment extraction enabled", "2026-11-01", 90),
            l4=DimensionEvidence(STATE_YES, "Rule loaded in YARA scanner bundle", "2026-11-10", 30),
            l5=DimensionEvidence(
                STATE_YES,
                "Lab archive replay matched with clean negative control",
                "2026-11-09",
                60,
                rule_revision_tested="yara-rev-2",
                negative_control_passed=True,
                positive_detection_passed=True,
                false_alert_count=0,
            ),
        ),
    )


def evaluate_detection_matrix(
    input_path: str | Path | None = None,
    *,
    as_of_date: str | None = None,
    positive_score_threshold: float = DEFAULT_POSITIVE_SCORE_THRESHOLD,
) -> MatrixEvaluationResult:
    """Load fixtures or JSON input and return the full matrix evaluation result."""
    if input_path is None:
        effective_as_of = as_of_date or DEFAULT_AS_OF_DATE
        records = build_synthetic_detection_fixtures(effective_as_of)
        return evaluate_evidence_matrix(
            records,
            as_of_date=effective_as_of,
            source=SOURCE_SYNTHETIC_FIXTURE,
            positive_score_threshold=positive_score_threshold,
            real_env_connected=False,
            real_llm_executed=False,
        )

    records, file_as_of, real_env_connected, real_llm_executed = (
        load_detection_matrix_input(input_path)
    )
    effective_as_of = as_of_date if as_of_date is not None else file_as_of
    return evaluate_evidence_matrix(
        records,
        as_of_date=effective_as_of,
        source=SOURCE_JSON_INPUT,
        positive_score_threshold=positive_score_threshold,
        real_env_connected=real_env_connected,
        real_llm_executed=real_llm_executed,
    )


def _fmt_rate(value: float | None) -> str:
    """Format a rate or share for Markdown output."""
    if value is None:
        return NOT_MEASURABLE
    return f"{value:.3f}"


def render_markdown_report(result: MatrixEvaluationResult) -> str:
    """Render a concise Markdown report for ``result``."""
    lines = [
        "# Offline L1-L5 Detection Evidence Matrix Report (#1726)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Evaluator:** `{result.evaluator_version}`",
        f"- **Source:** `{result.source}`",
        f"- **As of date:** `{result.as_of_date}`",
        f"- **Real env connected:** `{str(result.real_env_connected).lower()}`",
        f"- **Real LLM executed:** `{str(result.real_llm_executed).lower()}`",
        f"- **Records:** `{len(result.records)}` ({dict(result.format_counts)})",
        f"- **Positive score threshold:** `{result.positive_score_threshold}`",
        "",
        "## Views and Ablations",
        "",
        (
            "| Name | Kind | Active | Pos | Contradicted Rate | Unsupported Rate | "
            "L2 Precision | L2 Recall | Tested Proc Share | Demo Detect Share | Neg-Ctrl FA |"
        ),
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for item in (*result.views, *result.ablations):
        lines.append(
            f"| `{item.view_name}` | {item.kind} | {item.deduped_record_count} | "
            f"{item.positive_prediction_count} | "
            f"{_fmt_rate(item.contradicted_positive_rate)} | "
            f"{_fmt_rate(item.unsupported_positive_rate)} | "
            f"{_fmt_rate(item.l2_precision)} | "
            f"{_fmt_rate(item.l2_recall)} | "
            f"{_fmt_rate(item.tested_procedure_share)} | "
            f"{_fmt_rate(item.demonstrated_detection_share)} | "
            f"{item.negative_control_false_alert_count} |"
        )

    lines.extend(
        [
            "",
            "## Unknown Share by Dimension (`dated_evidence_matrix`)",
            "",
            "| Dimension | Unknown Share |",
            "|---|---:|",
        ]
    )
    dated_view = result.get_view(VIEW_DATED_EVIDENCE_MATRIX)
    for dim_name, share in dated_view.unknown_share_by_dimension:
        lines.append(f"| `{dim_name}` | {_fmt_rate(share)} |")

    lines.extend(["", "## Effective Records", ""])
    lines.append(
        "| Procedure | Rule | Rev | Format | Env | Score | L1 | L2 | L3 | L4 | L5 | Flags |"
    )
    lines.append("|---|---|---|---|---|---:|---|---|---|---|---|---|")
    for rec in result.records:
        flags: list[str] = []
        if rec.l5.expired:
            flags.append("l5_expired")
        if rec.l5.revision_mismatch:
            flags.append("l5_rev_mismatch")
        if rec.l5.negative_control_passed is False:
            flags.append("neg_ctrl_fa")
        if rec.duplicate_of is not None:
            flags.append(f"dup:{rec.duplicate_of}")
        if rec.obsolete:
            flags.append("obsolete")
        flag_str = ", ".join(flags) if flags else "—"
        lines.append(
            f"| `{rec.procedure_ref}` | `{rec.rule_id}` | `{rec.rule_revision}` | "
            f"`{rec.rule_format}` | `{rec.pseudonymized_env}` | "
            f"{rec.artifact_coverage_score:.2f} | "
            f"`{rec.l1.state}` | `{rec.l2.state}` | `{rec.l3.state}` | "
            f"`{rec.l4.state}` | `{rec.l5.state}` | {flag_str} |"
        )

    lines.extend(["", "## Limitations", ""])
    for limitation in result.limitations:
        lines.append(f"- {limitation}")

    return "\n".join(lines) + "\n"
