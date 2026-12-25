"""Manual vs assisted STIX production pilot protocol and paired evaluation harness (#1423).

This module implements a pure-stdlib study protocol validator, telemetry
schema, deterministic percentile bootstrap confidence interval estimator, and
paired comparison evaluator comparing manual STIX bundle authoring against
CTIParsor-assisted production.

No real human pilot has been executed by this repository. The bundled
``default_synthetic_pilot_fixture()`` is explicitly tagged with
``source="synthetic_pilot_fixture"`` and ``human_pilot_executed=False``.
"""
from __future__ import annotations

import math
import random
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

#: Schema identifier written into serialized pilot comparison reports.
PROTOCOL_SCHEMA_VERSION = "ctiparsor-assisted-vs-manual/1"

#: Source tag identifying the bundled synthetic pilot fixture.
EVALUATION_SOURCE = "synthetic_pilot_fixture"

_VALID_MODES = frozenset({"manual", "assisted"})
_ORDER_ALIASES = {
    "ab": "AB",
    "manual_first": "AB",
    "manual-first": "AB",
    "ba": "BA",
    "assisted_first": "BA",
    "assisted-first": "BA",
}
_ACTION_FIELDS = ("accepted", "corrected", "rejected", "manual_added", "bulk_decided")


def _require_non_negative_float(name: str, value: float) -> float:
    """Validate that ``value`` is a finite, non-negative real number (not a bool)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite non-negative number, got {value!r}")
    result = float(value)
    if not math.isfinite(result) or result < 0.0:
        raise ValueError(f"{name} must be a finite non-negative number, got {value!r}")
    return result


def _require_non_negative_int(name: str, value: int) -> int:
    """Validate that ``value`` is a non-negative integer (not a bool)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def _normalize_order_label(label: str) -> str | None:
    """Normalize a crossover order declaration to ``'AB'`` or ``'BA'``."""
    return _ORDER_ALIASES.get(label.strip().lower())


def _percentile(sorted_values: Sequence[float], q: float) -> float:
    """Compute the linear-interpolated percentile at quantile ``q`` in ``[0, 1]``."""
    if not sorted_values:
        raise ValueError("Cannot compute a percentile of an empty sequence")
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    pos = q * (len(sorted_values) - 1)
    lower = int(math.floor(pos))
    upper = int(math.ceil(pos))
    if lower == upper:
        return float(sorted_values[lower])
    fraction = pos - lower
    return float(sorted_values[lower] + fraction * (sorted_values[upper] - sorted_values[lower]))


@dataclass(frozen=True)
class PilotProtocolSpec:
    """Pre-registered study protocol defining comparability and contamination rules."""

    protocol_id: str
    deliverables_spec: str
    annotation_rules_version: str
    stop_conditions: str
    allowed_report_ids: tuple[str, ...]
    prior_annotated_report_ids: tuple[str, ...]
    crossover_batches: tuple[tuple[str, str], ...]
    required_min_analysts: int = 2

    def to_dict(self) -> dict[str, Any]:
        """Serialize the protocol specification to a JSON-compatible dictionary."""
        return {
            "protocol_id": self.protocol_id,
            "deliverables_spec": self.deliverables_spec,
            "annotation_rules_version": self.annotation_rules_version,
            "stop_conditions": self.stop_conditions,
            "allowed_report_ids": list(self.allowed_report_ids),
            "prior_annotated_report_ids": list(self.prior_annotated_report_ids),
            "crossover_batches": [
                {"batch_id": batch_id, "order": order} for batch_id, order in self.crossover_batches
            ],
            "required_min_analysts": self.required_min_analysts,
        }


@dataclass(frozen=True)
class ProtocolValidationResult:
    """Outcome of validating pilot sessions against a ``PilotProtocolSpec``."""

    valid: bool
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    unique_analysts: int
    single_analyst_bias_risk: bool
    counterbalanced: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize the validation result to a JSON-compatible dictionary."""
        return {
            "valid": self.valid,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "unique_analysts": self.unique_analysts,
            "single_analyst_bias_risk": self.single_analyst_bias_risk,
            "counterbalanced": self.counterbalanced,
        }


@dataclass(frozen=True)
class SessionTelemetry:
    """Timing and analyst-action telemetry for one manual or assisted session."""

    active_human_seconds: float
    machine_wait_seconds: float
    pause_seconds: float
    accepted_count: int
    corrected_count: int
    rejected_count: int
    manual_added_count: int
    bulk_decided_count: int

    def __post_init__(self) -> None:
        """Validate that all timing measurements and action counts are non-negative."""
        _require_non_negative_float("active_human_seconds", self.active_human_seconds)
        _require_non_negative_float("machine_wait_seconds", self.machine_wait_seconds)
        _require_non_negative_float("pause_seconds", self.pause_seconds)
        _require_non_negative_int("accepted_count", self.accepted_count)
        _require_non_negative_int("corrected_count", self.corrected_count)
        _require_non_negative_int("rejected_count", self.rejected_count)
        _require_non_negative_int("manual_added_count", self.manual_added_count)
        _require_non_negative_int("bulk_decided_count", self.bulk_decided_count)

    @property
    def total_elapsed_seconds(self) -> float:
        """Return total wall-clock elapsed seconds (active human + machine wait + pauses)."""
        return float(self.active_human_seconds + self.machine_wait_seconds + self.pause_seconds)

    def to_dict(self) -> dict[str, Any]:
        """Serialize timing and action telemetry to a JSON-compatible dictionary."""
        return {
            "active_human_seconds": float(self.active_human_seconds),
            "machine_wait_seconds": float(self.machine_wait_seconds),
            "pause_seconds": float(self.pause_seconds),
            "total_elapsed_seconds": self.total_elapsed_seconds,
            "accepted_count": self.accepted_count,
            "corrected_count": self.corrected_count,
            "rejected_count": self.rejected_count,
            "manual_added_count": self.manual_added_count,
            "bulk_decided_count": self.bulk_decided_count,
        }


@dataclass(frozen=True)
class LayerCounts:
    """True-positive, false-positive, and false-negative counts for one STIX layer."""

    layer: str
    tp: int
    fp: int
    fn: int

    def __post_init__(self) -> None:
        """Validate that the layer name is non-empty and counts are non-negative integers."""
        if not self.layer.strip():
            raise ValueError("layer must be a non-empty string")
        _require_non_negative_int("tp", self.tp)
        _require_non_negative_int("fp", self.fp)
        _require_non_negative_int("fn", self.fn)

    def to_dict(self) -> dict[str, Any]:
        """Serialize layer confusion counts to a JSON-compatible dictionary."""
        return {
            "layer": self.layer,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
        }


@dataclass(frozen=True)
class PilotSessionRecord:
    """Single study session record for one report produced in manual or assisted mode."""

    session_id: str
    report_id: str
    batch_id: str
    analyst_id: str
    mode: str
    order_index: int
    telemetry: SessionTelemetry
    layer_counts: tuple[LayerCounts, ...]

    def __post_init__(self) -> None:
        """Validate that mode is supported and ``order_index`` is a non-negative integer."""
        if self.mode not in _VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(_VALID_MODES)}, got {self.mode!r}")
        _require_non_negative_int("order_index", self.order_index)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the session record to a JSON-compatible dictionary."""
        return {
            "session_id": self.session_id,
            "report_id": self.report_id,
            "batch_id": self.batch_id,
            "analyst_id": self.analyst_id,
            "mode": self.mode,
            "order_index": self.order_index,
            "telemetry": self.telemetry.to_dict(),
            "layer_counts": [item.to_dict() for item in self.layer_counts],
        }


@dataclass(frozen=True)
class BootstrapInterval:
    """Mean and percentile bootstrap confidence interval bounds."""

    mean: float
    low: float
    high: float
    iterations: int
    seed: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the bootstrap interval to a JSON-compatible dictionary."""
        return {
            "mean": float(self.mean),
            "low": float(self.low),
            "high": float(self.high),
            "iterations": self.iterations,
            "seed": self.seed,
        }


@dataclass(frozen=True)
class PilotComparisonReport:
    """Paired manual vs assisted comparison report emitted by the evaluation harness."""

    schema_version: str
    source: str
    human_pilot_executed: bool
    protocol_validation: ProtocolValidationResult
    paired_report_count: int
    excluded_unpaired_reports: tuple[str, ...]
    active_time_delta_ci: BootstrapInterval | None
    total_time_delta_ci: BootstrapInterval | None
    per_layer_comparison: dict[str, dict[str, Any]]
    action_totals: dict[str, dict[str, int]]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the comparison report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "human_pilot_executed": self.human_pilot_executed,
            "protocol_validation": self.protocol_validation.to_dict(),
            "paired_report_count": self.paired_report_count,
            "excluded_unpaired_reports": list(self.excluded_unpaired_reports),
            "active_time_delta_ci": (
                None if self.active_time_delta_ci is None else self.active_time_delta_ci.to_dict()
            ),
            "total_time_delta_ci": (
                None if self.total_time_delta_ci is None else self.total_time_delta_ci.to_dict()
            ),
            "per_layer_comparison": self.per_layer_comparison,
            "action_totals": self.action_totals,
            "limitations": list(self.limitations),
        }


def _check_counterbalancing(
    spec: PilotProtocolSpec,
    sessions: Sequence[PilotSessionRecord],
    warnings: list[str],
) -> bool:
    """Check whether batches implement balanced ``AB``/``BA`` crossover orders."""
    declared_orders: dict[str, str] = {}
    for batch_id, raw_order in spec.crossover_batches:
        normalized = _normalize_order_label(raw_order)
        if normalized is None:
            warnings.append(
                f"Crossover batch '{batch_id}' declares unrecognized order '{raw_order}' (expected AB or BA)."
            )
            return False
        declared_orders[batch_id.strip()] = normalized

    by_batch_report: dict[str, dict[str, list[PilotSessionRecord]]] = defaultdict(lambda: defaultdict(list))
    for session in sessions:
        batch_id = session.batch_id.strip()
        report_id = session.report_id.strip()
        if batch_id and report_id:
            by_batch_report[batch_id][report_id].append(session)

    batch_orders: dict[str, str] = {}
    for batch_id, report_map in sorted(by_batch_report.items()):
        inferred_for_batch: set[str] = set()
        for report_id, items in sorted(report_map.items()):
            ordered = sorted(items, key=lambda rec: (rec.order_index, rec.mode))
            if len(ordered) < 2:
                continue
            modes = [rec.mode for rec in ordered]
            if modes == ["manual", "assisted"]:
                inferred_for_batch.add("AB")
            elif modes == ["assisted", "manual"]:
                inferred_for_batch.add("BA")
            else:
                warnings.append(
                    f"Batch '{batch_id}' report '{report_id}' has non-crossover mode sequence {modes}."
                )
                return False
        if len(inferred_for_batch) == 1:
            order = next(iter(inferred_for_batch))
            batch_orders[batch_id] = order
            if batch_id in declared_orders and declared_orders[batch_id] != order:
                warnings.append(
                    f"Batch '{batch_id}' observed order {order} does not match declared order "
                    f"{declared_orders[batch_id]}."
                )
                return False
        elif len(inferred_for_batch) > 1:
            warnings.append(
                f"Batch '{batch_id}' mixes crossover orders {sorted(inferred_for_batch)}."
            )
            return False

    ab_count = sum(1 for order in batch_orders.values() if order == "AB")
    ba_count = sum(1 for order in batch_orders.values() if order == "BA")
    if ab_count == 0 or ba_count == 0:
        warnings.append(
            f"Crossover is not counterbalanced: observed {ab_count} AB (manual-first) batch(es) "
            f"and {ba_count} BA (assisted-first) batch(es)."
        )
        return False
    if ab_count != ba_count:
        warnings.append(
            f"Crossover is unbalanced: observed {ab_count} AB batch(es) vs {ba_count} BA batch(es)."
        )
        return False
    return True


def validate_pilot_protocol(
    spec: PilotProtocolSpec,
    sessions: Sequence[PilotSessionRecord],
) -> ProtocolValidationResult:
    """Validate protocol completeness, report hygiene, analyst count, and counterbalancing."""
    errors: list[str] = []
    warnings: list[str] = []

    if not spec.protocol_id.strip():
        errors.append("protocol_id must be non-empty.")
    if not spec.deliverables_spec.strip():
        errors.append("deliverables_spec must be non-empty so both modes share identical deliverables.")
    if not spec.annotation_rules_version.strip():
        errors.append(
            "annotation_rules_version must be non-empty so both modes share identical annotation rules."
        )
    if not spec.stop_conditions.strip():
        errors.append("stop_conditions must be non-empty so both modes share identical stop conditions.")
    if isinstance(spec.required_min_analysts, bool) or spec.required_min_analysts < 1:
        errors.append(f"required_min_analysts must be >= 1, got {spec.required_min_analysts!r}.")

    allowed_clean = [rid.strip() for rid in spec.allowed_report_ids]
    if not allowed_clean or any(not rid for rid in allowed_clean):
        errors.append("allowed_report_ids must contain non-empty report IDs.")
    allowed_set = {rid for rid in allowed_clean if rid}
    prior_set = {rid.strip() for rid in spec.prior_annotated_report_ids if rid.strip()}

    overlap_spec = sorted(allowed_set & prior_set)
    if overlap_spec:
        errors.append(
            "Contamination detected: allowed_report_ids overlaps prior_annotated_report_ids: "
            + ", ".join(overlap_spec)
        )

    if not sessions:
        errors.append("No pilot sessions provided.")

    seen_session_ids: set[str] = set()
    seen_pairs: set[tuple[str, str]] = set()
    analysts: set[str] = set()
    contaminated_sessions: set[str] = set()
    disallowed_sessions: set[str] = set()

    for session in sessions:
        sid = session.session_id.strip()
        rid = session.report_id.strip()
        bid = session.batch_id.strip()
        aid = session.analyst_id.strip()

        if not sid:
            errors.append("Session has an empty session_id.")
        elif sid in seen_session_ids:
            errors.append(f"Duplicate session_id '{sid}'.")
        else:
            seen_session_ids.add(sid)

        if not rid:
            errors.append(f"Session '{sid or '<empty>'}' has an empty report_id.")
        else:
            if rid in prior_set:
                contaminated_sessions.add(rid)
            if allowed_set and rid not in allowed_set:
                disallowed_sessions.add(rid)
            pair_key = (rid, session.mode)
            if pair_key in seen_pairs:
                errors.append(f"Duplicate session for report '{rid}' in mode '{session.mode}'.")
            else:
                seen_pairs.add(pair_key)

        if not bid:
            errors.append(f"Session '{sid or '<empty>'}' has an empty batch_id.")
        if not aid:
            errors.append(f"Session '{sid or '<empty>'}' has an empty analyst_id.")
        else:
            analysts.add(aid)

    if contaminated_sessions:
        errors.append(
            "Contamination detected: session uses prior-annotated report ID(s): "
            + ", ".join(sorted(contaminated_sessions))
        )
    if disallowed_sessions:
        errors.append(
            "Session references report ID(s) outside allowed_report_ids: "
            + ", ".join(sorted(disallowed_sessions))
        )

    unique_analysts = len(analysts)
    required = max(1, spec.required_min_analysts) if not isinstance(spec.required_min_analysts, bool) else 2
    single_analyst_bias_risk = unique_analysts < required
    if unique_analysts > 0 and single_analyst_bias_risk:
        warnings.append(
            f"Single-analyst bias risk: {unique_analysts} unique analyst(s) observed, "
            f"below required_min_analysts={spec.required_min_analysts}."
        )

    counterbalanced = _check_counterbalancing(spec, sessions, warnings)

    return ProtocolValidationResult(
        valid=not errors,
        errors=tuple(errors),
        warnings=tuple(warnings),
        unique_analysts=unique_analysts,
        single_analyst_bias_risk=single_analyst_bias_risk,
        counterbalanced=counterbalanced,
    )


def bootstrap_confidence_interval(
    values: Sequence[float],
    *,
    seed: int = 1423,
    iterations: int = 2000,
    alpha: float = 0.05,
) -> BootstrapInterval:
    """Compute a deterministic seeded percentile bootstrap confidence interval."""
    if not values:
        raise ValueError("values must be non-empty")
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        raise ValueError(f"iterations must be a positive integer, got {iterations!r}")
    if isinstance(alpha, bool) or not isinstance(alpha, (int, float)) or not (0.0 < float(alpha) < 1.0):
        raise ValueError(f"alpha must be strictly between 0 and 1, got {alpha!r}")

    numeric = [float(v) for v in values]
    if not all(math.isfinite(v) for v in numeric):
        raise ValueError("values must contain only finite numbers")

    n = len(numeric)
    observed_mean = sum(numeric) / n
    if n == 1:
        return BootstrapInterval(
            mean=observed_mean,
            low=observed_mean,
            high=observed_mean,
            iterations=iterations,
            seed=seed,
        )

    rng = random.Random(seed)  # noqa: S311 — deterministic statistical resampling, not cryptography
    resampled_means = sorted(sum(rng.choices(numeric, k=n)) / n for _ in range(iterations))
    low = _percentile(resampled_means, float(alpha) / 2.0)
    high = _percentile(resampled_means, 1.0 - float(alpha) / 2.0)
    return BootstrapInterval(
        mean=observed_mean,
        low=low,
        high=high,
        iterations=iterations,
        seed=seed,
    )


def compute_layer_scores(counts: LayerCounts) -> dict[str, float]:
    """Compute precision, recall, and F1 from confusion counts (0.0 on zero denominators)."""
    precision_denom = counts.tp + counts.fp
    recall_denom = counts.tp + counts.fn
    precision = counts.tp / precision_denom if precision_denom > 0 else 0.0
    recall = counts.tp / recall_denom if recall_denom > 0 else 0.0
    f1_denom = precision + recall
    f1 = (2.0 * precision * recall) / f1_denom if f1_denom > 0.0 else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def summarize_time_totals(sessions: Sequence[PilotSessionRecord]) -> dict[str, dict[str, float]]:
    """Aggregate active human, machine wait, pause, and total elapsed seconds per mode."""
    totals: dict[str, dict[str, float]] = {
        mode: {
            "active_human_seconds": 0.0,
            "machine_wait_seconds": 0.0,
            "pause_seconds": 0.0,
            "total_elapsed_seconds": 0.0,
        }
        for mode in ("manual", "assisted")
    }
    for session in sessions:
        bucket = totals[session.mode]
        bucket["active_human_seconds"] += float(session.telemetry.active_human_seconds)
        bucket["machine_wait_seconds"] += float(session.telemetry.machine_wait_seconds)
        bucket["pause_seconds"] += float(session.telemetry.pause_seconds)
        bucket["total_elapsed_seconds"] += session.telemetry.total_elapsed_seconds
    return totals


def evaluate_assisted_vs_manual(
    spec: PilotProtocolSpec,
    sessions: Sequence[PilotSessionRecord],
    *,
    seed: int = 1423,
    iterations: int = 2000,
    source: str = EVALUATION_SOURCE,
    human_pilot_executed: bool = False,
) -> PilotComparisonReport:
    """Pair manual and assisted sessions by report ID and compute comparison statistics."""
    if source == EVALUATION_SOURCE and human_pilot_executed:
        raise ValueError("human_pilot_executed cannot be True when source is synthetic_pilot_fixture")

    validation = validate_pilot_protocol(spec, sessions)

    by_report: dict[str, dict[str, list[PilotSessionRecord]]] = defaultdict(lambda: defaultdict(list))
    for session in sessions:
        rid = session.report_id.strip()
        if rid:
            by_report[rid][session.mode].append(session)

    paired: list[tuple[str, PilotSessionRecord, PilotSessionRecord]] = []
    excluded: list[str] = []
    for report_id in sorted(by_report):
        manual_list = by_report[report_id].get("manual", [])
        assisted_list = by_report[report_id].get("assisted", [])
        if len(manual_list) == 1 and len(assisted_list) == 1:
            paired.append((report_id, manual_list[0], assisted_list[0]))
        else:
            excluded.append(report_id)

    active_deltas = [
        assisted.telemetry.active_human_seconds - manual.telemetry.active_human_seconds
        for _, manual, assisted in paired
    ]
    total_deltas = [
        assisted.telemetry.total_elapsed_seconds - manual.telemetry.total_elapsed_seconds
        for _, manual, assisted in paired
    ]

    active_ci = (
        bootstrap_confidence_interval(active_deltas, seed=seed, iterations=iterations)
        if active_deltas
        else None
    )
    total_ci = (
        bootstrap_confidence_interval(total_deltas, seed=seed, iterations=iterations)
        if total_deltas
        else None
    )

    action_totals: dict[str, dict[str, int]] = {
        mode: {field: 0 for field in _ACTION_FIELDS} for mode in ("manual", "assisted")
    }
    layer_agg: dict[str, dict[str, list[int]]] = defaultdict(
        lambda: {"manual": [0, 0, 0], "assisted": [0, 0, 0]}
    )

    for _, manual, assisted in paired:
        for mode, rec in (("manual", manual), ("assisted", assisted)):
            tel = rec.telemetry
            action_totals[mode]["accepted"] += tel.accepted_count
            action_totals[mode]["corrected"] += tel.corrected_count
            action_totals[mode]["rejected"] += tel.rejected_count
            action_totals[mode]["manual_added"] += tel.manual_added_count
            action_totals[mode]["bulk_decided"] += tel.bulk_decided_count
            for lc in rec.layer_counts:
                triple = layer_agg[lc.layer][mode]
                triple[0] += lc.tp
                triple[1] += lc.fp
                triple[2] += lc.fn

    per_layer_comparison: dict[str, dict[str, Any]] = {}
    for layer in sorted(layer_agg):
        m_tp, m_fp, m_fn = layer_agg[layer]["manual"]
        a_tp, a_fp, a_fn = layer_agg[layer]["assisted"]
        manual_scores = compute_layer_scores(LayerCounts(layer=layer, tp=m_tp, fp=m_fp, fn=m_fn))
        assisted_scores = compute_layer_scores(LayerCounts(layer=layer, tp=a_tp, fp=a_fp, fn=a_fn))
        per_layer_comparison[layer] = {
            "manual": {"tp": m_tp, "fp": m_fp, "fn": m_fn, **manual_scores},
            "assisted": {"tp": a_tp, "fp": a_fp, "fn": a_fn, **assisted_scores},
            "delta": {
                "precision": assisted_scores["precision"] - manual_scores["precision"],
                "recall": assisted_scores["recall"] - manual_scores["recall"],
                "f1": assisted_scores["f1"] - manual_scores["f1"],
            },
        }

    limitations: list[str] = []
    if not human_pilot_executed:
        limitations.append(
            "No real human pilot was executed (human_pilot_executed=False); "
            "numbers reflect synthetic pilot fixture data only."
        )
    if validation.single_analyst_bias_risk:
        limitations.append(
            f"Single-analyst bias risk: only {validation.unique_analysts} unique analyst(s) observed "
            f"(required minimum: {spec.required_min_analysts})."
        )
    if not validation.counterbalanced:
        limitations.append(
            "Crossover orders are not fully counterbalanced (AB/BA); learning or fatigue effects may confound deltas."
        )
    if len(paired) < 10:
        limitations.append(
            f"Small sample size (n={len(paired)} paired reports): percentile bootstrap confidence intervals "
            "are illustrative and wide."
        )
    if excluded:
        limitations.append(
            f"Excluded {len(excluded)} unpaired report(s): {', '.join(excluded)}."
        )

    return PilotComparisonReport(
        schema_version=PROTOCOL_SCHEMA_VERSION,
        source=source,
        human_pilot_executed=human_pilot_executed,
        protocol_validation=validation,
        paired_report_count=len(paired),
        excluded_unpaired_reports=tuple(excluded),
        active_time_delta_ci=active_ci,
        total_time_delta_ci=total_ci,
        per_layer_comparison=per_layer_comparison,
        action_totals=action_totals,
        limitations=tuple(limitations),
    )


def default_synthetic_pilot_fixture() -> tuple[PilotProtocolSpec, tuple[PilotSessionRecord, ...]]:
    """Return a curated counterbalanced 2-analyst, 4-report synthetic pilot fixture.

    This fixture exercises the full validation and paired comparison pipeline
    and is explicitly tagged ``source="synthetic_pilot_fixture"`` with
    ``human_pilot_executed=False``.
    """
    spec = PilotProtocolSpec(
        protocol_id="pilot-1423-synthetic-v1",
        deliverables_spec=(
            "Validated STIX 2.1 bundle covering entities, IoCs, TTPs, and relationships "
            "with supporting report citations"
        ),
        annotation_rules_version="inhouse-guide-v1",
        stop_conditions=(
            "Maximum 60 minutes active review per report; stop once all extracted objects "
            "are decided and one verification pass finds no remaining omission"
        ),
        allowed_report_ids=("syn-rpt-001", "syn-rpt-002", "syn-rpt-003", "syn-rpt-004"),
        prior_annotated_report_ids=("inhouse-gold-001", "inhouse-gold-002"),
        crossover_batches=(("batch-a", "AB"), ("batch-b", "BA")),
        required_min_analysts=2,
    )

    sessions = (
        PilotSessionRecord(
            session_id="syn-s01-r1-manual",
            report_id="syn-rpt-001",
            batch_id="batch-a",
            analyst_id="analyst-a",
            mode="manual",
            order_index=0,
            telemetry=SessionTelemetry(
                active_human_seconds=2400.0,
                machine_wait_seconds=0.0,
                pause_seconds=180.0,
                accepted_count=0,
                corrected_count=0,
                rejected_count=0,
                manual_added_count=42,
                bulk_decided_count=0,
            ),
            layer_counts=(
                LayerCounts(layer="entities", tp=14, fp=2, fn=3),
                LayerCounts(layer="iocs", tp=18, fp=1, fn=2),
                LayerCounts(layer="ttps", tp=6, fp=2, fn=3),
                LayerCounts(layer="relationships", tp=9, fp=3, fn=4),
            ),
        ),
        PilotSessionRecord(
            session_id="syn-s02-r1-assisted",
            report_id="syn-rpt-001",
            batch_id="batch-a",
            analyst_id="analyst-a",
            mode="assisted",
            order_index=1,
            telemetry=SessionTelemetry(
                active_human_seconds=1260.0,
                machine_wait_seconds=145.0,
                pause_seconds=120.0,
                accepted_count=34,
                corrected_count=6,
                rejected_count=5,
                manual_added_count=7,
                bulk_decided_count=14,
            ),
            layer_counts=(
                LayerCounts(layer="entities", tp=16, fp=2, fn=1),
                LayerCounts(layer="iocs", tp=19, fp=1, fn=1),
                LayerCounts(layer="ttps", tp=8, fp=2, fn=1),
                LayerCounts(layer="relationships", tp=11, fp=2, fn=2),
            ),
        ),
        PilotSessionRecord(
            session_id="syn-s03-r2-manual",
            report_id="syn-rpt-002",
            batch_id="batch-a",
            analyst_id="analyst-a",
            mode="manual",
            order_index=0,
            telemetry=SessionTelemetry(
                active_human_seconds=1980.0,
                machine_wait_seconds=0.0,
                pause_seconds=150.0,
                accepted_count=0,
                corrected_count=0,
                rejected_count=0,
                manual_added_count=36,
                bulk_decided_count=0,
            ),
            layer_counts=(
                LayerCounts(layer="entities", tp=12, fp=2, fn=2),
                LayerCounts(layer="iocs", tp=14, fp=1, fn=3),
                LayerCounts(layer="ttps", tp=5, fp=2, fn=2),
                LayerCounts(layer="relationships", tp=7, fp=2, fn=3),
            ),
        ),
        PilotSessionRecord(
            session_id="syn-s04-r2-assisted",
            report_id="syn-rpt-002",
            batch_id="batch-a",
            analyst_id="analyst-a",
            mode="assisted",
            order_index=1,
            telemetry=SessionTelemetry(
                active_human_seconds=1080.0,
                machine_wait_seconds=130.0,
                pause_seconds=90.0,
                accepted_count=28,
                corrected_count=5,
                rejected_count=4,
                manual_added_count=6,
                bulk_decided_count=10,
            ),
            layer_counts=(
                LayerCounts(layer="entities", tp=13, fp=1, fn=1),
                LayerCounts(layer="iocs", tp=16, fp=1, fn=1),
                LayerCounts(layer="ttps", tp=6, fp=1, fn=1),
                LayerCounts(layer="relationships", tp=9, fp=2, fn=1),
            ),
        ),
        PilotSessionRecord(
            session_id="syn-s05-r3-assisted",
            report_id="syn-rpt-003",
            batch_id="batch-b",
            analyst_id="analyst-b",
            mode="assisted",
            order_index=0,
            telemetry=SessionTelemetry(
                active_human_seconds=1500.0,
                machine_wait_seconds=165.0,
                pause_seconds=150.0,
                accepted_count=40,
                corrected_count=8,
                rejected_count=7,
                manual_added_count=9,
                bulk_decided_count=16,
            ),
            layer_counts=(
                LayerCounts(layer="entities", tp=18, fp=3, fn=2),
                LayerCounts(layer="iocs", tp=22, fp=2, fn=2),
                LayerCounts(layer="ttps", tp=7, fp=2, fn=2),
                LayerCounts(layer="relationships", tp=12, fp=3, fn=3),
            ),
        ),
        PilotSessionRecord(
            session_id="syn-s06-r3-manual",
            report_id="syn-rpt-003",
            batch_id="batch-b",
            analyst_id="analyst-b",
            mode="manual",
            order_index=1,
            telemetry=SessionTelemetry(
                active_human_seconds=2760.0,
                machine_wait_seconds=0.0,
                pause_seconds=240.0,
                accepted_count=0,
                corrected_count=0,
                rejected_count=0,
                manual_added_count=51,
                bulk_decided_count=0,
            ),
            layer_counts=(
                LayerCounts(layer="entities", tp=16, fp=3, fn=4),
                LayerCounts(layer="iocs", tp=20, fp=2, fn=4),
                LayerCounts(layer="ttps", tp=6, fp=3, fn=3),
                LayerCounts(layer="relationships", tp=10, fp=3, fn=5),
            ),
        ),
        PilotSessionRecord(
            session_id="syn-s07-r4-assisted",
            report_id="syn-rpt-004",
            batch_id="batch-b",
            analyst_id="analyst-b",
            mode="assisted",
            order_index=0,
            telemetry=SessionTelemetry(
                active_human_seconds=1140.0,
                machine_wait_seconds=120.0,
                pause_seconds=60.0,
                accepted_count=26,
                corrected_count=4,
                rejected_count=4,
                manual_added_count=5,
                bulk_decided_count=11,
            ),
            layer_counts=(
                LayerCounts(layer="entities", tp=11, fp=1, fn=2),
                LayerCounts(layer="iocs", tp=15, fp=1, fn=1),
                LayerCounts(layer="ttps", tp=5, fp=1, fn=2),
                LayerCounts(layer="relationships", tp=8, fp=1, fn=2),
            ),
        ),
        PilotSessionRecord(
            session_id="syn-s08-r4-manual",
            report_id="syn-rpt-004",
            batch_id="batch-b",
            analyst_id="analyst-b",
            mode="manual",
            order_index=1,
            telemetry=SessionTelemetry(
                active_human_seconds=2100.0,
                machine_wait_seconds=0.0,
                pause_seconds=120.0,
                accepted_count=0,
                corrected_count=0,
                rejected_count=0,
                manual_added_count=34,
                bulk_decided_count=0,
            ),
            layer_counts=(
                LayerCounts(layer="entities", tp=10, fp=2, fn=3),
                LayerCounts(layer="iocs", tp=14, fp=2, fn=2),
                LayerCounts(layer="ttps", tp=4, fp=2, fn=3),
                LayerCounts(layer="relationships", tp=7, fp=2, fn=3),
            ),
        ),
    )

    return spec, sessions
