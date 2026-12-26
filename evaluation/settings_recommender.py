"""Measured extraction settings recommendation engine (#1458).

Consumes either a bounded OFAT comparison report produced by
``evaluation.llm_inference_bench`` (#1435) or a normalized variant evaluation
mapping and emits either:

* an explicit, human-reviewable recommendation with exact parameter diffs,
  expected gains, trade-off regressions, stated limits, and an
  ``AdminPreviewPayload`` with ``auto_apply=False`` and
  ``requires_human_approval=True`` (ready for future preview UIs such as #1448);
  or
* a structured abstention explaining every guard that prevented a safe
  recommendation.

This module never mutates application defaults, database settings, or runtime
configuration.  It also preserves per-usage ``call_counts`` counters (#1410),
strictly distinguishing an explicit ``0`` (valid measured zero) from ``None``
(missing or unavailable metric).
"""
from __future__ import annotations

import math
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from evaluation.llm_inference_bench import SELECTABLE_SPLITS

SCHEMA_VERSION = "ctiparsor-settings-recommendation/1"
DECISION_RECOMMEND = "recommend"
DECISION_ABSTAIN = "abstain"
VALID_OBJECTIVES: tuple[str, ...] = (
    "maximize_quality",
    "minimize_duration",
    "minimize_tokens",
    "balanced",
)

_FLOAT_EPS = 1e-12
_IMPROVE_TOKENS = frozenset({"improve", "improved", "gain", "gained", "better", "up", "win"})
_REGRESS_TOKENS = frozenset({"regress", "regressed", "regression", "worse", "down", "loss", "lost"})

_BALANCED_QUALITY_WEIGHT = 0.50
_BALANCED_DURATION_WEIGHT = 0.25
_BALANCED_TOKENS_WEIGHT = 0.25


def _is_real_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_real_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _optional_float(value: Any) -> float | None:
    if value is None or not _is_real_number(value):
        return None
    return float(value)


def _optional_int(value: Any) -> int | None:
    if value is None or not _is_real_int(value):
        return None
    return int(value)


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _norm_token(value: str | None) -> str:
    return value.strip().lower() if value is not None else ""


def _normalize_call_counts(raw: Any) -> dict[str, int | None] | None:
    """Normalize per-usage call counts while preserving explicit 0 vs None (#1410)."""
    if not isinstance(raw, Mapping):
        return None
    normalized: dict[str, int | None] = {}
    for key in sorted(raw):
        val = raw[key]
        if val is None:
            normalized[str(key)] = None
        elif _is_real_int(val):
            normalized[str(key)] = int(val)
        else:
            normalized[str(key)] = None
    return normalized


def _add_unique(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)


@dataclass(frozen=True)
class TargetEnvironment:
    """Deployment target that a comparison report must match to be recommended."""

    provider: str
    model: str
    corpus: str
    hardware_profile: str | None = None
    modality: str = "text"

    def __post_init__(self) -> None:
        if not self.provider.strip():
            raise ValueError("TargetEnvironment.provider must not be empty.")
        if not self.model.strip():
            raise ValueError("TargetEnvironment.model must not be empty.")
        if not self.corpus.strip():
            raise ValueError("TargetEnvironment.corpus must not be empty.")
        if not self.modality.strip():
            raise ValueError("TargetEnvironment.modality must not be empty.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "corpus": self.corpus,
            "hardware_profile": self.hardware_profile,
            "modality": self.modality,
        }


@dataclass(frozen=True)
class RecommendationPolicy:
    """Constraints, stability thresholds, and objective governing recommendation."""

    objective: str = "balanced"
    min_quality_f1: float | None = None
    max_quality_regression: float = 0.0
    max_duration_s: float | None = None
    max_total_tokens: int | None = None
    min_passes: int = 2
    max_quality_stddev: float = 0.05
    tie_tolerance: float = 1e-4
    require_improvement_over_baseline: bool = True

    def __post_init__(self) -> None:
        if self.objective not in VALID_OBJECTIVES:
            raise ValueError(
                f"Invalid objective {self.objective!r}; expected one of {list(VALID_OBJECTIVES)}."
            )
        if self.min_quality_f1 is not None:
            if not _is_real_number(self.min_quality_f1) or not (0.0 <= float(self.min_quality_f1) <= 1.0):
                raise ValueError(
                    f"min_quality_f1 must be a finite number in [0.0, 1.0], got {self.min_quality_f1!r}."
                )
        if not _is_real_number(self.max_quality_regression) or float(self.max_quality_regression) < 0.0:
            raise ValueError(
                f"max_quality_regression must be a finite number >= 0.0, got {self.max_quality_regression!r}."
            )
        if self.max_duration_s is not None:
            if not _is_real_number(self.max_duration_s) or float(self.max_duration_s) <= 0.0:
                raise ValueError(
                    f"max_duration_s must be a finite number > 0.0, got {self.max_duration_s!r}."
                )
        if self.max_total_tokens is not None:
            if not _is_real_int(self.max_total_tokens) or int(self.max_total_tokens) < 0:
                raise ValueError(
                    f"max_total_tokens must be an integer >= 0, got {self.max_total_tokens!r}."
                )
        if not _is_real_int(self.min_passes) or int(self.min_passes) < 1:
            raise ValueError(f"min_passes must be an integer >= 1, got {self.min_passes!r}.")
        if not _is_real_number(self.max_quality_stddev) or float(self.max_quality_stddev) < 0.0:
            raise ValueError(
                f"max_quality_stddev must be a finite number >= 0.0, got {self.max_quality_stddev!r}."
            )
        if not _is_real_number(self.tie_tolerance) or float(self.tie_tolerance) < 0.0:
            raise ValueError(
                f"tie_tolerance must be a finite number >= 0.0, got {self.tie_tolerance!r}."
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "objective": self.objective,
            "min_quality_f1": self.min_quality_f1,
            "max_quality_regression": self.max_quality_regression,
            "max_duration_s": self.max_duration_s,
            "max_total_tokens": self.max_total_tokens,
            "min_passes": self.min_passes,
            "max_quality_stddev": self.max_quality_stddev,
            "tie_tolerance": self.tie_tolerance,
            "require_improvement_over_baseline": self.require_improvement_over_baseline,
        }


@dataclass(frozen=True)
class VariantEvaluation:
    """Evaluated summary for one variant (baseline or candidate)."""

    variant_id: str
    is_baseline: bool
    parameters: dict[str, Any]
    quality_f1: float | None
    quality_stddev: float | None
    duration_s: float | None
    total_tokens: int | None
    call_counts: dict[str, int | None] | None
    passes: int
    failure_rate: float
    selectable: bool
    delta_quality_f1: float | None
    delta_duration_s: float | None
    delta_total_tokens: int | None
    meets_constraints: bool
    constraint_violations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "variant_id": self.variant_id,
            "is_baseline": self.is_baseline,
            "parameters": dict(self.parameters),
            "quality_f1": self.quality_f1,
            "quality_stddev": self.quality_stddev,
            "duration_s": self.duration_s,
            "total_tokens": self.total_tokens,
            "call_counts": dict(self.call_counts) if self.call_counts is not None else None,
            "passes": self.passes,
            "failure_rate": self.failure_rate,
            "selectable": self.selectable,
            "delta_quality_f1": self.delta_quality_f1,
            "delta_duration_s": self.delta_duration_s,
            "delta_total_tokens": self.delta_total_tokens,
            "meets_constraints": self.meets_constraints,
            "constraint_violations": list(self.constraint_violations),
        }


@dataclass(frozen=True)
class AdminPreviewPayload:
    """Human-approval preview payload compatible with future admin UI flows (#1448).

    ``auto_apply`` is unconditionally ``False`` and ``requires_human_approval``
    is unconditionally ``True``; construction fails otherwise.
    """

    schema_version: str
    target_scope: dict[str, Any]
    auto_apply: bool
    requires_human_approval: bool
    current_baseline_parameters: dict[str, Any]
    proposed_parameters: dict[str, Any]
    parameter_diffs: dict[str, dict[str, Any]]
    expected_gains: dict[str, float | int]
    expected_regressions: dict[str, float | int]
    limits: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.auto_apply is not False:
            raise ValueError("AdminPreviewPayload.auto_apply must always be False.")
        if self.requires_human_approval is not True:
            raise ValueError("AdminPreviewPayload.requires_human_approval must always be True.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "target_scope": dict(self.target_scope),
            "auto_apply": self.auto_apply,
            "requires_human_approval": self.requires_human_approval,
            "current_baseline_parameters": dict(self.current_baseline_parameters),
            "proposed_parameters": dict(self.proposed_parameters),
            "parameter_diffs": {k: dict(v) for k, v in self.parameter_diffs.items()},
            "expected_gains": dict(self.expected_gains),
            "expected_regressions": dict(self.expected_regressions),
            "limits": list(self.limits),
        }


@dataclass(frozen=True)
class SettingsRecommendation:
    """Structured recommendation or abstention decision for measured settings."""

    schema_version: str
    decision: str
    recommended_variant_id: str | None
    baseline_variant_id: str | None
    objective: str
    target_environment: TargetEnvironment
    abstention_reasons: tuple[str, ...]
    candidate_summary: tuple[VariantEvaluation, ...]
    parameter_diffs: dict[str, dict[str, Any]]
    gains: dict[str, float | int]
    regressions: dict[str, float | int]
    limits: tuple[str, ...]
    preview: AdminPreviewPayload | None
    source_report_metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "decision": self.decision,
            "recommended_variant_id": self.recommended_variant_id,
            "baseline_variant_id": self.baseline_variant_id,
            "objective": self.objective,
            "target_environment": self.target_environment.to_dict(),
            "abstention_reasons": list(self.abstention_reasons),
            "candidate_summary": [item.to_dict() for item in self.candidate_summary],
            "parameter_diffs": {k: dict(v) for k, v in self.parameter_diffs.items()},
            "gains": dict(self.gains),
            "regressions": dict(self.regressions),
            "limits": list(self.limits),
            "preview": self.preview.to_dict() if self.preview is not None else None,
            "source_report_metadata": dict(self.source_report_metadata),
        }


@dataclass(frozen=True)
class _ParsedVariant:
    variant_id: str
    is_baseline: bool
    parameters: dict[str, Any]
    quality_f1: float | None
    quality_stddev: float | None
    duration_s: float | None
    total_tokens: int | None
    call_counts: dict[str, int | None] | None
    passes: int
    failure_rate: float
    selectable: bool
    explicit_contradictory: bool
    pass_outcomes: tuple[Any, ...]


@dataclass(frozen=True)
class _ParsedReport:
    source_format: str
    dry_run: bool
    split: str | None
    selectable: bool | None
    provider: str | None
    model: str | None
    corpus: str | None
    hardware_profile: str | None
    modality: str | None
    baseline_id: str | None
    variants: tuple[_ParsedVariant, ...]
    metadata: dict[str, Any]


def _derive_stddev_from_repeats(quality_entry: Mapping[str, Any]) -> float | None:
    """Extract explicit quality_stddev or compute population stddev from repeat F1s."""
    for key in ("quality_stddev", "stddev", "f1_stddev"):
        if key in quality_entry:
            val = _optional_float(quality_entry.get(key))
            if val is not None:
                return val
    repeats = quality_entry.get("repeats")
    if isinstance(repeats, Sequence) and not isinstance(repeats, (str, bytes)):
        f1s: list[float] = []
        for entry in repeats:
            if isinstance(entry, Mapping):
                val = _optional_float(entry.get("f1"))
                if val is not None:
                    f1s.append(val)
        if len(f1s) >= 2:
            return round(statistics.pstdev(f1s), 6)
    return None


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _derive_failure_rate(perf_entry: Mapping[str, Any]) -> float:
    explicit = _optional_float(perf_entry.get("failure_rate"))
    if explicit is not None:
        return max(0.0, explicit)
    failures = perf_entry.get("failure_count")
    if failures is None:
        failures = perf_entry.get("failures", 0)
    expected_num = _optional_float(perf_entry.get("expected_passes"))
    fail_num = _optional_float(failures) or 0.0
    if expected_num is not None and expected_num > 0:
        return max(0.0, fail_num / expected_num)
    return 1.0 if fail_num > 0 else 0.0


def _derive_passes_from_bench(
    quality_entry: Mapping[str, Any],
    perf_entry: Mapping[str, Any],
    variant_prov: Mapping[str, Any],
) -> int:
    explicit_passes = _optional_int(variant_prov.get("repeats"))
    if explicit_passes is not None and explicit_passes >= 0:
        return explicit_passes
    explicit_q_passes = _optional_int(quality_entry.get("passes"))
    if explicit_q_passes is not None and explicit_q_passes >= 0:
        return explicit_q_passes
    repeats = quality_entry.get("repeats")
    if isinstance(repeats, Sequence) and not isinstance(repeats, (str, bytes)) and len(repeats) > 0:
        return len(repeats)
    total_passes = _optional_int(quality_entry.get("total_passes"))
    if total_passes is not None and total_passes >= 0:
        return total_passes
    expected_passes = _optional_int(perf_entry.get("expected_passes"))
    if expected_passes is not None and expected_passes >= 0:
        return expected_passes
    return 0


def _parse_bench_report(report: Mapping[str, Any]) -> _ParsedReport:
    prov = _as_mapping(report.get("provenance"))
    plan = _as_mapping(report.get("plan"))
    quality_map = _as_mapping(report.get("quality"))
    perf_map = _as_mapping(report.get("performance"))
    deltas_map = _as_mapping(report.get("deltas_vs_baseline"))
    prov_variants = _as_mapping(prov.get("variants"))

    has_measured_sections = isinstance(report.get("quality"), Mapping) and isinstance(
        report.get("performance"), Mapping
    )
    mode = _norm_token(_optional_str(report.get("mode") or prov.get("mode")))
    is_dry_run = (
        report.get("dry_run") is True
        or prov.get("dry_run") is True
        or mode == "dry_run"
        or not has_measured_sections
    )

    split = _optional_str(prov.get("split") or plan.get("split") or report.get("split"))
    raw_selectable = prov.get("selectable")
    if raw_selectable is None:
        raw_selectable = plan.get("selectable")
    if raw_selectable is None:
        raw_selectable = report.get("selectable")
    selectable = raw_selectable if isinstance(raw_selectable, bool) else None

    provider = _optional_str(prov.get("provider") or plan.get("provider"))
    model = _optional_str(prov.get("model") or plan.get("model"))
    corpus = _optional_str(
        prov.get("corpus") or plan.get("corpus") or prov.get("matrix_name") or plan.get("matrix_name")
    )
    hardware_profile = _optional_str(
        prov.get("hardware_profile")
        or prov.get("hardware")
        or plan.get("hardware_profile")
        or plan.get("hardware")
    )
    modality = _optional_str(prov.get("modality") or plan.get("modality"))

    baseline_id: str | None = None
    plan_baseline = plan.get("baseline")
    if isinstance(plan_baseline, Mapping):
        baseline_id = _optional_str(plan_baseline.get("variant_id"))
    if baseline_id is None:
        baseline_id = _optional_str(report.get("baseline_id") or prov.get("baseline_id"))
    if baseline_id is None:
        for delta in deltas_map.values():
            if isinstance(delta, Mapping):
                candidate_base = _optional_str(delta.get("baseline_id"))
                if candidate_base is not None:
                    baseline_id = candidate_base
                    break
    if baseline_id is None and "baseline" in quality_map:
        baseline_id = "baseline"

    plan_params_by_id: dict[str, dict[str, Any]] = {}
    if isinstance(plan_baseline, Mapping) and _optional_str(plan_baseline.get("variant_id")):
        bid = str(plan_baseline["variant_id"]).strip()
        raw_bp = plan_baseline.get("params")
        plan_params_by_id[bid] = dict(raw_bp) if isinstance(raw_bp, Mapping) else {}
    plan_variants = plan.get("variants")
    if isinstance(plan_variants, Sequence) and not isinstance(plan_variants, (str, bytes)):
        for pv in plan_variants:
            if isinstance(pv, Mapping) and _optional_str(pv.get("variant_id")):
                vid = str(pv["variant_id"]).strip()
                raw_vp = pv.get("params")
                plan_params_by_id[vid] = dict(raw_vp) if isinstance(raw_vp, Mapping) else {}

    all_ids: list[str] = []
    for source in (quality_map, perf_map, prov_variants):
        for key in source:
            _add_unique(all_ids, str(key))

    parsed_variants: list[_ParsedVariant] = []
    for vid in all_ids:
        q = _as_mapping(quality_map.get(vid))
        p = _as_mapping(perf_map.get(vid))
        vp = _as_mapping(prov_variants.get(vid))

        raw_params = vp.get("sent_params")
        if not isinstance(raw_params, Mapping):
            raw_params = vp.get("params")
        if not isinstance(raw_params, Mapping):
            raw_params = plan_params_by_id.get(vid, {})

        duration_raw = p["total_duration_s"] if "total_duration_s" in p else p.get("duration_s")
        v_sel_raw = vp.get("selectable")
        if isinstance(v_sel_raw, bool):
            v_selectable = v_sel_raw
        elif isinstance(selectable, bool):
            v_selectable = selectable
        else:
            v_selectable = split is not None and _norm_token(split) in SELECTABLE_SPLITS

        raw_outcomes = q.get("pass_outcomes")
        if raw_outcomes is None:
            raw_outcomes = vp.get("pass_outcomes")
        if raw_outcomes is None and isinstance(q.get("repeats"), Sequence) and not isinstance(
            q.get("repeats"), (str, bytes)
        ):
            raw_outcomes = q.get("repeats")
        outcomes: tuple[Any, ...] = (
            tuple(raw_outcomes)
            if isinstance(raw_outcomes, Sequence) and not isinstance(raw_outcomes, (str, bytes))
            else ()
        )

        explicit_contra = bool(q.get("contradictory") is True or vp.get("contradictory") is True)
        call_counts = _normalize_call_counts(
            p["call_counts"] if "call_counts" in p else q.get("call_counts")
        )

        parsed_variants.append(
            _ParsedVariant(
                variant_id=vid,
                is_baseline=(baseline_id is not None and vid == baseline_id),
                parameters=dict(raw_params),
                quality_f1=_optional_float(q.get("f1")),
                quality_stddev=_derive_stddev_from_repeats(q),
                duration_s=_optional_float(duration_raw),
                total_tokens=_optional_int(p.get("total_tokens")),
                call_counts=call_counts,
                passes=_derive_passes_from_bench(q, p, vp),
                failure_rate=_derive_failure_rate(p),
                selectable=v_selectable,
                explicit_contradictory=explicit_contra,
                pass_outcomes=outcomes,
            )
        )

    metadata: dict[str, Any] = {
        "source_format": "llm_inference_bench_v1",
        "schema_version": _optional_str(report.get("schema_version")),
        "config_fingerprint": _optional_str(prov.get("config_fingerprint") or plan.get("config_fingerprint")),
        "matrix_name": _optional_str(prov.get("matrix_name") or plan.get("matrix_name")),
        "split": split,
        "selectable": selectable,
        "dry_run": is_dry_run,
        "provider": provider,
        "model": model,
        "corpus": corpus,
        "hardware_profile": hardware_profile,
        "modality": modality,
        "server_version": _optional_str(prov.get("server_version") or plan.get("server_version")),
        "quantization": _optional_str(prov.get("quantization") or plan.get("quantization")),
        "cache_state": _optional_str(prov.get("cache_state") or plan.get("cache_state")),
    }
    return _ParsedReport(
        source_format="llm_inference_bench_v1",
        dry_run=is_dry_run,
        split=split,
        selectable=selectable,
        provider=provider,
        model=model,
        corpus=corpus,
        hardware_profile=hardware_profile,
        modality=modality,
        baseline_id=baseline_id,
        variants=tuple(parsed_variants),
        metadata=metadata,
    )


def _parse_normalized_report(report: Mapping[str, Any]) -> _ParsedReport:
    mode = _norm_token(_optional_str(report.get("mode")))
    is_dry_run = bool(report.get("dry_run") is True or mode == "dry_run")
    split = _optional_str(report.get("split"))
    raw_sel = report.get("selectable")
    selectable = raw_sel if isinstance(raw_sel, bool) else None

    provider = _optional_str(report.get("provider"))
    model = _optional_str(report.get("model"))
    corpus = _optional_str(report.get("corpus"))
    hardware_profile = _optional_str(report.get("hardware_profile") or report.get("hardware"))
    modality = _optional_str(report.get("modality"))
    baseline_id = _optional_str(report.get("baseline_id") or report.get("baseline_variant_id"))

    raw_variants = report.get("variants")
    entries: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(raw_variants, Mapping):
        for key, val in raw_variants.items():
            if isinstance(val, Mapping):
                entries.append((str(key), val))
    elif isinstance(raw_variants, Sequence) and not isinstance(raw_variants, (str, bytes)):
        for item in raw_variants:
            if isinstance(item, Mapping):
                vid = _optional_str(item.get("variant_id") or item.get("id"))
                if vid is None:
                    raise ValueError("Each variant entry must include a non-empty 'variant_id'.")
                entries.append((vid, item))
    elif raw_variants is not None:
        raise ValueError("'variants' must be a list or mapping of variant objects.")

    parsed_variants: list[_ParsedVariant] = []
    for vid, entry in entries:
        is_base = bool(entry.get("is_baseline") is True) or (baseline_id is not None and vid == baseline_id)
        if baseline_id is None and is_base:
            baseline_id = vid

        raw_params = entry.get("parameters")
        if not isinstance(raw_params, Mapping):
            raw_params = entry.get("params")
        params = dict(raw_params) if isinstance(raw_params, Mapping) else {}

        raw_f1 = entry["quality_f1"] if "quality_f1" in entry else entry.get("f1")
        raw_std = entry["quality_stddev"] if "quality_stddev" in entry else entry.get("stddev")
        raw_dur = entry["duration_s"] if "duration_s" in entry else entry.get("total_duration_s")
        raw_tok = entry.get("total_tokens")

        raw_outcomes = entry.get("pass_outcomes")
        outcomes: tuple[Any, ...] = (
            tuple(raw_outcomes)
            if isinstance(raw_outcomes, Sequence) and not isinstance(raw_outcomes, (str, bytes))
            else ()
        )

        raw_passes = _optional_int(entry.get("passes"))
        if raw_passes is not None and raw_passes >= 0:
            passes = raw_passes
        elif outcomes:
            passes = len(outcomes)
        else:
            passes = 0

        if "failure_rate" in entry:
            failure_rate = max(0.0, _optional_float(entry.get("failure_rate")) or 0.0)
        else:
            failure_rate = _derive_failure_rate(entry)

        v_sel_raw = entry.get("selectable")
        if isinstance(v_sel_raw, bool):
            v_selectable = v_sel_raw
        elif isinstance(selectable, bool):
            v_selectable = selectable
        else:
            v_selectable = split is not None and _norm_token(split) in SELECTABLE_SPLITS

        parsed_variants.append(
            _ParsedVariant(
                variant_id=vid,
                is_baseline=is_base,
                parameters=params,
                quality_f1=_optional_float(raw_f1),
                quality_stddev=_optional_float(raw_std),
                duration_s=_optional_float(raw_dur),
                total_tokens=_optional_int(raw_tok),
                call_counts=_normalize_call_counts(entry.get("call_counts")),
                passes=passes,
                failure_rate=failure_rate,
                selectable=v_selectable,
                explicit_contradictory=bool(entry.get("contradictory") is True),
                pass_outcomes=outcomes,
            )
        )

    metadata: dict[str, Any] = {
        "source_format": "normalized_variants_v1",
        "schema_version": _optional_str(report.get("schema_version")),
        "config_fingerprint": _optional_str(report.get("config_fingerprint")),
        "split": split,
        "selectable": selectable,
        "dry_run": is_dry_run,
        "provider": provider,
        "model": model,
        "corpus": corpus,
        "hardware_profile": hardware_profile,
        "modality": modality,
    }
    return _ParsedReport(
        source_format="normalized_variants_v1",
        dry_run=is_dry_run,
        split=split,
        selectable=selectable,
        provider=provider,
        model=model,
        corpus=corpus,
        hardware_profile=hardware_profile,
        modality=modality,
        baseline_id=baseline_id,
        variants=tuple(parsed_variants),
        metadata=metadata,
    )


def _parse_report(report_payload: Mapping[str, Any]) -> _ParsedReport:
    if not isinstance(report_payload, Mapping):
        raise ValueError("report_payload must be a mapping.")
    is_bench_shape = (
        isinstance(report_payload.get("provenance"), Mapping)
        or isinstance(report_payload.get("plan"), Mapping)
        or (
            isinstance(report_payload.get("quality"), Mapping)
            and isinstance(report_payload.get("performance"), Mapping)
        )
    )
    if is_bench_shape:
        return _parse_bench_report(report_payload)
    return _parse_normalized_report(report_payload)


def _has_contradictory_outcomes(
    variant: _ParsedVariant,
    baseline_f1: float | None,
    tie_tolerance: float,
) -> bool:
    if variant.explicit_contradictory:
        return True
    if not variant.pass_outcomes:
        return False
    saw_improve = False
    saw_regress = False
    for outcome in variant.pass_outcomes:
        direction: int | None = None
        if isinstance(outcome, Mapping):
            token = _norm_token(_optional_str(outcome.get("direction") or outcome.get("outcome")))
            if token in _IMPROVE_TOKENS:
                direction = 1
            elif token in _REGRESS_TOKENS:
                direction = -1
            else:
                delta_raw = (
                    outcome["delta_quality_f1"]
                    if "delta_quality_f1" in outcome
                    else outcome.get("delta_f1")
                )
                delta = _optional_float(delta_raw)
                if delta is None and baseline_f1 is not None:
                    f1_raw = outcome["quality_f1"] if "quality_f1" in outcome else outcome.get("f1")
                    f1_val = _optional_float(f1_raw)
                    if f1_val is not None:
                        delta = f1_val - baseline_f1
                if delta is not None:
                    if delta > tie_tolerance + _FLOAT_EPS:
                        direction = 1
                    elif delta < -(tie_tolerance + _FLOAT_EPS):
                        direction = -1
        elif isinstance(outcome, str):
            token = _norm_token(outcome)
            if token in _IMPROVE_TOKENS:
                direction = 1
            elif token in _REGRESS_TOKENS:
                direction = -1
        elif _is_real_number(outcome) and baseline_f1 is not None:
            delta = float(outcome) - baseline_f1
            if delta > tie_tolerance + _FLOAT_EPS:
                direction = 1
            elif delta < -(tie_tolerance + _FLOAT_EPS):
                direction = -1

        if direction == 1:
            saw_improve = True
        elif direction == -1:
            saw_regress = True
        if saw_improve and saw_regress:
            return True
    return False


def _objective_score(
    quality_f1: float,
    duration_s: float,
    total_tokens: int,
    base_f1: float,
    base_duration_s: float,
    base_total_tokens: int,
    objective: str,
) -> float:
    """Higher score is always better for the selected objective."""
    if objective == "maximize_quality":
        return quality_f1
    if objective == "minimize_duration":
        return -duration_s
    if objective == "minimize_tokens":
        return -float(total_tokens)
    # Three relative gains, so a weight means the same for each (#1663).
    if base_f1 > 0.0:
        q_gain = (quality_f1 - base_f1) / base_f1
    else:
        q_gain = 0.0 if quality_f1 == 0.0 else 1.0
    if base_duration_s > 0.0:
        d_gain = (base_duration_s - duration_s) / base_duration_s
    else:
        d_gain = 0.0 if duration_s == 0.0 else -1.0
    if base_total_tokens > 0:
        t_gain = float(base_total_tokens - total_tokens) / float(base_total_tokens)
    else:
        t_gain = 0.0 if total_tokens == 0 else -1.0
    return (
        _BALANCED_QUALITY_WEIGHT * q_gain
        + _BALANCED_DURATION_WEIGHT * d_gain
        + _BALANCED_TOKENS_WEIGHT * t_gain
    )


def _compute_parameter_diffs(
    baseline_params: Mapping[str, Any],
    proposed_params: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    diffs: dict[str, dict[str, Any]] = {}
    for key in sorted(set(baseline_params) | set(proposed_params)):
        in_base = key in baseline_params
        in_prop = key in proposed_params
        if in_base != in_prop or baseline_params.get(key) != proposed_params.get(key):
            diffs[key] = {
                "before": baseline_params.get(key),
                "after": proposed_params.get(key),
            }
    return diffs


def _compute_gains_and_regressions(
    delta_f1: float,
    delta_duration_s: float,
    delta_tokens: int,
) -> tuple[dict[str, float | int], dict[str, float | int]]:
    gains: dict[str, float | int] = {}
    regressions: dict[str, float | int] = {}

    if delta_f1 > _FLOAT_EPS:
        gains["quality_f1"] = round(delta_f1, 6)
    elif delta_f1 < -_FLOAT_EPS:
        regressions["quality_f1"] = round(delta_f1, 6)

    if delta_duration_s < -_FLOAT_EPS:
        gains["duration_s_saved"] = round(-delta_duration_s, 6)
    elif delta_duration_s > _FLOAT_EPS:
        regressions["duration_s_added"] = round(delta_duration_s, 6)

    if delta_tokens < 0:
        gains["total_tokens_saved"] = -delta_tokens
    elif delta_tokens > 0:
        regressions["total_tokens_added"] = delta_tokens

    return gains, regressions


def _missing_counter_keys(call_counts: Mapping[str, int | None] | None) -> list[str]:
    if call_counts is None:
        return []
    return sorted(k for k, v in call_counts.items() if v is None)


def _check_environment_mismatches(
    parsed: _ParsedReport,
    target: TargetEnvironment,
) -> list[str]:
    mismatches: list[str] = []
    if _norm_token(parsed.provider) != _norm_token(target.provider):
        mismatches.append(f"provider (report={parsed.provider!r}, target={target.provider!r})")
    if _norm_token(parsed.model) != _norm_token(target.model):
        mismatches.append(f"model (report={parsed.model!r}, target={target.model!r})")
    if _norm_token(parsed.corpus) != _norm_token(target.corpus):
        mismatches.append(f"corpus (report={parsed.corpus!r}, target={target.corpus!r})")
    if _norm_token(parsed.modality) != _norm_token(target.modality):
        mismatches.append(f"modality (report={parsed.modality!r}, target={target.modality!r})")
    if target.hardware_profile is not None and target.hardware_profile.strip():
        if _norm_token(parsed.hardware_profile) != _norm_token(target.hardware_profile):
            mismatches.append(
                f"hardware_profile (report={parsed.hardware_profile!r}, target={target.hardware_profile!r})"
            )
    return mismatches


def recommend_settings(
    report_payload: Mapping[str, Any],
    target: TargetEnvironment,
    policy: RecommendationPolicy | None = None,
) -> SettingsRecommendation:
    """Evaluate a comparison report and return a recommendation or structured abstention."""
    active_policy = policy if policy is not None else RecommendationPolicy()
    parsed = _parse_report(report_payload)

    abstention_reasons: list[str] = []
    limits: list[str] = [
        "Measured on the reported evaluation split only; unseen documents may behave differently.",
        "No application default was modified; apply proposed parameters only after human review (#1448).",
    ]

    # Guard 1: dry-run reports are never measured evidence.
    if parsed.dry_run:
        _add_unique(abstention_reasons, "dry_run_report_not_measured")
        _add_unique(limits, "Dry-run plans perform zero provider calls and cannot support a recommendation.")

    # Guard 2: ADR-0060 split discipline (only dev/train selectable).
    split_norm = _norm_token(parsed.split)
    if split_norm not in SELECTABLE_SPLITS or parsed.selectable is False:
        _add_unique(abstention_reasons, "adr0060_non_selectable_split")
        _add_unique(
            limits,
            f"ADR-0060 forbids parameter selection on split {parsed.split!r} "
            f"(selectable={parsed.selectable!r}); only 'dev' and 'train' are eligible.",
        )

    # Guard 3: target environment compatibility.
    mismatches = _check_environment_mismatches(parsed, target)
    if mismatches:
        _add_unique(abstention_reasons, "incompatible_target_environment")
        _add_unique(limits, "Target environment mismatch: " + "; ".join(mismatches) + ".")

    # Guard 4: locate baseline.
    baseline: _ParsedVariant | None = None
    for variant in parsed.variants:
        if variant.is_baseline or (parsed.baseline_id is not None and variant.variant_id == parsed.baseline_id):
            baseline = variant
            break
    if baseline is None:
        _add_unique(abstention_reasons, "missing_baseline")
        _add_unique(limits, "Report does not include an identifiable baseline variant.")

    # Baseline-level required metrics, passes, and stability checks (Guards 5-7).
    base_missing = False
    if baseline is not None:
        if (
            baseline.quality_f1 is None
            or baseline.duration_s is None
            or baseline.total_tokens is None
        ):
            base_missing = True
            _add_unique(abstention_reasons, "missing_required_metrics")
            _add_unique(
                limits,
                f"Baseline variant {baseline.variant_id!r} is missing one or more required metrics "
                "(quality_f1, duration_s, total_tokens; explicit 0 is valid, null/missing is not).",
            )
        if baseline.passes < active_policy.min_passes:
            _add_unique(abstention_reasons, "insufficient_passes")
            _add_unique(
                limits,
                f"Baseline variant {baseline.variant_id!r} has {baseline.passes} pass(es), "
                f"below min_passes={active_policy.min_passes}.",
            )
        if (
            baseline.quality_stddev is not None
            and baseline.quality_stddev > active_policy.max_quality_stddev + _FLOAT_EPS
        ):
            _add_unique(abstention_reasons, "unstable_measurements")
            _add_unique(
                limits,
                f"Baseline variant {baseline.variant_id!r} has quality_stddev={baseline.quality_stddev:.4f}, "
                f"above max_quality_stddev={active_policy.max_quality_stddev:.4f}.",
            )

    # Evaluate every variant for the structured candidate summary.
    evaluations: list[VariantEvaluation] = []
    eligible: list[tuple[VariantEvaluation, _ParsedVariant, float]] = []
    candidates_seen = 0
    candidate_failure_tags: list[str] = []
    beating_baseline_count = 0
    hard_constraints_met_count = 0

    base_f1 = baseline.quality_f1 if baseline is not None else None
    base_dur = baseline.duration_s if baseline is not None else None
    base_tok = baseline.total_tokens if baseline is not None else None

    for variant in parsed.variants:
        is_base = baseline is not None and variant.variant_id == baseline.variant_id
        d_f1 = (
            round(variant.quality_f1 - base_f1, 6)
            if variant.quality_f1 is not None and base_f1 is not None
            else None
        )
        d_dur = (
            round(variant.duration_s - base_dur, 6)
            if variant.duration_s is not None and base_dur is not None
            else None
        )
        d_tok = (
            variant.total_tokens - base_tok
            if variant.total_tokens is not None and base_tok is not None
            else None
        )

        violations: list[str] = []
        if is_base:
            if (
                variant.quality_f1 is None
                or variant.duration_s is None
                or variant.total_tokens is None
            ):
                _add_unique(violations, "missing_required_metrics")
            if variant.passes < active_policy.min_passes:
                _add_unique(violations, "insufficient_passes")
            if (
                variant.quality_stddev is not None
                and variant.quality_stddev > active_policy.max_quality_stddev + _FLOAT_EPS
            ):
                _add_unique(violations, "unstable_measurements")
            if not variant.selectable:
                _add_unique(violations, "adr0060_non_selectable_split")
            evaluations.append(
                VariantEvaluation(
                    variant_id=variant.variant_id,
                    is_baseline=True,
                    parameters=dict(variant.parameters),
                    quality_f1=variant.quality_f1,
                    quality_stddev=variant.quality_stddev,
                    duration_s=variant.duration_s,
                    total_tokens=variant.total_tokens,
                    call_counts=dict(variant.call_counts) if variant.call_counts is not None else None,
                    passes=variant.passes,
                    failure_rate=variant.failure_rate,
                    selectable=variant.selectable,
                    delta_quality_f1=d_f1,
                    delta_duration_s=d_dur,
                    delta_total_tokens=d_tok,
                    meets_constraints=len(violations) == 0,
                    constraint_violations=tuple(violations),
                )
            )
            continue

        candidates_seen += 1
        if not variant.selectable:
            _add_unique(violations, "adr0060_non_selectable_split")
            _add_unique(candidate_failure_tags, "adr0060_non_selectable_split")
        if (
            variant.quality_f1 is None
            or variant.duration_s is None
            or variant.total_tokens is None
        ):
            _add_unique(violations, "missing_required_metrics")
            _add_unique(candidate_failure_tags, "missing_required_metrics")
        if variant.passes < active_policy.min_passes:
            _add_unique(violations, "insufficient_passes")
            _add_unique(candidate_failure_tags, "insufficient_passes")
        if (
            variant.quality_stddev is not None
            and variant.quality_stddev > active_policy.max_quality_stddev + _FLOAT_EPS
        ):
            _add_unique(violations, "unstable_measurements")
            _add_unique(candidate_failure_tags, "unstable_measurements")
        if variant.failure_rate > 0.0:
            _add_unique(violations, "unreliable_variant")
            _add_unique(candidate_failure_tags, "unreliable_variant")
        if _has_contradictory_outcomes(variant, base_f1, active_policy.tie_tolerance):
            _add_unique(violations, "contradictory_results")
            _add_unique(candidate_failure_tags, "contradictory_results")

        # Policy thresholds (when required metrics are present).
        if variant.quality_f1 is not None:
            if (
                active_policy.min_quality_f1 is not None
                and variant.quality_f1 + _FLOAT_EPS < active_policy.min_quality_f1
            ):
                _add_unique(violations, "min_quality_f1_not_met")
            if (
                base_f1 is not None
                and (base_f1 - variant.quality_f1) > active_policy.max_quality_regression + _FLOAT_EPS
            ):
                _add_unique(violations, "max_quality_regression_exceeded")
        if (
            active_policy.max_duration_s is not None
            and variant.duration_s is not None
            and variant.duration_s > active_policy.max_duration_s + _FLOAT_EPS
        ):
            _add_unique(violations, "max_duration_s_exceeded")
        if (
            active_policy.max_total_tokens is not None
            and variant.total_tokens is not None
            and variant.total_tokens > active_policy.max_total_tokens
        ):
            _add_unique(violations, "max_total_tokens_exceeded")

        score: float | None = None
        if (
            not violations
            and not base_missing
            and base_f1 is not None
            and base_dur is not None
            and base_tok is not None
            and variant.quality_f1 is not None
            and variant.duration_s is not None
            and variant.total_tokens is not None
        ):
            hard_constraints_met_count += 1
            score = _objective_score(
                quality_f1=variant.quality_f1,
                duration_s=variant.duration_s,
                total_tokens=variant.total_tokens,
                base_f1=base_f1,
                base_duration_s=base_dur,
                base_total_tokens=base_tok,
                objective=active_policy.objective,
            )
            base_score = _objective_score(
                quality_f1=base_f1,
                duration_s=base_dur,
                total_tokens=base_tok,
                base_f1=base_f1,
                base_duration_s=base_dur,
                base_total_tokens=base_tok,
                objective=active_policy.objective,
            )
            beats_base = (score - base_score) > active_policy.tie_tolerance + _FLOAT_EPS
            if beats_base:
                beating_baseline_count += 1
            elif active_policy.require_improvement_over_baseline:
                _add_unique(violations, "no_candidate_beats_baseline")

        evaluation = VariantEvaluation(
            variant_id=variant.variant_id,
            is_baseline=False,
            parameters=dict(variant.parameters),
            quality_f1=variant.quality_f1,
            quality_stddev=variant.quality_stddev,
            duration_s=variant.duration_s,
            total_tokens=variant.total_tokens,
            call_counts=dict(variant.call_counts) if variant.call_counts is not None else None,
            passes=variant.passes,
            failure_rate=variant.failure_rate,
            selectable=variant.selectable,
            delta_quality_f1=d_f1,
            delta_duration_s=d_dur,
            delta_total_tokens=d_tok,
            meets_constraints=len(violations) == 0,
            constraint_violations=tuple(violations),
        )
        evaluations.append(evaluation)
        if len(violations) == 0 and score is not None:
            eligible.append((evaluation, variant, score))

    # Candidate-level abstention reasons when no eligible candidate exists.
    if not abstention_reasons:
        if candidates_seen == 0:
            _add_unique(abstention_reasons, "no_candidate_beats_baseline")
            _add_unique(limits, "Report contains no candidate variants to compare against baseline.")
        elif not eligible:
            if (
                hard_constraints_met_count > 0
                and active_policy.require_improvement_over_baseline
                and beating_baseline_count == 0
            ):
                _add_unique(abstention_reasons, "no_candidate_beats_baseline")
                _add_unique(
                    limits,
                    f"No constraint-passing candidate beat the baseline by more than "
                    f"tie_tolerance={active_policy.tie_tolerance} for objective {active_policy.objective!r}.",
                )
            else:
                for tag in candidate_failure_tags:
                    _add_unique(abstention_reasons, tag)
                _add_unique(abstention_reasons, "constraints_not_met")
                _add_unique(limits, "No candidate variant satisfied all policy constraints.")

    # Guard 11: tie between top candidates.
    if not abstention_reasons and len(eligible) >= 2:
        ranked = sorted(eligible, key=lambda item: (-item[2], item[0].variant_id))
        top_score = ranked[0][2]
        second_score = ranked[1][2]
        if abs(top_score - second_score) <= active_policy.tie_tolerance + _FLOAT_EPS:
            tied_ids = [
                item[0].variant_id
                for item in ranked
                if abs(top_score - item[2]) <= active_policy.tie_tolerance + _FLOAT_EPS
            ]
            _add_unique(abstention_reasons, "tie_between_top_candidates")
            _add_unique(
                limits,
                "Top eligible candidates are tied within tie_tolerance="
                f"{active_policy.tie_tolerance}: {', '.join(tied_ids)}. Choose manually.",
            )

    # Abstain when any guard fired.
    if abstention_reasons or baseline is None or not eligible:
        return SettingsRecommendation(
            schema_version=SCHEMA_VERSION,
            decision=DECISION_ABSTAIN,
            recommended_variant_id=None,
            baseline_variant_id=baseline.variant_id if baseline is not None else None,
            objective=active_policy.objective,
            target_environment=target,
            abstention_reasons=tuple(abstention_reasons),
            candidate_summary=tuple(evaluations),
            parameter_diffs={},
            gains={},
            regressions={},
            limits=tuple(limits),
            preview=None,
            source_report_metadata=dict(parsed.metadata),
        )

    # Single clear winner.
    ranked = sorted(eligible, key=lambda item: (-item[2], item[0].variant_id))
    win_eval, win_raw, _win_score = ranked[0]

    if (
        win_eval.delta_quality_f1 is None
        or win_eval.delta_duration_s is None
        or win_eval.delta_total_tokens is None
    ):
        raise RuntimeError(f"Winning variant {win_eval.variant_id!r} is missing computed deltas.")

    param_diffs = _compute_parameter_diffs(baseline.parameters, win_raw.parameters)
    gains, regressions = _compute_gains_and_regressions(
        win_eval.delta_quality_f1,
        win_eval.delta_duration_s,
        win_eval.delta_total_tokens,
    )

    if regressions:
        _add_unique(
            limits,
            "Trade-off regressions observed relative to baseline: "
            + ", ".join(f"{k}={v}" for k, v in sorted(regressions.items()))
            + ".",
        )
    if win_eval.quality_stddev is None:
        _add_unique(limits, f"Winner {win_eval.variant_id!r} did not report quality_stddev.")
    missing_win_counters = _missing_counter_keys(win_eval.call_counts)
    if missing_win_counters:
        _add_unique(
            limits,
            f"Usage counter(s) unavailable (null, not zero) for {win_eval.variant_id!r}: "
            + ", ".join(missing_win_counters)
            + ".",
        )
    missing_base_counters = _missing_counter_keys(baseline.call_counts)
    if missing_base_counters:
        _add_unique(
            limits,
            f"Usage counter(s) unavailable (null, not zero) for baseline {baseline.variant_id!r}: "
            + ", ".join(missing_base_counters)
            + ".",
        )

    preview = AdminPreviewPayload(
        schema_version=SCHEMA_VERSION,
        target_scope=target.to_dict(),
        auto_apply=False,
        requires_human_approval=True,
        current_baseline_parameters=dict(baseline.parameters),
        proposed_parameters=dict(win_raw.parameters),
        parameter_diffs={k: dict(v) for k, v in param_diffs.items()},
        expected_gains=dict(gains),
        expected_regressions=dict(regressions),
        limits=tuple(limits),
    )

    return SettingsRecommendation(
        schema_version=SCHEMA_VERSION,
        decision=DECISION_RECOMMEND,
        recommended_variant_id=win_eval.variant_id,
        baseline_variant_id=baseline.variant_id,
        objective=active_policy.objective,
        target_environment=target,
        abstention_reasons=(),
        candidate_summary=tuple(evaluations),
        parameter_diffs=param_diffs,
        gains=gains,
        regressions=regressions,
        limits=tuple(limits),
        preview=preview,
        source_report_metadata=dict(parsed.metadata),
    )


def _fmt_val(value: Any) -> str:
    if value is None:
        return "unavailable"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value)


def _fmt_counts(counts: Mapping[str, int | None] | None) -> str:
    if counts is None:
        return "unavailable"
    if not counts:
        return "{}"
    return ", ".join(f"{k}={_fmt_val(counts[k])}" for k in sorted(counts))


def render_recommendation_markdown(rec: SettingsRecommendation) -> str:
    """Render a settings recommendation or abstention as human-readable Markdown."""
    target = rec.target_environment
    lines = [
        "# Settings Recommendation",
        "",
        f"- **Schema version:** `{rec.schema_version}`",
        f"- **Decision:** `{rec.decision}`",
        f"- **Objective:** `{rec.objective}`",
        f"- **Target:** provider=`{target.provider}`, model=`{target.model}`, "
        f"corpus=`{target.corpus}`, modality=`{target.modality}`, "
        f"hardware_profile=`{_fmt_val(target.hardware_profile)}`",
        f"- **Baseline variant:** `{_fmt_val(rec.baseline_variant_id)}`",
        f"- **Recommended variant:** `{_fmt_val(rec.recommended_variant_id)}`",
    ]

    if rec.abstention_reasons:
        lines.extend(["", "## Abstention Reasons", ""])
        for reason in rec.abstention_reasons:
            lines.append(f"- `{reason}`")

    if rec.decision == DECISION_RECOMMEND:
        lines.extend([
            "",
            "## Parameter Diffs",
            "",
            "| Parameter | Before | After |",
            "|---|---|---|",
        ])
        if rec.parameter_diffs:
            for key in sorted(rec.parameter_diffs):
                diff = rec.parameter_diffs[key]
                lines.append(f"| `{key}` | `{diff['before']!r}` | `{diff['after']!r}` |")
        else:
            lines.append("| (none) | — | — |")

        lines.extend([
            "",
            "## Gains and Regressions",
            "",
            "| Kind | Metric | Value |",
            "|---|---|---|",
        ])
        if not rec.gains and not rec.regressions:
            lines.append("| — | (none) | — |")
        for key in sorted(rec.gains):
            lines.append(f"| gain | `{key}` | `{rec.gains[key]}` |")
        for key in sorted(rec.regressions):
            lines.append(f"| regression | `{key}` | `{rec.regressions[key]}` |")

    lines.extend([
        "",
        "## Candidate Summary",
        "",
        "| Variant | Role | F1 | Stddev | Duration (s) | Tokens | Call Counts | Passes | Failure Rate | Status |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ])
    for ev in rec.candidate_summary:
        role = "baseline" if ev.is_baseline else "candidate"
        status = "eligible" if ev.meets_constraints else ", ".join(ev.constraint_violations)
        lines.append(
            f"| `{ev.variant_id}` | {role} | {_fmt_val(ev.quality_f1)} | {_fmt_val(ev.quality_stddev)} | "
            f"{_fmt_val(ev.duration_s)} | {_fmt_val(ev.total_tokens)} | {_fmt_counts(ev.call_counts)} | "
            f"{ev.passes} | {_fmt_val(ev.failure_rate)} | {status} |"
        )

    if rec.preview is not None:
        lines.extend([
            "",
            "## Preview Status (#1448)",
            "",
            f"- **auto_apply:** `{_fmt_val(rec.preview.auto_apply)}`",
            f"- **requires_human_approval:** `{_fmt_val(rec.preview.requires_human_approval)}`",
        ])

    lines.extend(["", "## Limits", ""])
    for limit in rec.limits:
        lines.append(f"- {limit}")

    return "\n".join(lines) + "\n"
