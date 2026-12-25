"""Offline stage ablation matrix model and validation harness (#1424).

This module provides a pure-stdlib data model, validation layer, metric delta
calculator, and report builder for controlled single-stage pipeline ablations
under the ADR-0060 evaluation protocol.

Design invariants:

* **Zero stages disabled by default.**  Every stage and invariant in the
  inventory carries ``default_enabled=True`` so this harness never proposes or
  applies default changes on its own.  (Note: in production code, Stage 4b
  ``completion.reference`` (#666 / ADR-0106) and
  ``completion.comention_identify`` (#667 / ADR-0135) are opt-in flags; this
  inventory models each pass explicitly as enabled when present in an ablation
  baseline comparison.)
* **Separate Stage 4b passes.**  ``4b_reference_edges`` (#666, PR #1035) and
  ``4b_comention_marking`` (#667, PR #1174, ADR-0135) are tracked as distinct
  ablatable entries rather than conflated under a single ``4b`` bucket.
* **Verify execution, not flags.**  A variant comparison is valid only when its
  ``execution_report`` confirms that every invariant ran, every declared
  disabled stage did *not* run, and no incompatible cache hit was reused.
* **Separate missing annotations from false positives.**  Co-mention audit
  counts distinguish ``unmarked_inferences`` (ADR-0135) from
  ``missing_annotation_count`` (#933).
* **No real LLM execution.**  The bundled synthetic dataset is explicitly
  tagged ``source="synthetic_offline_fixture"`` and ``real_llm_executed=False``.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

ABLATION_SCHEMA_VERSION = "ctiparsor-ablation/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"

VALID_SPLITS: frozenset[str] = frozenset({"dev", "reference"})

NON_DISABLEABLE_INVARIANTS: tuple[str, ...] = (
    "stage1_ingestion",
    "stage2_regex_iocs",
    "stage3b_quote_validation",
    "stage5_stix_validation",
    "security_egress_guards",
)

_NON_DISABLEABLE_REASONS: dict[str, str] = {
    "stage1_ingestion": "Produces the normalized text and chunks required by all downstream stages.",
    "stage2_regex_iocs": "Deterministic baseline IoC extractor required for reproducible bundle coverage.",
    "stage3b_quote_validation": "Anti-hallucination verbatim quote gate required to ground LLM claims.",
    "stage5_stix_validation": "Validates STIX 2.1 schema conformance and integrity before export.",
    "security_egress_guards": "Enforces TLP/PAP and network egress boundaries; cannot be bypassed.",
}

_NON_DISABLEABLE_REFS: dict[str, tuple[str, ...]] = {
    "stage1_ingestion": ("ADR-0059", "ADR-0060"),
    "stage2_regex_iocs": ("ADR-0059", "ADR-0060"),
    "stage3b_quote_validation": ("ADR-0059", "ADR-0060"),
    "stage5_stix_validation": ("ADR-0059", "ADR-0094"),
    "security_egress_guards": ("ADR-0094",),
}


def _require_non_negative_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer, got {value!r}.")
    return value


def _require_non_negative_float(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or float(value) < 0.0:
        raise ValueError(f"{field_name} must be a non-negative number, got {value!r}.")
    return float(value)


def _round4(value: float) -> float:
    return round(float(value), 4)


def _round2(value: float) -> float:
    return round(float(value), 2)


@dataclass(frozen=True)
class StageInventoryEntry:
    """Metadata describing one pipeline stage or pass in the ablation inventory."""

    stage_id: str
    disableable: bool
    default_enabled: bool
    depends_on: tuple[str, ...]
    invalid_if_removed_reason: str | None
    references: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this inventory entry to a JSON-compatible dictionary."""
        return {
            "stage_id": self.stage_id,
            "disableable": self.disableable,
            "default_enabled": self.default_enabled,
            "depends_on": list(self.depends_on),
            "invalid_if_removed_reason": self.invalid_if_removed_reason,
            "references": list(self.references),
        }


DISABLEABLE_STAGES: tuple[StageInventoryEntry, ...] = (
    StageInventoryEntry(
        stage_id="2b_gazetteer",
        disableable=True,
        default_enabled=True,
        depends_on=("stage1_ingestion",),
        invalid_if_removed_reason=None,
        references=("ADR-0060",),
    ),
    StageInventoryEntry(
        stage_id="2c_ttp_semantic",
        disableable=True,
        default_enabled=True,
        depends_on=("stage1_ingestion",),
        invalid_if_removed_reason=None,
        references=("ADR-0060",),
    ),
    StageInventoryEntry(
        stage_id="2d_cyner",
        disableable=True,
        default_enabled=True,
        depends_on=("stage1_ingestion",),
        invalid_if_removed_reason=None,
        references=("ADR-0060",),
    ),
    StageInventoryEntry(
        stage_id="2e_gliner",
        disableable=True,
        default_enabled=True,
        depends_on=("stage1_ingestion",),
        invalid_if_removed_reason=None,
        references=("ADR-0060",),
    ),
    StageInventoryEntry(
        stage_id="3d_verify",
        disableable=True,
        default_enabled=True,
        depends_on=("stage1_ingestion", "stage3b_quote_validation"),
        invalid_if_removed_reason=None,
        references=("ADR-0060",),
    ),
    StageInventoryEntry(
        stage_id="3doc_relations",
        disableable=True,
        default_enabled=True,
        depends_on=("stage1_ingestion", "stage3b_quote_validation"),
        invalid_if_removed_reason=None,
        references=("ADR-0060",),
    ),
    StageInventoryEntry(
        stage_id="4b_reference_edges",
        disableable=True,
        default_enabled=True,
        depends_on=("stage1_ingestion", "stage2_regex_iocs"),
        invalid_if_removed_reason=None,
        references=("#666", "#1035", "ADR-0060"),
    ),
    StageInventoryEntry(
        stage_id="4b_comention_marking",
        disableable=True,
        default_enabled=True,
        depends_on=("stage1_ingestion", "stage2_regex_iocs"),
        invalid_if_removed_reason=None,
        references=("#667", "#1174", "ADR-0135", "ADR-0101", "ADR-0060"),
    ),
)

DEFAULT_STAGE_INVENTORY: tuple[StageInventoryEntry, ...] = (
    tuple(
        StageInventoryEntry(
            stage_id=inv_id,
            disableable=False,
            default_enabled=True,
            depends_on=(),
            invalid_if_removed_reason=_NON_DISABLEABLE_REASONS[inv_id],
            references=_NON_DISABLEABLE_REFS[inv_id],
        )
        for inv_id in NON_DISABLEABLE_INVARIANTS
    )
    + DISABLEABLE_STAGES
)


def _index_inventory(
    inventory: Sequence[StageInventoryEntry] | Mapping[str, StageInventoryEntry] | None,
) -> dict[str, StageInventoryEntry]:
    if inventory is None:
        return {entry.stage_id: entry for entry in DEFAULT_STAGE_INVENTORY}
    if isinstance(inventory, Mapping):
        return dict(inventory)
    return {entry.stage_id: entry for entry in inventory}


@dataclass(frozen=True)
class StageExecutionObservation:
    """Observed execution record for one stage within a single ablation run."""

    stage_id: str
    ran: bool
    status: str
    cache_reused: bool
    cache_compatible: bool
    duration_ms: float
    llm_calls: int
    peak_memory_mib: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize this execution observation to a JSON-compatible dictionary."""
        return {
            "stage_id": self.stage_id,
            "ran": self.ran,
            "status": self.status,
            "cache_reused": self.cache_reused,
            "cache_compatible": self.cache_compatible,
            "duration_ms": _round2(self.duration_ms),
            "llm_calls": self.llm_calls,
            "peak_memory_mib": _round2(self.peak_memory_mib),
        }


@dataclass(frozen=True)
class LayerBundleMetrics:
    """Quality and review-load metrics for one output layer relative to baseline."""

    layer: str
    tp: int
    fp: int
    fn: int
    tp_gained: int
    tp_lost: int
    precision: float
    recall: float
    f1: float
    review_load: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize these layer metrics to a JSON-compatible dictionary."""
        return {
            "layer": self.layer,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tp_gained": self.tp_gained,
            "tp_lost": self.tp_lost,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "review_load": self.review_load,
        }


@dataclass(frozen=True)
class ComentionAuditMetrics:
    """Co-mention inference audit counts under ADR-0135 and gold split #933."""

    actor_target_pairs: int
    alias_merged_pairs: int
    unmarked_inferences: int
    missing_annotation_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize these co-mention audit counts to a JSON-compatible dictionary."""
        return {
            "actor_target_pairs": self.actor_target_pairs,
            "alias_merged_pairs": self.alias_merged_pairs,
            "unmarked_inferences": self.unmarked_inferences,
            "missing_annotation_count": self.missing_annotation_count,
        }


@dataclass(frozen=True)
class AblationVariantInput:
    """Input record for one baseline run or single-stage ablation variant."""

    variant_id: str
    disabled_stages: tuple[str, ...]
    split: str
    document_set_id: str
    model_id: str
    settings_fingerprint: str
    execution_report: tuple[StageExecutionObservation, ...]
    layer_counts: Mapping[str, Mapping[str, int]]
    stage_cost_ms: Mapping[str, float]
    total_cost_ms: float
    total_llm_calls: int
    peak_memory_mib: float
    comention_audit: ComentionAuditMetrics | None = None
    exclusion_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this variant input to a JSON-compatible dictionary."""
        return {
            "variant_id": self.variant_id,
            "disabled_stages": list(self.disabled_stages),
            "split": self.split,
            "document_set_id": self.document_set_id,
            "model_id": self.model_id,
            "settings_fingerprint": self.settings_fingerprint,
            "execution_report": [obs.to_dict() for obs in self.execution_report],
            "layer_counts": {k: dict(v) for k, v in self.layer_counts.items()},
            "stage_cost_ms": {k: _round2(v) for k, v in self.stage_cost_ms.items()},
            "total_cost_ms": _round2(self.total_cost_ms),
            "total_llm_calls": self.total_llm_calls,
            "peak_memory_mib": _round2(self.peak_memory_mib),
            "comention_audit": self.comention_audit.to_dict() if self.comention_audit is not None else None,
            "exclusion_reason": self.exclusion_reason,
        }


@dataclass(frozen=True)
class AblationVariantResult:
    """Validated comparison output for one ablation variant against baseline."""

    variant_id: str
    disabled_stages: tuple[str, ...]
    valid_comparison: bool
    exclusion_reason: str | None
    split: str
    layer_deltas: dict[str, LayerBundleMetrics]
    stage_cost_ms: dict[str, float]
    total_cost_ms: float
    delta_total_cost_ms: float | None
    delta_llm_calls: int | None
    delta_peak_memory_mib: float | None
    comention_audit: ComentionAuditMetrics | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this variant result to a JSON-compatible dictionary."""
        return {
            "variant_id": self.variant_id,
            "disabled_stages": list(self.disabled_stages),
            "valid_comparison": self.valid_comparison,
            "exclusion_reason": self.exclusion_reason,
            "split": self.split,
            "layer_deltas": {k: v.to_dict() for k, v in self.layer_deltas.items()},
            "stage_cost_ms": {k: _round2(v) for k, v in self.stage_cost_ms.items()},
            "total_cost_ms": _round2(self.total_cost_ms),
            "delta_total_cost_ms": _round2(self.delta_total_cost_ms)
            if self.delta_total_cost_ms is not None
            else None,
            "delta_llm_calls": self.delta_llm_calls,
            "delta_peak_memory_mib": _round2(self.delta_peak_memory_mib)
            if self.delta_peak_memory_mib is not None
            else None,
            "comention_audit": self.comention_audit.to_dict() if self.comention_audit is not None else None,
        }


@dataclass(frozen=True)
class BaselineVariabilitySummary:
    """Spread of micro-F1 and total cost across repeated baseline runs."""

    runs_count: int
    f1_min: float
    f1_max: float
    f1_mean: float
    f1_spread: float
    cost_spread_ms: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize this baseline variability summary to a JSON-compatible dictionary."""
        return {
            "runs_count": self.runs_count,
            "f1_min": self.f1_min,
            "f1_max": self.f1_max,
            "f1_mean": self.f1_mean,
            "f1_spread": self.f1_spread,
            "cost_spread_ms": self.cost_spread_ms,
        }


@dataclass(frozen=True)
class AblationMatrixReport:
    """Complete ablation matrix report covering inventory, variants, and exclusions."""

    schema_version: str
    source: str
    real_llm_executed: bool
    baseline_variant_id: str
    baseline_variability: BaselineVariabilitySummary
    inventory: tuple[StageInventoryEntry, ...]
    variants: tuple[AblationVariantResult, ...]
    unmeasurable_cases: tuple[dict[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ablation matrix report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "baseline_variant_id": self.baseline_variant_id,
            "baseline_variability": self.baseline_variability.to_dict(),
            "inventory": [entry.to_dict() for entry in self.inventory],
            "variants": [variant.to_dict() for variant in self.variants],
            "unmeasurable_cases": [dict(case) for case in self.unmeasurable_cases],
        }


def validate_ablation_variant(
    baseline: AblationVariantInput,
    variant: AblationVariantInput,
    inventory: Sequence[StageInventoryEntry] | Mapping[str, StageInventoryEntry] | None = None,
    *,
    require_single_stage: bool = True,
) -> tuple[bool, str | None]:
    """Validate whether ``variant`` can be fairly compared against ``baseline``.

    Checks, in order:

    1. Explicit ``variant.exclusion_reason`` already attached by the caller.
    2. Unknown stages or non-disableable invariants in ``variant.disabled_stages``.
    3. Single-stage isolation when ``require_single_stage=True``.
    4. Active stage dependencies declared in ``inventory``.
    5. ADR-0060 split validity and match against ``baseline.split``.
    6. Matching ``document_set_id``, ``model_id``, and ``settings_fingerprint``.
    7. Execution-report confirmation (non-empty report, no incompatible cache
       reuse, invariants actually ran, declared disabled stages did *not* run,
       and no active stage failed).

    Returns ``(True, None)`` when valid, or ``(False, reason)`` otherwise.
    """
    if variant.exclusion_reason:
        return False, variant.exclusion_reason

    inv_map = _index_inventory(inventory)
    disabled_set = set(variant.disabled_stages)

    for stage_id in variant.disabled_stages:
        entry = inv_map.get(stage_id)
        if entry is None:
            return False, f"unknown_stage:{stage_id}"
        if not entry.disableable:
            return False, f"non_disableable_invariant:{stage_id}"

    if require_single_stage and len(disabled_set) != 1:
        return False, f"single_stage_isolation_violated:disabled_count={len(disabled_set)}"

    for entry in inv_map.values():
        if entry.stage_id in disabled_set:
            continue
        for dep in entry.depends_on:
            if dep in disabled_set:
                return False, f"dependency_violated:{entry.stage_id}_requires_{dep}"

    if variant.split not in VALID_SPLITS:
        return False, f"invalid_split:{variant.split}"
    if baseline.split not in VALID_SPLITS:
        return False, f"invalid_baseline_split:{baseline.split}"
    if variant.split != baseline.split:
        return False, f"split_mismatch:{baseline.split}_vs_{variant.split}"

    if variant.document_set_id != baseline.document_set_id:
        return False, f"document_set_mismatch:{baseline.document_set_id}_vs_{variant.document_set_id}"
    if variant.model_id != baseline.model_id:
        return False, f"model_mismatch:{baseline.model_id}_vs_{variant.model_id}"
    if variant.settings_fingerprint != baseline.settings_fingerprint:
        return False, "settings_fingerprint_mismatch"

    if not variant.execution_report:
        return False, "missing_execution_report"

    obs_by_id: dict[str, StageExecutionObservation] = {}
    for obs in variant.execution_report:
        if obs.cache_reused and not obs.cache_compatible:
            return False, f"incompatible_cache:{obs.stage_id}"
        obs_by_id[obs.stage_id] = obs

    for entry in inv_map.values():
        if not entry.disableable:
            inv_obs = obs_by_id.get(entry.stage_id)
            if inv_obs is None:
                return False, f"invariant_unobserved:{entry.stage_id}"
            if not inv_obs.ran or inv_obs.status not in {"ran", "ok"}:
                return False, f"invariant_did_not_run:{entry.stage_id}"

    for stage_id in variant.disabled_stages:
        dis_obs = obs_by_id.get(stage_id)
        if dis_obs is None:
            return False, f"disabled_stage_unobserved:{stage_id}"
        if dis_obs.ran:
            return False, f"disabled_stage_actually_ran:{stage_id}"

    for obs in variant.execution_report:
        if obs.stage_id not in disabled_set and obs.status == "failed":
            return False, f"stage_failed:{obs.stage_id}"

    return True, None


def compute_layer_delta(
    layer: str,
    baseline_counts: Mapping[str, int],
    variant_counts: Mapping[str, int],
) -> LayerBundleMetrics:
    """Compute precision, recall, F1, TP gained/lost, and review load for one layer.

    When ``variant_counts`` omits explicit ``tp_gained`` or ``tp_lost`` values,
    they are derived conservatively from the net TP difference against
    ``baseline_counts``.  When ``review_load`` is omitted, it defaults to
    ``tp + fp``.
    """
    b_tp = _require_non_negative_int(baseline_counts.get("tp", 0), f"{layer}.baseline.tp")
    v_tp = _require_non_negative_int(variant_counts.get("tp", 0), f"{layer}.variant.tp")
    v_fp = _require_non_negative_int(variant_counts.get("fp", 0), f"{layer}.variant.fp")
    v_fn = _require_non_negative_int(variant_counts.get("fn", 0), f"{layer}.variant.fn")

    if "tp_gained" in variant_counts:
        tp_gained = _require_non_negative_int(variant_counts["tp_gained"], f"{layer}.variant.tp_gained")
    else:
        tp_gained = max(0, v_tp - b_tp)

    if "tp_lost" in variant_counts:
        tp_lost = _require_non_negative_int(variant_counts["tp_lost"], f"{layer}.variant.tp_lost")
    else:
        tp_lost = max(0, b_tp - v_tp)

    if "review_load" in variant_counts:
        review_load = _require_non_negative_int(variant_counts["review_load"], f"{layer}.variant.review_load")
    else:
        review_load = v_tp + v_fp

    precision = _round4(v_tp / (v_tp + v_fp)) if (v_tp + v_fp) > 0 else 0.0
    recall = _round4(v_tp / (v_tp + v_fn)) if (v_tp + v_fn) > 0 else 0.0
    f1_denom = 2 * v_tp + v_fp + v_fn
    f1 = _round4((2 * v_tp) / f1_denom) if f1_denom > 0 else 0.0

    return LayerBundleMetrics(
        layer=layer,
        tp=v_tp,
        fp=v_fp,
        fn=v_fn,
        tp_gained=tp_gained,
        tp_lost=tp_lost,
        precision=precision,
        recall=recall,
        f1=f1,
        review_load=review_load,
    )


def _overall_micro_f1(run: AblationVariantInput) -> float:
    total_tp = 0
    total_fp = 0
    total_fn = 0
    for counts in run.layer_counts.values():
        total_tp += _require_non_negative_int(counts.get("tp", 0), f"{run.variant_id}.tp")
        total_fp += _require_non_negative_int(counts.get("fp", 0), f"{run.variant_id}.fp")
        total_fn += _require_non_negative_int(counts.get("fn", 0), f"{run.variant_id}.fn")
    denom = 2 * total_tp + total_fp + total_fn
    return _round4((2 * total_tp) / denom) if denom > 0 else 0.0


def summarize_baseline_variability(
    baseline_runs: Sequence[AblationVariantInput],
) -> BaselineVariabilitySummary:
    """Summarize micro-F1 and total-cost spread across repeated baseline runs."""
    if not baseline_runs:
        raise ValueError("baseline_runs must contain at least one run.")

    f1_values = [_overall_micro_f1(run) for run in baseline_runs]
    costs = [_require_non_negative_float(run.total_cost_ms, f"{run.variant_id}.total_cost_ms") for run in baseline_runs]

    f1_min = _round4(min(f1_values))
    f1_max = _round4(max(f1_values))
    f1_mean = _round4(sum(f1_values) / len(f1_values))
    f1_spread = _round4(f1_max - f1_min)
    cost_spread_ms = _round2(max(costs) - min(costs))

    return BaselineVariabilitySummary(
        runs_count=len(baseline_runs),
        f1_min=f1_min,
        f1_max=f1_max,
        f1_mean=f1_mean,
        f1_spread=f1_spread,
        cost_spread_ms=cost_spread_ms,
    )


def build_ablation_matrix(
    baseline_runs: Sequence[AblationVariantInput],
    variants: Sequence[AblationVariantInput],
    *,
    inventory: Sequence[StageInventoryEntry] | Mapping[str, StageInventoryEntry] | None = None,
    require_single_stage: bool = True,
    source: str = EVALUATION_SOURCE,
    real_llm_executed: bool = False,
) -> AblationMatrixReport:
    """Build a complete ``AblationMatrixReport`` from baseline runs and variants.

    The first entry of ``baseline_runs`` serves as the comparison reference
    while all entries contribute to ``baseline_variability``.  Invalid or
    unmeasurable variants are retained in ``variants`` with
    ``valid_comparison=False`` and listed explicitly in ``unmeasurable_cases``.
    """
    if not baseline_runs:
        raise ValueError("baseline_runs must contain at least one baseline run.")

    inv_map = _index_inventory(inventory)
    inv_tuple = tuple(inv_map.values())
    baseline = baseline_runs[0]
    variability = summarize_baseline_variability(baseline_runs)

    results: list[AblationVariantResult] = []
    unmeasurable: list[dict[str, str]] = []

    for variant in variants:
        valid, reason = validate_ablation_variant(
            baseline,
            variant,
            inv_map,
            require_single_stage=require_single_stage,
        )
        stage_cost_copy = {k: _round2(v) for k, v in variant.stage_cost_ms.items()}
        if valid:
            all_layers = sorted(set(baseline.layer_counts) | set(variant.layer_counts))
            layer_deltas = {
                layer: compute_layer_delta(
                    layer,
                    baseline.layer_counts.get(layer, {"tp": 0, "fp": 0, "fn": 0}),
                    variant.layer_counts.get(layer, {"tp": 0, "fp": 0, "fn": 0}),
                )
                for layer in all_layers
            }
            delta_cost: float | None = _round2(variant.total_cost_ms - baseline.total_cost_ms)
            delta_llm: int | None = variant.total_llm_calls - baseline.total_llm_calls
            delta_mem: float | None = _round2(variant.peak_memory_mib - baseline.peak_memory_mib)
        else:
            layer_deltas = {}
            delta_cost = None
            delta_llm = None
            delta_mem = None
            unmeasurable.append({"variant_id": variant.variant_id, "reason": reason or "excluded"})

        results.append(
            AblationVariantResult(
                variant_id=variant.variant_id,
                disabled_stages=variant.disabled_stages,
                valid_comparison=valid,
                exclusion_reason=reason,
                split=variant.split,
                layer_deltas=layer_deltas,
                stage_cost_ms=stage_cost_copy,
                total_cost_ms=_round2(variant.total_cost_ms),
                delta_total_cost_ms=delta_cost,
                delta_llm_calls=delta_llm,
                delta_peak_memory_mib=delta_mem,
                comention_audit=variant.comention_audit,
            )
        )

    return AblationMatrixReport(
        schema_version=ABLATION_SCHEMA_VERSION,
        source=source,
        real_llm_executed=real_llm_executed,
        baseline_variant_id=baseline.variant_id,
        baseline_variability=variability,
        inventory=inv_tuple,
        variants=tuple(results),
        unmeasurable_cases=tuple(unmeasurable),
    )


def _make_execution_report(
    *,
    disabled: frozenset[str] = frozenset(),
    stage_cost_ms: Mapping[str, float],
    stage_llm_calls: Mapping[str, int] | None = None,
    incompatible_cache_stage: str | None = None,
    peak_memory_mib: float = 1024.0,
) -> tuple[StageExecutionObservation, ...]:
    llm_map = stage_llm_calls or {}
    observations: list[StageExecutionObservation] = []
    for entry in DEFAULT_STAGE_INVENTORY:
        sid = entry.stage_id
        is_disabled = sid in disabled
        is_bad_cache = sid == incompatible_cache_stage
        observations.append(
            StageExecutionObservation(
                stage_id=sid,
                ran=not is_disabled,
                status="skipped" if is_disabled else "ran",
                cache_reused=is_bad_cache,
                cache_compatible=not is_bad_cache,
                duration_ms=0.0 if is_disabled else float(stage_cost_ms.get(sid, 0.0)),
                llm_calls=0 if is_disabled else int(llm_map.get(sid, 0)),
                peak_memory_mib=peak_memory_mib,
            )
        )
    return tuple(observations)


def default_synthetic_ablation_inputs() -> tuple[tuple[AblationVariantInput, ...], tuple[AblationVariantInput, ...]]:
    """Return curated offline synthetic inputs for the #1424 ablation matrix.

    No LLM is executed (``real_llm_executed=False``).  The fixture covers:

    * 2 repeated baseline runs on ``dev`` for run-to-run variability;
    * all 8 disableable stages isolated one at a time (including separate
      ``4b_reference_edges`` and ``4b_comention_marking`` runs);
    * 1 incompatible-cache excluded case;
    * 1 non-disableable invariant rejected case;
    * 1 explicit unmeasurable case (missing gold annotations under #933).
    """
    doc_set = "synthetic-dev-8docs"
    model_id = "offline-synthetic-stub/v1"
    settings_fp = "fp-ablation-1424-v1"

    base_stage_costs: dict[str, float] = {
        "stage1_ingestion": 120.0,
        "stage2_regex_iocs": 45.0,
        "stage3b_quote_validation": 35.0,
        "stage5_stix_validation": 60.0,
        "security_egress_guards": 10.0,
        "2b_gazetteer": 30.0,
        "2c_ttp_semantic": 210.0,
        "2d_cyner": 180.0,
        "2e_gliner": 240.0,
        "3d_verify": 420.0,
        "3doc_relations": 650.0,
        "4b_reference_edges": 50.0,
        "4b_comention_marking": 25.0,
    }
    base_llm_calls: dict[str, int] = {
        "3d_verify": 16,
        "3doc_relations": 8,
    }
    base_layers: dict[str, dict[str, int]] = {
        "entities": {"tp": 80, "fp": 18, "fn": 12, "review_load": 98},
        "ttps": {"tp": 34, "fp": 14, "fn": 10, "review_load": 48},
        "relations": {"tp": 26, "fp": 20, "fn": 14, "review_load": 46},
    }
    base_comention = ComentionAuditMetrics(
        actor_target_pairs=12,
        alias_merged_pairs=2,
        unmarked_inferences=0,
        missing_annotation_count=4,
    )

    baseline_r1 = AblationVariantInput(
        variant_id="baseline-dev-r1",
        disabled_stages=(),
        split="dev",
        document_set_id=doc_set,
        model_id=model_id,
        settings_fingerprint=settings_fp,
        execution_report=_make_execution_report(
            stage_cost_ms=base_stage_costs,
            stage_llm_calls=base_llm_calls,
            peak_memory_mib=1536.0,
        ),
        layer_counts=base_layers,
        stage_cost_ms=base_stage_costs,
        total_cost_ms=sum(base_stage_costs.values()),
        total_llm_calls=sum(base_llm_calls.values()),
        peak_memory_mib=1536.0,
        comention_audit=base_comention,
    )

    r2_costs = dict(base_stage_costs)
    r2_costs["3doc_relations"] = 668.0
    baseline_r2 = AblationVariantInput(
        variant_id="baseline-dev-r2",
        disabled_stages=(),
        split="dev",
        document_set_id=doc_set,
        model_id=model_id,
        settings_fingerprint=settings_fp,
        execution_report=_make_execution_report(
            stage_cost_ms=r2_costs,
            stage_llm_calls=base_llm_calls,
            peak_memory_mib=1544.0,
        ),
        layer_counts={
            "entities": {"tp": 80, "fp": 18, "fn": 12, "review_load": 98},
            "ttps": {"tp": 33, "fp": 14, "fn": 11, "review_load": 47},
            "relations": {"tp": 26, "fp": 21, "fn": 14, "review_load": 47},
        },
        stage_cost_ms=r2_costs,
        total_cost_ms=sum(r2_costs.values()),
        total_llm_calls=sum(base_llm_calls.values()),
        peak_memory_mib=1544.0,
        comention_audit=base_comention,
    )

    variant_specs: list[tuple[str, dict[str, dict[str, int]], float, ComentionAuditMetrics | None]] = [
        (
            "2b_gazetteer",
            {
                "entities": {"tp": 72, "fp": 14, "fn": 20, "tp_gained": 0, "tp_lost": 8, "review_load": 86},
                "ttps": {"tp": 34, "fp": 14, "fn": 10, "tp_gained": 0, "tp_lost": 0, "review_load": 48},
                "relations": {"tp": 24, "fp": 18, "fn": 16, "tp_gained": 0, "tp_lost": 2, "review_load": 42},
            },
            1490.0,
            base_comention,
        ),
        (
            "2c_ttp_semantic",
            {
                "entities": {"tp": 80, "fp": 18, "fn": 12, "tp_gained": 0, "tp_lost": 0, "review_load": 98},
                "ttps": {"tp": 30, "fp": 8, "fn": 14, "tp_gained": 1, "tp_lost": 5, "review_load": 38},
                "relations": {"tp": 26, "fp": 20, "fn": 14, "tp_gained": 0, "tp_lost": 0, "review_load": 46},
            },
            1280.0,
            base_comention,
        ),
        (
            "2d_cyner",
            {
                "entities": {"tp": 75, "fp": 12, "fn": 17, "tp_gained": 0, "tp_lost": 5, "review_load": 87},
                "ttps": {"tp": 34, "fp": 14, "fn": 10, "tp_gained": 0, "tp_lost": 0, "review_load": 48},
                "relations": {"tp": 25, "fp": 19, "fn": 15, "tp_gained": 0, "tp_lost": 1, "review_load": 44},
            },
            1320.0,
            base_comention,
        ),
        (
            "2e_gliner",
            {
                "entities": {"tp": 77, "fp": 15, "fn": 15, "tp_gained": 1, "tp_lost": 4, "review_load": 92},
                "ttps": {"tp": 34, "fp": 14, "fn": 10, "tp_gained": 0, "tp_lost": 0, "review_load": 48},
                "relations": {"tp": 26, "fp": 19, "fn": 14, "tp_gained": 0, "tp_lost": 0, "review_load": 45},
            },
            1240.0,
            base_comention,
        ),
        (
            "3d_verify",
            {
                "entities": {"tp": 80, "fp": 18, "fn": 12, "tp_gained": 0, "tp_lost": 0, "review_load": 98},
                "ttps": {"tp": 34, "fp": 14, "fn": 10, "tp_gained": 0, "tp_lost": 0, "review_load": 48},
                "relations": {"tp": 28, "fp": 31, "fn": 12, "tp_gained": 2, "tp_lost": 0, "review_load": 59},
            },
            1510.0,
            base_comention,
        ),
        (
            "3doc_relations",
            {
                "entities": {"tp": 80, "fp": 18, "fn": 12, "tp_gained": 0, "tp_lost": 0, "review_load": 98},
                "ttps": {"tp": 34, "fp": 14, "fn": 10, "tp_gained": 0, "tp_lost": 0, "review_load": 48},
                "relations": {"tp": 21, "fp": 13, "fn": 19, "tp_gained": 0, "tp_lost": 5, "review_load": 34},
            },
            1480.0,
            base_comention,
        ),
        (
            "4b_reference_edges",
            {
                "entities": {"tp": 80, "fp": 18, "fn": 12, "tp_gained": 0, "tp_lost": 0, "review_load": 98},
                "ttps": {"tp": 34, "fp": 14, "fn": 10, "tp_gained": 0, "tp_lost": 0, "review_load": 48},
                "relations": {"tp": 25, "fp": 11, "fn": 15, "tp_gained": 0, "tp_lost": 1, "review_load": 36},
            },
            1532.0,
            base_comention,
        ),
        (
            "4b_comention_marking",
            {
                "entities": {"tp": 80, "fp": 18, "fn": 12, "tp_gained": 0, "tp_lost": 0, "review_load": 98},
                "ttps": {"tp": 34, "fp": 14, "fn": 10, "tp_gained": 0, "tp_lost": 0, "review_load": 48},
                "relations": {"tp": 26, "fp": 20, "fn": 14, "tp_gained": 0, "tp_lost": 0, "review_load": 46},
            },
            1534.0,
            ComentionAuditMetrics(
                actor_target_pairs=12,
                alias_merged_pairs=2,
                unmarked_inferences=12,
                missing_annotation_count=4,
            ),
        ),
    ]

    variants: list[AblationVariantInput] = []
    for stage_id, layers, mem_mib, audit in variant_specs:
        costs = {k: (0.0 if k == stage_id else v) for k, v in base_stage_costs.items()}
        calls = {k: (0 if k == stage_id else v) for k, v in base_llm_calls.items()}
        variants.append(
            AblationVariantInput(
                variant_id=f"ablate-{stage_id}",
                disabled_stages=(stage_id,),
                split="dev",
                document_set_id=doc_set,
                model_id=model_id,
                settings_fingerprint=settings_fp,
                execution_report=_make_execution_report(
                    disabled=frozenset({stage_id}),
                    stage_cost_ms=costs,
                    stage_llm_calls=calls,
                    peak_memory_mib=mem_mib,
                ),
                layer_counts=layers,
                stage_cost_ms=costs,
                total_cost_ms=sum(costs.values()),
                total_llm_calls=sum(calls.values()),
                peak_memory_mib=mem_mib,
                comention_audit=audit,
            )
        )

    stale_costs = {k: (0.0 if k == "2c_ttp_semantic" else v) for k, v in base_stage_costs.items()}
    variants.append(
        AblationVariantInput(
            variant_id="ablate-2c_ttp_semantic-stale-cache",
            disabled_stages=("2c_ttp_semantic",),
            split="dev",
            document_set_id=doc_set,
            model_id=model_id,
            settings_fingerprint=settings_fp,
            execution_report=_make_execution_report(
                disabled=frozenset({"2c_ttp_semantic"}),
                stage_cost_ms=stale_costs,
                stage_llm_calls=base_llm_calls,
                incompatible_cache_stage="3doc_relations",
                peak_memory_mib=1280.0,
            ),
            layer_counts=base_layers,
            stage_cost_ms=stale_costs,
            total_cost_ms=sum(stale_costs.values()),
            total_llm_calls=sum(base_llm_calls.values()),
            peak_memory_mib=1280.0,
            comention_audit=base_comention,
        )
    )

    no_3b_costs = {k: (0.0 if k == "stage3b_quote_validation" else v) for k, v in base_stage_costs.items()}
    variants.append(
        AblationVariantInput(
            variant_id="ablate-stage3b_quote_validation",
            disabled_stages=("stage3b_quote_validation",),
            split="dev",
            document_set_id=doc_set,
            model_id=model_id,
            settings_fingerprint=settings_fp,
            execution_report=_make_execution_report(
                disabled=frozenset({"stage3b_quote_validation"}),
                stage_cost_ms=no_3b_costs,
                stage_llm_calls=base_llm_calls,
                peak_memory_mib=1520.0,
            ),
            layer_counts=base_layers,
            stage_cost_ms=no_3b_costs,
            total_cost_ms=sum(no_3b_costs.values()),
            total_llm_calls=sum(base_llm_calls.values()),
            peak_memory_mib=1520.0,
            comention_audit=base_comention,
        )
    )

    no_3doc_costs = {k: (0.0 if k == "3doc_relations" else v) for k, v in base_stage_costs.items()}
    variants.append(
        AblationVariantInput(
            variant_id="ablate-3doc_relations-unmeasurable",
            disabled_stages=("3doc_relations",),
            split="dev",
            document_set_id=doc_set,
            model_id=model_id,
            settings_fingerprint=settings_fp,
            execution_report=_make_execution_report(
                disabled=frozenset({"3doc_relations"}),
                stage_cost_ms=no_3doc_costs,
                stage_llm_calls={"3d_verify": 16},
                peak_memory_mib=1480.0,
            ),
            layer_counts={},
            stage_cost_ms=no_3doc_costs,
            total_cost_ms=sum(no_3doc_costs.values()),
            total_llm_calls=16,
            peak_memory_mib=1480.0,
            comention_audit=None,
            exclusion_reason="missing_gold_annotations:#933",
        )
    )

    return (baseline_r1, baseline_r2), tuple(variants)


def render_ablation_matrix_markdown(report: AblationMatrixReport) -> str:
    """Render an ``AblationMatrixReport`` as concise Markdown summary tables."""
    lines: list[str] = [
        f"Schema: `{report.schema_version}` | Source: `{report.source}` | "
        f"`real_llm_executed={report.real_llm_executed}`",
        "",
        "> Caveat: Synthetic offline fixture only. Real LLM runs were NOT executed, "
        "and zero stages are disabled by default.",
        "",
        "### Baseline Variability",
        "",
        f"- Reference baseline: `{report.baseline_variant_id}`",
        f"- Runs: {report.baseline_variability.runs_count}",
        f"- Micro-F1 min / max / mean / spread: "
        f"{report.baseline_variability.f1_min:.4f} / {report.baseline_variability.f1_max:.4f} / "
        f"{report.baseline_variability.f1_mean:.4f} / {report.baseline_variability.f1_spread:.4f}",
        f"- Cost spread (ms): {report.baseline_variability.cost_spread_ms:.2f}",
        "",
        "### Variant Deltas",
        "",
        "| Variant | Disabled | Split | Valid | Layer | P | R | F1 | +TP / -TP "
        "| Review Load | Delta Cost (ms) | Delta LLM | Delta Mem (MiB) "
        "| Co-mention Unmarked / Missing (#933) | Reason |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]

    for variant in report.variants:
        disabled = ", ".join(variant.disabled_stages) if variant.disabled_stages else "-"
        if variant.comention_audit is not None:
            cm = f"{variant.comention_audit.unmarked_inferences} / {variant.comention_audit.missing_annotation_count}"
        else:
            cm = "-"
        if not variant.valid_comparison:
            lines.append(
                f"| `{variant.variant_id}` | `{disabled}` | `{variant.split}` | no "
                f"| - | - | - | - | - | - | - | - | - | {cm} "
                f"| `{variant.exclusion_reason or 'excluded'}` |"
            )
            continue
        delta_cost = f"{variant.delta_total_cost_ms:+.2f}" if variant.delta_total_cost_ms is not None else "-"
        delta_llm = f"{variant.delta_llm_calls:+d}" if variant.delta_llm_calls is not None else "-"
        delta_mem = f"{variant.delta_peak_memory_mib:+.2f}" if variant.delta_peak_memory_mib is not None else "-"
        for layer_name in sorted(variant.layer_deltas):
            m = variant.layer_deltas[layer_name]
            lines.append(
                f"| `{variant.variant_id}` | `{disabled}` | `{variant.split}` | yes | `{layer_name}` | "
                f"{m.precision:.4f} | {m.recall:.4f} | {m.f1:.4f} | +{m.tp_gained}/-{m.tp_lost} | "
                f"{m.review_load} | {delta_cost} | {delta_llm} | {delta_mem} | {cm} | - |"
            )

    if report.unmeasurable_cases:
        lines.extend(
            [
                "",
                "### Excluded / Unmeasurable Cases",
                "",
                "| Variant | Reason |",
                "|---|---|",
            ]
        )
        for case in report.unmeasurable_cases:
            lines.append(f"| `{case['variant_id']}` | `{case['reason']}` |")

    return "\n".join(lines) + "\n"
