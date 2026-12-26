# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone relation false-negative first-attested-loss reconciliation harness (#1724).

This module is pure stdlib and runs offline on either:

* the bundled synthetic fixture dataset returned by
  :func:`build_synthetic_fn_fixtures` (``real_llm_executed=False``), or
* an archived JSON reconciliation input payload containing bundle scores
  (``relations.stated``), stage reports, and decision-ledger entries.

Design invariants:

* **Offline only, no live LLM or pipeline execution.**  Synthetic runs are
  explicitly tagged ``source="synthetic_offline_fixture"`` and
  ``real_llm_executed=False``.  Archived runs also default to
  ``real_llm_executed=False`` unless the payload explicitly records otherwise.
* **No silent guessing when ``bundle_relations`` is absent.**  When an archive
  or document omits ``bundle_relations`` and falls back to pre-filtered
  ``relations``, it cannot prove the first persistent drop; it is marked
  explicitly as ``comparability_status="non_comparable"`` and unproven false
  negatives remain ``indeterminate``.
* **Zero unexplained count discrepancy.**  Reconciled ``TP``, ``FN``, and
  ``FP`` counts are verified against ``relations.stated`` per
  ``(doc_id, predicate)``.  Any non-zero delta is emitted in
  ``discrepancies`` and flips ``reconciliation_ok`` to ``False``.
* **Recovery cancellation and concurrent causes.**  If an attested recovery
  restores a relation after an earlier drop, that earlier drop is cancelled
  (not reported as the persistent cause).  Multiple surviving persistent drops
  are partitioned into a single ``primary_cause`` plus
  ``alternative_causes`` so each FN is counted exactly once.
* **Attested causes vs unverified hypotheses.**  Hypotheses (such as an
  untraced ``coreference_hypothesis`` on an ambiguous ``"the group"`` mention)
  never promote to attested causes.  Unproven FNs stay ``indeterminate`` and
  remain explicitly in the denominator for coverage and precision metrics.
* **Polarity isolation.**  Denied assertions (for example,
  ``"A does not use B"``) without a matching positive gold annotation are
  isolated under ``denied_assertions`` and never inflate positive FN counts.
* **No custom top-level exception classes.**  Validation errors raise standard
  ``ValueError``.
"""
from __future__ import annotations

import json
import math
import random
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-relation-fn-reconcile/1"
EVALUATOR_VERSION = "relation_fn_reconcile/1.0"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-relation-fn-reconcile-v1"
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_ARCHIVE = "archived_trace_input"

ADR_0060_NOTE = (
    "Diagnostics only under ADR-0060: no threshold, prompt, or pipeline default "
    "was tuned or modified on the internal evaluation set."
)

BRANCH_PROVENANCE_VALUES: tuple[str, ...] = (
    "3doc",
    "chunk_extract",
    "verify_3d",
    "merge",
    "review",
    "stix_serialize",
)

CAUSE_STAGES: tuple[str, ...] = (
    "chunk_selection",
    "proposal",
    "verification_reject",
    "held_for_review",
    "merge_collision",
    "alias_resolution",
    "direction_reversed",
    "filtering",
    "stix_serialization",
    "matching_gap",
)
CAUSE_INDETERMINATE = "indeterminate"
ALL_CAUSES: tuple[str, ...] = CAUSE_STAGES + (CAUSE_INDETERMINATE,)

_CAUSE_STAGE_INDEX: dict[str, int] = {stage: idx for idx, stage in enumerate(CAUSE_STAGES)}

_CAUSE_ALIASES: dict[str, str] = {
    "chunk_select": "chunk_selection",
    "chunk_selection": "chunk_selection",
    "proposal": "proposal",
    "model_proposal": "proposal",
    "never_proposed": "proposal",
    "verify_reject": "verification_reject",
    "verification_reject": "verification_reject",
    "verification_rejected": "verification_reject",
    "verify_3d_reject": "verification_reject",
    "held_for_review": "held_for_review",
    "review_hold": "held_for_review",
    "held": "held_for_review",
    "merge_collision": "merge_collision",
    "duplicate_merge_collision": "merge_collision",
    "merge": "merge_collision",
    "alias_resolution": "alias_resolution",
    "alias": "alias_resolution",
    "direction_reversed": "direction_reversed",
    "reversed_direction": "direction_reversed",
    "wrong_direction": "direction_reversed",
    "filtering": "filtering",
    "filtered": "filtering",
    "stix_serialization": "stix_serialization",
    "serialization": "stix_serialization",
    "serialization_loss": "stix_serialization",
    "stix_serialize": "stix_serialization",
    "matching_gap": "matching_gap",
    "matching": "matching_gap",
    "indeterminate": CAUSE_INDETERMINATE,
    "insufficient_trace": CAUSE_INDETERMINATE,
}

_DROP_OUTCOMES: frozenset[str] = frozenset({
    "drop",
    "dropped",
    "loss",
    "lost",
    "fail",
    "failed",
    "reject",
    "rejected",
    "held",
    "hold",
    "collision",
    "merged_away",
    "filtered",
    "reversed",
    "alias_mismatch",
    "serialization_loss",
})

_RECOVERY_OUTCOMES: frozenset[str] = frozenset({
    "recover",
    "recovered",
    "restore",
    "restored",
    "pass",
    "passed",
    "present",
    "kept",
    "accepted",
})

_DENIED_POLARITIES: frozenset[str] = frozenset({
    "denied",
    "negated",
    "negative",
    "not_stated",
    "absent",
})

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Offline reconciliation harness only: no live LLM calls or pipeline runs are executed here.",
    "Synthetic baseline results validate reconciliation logic and do not measure real-world recall.",
    "Real archived replay against exported bundle/stage/ledger artifacts and blind human audit "
    "remain pending.",
    ADR_0060_NOTE,
)


def _norm_text(value: Any) -> str:
    """Normalize free text by stripping, lowercasing, and collapsing internal whitespace."""
    return " ".join(str(value or "").strip().lower().split())


def _norm_predicate(value: Any) -> str:
    """Normalize a relation predicate name into hyphenated lowercase form."""
    text = _norm_text(value).replace("_", "-")
    return text or "unknown"


def _norm_stage(value: Any) -> str:
    """Normalize a stage/cause label into one of ``ALL_CAUSES`` or raise ``ValueError``."""
    raw = _norm_text(value).replace("-", "_").replace(" ", "_")
    if not raw:
        raise ValueError("Trace event stage must be a non-empty string.")
    if raw in _CAUSE_ALIASES:
        return _CAUSE_ALIASES[raw]
    raise ValueError(f"Unknown relation FN cause stage: {value!r}")


def _norm_polarity(value: Any) -> str:
    """Normalize a relation assertion/polarity marker to ``stated`` or ``denied``."""
    raw = _norm_text(value).replace("-", "_").replace(" ", "_")
    if not raw or raw in {"stated", "positive", "affirmed", "asserted", "true"}:
        return "stated"
    if raw in _DENIED_POLARITIES:
        return "denied"
    return raw


def _is_denied_polarity(value: Any) -> bool:
    """Return True when a polarity/assertion value represents a denied claim."""
    return _norm_polarity(value) == "denied"


def resolve_alias(name: str, aliases: Mapping[str, str] | None = None) -> str:
    """Resolve an entity surface form through an optional case-insensitive alias table."""
    norm = _norm_text(name)
    if not aliases:
        return norm
    normalized_map = {_norm_text(k): _norm_text(v) for k, v in aliases.items()}
    return normalized_map.get(norm, norm)


def canonical_oriented_triple(
    source: str,
    predicate: str,
    target: str,
    *,
    aliases: Mapping[str, str] | None = None,
) -> tuple[str, str, str]:
    """Build a canonical oriented ``(source, predicate, target)`` triple key.

    Orientation is strictly preserved so ``(A, uses, B)`` and ``(B, uses, A)``
    remain distinct keys.
    """
    return (
        resolve_alias(source, aliases),
        _norm_predicate(predicate),
        resolve_alias(target, aliases),
    )


def format_triple_key(doc_id: str, triple: tuple[str, str, str]) -> str:
    """Format a ``(doc_id, canonical_oriented_triple)`` pair as a stable string key."""
    src, pred, tgt = triple
    return f"{_norm_text(doc_id)}|{src}|{pred}|{tgt}"


def _quantile(sorted_values: Sequence[float], q: float) -> float:
    """Compute a linear-interpolated quantile on a non-empty sorted sequence."""
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = (len(sorted_values) - 1) * q
    low = math.floor(pos)
    high = math.ceil(pos)
    if low == high:
        return sorted_values[low]
    weight = pos - low
    return sorted_values[low] * (1.0 - weight) + sorted_values[high] * weight


@dataclass(frozen=True)
class TraceEvent:
    """Normalized stage-report or decision-ledger event linked to a relation triple.

    Attributes capture branch provenance, stage position, whether the event is
    an attested drop, an attested recovery, or an unverified hypothesis, and
    optional raw keys retained locally for offline inspection.
    """

    doc_id: str
    triple: tuple[str, str, str]
    stage: str
    branch: str
    outcome: str
    reason: str
    seq: int = 0
    kind: str = "attested"
    hypothesis_type: str = ""
    evidence_trace: str = ""
    raw_source: str = ""
    raw_predicate: str = ""
    raw_target: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this trace event to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "triple": list(self.triple),
            "stage": self.stage,
            "branch": self.branch,
            "outcome": self.outcome,
            "reason": self.reason,
            "seq": self.seq,
            "kind": self.kind,
            "hypothesis_type": self.hypothesis_type,
            "evidence_trace": self.evidence_trace,
            "raw_key": [self.doc_id, self.raw_source, self.raw_predicate, self.raw_target],
        }


@dataclass(frozen=True)
class CancelledDrop:
    """Record of an earlier attested drop cancelled by a later attested recovery."""

    stage: str
    branch: str
    reason: str
    cancelled_by_stage: str
    cancelled_by_branch: str
    cancelled_by_reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this cancelled drop record to a JSON-compatible dictionary."""
        return {
            "stage": self.stage,
            "branch": self.branch,
            "reason": self.reason,
            "cancelled_by_stage": self.cancelled_by_stage,
            "cancelled_by_branch": self.cancelled_by_branch,
            "cancelled_by_reason": self.cancelled_by_reason,
        }


@dataclass(frozen=True)
class HypothesisNote:
    """Unverified hypothesis attached to an FN without promoting it to an attested cause."""

    hypothesis_type: str
    stage: str
    branch: str
    reason: str
    evidence_trace: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this unverified hypothesis to a JSON-compatible dictionary."""
        return {
            "hypothesis_type": self.hypothesis_type,
            "stage": self.stage,
            "branch": self.branch,
            "reason": self.reason,
            "evidence_trace": self.evidence_trace,
        }


@dataclass(frozen=True)
class FnAttribution:
    """First-attested-loss attribution for a single positive gold false negative."""

    doc_id: str
    family_id: str
    triple: tuple[str, str, str]
    triple_key: str
    raw_key: tuple[str, str, str, str]
    primary_cause: str
    primary_branch: str
    primary_reason: str
    alternative_causes: tuple[str, ...]
    cancelled_drops: tuple[CancelledDrop, ...]
    hypotheses: tuple[HypothesisNote, ...]
    comparability_status: str
    branch_provenance: tuple[str, ...]
    has_denied_conflict: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this FN attribution record to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "family_id": self.family_id,
            "triple": list(self.triple),
            "triple_key": self.triple_key,
            "raw_key": list(self.raw_key),
            "primary_cause": self.primary_cause,
            "primary_branch": self.primary_branch,
            "primary_reason": self.primary_reason,
            "alternative_causes": list(self.alternative_causes),
            "cancelled_drops": [item.to_dict() for item in self.cancelled_drops],
            "hypotheses": [item.to_dict() for item in self.hypotheses],
            "comparability_status": self.comparability_status,
            "branch_provenance": list(self.branch_provenance),
            "has_denied_conflict": self.has_denied_conflict,
        }


@dataclass(frozen=True)
class DeniedAssertionRecord:
    """Isolated denied/negated relation claim excluded from positive FN counts."""

    doc_id: str
    family_id: str
    triple: tuple[str, str, str]
    triple_key: str
    polarity: str
    quote: str
    has_positive_gold_conflict: bool
    counted_as_positive_fn: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this denied assertion record to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "family_id": self.family_id,
            "triple": list(self.triple),
            "triple_key": self.triple_key,
            "polarity": self.polarity,
            "quote": self.quote,
            "has_positive_gold_conflict": self.has_positive_gold_conflict,
            "counted_as_positive_fn": self.counted_as_positive_fn,
        }


@dataclass(frozen=True)
class DiscrepancyRecord:
    """Count discrepancy between reconciled triples and ``relations.stated``."""

    doc_id: str
    predicate: str
    metric: str
    expected: int
    actual: int
    delta: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this count discrepancy record to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "predicate": self.predicate,
            "metric": self.metric,
            "expected": self.expected,
            "actual": self.actual,
            "delta": self.delta,
        }


@dataclass(frozen=True)
class RecoverableRecallBound:
    """Optimistic upper bound ``k / (TP + FN)`` for a single cause or aggregate."""

    cause: str
    count: int
    denominator_tp_plus_fn: int
    upper_bound: float | None
    status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this recoverable recall bound to a JSON-compatible dictionary."""
        return {
            "cause": self.cause,
            "count": self.count,
            "denominator_tp_plus_fn": self.denominator_tp_plus_fn,
            "upper_bound": self.upper_bound,
            "status": self.status,
        }


@dataclass(frozen=True)
class DocumentReconciliation:
    """Per-document reconciliation summary and comparability status."""

    doc_id: str
    family_id: str
    comparability_status: str
    has_bundle_relations: bool
    non_comparable_reason: str
    tp_count: int
    fn_count: int
    fp_count: int
    gold_stated_count: int
    denied_non_fn_count: int
    recovered_tp_count: int
    reconciliation_ok: bool
    discrepancies: tuple[DiscrepancyRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this document reconciliation summary to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "family_id": self.family_id,
            "comparability_status": self.comparability_status,
            "has_bundle_relations": self.has_bundle_relations,
            "non_comparable_reason": self.non_comparable_reason,
            "tp_count": self.tp_count,
            "fn_count": self.fn_count,
            "fp_count": self.fp_count,
            "gold_stated_count": self.gold_stated_count,
            "denied_non_fn_count": self.denied_non_fn_count,
            "recovered_tp_count": self.recovered_tp_count,
            "reconciliation_ok": self.reconciliation_ok,
            "discrepancies": [item.to_dict() for item in self.discrepancies],
        }


@dataclass(frozen=True)
class FamilyObservation:
    """Paired family-level metric observation for bootstrap resampling."""

    family_id: str
    baseline: float
    candidate: float
    weight: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize this paired family observation to a JSON-compatible dictionary."""
        return {
            "family_id": self.family_id,
            "baseline": self.baseline,
            "candidate": self.candidate,
            "delta": self.candidate - self.baseline,
            "weight": self.weight,
        }


@dataclass(frozen=True)
class BootstrapCIResult:
    """Result of deterministic paired family-level bootstrap resampling."""

    n_families: int
    n_resamples: int
    seed: int
    confidence: float
    mean_delta: float | None
    ci_low: float | None
    ci_high: float | None
    status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this bootstrap confidence interval result to JSON."""
        return {
            "n_families": self.n_families,
            "n_resamples": self.n_resamples,
            "seed": self.seed,
            "confidence": self.confidence,
            "mean_delta": self.mean_delta,
            "ci_low": self.ci_low,
            "ci_high": self.ci_high,
            "status": self.status,
        }


@dataclass(frozen=True)
class CohenKappaResult:
    """Inter-annotator agreement summary using Cohen's kappa."""

    n_items: int
    observed_agreement: float | None
    expected_agreement: float | None
    kappa: float | None
    disagreements: int
    labels: tuple[str, ...]
    status: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this Cohen's kappa result to a JSON-compatible dictionary."""
        return {
            "n_items": self.n_items,
            "observed_agreement": self.observed_agreement,
            "expected_agreement": self.expected_agreement,
            "kappa": self.kappa,
            "disagreements": self.disagreements,
            "labels": list(self.labels),
            "status": self.status,
        }


@dataclass(frozen=True)
class ReconcileResult:
    """Complete output of the relation FN first-attested-loss reconciliation harness."""

    schema_version: str
    evaluator_version: str
    dataset_version: str
    source: str
    real_llm_executed: bool
    comparability_status: str
    non_comparable_documents: tuple[str, ...]
    reconciliation_ok: bool
    discrepancies: tuple[DiscrepancyRecord, ...]
    total_tp: int
    total_fn: int
    total_fp: int
    total_positive_gold: int
    baseline_recall: float | None
    attested_fn_count: int
    indeterminate_fn_count: int
    attested_coverage: float | None
    primary_cause_counts: dict[str, int]
    alternative_cause_counts: dict[str, int]
    recoverable_recall_bounds: tuple[RecoverableRecallBound, ...]
    recovered_tp_cancelled_drops: tuple[dict[str, Any], ...]
    fn_attributions: tuple[FnAttribution, ...]
    denied_assertions: tuple[DeniedAssertionRecord, ...]
    documents: tuple[DocumentReconciliation, ...]
    family_bootstrap_ci: BootstrapCIResult | None
    cohen_kappa: CohenKappaResult | None
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete reconciliation result to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "dataset_version": self.dataset_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "comparability_status": self.comparability_status,
            "non_comparable_documents": list(self.non_comparable_documents),
            "reconciliation_ok": self.reconciliation_ok,
            "discrepancies": [item.to_dict() for item in self.discrepancies],
            "totals": {
                "tp": self.total_tp,
                "fn": self.total_fn,
                "fp": self.total_fp,
                "positive_gold": self.total_positive_gold,
                "baseline_recall": self.baseline_recall,
                "attested_fn_count": self.attested_fn_count,
                "indeterminate_fn_count": self.indeterminate_fn_count,
                "attested_coverage": self.attested_coverage,
                "denominator_includes_indeterminate": True,
            },
            "primary_cause_counts": dict(self.primary_cause_counts),
            "alternative_cause_counts": dict(self.alternative_cause_counts),
            "recoverable_recall_bounds": [item.to_dict() for item in self.recoverable_recall_bounds],
            "recovered_tp_cancelled_drops": [dict(item) for item in self.recovered_tp_cancelled_drops],
            "fn_attributions": [item.to_dict() for item in self.fn_attributions],
            "denied_assertions": [item.to_dict() for item in self.denied_assertions],
            "documents": [item.to_dict() for item in self.documents],
            "family_bootstrap_ci": (
                self.family_bootstrap_ci.to_dict() if self.family_bootstrap_ci is not None else None
            ),
            "cohen_kappa": self.cohen_kappa.to_dict() if self.cohen_kappa is not None else None,
            "limitations": list(self.limitations),
        }


def bootstrap_family_ci(
    family_pairs: Sequence[Mapping[str, Any] | FamilyObservation],
    *,
    n_resamples: int = 10000,
    seed: int = 13,
    confidence: float = 0.95,
) -> BootstrapCIResult:
    """Compute a deterministic paired family-level bootstrap confidence interval.

    Each observation represents one document family with paired ``baseline``
    and ``candidate`` metrics (and optional positive ``weight``, defaulting to
    ``1.0``).  Families are resampled with replacement using ``random.Random(seed)``.
    """
    if n_resamples < 1:
        raise ValueError("n_resamples must be at least 1.")
    if not (0.0 < confidence < 1.0):
        raise ValueError("confidence must be strictly between 0 and 1.")

    observations: list[FamilyObservation] = []
    for raw in family_pairs:
        if isinstance(raw, FamilyObservation):
            obs = raw
        elif isinstance(raw, Mapping):
            family_id = str(raw.get("family_id", "")).strip()
            if not family_id:
                raise ValueError("Each family bootstrap entry requires a non-empty family_id.")
            baseline = float(raw["baseline"])
            candidate = float(raw["candidate"])
            weight = float(raw.get("weight", 1.0))
            obs = FamilyObservation(
                family_id=family_id,
                baseline=baseline,
                candidate=candidate,
                weight=weight,
            )
        else:
            raise ValueError("Each family bootstrap entry must be a mapping or FamilyObservation.")
        if obs.weight <= 0.0:
            raise ValueError(f"Family weight must be positive for {obs.family_id!r}.")
        observations.append(obs)

    if not observations:
        return BootstrapCIResult(
            n_families=0,
            n_resamples=n_resamples,
            seed=seed,
            confidence=confidence,
            mean_delta=None,
            ci_low=None,
            ci_high=None,
            status="not_measurable",
        )

    deltas = [obs.candidate - obs.baseline for obs in observations]
    weights = [obs.weight for obs in observations]
    total_weight = sum(weights)
    point_mean = sum(d * w for d, w in zip(deltas, weights, strict=True)) / total_weight

    # Deterministic statistical bootstrap resampling (not cryptographic).
    rng = random.Random(seed)  # noqa: S311
    n_fam = len(observations)
    resample_means: list[float] = []
    for _ in range(n_resamples):
        w_sum = 0.0
        wd_sum = 0.0
        for _idx in range(n_fam):
            pick = rng.randrange(n_fam)
            w_pick = weights[pick]
            w_sum += w_pick
            wd_sum += w_pick * deltas[pick]
        resample_means.append(wd_sum / w_sum)

    resample_means.sort()
    alpha = 1.0 - confidence
    ci_low = _quantile(resample_means, alpha / 2.0)
    ci_high = _quantile(resample_means, 1.0 - alpha / 2.0)

    return BootstrapCIResult(
        n_families=n_fam,
        n_resamples=n_resamples,
        seed=seed,
        confidence=confidence,
        mean_delta=point_mean,
        ci_low=ci_low,
        ci_high=ci_high,
        status="ok",
    )


def compute_cohen_kappa(
    labels_a: Sequence[str],
    labels_b: Sequence[str],
) -> CohenKappaResult:
    """Compute Cohen's kappa inter-annotator agreement for paired nominal labels."""
    if len(labels_a) != len(labels_b):
        raise ValueError(
            f"Annotator label sequences must have equal length ({len(labels_a)} != {len(labels_b)})."
        )
    norm_a = [_norm_text(v) for v in labels_a]
    norm_b = [_norm_text(v) for v in labels_b]
    n_items = len(norm_a)
    if n_items == 0:
        return CohenKappaResult(
            n_items=0,
            observed_agreement=None,
            expected_agreement=None,
            kappa=None,
            disagreements=0,
            labels=(),
            status="not_measurable",
        )

    label_set = tuple(sorted(set(norm_a) | set(norm_b)))
    counts_a = Counter(norm_a)
    counts_b = Counter(norm_b)
    agreements = sum(1 for a, b in zip(norm_a, norm_b, strict=True) if a == b)
    disagreements = n_items - agreements
    p_o = agreements / n_items
    p_e = sum((counts_a[label] / n_items) * (counts_b[label] / n_items) for label in label_set)

    denom = 1.0 - p_e
    if math.isclose(denom, 0.0, abs_tol=1e-12):
        kappa = 1.0 if math.isclose(p_o, 1.0, abs_tol=1e-12) else None
        status = "degenerate_perfect_agreement" if kappa == 1.0 else "not_measurable"
    else:
        kappa = (p_o - p_e) / denom
        status = "ok"

    return CohenKappaResult(
        n_items=n_items,
        observed_agreement=p_o,
        expected_agreement=p_e,
        kappa=kappa,
        disagreements=disagreements,
        labels=label_set,
        status=status,
    )


def _parse_triple_entry(
    doc_id: str,
    entry: Mapping[str, Any],
    *,
    aliases: Mapping[str, str] | None,
) -> tuple[str, str, str, tuple[str, str, str], str]:
    """Extract raw ``(source, predicate, target)``, canonical triple, and polarity."""
    if not isinstance(entry, Mapping):
        raise ValueError(f"Relation entry in document {doc_id!r} must be an object.")
    raw_source = str(entry.get("source", "")).strip()
    raw_predicate = str(entry.get("predicate", entry.get("type", ""))).strip()
    raw_target = str(entry.get("target", "")).strip()
    if not raw_source or not raw_predicate or not raw_target:
        raise ValueError(
            f"Relation entry in document {doc_id!r} requires non-empty source, predicate, and target."
        )
    triple = canonical_oriented_triple(raw_source, raw_predicate, raw_target, aliases=aliases)
    polarity = _norm_polarity(entry.get("polarity", entry.get("assertion", "stated")))
    return raw_source, raw_predicate, raw_target, triple, polarity


def _parse_trace_events(
    doc_id: str,
    raw_events: Sequence[Any],
    *,
    aliases: Mapping[str, str] | None,
) -> list[TraceEvent]:
    """Parse stage-report and decision-ledger events for a single document."""
    events: list[TraceEvent] = []
    for default_seq, item in enumerate(raw_events):
        if not isinstance(item, Mapping):
            raise ValueError(f"Trace event in document {doc_id!r} must be an object.")
        raw_source = str(item.get("source", "")).strip()
        raw_predicate = str(item.get("predicate", item.get("type", ""))).strip()
        raw_target = str(item.get("target", "")).strip()
        if not raw_source or not raw_predicate or not raw_target:
            raise ValueError(
                f"Trace event in document {doc_id!r} requires non-empty source, predicate, and target."
            )
        triple = canonical_oriented_triple(raw_source, raw_predicate, raw_target, aliases=aliases)
        stage = _norm_stage(item.get("stage", CAUSE_INDETERMINATE))
        branch = str(item.get("branch", "unknown")).strip() or "unknown"
        outcome = _norm_text(item.get("outcome", "drop")).replace("-", "_")
        kind = _norm_text(item.get("kind", "attested"))
        if item.get("hypothesis") is True:
            kind = "hypothesis"
        if kind not in {"attested", "hypothesis"}:
            raise ValueError(f"Invalid trace event kind in document {doc_id!r}: {kind!r}")
        seq = int(item.get("seq", default_seq))
        events.append(
            TraceEvent(
                doc_id=doc_id,
                triple=triple,
                stage=stage,
                branch=branch,
                outcome=outcome,
                reason=str(item.get("reason", "")).strip(),
                seq=seq,
                kind=kind,
                hypothesis_type=str(item.get("hypothesis_type", "")).strip(),
                evidence_trace=str(item.get("evidence_trace", "")).strip(),
                raw_source=raw_source,
                raw_predicate=raw_predicate,
                raw_target=raw_target,
            )
        )
    return events


def _attribute_events(
    events: Sequence[TraceEvent],
    *,
    is_tp: bool,
    comparability_status: str,
) -> tuple[str, str, str, tuple[str, ...], tuple[CancelledDrop, ...], tuple[HypothesisNote, ...], tuple[str, ...]]:
    """Attribute a relation's events into primary cause, alternatives, cancellations, and hypotheses."""
    attested = sorted(
        (ev for ev in events if ev.kind == "attested"),
        key=lambda ev: (_CAUSE_STAGE_INDEX.get(ev.stage, len(CAUSE_STAGES)), ev.seq),
    )
    hypotheses = tuple(
        HypothesisNote(
            hypothesis_type=ev.hypothesis_type or "unverified_hypothesis",
            stage=ev.stage,
            branch=ev.branch,
            reason=ev.reason or "unverified_hypothesis_without_trace",
            evidence_trace=ev.evidence_trace,
        )
        for ev in events
        if ev.kind == "hypothesis"
    )
    provenance = tuple(sorted({ev.branch for ev in events if ev.branch}))

    active_drops: list[TraceEvent] = []
    cancelled: list[CancelledDrop] = []
    for ev in attested:
        if ev.outcome in _DROP_OUTCOMES and ev.stage != CAUSE_INDETERMINATE:
            active_drops.append(ev)
        elif ev.outcome in _RECOVERY_OUTCOMES and active_drops:
            for prior in active_drops:
                cancelled.append(
                    CancelledDrop(
                        stage=prior.stage,
                        branch=prior.branch,
                        reason=prior.reason or prior.outcome,
                        cancelled_by_stage=ev.stage,
                        cancelled_by_branch=ev.branch,
                        cancelled_by_reason=ev.reason or ev.outcome,
                    )
                )
            active_drops.clear()

    if is_tp:
        return (
            "",
            "",
            "",
            (),
            tuple(cancelled),
            hypotheses,
            provenance,
        )

    if comparability_status == "non_comparable":
        # Without bundle_relations, do not silently guess the first persistent drop.
        return (
            CAUSE_INDETERMINATE,
            "unknown",
            "missing_bundle_relations_non_comparable",
            (),
            tuple(cancelled),
            hypotheses,
            provenance,
        )

    if not active_drops:
        reason = (
            "recovered_drop_cancelled_no_persistent_break"
            if cancelled
            else ("hypothesis_only_no_attested_trace" if hypotheses else "no_attested_drop_trace")
        )
        return (
            CAUSE_INDETERMINATE,
            provenance[0] if provenance else "unknown",
            reason,
            (),
            tuple(cancelled),
            hypotheses,
            provenance,
        )

    primary = active_drops[0]
    alternatives: list[str] = []
    seen_alt: set[str] = set()
    for extra in active_drops[1:]:
        if extra.stage != primary.stage and extra.stage not in seen_alt:
            alternatives.append(extra.stage)
            seen_alt.add(extra.stage)
    return (
        primary.stage,
        primary.branch,
        primary.reason or primary.outcome,
        tuple(alternatives),
        tuple(cancelled),
        hypotheses,
        provenance,
    )


def _check_doc_discrepancies(
    doc_id: str,
    expected_stated: Mapping[str, Any] | None,
    tp_by_pred: Counter[str],
    fn_by_pred: Counter[str],
    fp_by_pred: Counter[str],
) -> tuple[DiscrepancyRecord, ...]:
    """Verify reconciled counts against ``relations.stated`` per ``(doc_id, predicate)``."""
    if not expected_stated:
        return ()

    discrepancies: list[DiscrepancyRecord] = []
    norm_expected: dict[str, Mapping[str, Any]] = {}
    for pred, metrics in expected_stated.items():
        if not isinstance(metrics, Mapping):
            raise ValueError(
                f"relations.stated entry for ({doc_id!r}, {pred!r}) must be an object."
            )
        norm_expected[_norm_predicate(pred)] = metrics

    all_preds = sorted(
        set(norm_expected.keys())
        | set(tp_by_pred.keys())
        | set(fn_by_pred.keys())
        | set(fp_by_pred.keys())
    )
    for pred in all_preds:
        metrics = norm_expected.get(pred, {})
        actual_tp = tp_by_pred.get(pred, 0)
        actual_fn = fn_by_pred.get(pred, 0)
        actual_fp = fp_by_pred.get(pred, 0)
        actual_gold = actual_tp + actual_fn

        checks: list[tuple[str, str, int]] = [
            ("tp", "tp", actual_tp),
            ("fn", "fn", actual_fn),
            ("fp", "fp", actual_fp),
            ("gold", "gold", actual_gold),
        ]
        for metric_name, key_name, actual in checks:
            if key_name in metrics:
                expected_val = int(metrics[key_name])
                if actual != expected_val:
                    discrepancies.append(
                        DiscrepancyRecord(
                            doc_id=doc_id,
                            predicate=pred,
                            metric=metric_name,
                            expected=expected_val,
                            actual=actual,
                            delta=actual - expected_val,
                        )
                    )
        if "stated" in metrics and "gold" not in metrics:
            expected_val = int(metrics["stated"])
            if actual_gold != expected_val:
                discrepancies.append(
                    DiscrepancyRecord(
                        doc_id=doc_id,
                        predicate=pred,
                        metric="stated",
                        expected=expected_val,
                        actual=actual_gold,
                        delta=actual_gold - expected_val,
                    )
                )
    return tuple(discrepancies)


def compute_recoverable_recall_bounds(
    primary_cause_counts: Mapping[str, int],
    total_tp: int,
    total_fn: int,
) -> tuple[RecoverableRecallBound, ...]:
    """Compute optimistic recoverable recall upper bounds ``k / (TP + FN)`` per cause."""
    denom = total_tp + total_fn
    bounds: list[RecoverableRecallBound] = []
    for cause in ALL_CAUSES:
        count = int(primary_cause_counts.get(cause, 0))
        if denom == 0:
            bounds.append(
                RecoverableRecallBound(
                    cause=cause,
                    count=count,
                    denominator_tp_plus_fn=0,
                    upper_bound=None,
                    status="not_measurable",
                )
            )
        else:
            bounds.append(
                RecoverableRecallBound(
                    cause=cause,
                    count=count,
                    denominator_tp_plus_fn=denom,
                    upper_bound=count / denom,
                    status="ok",
                )
            )
    return tuple(bounds)


def load_fn_reconcile_input(path: str | Path) -> dict[str, Any]:
    """Load and minimally validate a JSON reconciliation input file."""
    input_path = Path(path)
    raw_text = input_path.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    if not isinstance(payload, dict):
        raise ValueError("Reconciliation input JSON must be a top-level object.")
    return payload


def reconcile_relation_fns(
    payload: Mapping[str, Any] | None = None,
    *,
    source: str | None = None,
) -> ReconcileResult:
    """Reconcile relation false negatives to their first attested persistent loss.

    When ``payload`` is ``None``, the bundled synthetic offline fixtures from
    :func:`build_synthetic_fn_fixtures` are used.
    """
    if payload is None:
        data: Mapping[str, Any] = build_synthetic_fn_fixtures()
        resolved_source = source or EVALUATION_SOURCE_SYNTHETIC
    else:
        if not isinstance(payload, Mapping):
            raise ValueError("Reconciliation payload must be a mapping.")
        data = payload
        resolved_source = source or str(data.get("source", EVALUATION_SOURCE_ARCHIVE))

    documents_raw = data.get("documents")
    if not isinstance(documents_raw, Sequence) or isinstance(documents_raw, (str, bytes)):
        raise ValueError("Reconciliation payload must contain a 'documents' list.")

    dataset_version = str(data.get("dataset_version", "custom-archive-input"))
    real_llm_executed = bool(data.get("real_llm_executed", False))
    top_limitations = data.get("limitations")
    limitations = (
        tuple(str(item) for item in top_limitations)
        if isinstance(top_limitations, Sequence) and not isinstance(top_limitations, (str, bytes))
        else DEFAULT_LIMITATIONS
    )

    doc_results: list[DocumentReconciliation] = []
    all_discrepancies: list[DiscrepancyRecord] = []
    fn_attributions: list[FnAttribution] = []
    denied_records: list[DeniedAssertionRecord] = []
    recovered_tp_cancelled: list[dict[str, Any]] = []
    non_comparable_docs: list[str] = []

    primary_counts: Counter[str] = Counter({cause: 0 for cause in ALL_CAUSES})
    alt_counts: Counter[str] = Counter()
    total_tp = 0
    total_fn = 0
    total_fp = 0

    for doc_raw in documents_raw:
        if not isinstance(doc_raw, Mapping):
            raise ValueError("Each document entry must be an object.")
        doc_id = str(doc_raw.get("doc_id", "")).strip()
        if not doc_id:
            raise ValueError("Each document entry requires a non-empty 'doc_id'.")
        family_id = str(doc_raw.get("family_id", doc_id)).strip() or doc_id

        aliases_raw = doc_raw.get("aliases")
        aliases: Mapping[str, str] | None = (
            aliases_raw if isinstance(aliases_raw, Mapping) else None
        )

        # Detect whether bundle_relations is present or fell back to pre-filtered relations.
        has_bundle_key = "bundle_relations" in doc_raw and doc_raw["bundle_relations"] is not None
        explicit_flag = doc_raw.get("has_bundle_relations")
        if explicit_flag is False or not has_bundle_key:
            has_bundle_relations = False
            comparability_status = "non_comparable"
            non_comparable_reason = str(
                doc_raw.get(
                    "non_comparable_reason",
                    "missing_bundle_relations_fallback_cannot_prove_first_drop",
                )
            )
            non_comparable_docs.append(doc_id)
            predicted_raw = doc_raw.get("relations", ())
        else:
            has_bundle_relations = True
            comparability_status = "comparable"
            non_comparable_reason = ""
            predicted_raw = doc_raw["bundle_relations"]

        if not isinstance(predicted_raw, Sequence) or isinstance(predicted_raw, (str, bytes)):
            raise ValueError(f"Predicted relations in document {doc_id!r} must be a list.")

        gold_raw = doc_raw.get("gold_relations", ())
        if not isinstance(gold_raw, Sequence) or isinstance(gold_raw, (str, bytes)):
            raise ValueError(f"gold_relations in document {doc_id!r} must be a list.")

        events_raw = list(doc_raw.get("stage_events", ())) + list(doc_raw.get("decision_ledger", ()))
        events = _parse_trace_events(doc_id, events_raw, aliases=aliases)
        events_by_triple: dict[tuple[str, str, str], list[TraceEvent]] = defaultdict(list)
        for ev in events:
            events_by_triple[ev.triple].append(ev)

        positive_gold: dict[tuple[str, str, str], tuple[str, str, str]] = {}
        denied_claims: list[tuple[tuple[str, str, str], str, str]] = []
        for entry in gold_raw:
            raw_s, raw_p, raw_t, triple, polarity = _parse_triple_entry(
                doc_id, entry, aliases=aliases
            )
            if _is_denied_polarity(polarity):
                denied_claims.append((triple, polarity, str(entry.get("quote", "")).strip()))
            else:
                positive_gold[triple] = (raw_s, raw_p, raw_t)

        # Also isolate denied entries reported in relations_polarity.
        polarity_raw = doc_raw.get("relations_polarity", ())
        if isinstance(polarity_raw, Sequence) and not isinstance(polarity_raw, (str, bytes)):
            for entry in polarity_raw:
                _rs, _rp, _rt, triple, polarity = _parse_triple_entry(
                    doc_id, entry, aliases=aliases
                )
                if _is_denied_polarity(polarity):
                    denied_claims.append((triple, polarity, str(entry.get("quote", "")).strip()))

        predicted_positive: set[tuple[str, str, str]] = set()
        for entry in predicted_raw:
            _rs, _rp, _rt, triple, polarity = _parse_triple_entry(
                doc_id, entry, aliases=aliases
            )
            if _is_denied_polarity(polarity):
                denied_claims.append((triple, polarity, str(entry.get("quote", "")).strip()))
            else:
                predicted_positive.add(triple)

        # Deduplicate denied claims while preserving positive-gold conflict flags.
        denied_conflict_triples: set[tuple[str, str, str]] = set()
        seen_denied: set[tuple[str, str, str, str]] = set()
        doc_denied_non_fn = 0
        for triple, polarity, quote in denied_claims:
            dedup_key = (triple[0], triple[1], triple[2], polarity)
            if dedup_key in seen_denied:
                continue
            seen_denied.add(dedup_key)
            has_conflict = triple in positive_gold
            if has_conflict:
                denied_conflict_triples.add(triple)
            else:
                doc_denied_non_fn += 1
            denied_records.append(
                DeniedAssertionRecord(
                    doc_id=doc_id,
                    family_id=family_id,
                    triple=triple,
                    triple_key=format_triple_key(doc_id, triple),
                    polarity=polarity,
                    quote=quote,
                    has_positive_gold_conflict=has_conflict,
                    counted_as_positive_fn=False,
                )
            )

        tp_triples = sorted(set(positive_gold.keys()) & predicted_positive)
        fn_triples = sorted(set(positive_gold.keys()) - predicted_positive)
        fp_triples = sorted(predicted_positive - set(positive_gold.keys()))

        tp_by_pred: Counter[str] = Counter(triple[1] for triple in tp_triples)
        fn_by_pred: Counter[str] = Counter(triple[1] for triple in fn_triples)
        fp_by_pred: Counter[str] = Counter(triple[1] for triple in fp_triples)

        doc_recovered_tp = 0
        for triple in tp_triples:
            _pc, _pb, _pr, _alts, cancelled, _hyps, _prov = _attribute_events(
                events_by_triple.get(triple, ()),
                is_tp=True,
                comparability_status=comparability_status,
            )
            if cancelled:
                doc_recovered_tp += 1
                recovered_tp_cancelled.append(
                    {
                        "doc_id": doc_id,
                        "triple": list(triple),
                        "triple_key": format_triple_key(doc_id, triple),
                        "cancelled_drops": [item.to_dict() for item in cancelled],
                    }
                )

        for triple in fn_triples:
            raw_s, raw_p, raw_t = positive_gold[triple]
            (
                primary_cause,
                primary_branch,
                primary_reason,
                alternative_causes,
                cancelled,
                hypotheses,
                provenance,
            ) = _attribute_events(
                events_by_triple.get(triple, ()),
                is_tp=False,
                comparability_status=comparability_status,
            )
            primary_counts[primary_cause] += 1
            for alt in alternative_causes:
                alt_counts[alt] += 1
            fn_attributions.append(
                FnAttribution(
                    doc_id=doc_id,
                    family_id=family_id,
                    triple=triple,
                    triple_key=format_triple_key(doc_id, triple),
                    raw_key=(doc_id, raw_s, raw_p, raw_t),
                    primary_cause=primary_cause,
                    primary_branch=primary_branch,
                    primary_reason=primary_reason,
                    alternative_causes=alternative_causes,
                    cancelled_drops=cancelled,
                    hypotheses=hypotheses,
                    comparability_status=comparability_status,
                    branch_provenance=provenance,
                    has_denied_conflict=triple in denied_conflict_triples,
                )
            )

        expected_stated: Mapping[str, Any] | None = None
        if isinstance(doc_raw.get("relations_stated"), Mapping):
            expected_stated = doc_raw["relations_stated"]
        elif (
            isinstance(doc_raw.get("score"), Mapping)
            and isinstance(doc_raw["score"].get("relations"), Mapping)
            and isinstance(doc_raw["score"]["relations"].get("stated"), Mapping)
        ):
            expected_stated = doc_raw["score"]["relations"]["stated"]

        doc_discrepancies = _check_doc_discrepancies(
            doc_id, expected_stated, tp_by_pred, fn_by_pred, fp_by_pred
        )
        all_discrepancies.extend(doc_discrepancies)

        doc_tp = len(tp_triples)
        doc_fn = len(fn_triples)
        doc_fp = len(fp_triples)
        total_tp += doc_tp
        total_fn += doc_fn
        total_fp += doc_fp

        doc_results.append(
            DocumentReconciliation(
                doc_id=doc_id,
                family_id=family_id,
                comparability_status=comparability_status,
                has_bundle_relations=has_bundle_relations,
                non_comparable_reason=non_comparable_reason,
                tp_count=doc_tp,
                fn_count=doc_fn,
                fp_count=doc_fp,
                gold_stated_count=doc_tp + doc_fn,
                denied_non_fn_count=doc_denied_non_fn,
                recovered_tp_count=doc_recovered_tp,
                reconciliation_ok=len(doc_discrepancies) == 0,
                discrepancies=doc_discrepancies,
            )
        )

    total_positive_gold = total_tp + total_fn
    baseline_recall = (total_tp / total_positive_gold) if total_positive_gold > 0 else None
    indeterminate_fn = int(primary_counts[CAUSE_INDETERMINATE])
    attested_fn = total_fn - indeterminate_fn
    attested_coverage = (attested_fn / total_fn) if total_fn > 0 else None

    overall_comparability = "non_comparable" if non_comparable_docs else "comparable"

    bootstrap_result: BootstrapCIResult | None = None
    if isinstance(data.get("family_bootstrap_pairs"), Sequence) and not isinstance(
        data.get("family_bootstrap_pairs"), (str, bytes)
    ):
        bootstrap_seed = int(data.get("bootstrap_seed", 13))
        bootstrap_resamples = int(data.get("bootstrap_resamples", 10000))
        bootstrap_result = bootstrap_family_ci(
            data["family_bootstrap_pairs"],
            n_resamples=bootstrap_resamples,
            seed=bootstrap_seed,
        )

    kappa_result: CohenKappaResult | None = None
    annotators_raw = data.get("annotator_labels")
    if isinstance(annotators_raw, Mapping):
        labels_a = annotators_raw.get("annotator_a")
        labels_b = annotators_raw.get("annotator_b")
        if (
            isinstance(labels_a, Sequence)
            and not isinstance(labels_a, (str, bytes))
            and isinstance(labels_b, Sequence)
            and not isinstance(labels_b, (str, bytes))
        ):
            kappa_result = compute_cohen_kappa(list(labels_a), list(labels_b))

    ordered_primary = {cause: int(primary_counts.get(cause, 0)) for cause in ALL_CAUSES}
    ordered_alt = {cause: int(alt_counts[cause]) for cause in sorted(alt_counts)}
    bounds = compute_recoverable_recall_bounds(ordered_primary, total_tp, total_fn)

    return ReconcileResult(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        dataset_version=dataset_version,
        source=resolved_source,
        real_llm_executed=real_llm_executed,
        comparability_status=overall_comparability,
        non_comparable_documents=tuple(sorted(non_comparable_docs)),
        reconciliation_ok=len(all_discrepancies) == 0,
        discrepancies=tuple(all_discrepancies),
        total_tp=total_tp,
        total_fn=total_fn,
        total_fp=total_fp,
        total_positive_gold=total_positive_gold,
        baseline_recall=baseline_recall,
        attested_fn_count=attested_fn,
        indeterminate_fn_count=indeterminate_fn,
        attested_coverage=attested_coverage,
        primary_cause_counts=ordered_primary,
        alternative_cause_counts=ordered_alt,
        recoverable_recall_bounds=bounds,
        recovered_tp_cancelled_drops=tuple(recovered_tp_cancelled),
        fn_attributions=tuple(fn_attributions),
        denied_assertions=tuple(denied_records),
        documents=tuple(doc_results),
        family_bootstrap_ci=bootstrap_result,
        cohen_kappa=kappa_result,
        limitations=limitations,
    )


def run_reconciliation(input_path: str | Path | None = None) -> ReconcileResult:
    """Run reconciliation on an optional JSON file or the synthetic offline fixtures."""
    if input_path is None:
        return reconcile_relation_fns(None, source=EVALUATION_SOURCE_SYNTHETIC)
    payload = load_fn_reconcile_input(input_path)
    return reconcile_relation_fns(payload, source=EVALUATION_SOURCE_ARCHIVE)


def build_synthetic_fn_fixtures() -> dict[str, Any]:
    """Build deterministic offline synthetic fixtures covering all #1724 edge cases.

    The returned dataset sets ``real_llm_executed=False`` and exercises:
    alias resolution, reversed subject/object, recovery cancellation (both a
    recovered TP and a recovered drop later lost at serialization), held-for-review,
    archive without ``bundle_relations`` (``non_comparable``), duplicate merge
    collision, serialization loss, denied assertion non-FN isolation, ambiguous
    ``"the group"`` coreference hypothesis (``indeterminate``), and concurrent
    causes without double-counting.
    """
    return {
        "dataset_version": DEFAULT_SYNTHETIC_DATASET_VERSION,
        "source": EVALUATION_SOURCE_SYNTHETIC,
        "real_llm_executed": False,
        "bootstrap_seed": 13,
        "bootstrap_resamples": 10000,
        "documents": [
            {
                "doc_id": "syn-alpha-1",
                "family_id": "family-alpha",
                "has_bundle_relations": True,
                "gold_relations": [
                    {"source": "APT28", "predicate": "uses", "target": "X-Agent"},
                    {"source": "APT28", "predicate": "uses", "target": "Sofacy"},
                    {"source": "APT28", "predicate": "targets", "target": "Defense Sector"},
                    {"source": "APT28", "predicate": "uses", "target": "Mimikatz"},
                    {
                        "source": "APT28",
                        "predicate": "uses",
                        "target": "CredStealer",
                        "polarity": "denied",
                        "quote": "APT28 does not use CredStealer in this campaign.",
                    },
                ],
                "bundle_relations": [
                    {"source": "APT28", "predicate": "uses", "target": "X-Agent"},
                    {"source": "APT28", "predicate": "uses", "target": "Sofacy"},
                ],
                "stage_events": [
                    # Recovered proposal -> becomes TP; earlier drop is cancelled.
                    {
                        "source": "APT28",
                        "predicate": "uses",
                        "target": "Sofacy",
                        "stage": "proposal",
                        "branch": "chunk_extract",
                        "outcome": "dropped",
                        "reason": "missed_in_single_chunk",
                        "seq": 1,
                    },
                    {
                        "source": "APT28",
                        "predicate": "uses",
                        "target": "Sofacy",
                        "stage": "proposal",
                        "branch": "3doc",
                        "outcome": "recovered",
                        "reason": "restored_by_3doc_pass",
                        "seq": 2,
                    },
                    # Alias resolution FN (Fancy Bear vs APT28 unmerged).
                    {
                        "source": "APT28",
                        "predicate": "targets",
                        "target": "Defense Sector",
                        "stage": "alias_resolution",
                        "branch": "merge",
                        "outcome": "alias_mismatch",
                        "reason": "alias_fancy_bear_unmerged_with_apt28",
                        "seq": 3,
                    },
                    # Reversed subject/object FN.
                    {
                        "source": "APT28",
                        "predicate": "uses",
                        "target": "Mimikatz",
                        "stage": "direction_reversed",
                        "branch": "verify_3d",
                        "outcome": "reversed",
                        "reason": "emitted_mimikatz_uses_apt28",
                        "seq": 4,
                    },
                ],
                "relations_stated": {
                    "uses": {"tp": 2, "fn": 1, "fp": 0, "gold": 3},
                    "targets": {"tp": 0, "fn": 1, "fp": 0, "gold": 1},
                },
            },
            {
                "doc_id": "syn-beta-1",
                "family_id": "family-beta",
                "has_bundle_relations": True,
                "gold_relations": [
                    {"source": "Lazarus", "predicate": "uses", "target": "AppleJeus"},
                    {"source": "Lazarus", "predicate": "targets", "target": "Financial Sector"},
                    {"source": "Lazarus", "predicate": "uses", "target": "BLINDINGCAN"},
                    {"source": "Lazarus", "predicate": "uses", "target": "DTrack"},
                ],
                "bundle_relations": [
                    {"source": "Lazarus", "predicate": "uses", "target": "AppleJeus"},
                ],
                "decision_ledger": [
                    # Held for review FN.
                    {
                        "source": "Lazarus",
                        "predicate": "targets",
                        "target": "Financial Sector",
                        "stage": "held_for_review",
                        "branch": "review",
                        "outcome": "held",
                        "reason": "awaiting_analyst_confirmation",
                        "seq": 1,
                    },
                    # Duplicate merge collision FN.
                    {
                        "source": "Lazarus",
                        "predicate": "uses",
                        "target": "BLINDINGCAN",
                        "stage": "merge_collision",
                        "branch": "merge",
                        "outcome": "collision",
                        "reason": "duplicate_key_dropped_during_merge",
                        "seq": 2,
                    },
                    # Recovery cancels earlier proposal drop; persistent break is serialization.
                    {
                        "source": "Lazarus",
                        "predicate": "uses",
                        "target": "DTrack",
                        "stage": "proposal",
                        "branch": "chunk_extract",
                        "outcome": "dropped",
                        "reason": "chunk_window_missed",
                        "seq": 1,
                    },
                    {
                        "source": "Lazarus",
                        "predicate": "uses",
                        "target": "DTrack",
                        "stage": "proposal",
                        "branch": "3doc",
                        "outcome": "recovered",
                        "reason": "3doc_recovered_proposal",
                        "seq": 2,
                    },
                    {
                        "source": "Lazarus",
                        "predicate": "uses",
                        "target": "DTrack",
                        "stage": "stix_serialization",
                        "branch": "stix_serialize",
                        "outcome": "serialization_loss",
                        "reason": "relationship_omitted_on_bundle_emit",
                        "seq": 3,
                    },
                ],
                "relations_stated": {
                    "uses": {"tp": 1, "fn": 2, "fp": 0, "gold": 3},
                    "targets": {"tp": 0, "fn": 1, "fp": 0, "gold": 1},
                },
            },
            {
                "doc_id": "syn-gamma-1",
                "family_id": "family-gamma",
                "has_bundle_relations": True,
                "gold_relations": [
                    {"source": "Sandworm", "predicate": "uses", "target": "Industroyer2"},
                    {"source": "Sandworm", "predicate": "targets", "target": "Energy Grid"},
                    {"source": "Sandworm", "predicate": "uses", "target": "CaddyWiper"},
                ],
                "bundle_relations": [
                    {"source": "Sandworm", "predicate": "uses", "target": "Industroyer2"},
                ],
                "stage_events": [
                    # Hypothesis only (ambiguous "the group") -> stays indeterminate!
                    {
                        "source": "Sandworm",
                        "predicate": "targets",
                        "target": "Energy Grid",
                        "stage": "alias_resolution",
                        "branch": "3doc",
                        "outcome": "drop",
                        "kind": "hypothesis",
                        "hypothesis_type": "coreference_hypothesis",
                        "reason": "ambiguous_pronoun_the_group_without_coref_trace",
                        "evidence_trace": "the group targeted the regional energy grid",
                        "seq": 1,
                    },
                    # Concurrent causes without double-counting: alias_resolution (primary)
                    # + direction_reversed (alternative).
                    {
                        "source": "Sandworm",
                        "predicate": "uses",
                        "target": "CaddyWiper",
                        "stage": "alias_resolution",
                        "branch": "merge",
                        "outcome": "alias_mismatch",
                        "reason": "alias_voodoo_bear_unresolved",
                        "seq": 2,
                    },
                    {
                        "source": "Sandworm",
                        "predicate": "uses",
                        "target": "CaddyWiper",
                        "stage": "direction_reversed",
                        "branch": "verify_3d",
                        "outcome": "reversed",
                        "reason": "candidate_oriented_caddywiper_uses_sandworm",
                        "seq": 3,
                    },
                ],
                "relations_stated": {
                    "uses": {"tp": 1, "fn": 1, "fp": 0, "gold": 2},
                    "targets": {"tp": 0, "fn": 1, "fp": 0, "gold": 1},
                },
            },
            {
                "doc_id": "syn-delta-noncomparable",
                "family_id": "family-delta",
                # bundle_relations intentionally omitted -> non_comparable archive!
                "gold_relations": [
                    {"source": "Turla", "predicate": "uses", "target": "Snake"},
                ],
                "relations": [],
                "stage_events": [
                    {
                        "source": "Turla",
                        "predicate": "uses",
                        "target": "Snake",
                        "stage": "filtering",
                        "branch": "verify_3d",
                        "outcome": "filtered",
                        "reason": "prefiltered_only_cannot_prove_first_drop",
                        "seq": 1,
                    },
                ],
                "relations_stated": {
                    "uses": {"tp": 0, "fn": 1, "fp": 0, "gold": 1},
                },
            },
        ],
        "family_bootstrap_pairs": [
            {"family_id": "family-alpha", "baseline": 0.50, "candidate": 0.75},
            {"family_id": "family-beta", "baseline": 0.25, "candidate": 0.50},
            {"family_id": "family-gamma", "baseline": 0.3333, "candidate": 0.6667},
            {"family_id": "family-delta", "baseline": 0.00, "candidate": 0.00},
        ],
        "annotator_labels": {
            "annotator_a": [
                "alias_resolution",
                "direction_reversed",
                "held_for_review",
                "merge_collision",
                "stix_serialization",
                "indeterminate",
                "alias_resolution",
                "stix_serialization",
            ],
            "annotator_b": [
                "alias_resolution",
                "direction_reversed",
                "held_for_review",
                "merge_collision",
                "stix_serialization",
                "indeterminate",
                "merge_collision",
                "stix_serialization",
            ],
        },
        "limitations": list(DEFAULT_LIMITATIONS),
    }


def _fmt_ratio(value: float | None) -> str:
    """Format an optional ratio in ``[0, 1]`` for Markdown tables."""
    if value is None:
        return "not_measurable"
    return f"{value:.4f}"


def render_markdown_report(result: ReconcileResult) -> str:
    """Render a reconciliation result as a concise Markdown diagnostic report."""
    lines: list[str] = [
        "# Relation FN First-Loss Reconciliation Report (#1724)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Source:** `{result.source}` (`dataset_version={result.dataset_version}`)",
        f"- **Real LLM executed:** `{result.real_llm_executed}`",
        f"- **Comparability:** `{result.comparability_status}`",
        f"- **Reconciliation OK:** `{result.reconciliation_ok}` "
        f"(discrepancies: {len(result.discrepancies)})",
        f"- **Totals:** TP={result.total_tp}, FN={result.total_fn}, FP={result.total_fp}, "
        f"TP+FN={result.total_positive_gold}, baseline recall={_fmt_ratio(result.baseline_recall)}",
        f"- **Attested coverage (indeterminate in denominator):** "
        f"{result.attested_fn_count}/{result.total_fn} ({_fmt_ratio(result.attested_coverage)})",
        f"- **Isolated denied assertions (non-FN):** {len(result.denied_assertions)}",
        "",
    ]

    if result.non_comparable_documents:
        docs_list = ", ".join(f"`{doc}`" for doc in result.non_comparable_documents)
        lines.extend([
            "## Non-comparable documents",
            "",
            f"Missing `bundle_relations` (fallback cannot prove first drop): {docs_list}",
            "",
        ])

    lines.extend([
        "## Primary causes and optimistic recoverable recall upper bounds",
        "",
        "| Cause | Primary FN count | Alternative (concurrent) count | Upper bound k/(TP+FN) | Status |",
        "| --- | ---: | ---: | ---: | --- |",
    ])
    for bound in result.recoverable_recall_bounds:
        alt_val = result.alternative_cause_counts.get(bound.cause, 0)
        lines.append(
            f"| `{bound.cause}` | {bound.count} | {alt_val} | "
            f"{_fmt_ratio(bound.upper_bound)} | `{bound.status}` |"
        )
    lines.append("")

    if result.documents:
        lines.extend([
            "## Per-document reconciliation",
            "",
            "| Document | Family | Comparability | TP | FN | FP | Denied non-FN | Recovered TP | OK |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
        ])
        for doc in result.documents:
            lines.append(
                f"| `{doc.doc_id}` | `{doc.family_id}` | `{doc.comparability_status}` | "
                f"{doc.tp_count} | {doc.fn_count} | {doc.fp_count} | "
                f"{doc.denied_non_fn_count} | {doc.recovered_tp_count} | `{doc.reconciliation_ok}` |"
            )
        lines.append("")

    if result.family_bootstrap_ci is not None:
        ci = result.family_bootstrap_ci
        lines.extend([
            "## Paired family-level bootstrap CI",
            "",
            f"- Families: {ci.n_families}, resamples: {ci.n_resamples}, seed: {ci.seed}, "
            f"confidence: {ci.confidence:.2f}",
            f"- Mean delta: {_fmt_ratio(ci.mean_delta)}, "
            f"CI: [{_fmt_ratio(ci.ci_low)}, {_fmt_ratio(ci.ci_high)}] (`{ci.status}`)",
            "",
        ])

    if result.cohen_kappa is not None:
        ck = result.cohen_kappa
        lines.extend([
            "## Inter-annotator agreement (Cohen's kappa)",
            "",
            f"- Items: {ck.n_items}, disagreements: {ck.disagreements}, "
            f"observed: {_fmt_ratio(ck.observed_agreement)}, "
            f"expected: {_fmt_ratio(ck.expected_agreement)}, "
            f"kappa: {_fmt_ratio(ck.kappa)} (`{ck.status}`)",
            "",
        ])

    lines.extend(["## Limitations", ""])
    for item in result.limitations:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
