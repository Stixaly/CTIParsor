"""Standalone campaign F1 funnel diagnostics and review/rebuild parity harness (#1366).

This module is pure stdlib and operates offline on either:

* the bundled synthetic fixture dataset returned by
  :func:`build_synthetic_campaign_fixtures` (``real_llm_executed=False``), or
* an archived JSON trace/comparison payload (for example, exported #1377 runs).

Design invariants:

* **No live pipeline or LLM execution.**  Synthetic runs are explicitly tagged
  ``source="synthetic_offline_fixture"`` and ``real_llm_executed=False``.
  Archived trace runs also set ``real_llm_executed=False`` unless the caller
  explicitly records that an external run produced the archive.
* **No tuning on the internal evaluation set (ADR-0060).**  This module
  diagnoses funnel losses, unmatched predictions, type drift, and review/rebuild
  parity; it never modifies thresholds, prompts, or pipeline defaults.
* **Distinct names vs per-document occurrences.**  Campaign counts are always
  reported separately as unique normalized campaign names and as per-document
  occurrences (for example, 6 distinct names repeated across 2 versions of a
  document equal 12 occurrences).
* **Explicit actor/activity type separation.**  ``campaign``,
  ``intrusion-set``, and ``threat-actor`` are tracked separately (reflecting
  #977/#1372 and ADR-0142), and retyping events (such as an annotated campaign
  emitted as ``malware`` or ``threat-actor``) are recorded explicitly.
* **No custom top-level exception classes.**  Validation errors use standard
  ``ValueError``.
"""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-campaign-f1-diag/1"
EVALUATOR_VERSION = "campaign_f1_diag/1.0"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-campaign-diag-v1"
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_ARCHIVE = "archived_trace_input"

ADR_0060_NOTE = (
    "Diagnostics only under ADR-0060: no threshold, prompt, or pipeline default "
    "was tuned or modified on the internal evaluation set."
)

FUNNEL_STAGES: tuple[str, ...] = (
    "ingestion",
    "chunk_selection",
    "model_proposal",
    "chunk_vote",
    "source_rank_elimination",
    "typing",
    "merge",
    "filtering",
    "stix_build",
    "matching",
)
STAGE_INSUFFICIENT_TRACE = "insufficient_trace"
ALL_OUTCOME_STAGES: tuple[str, ...] = FUNNEL_STAGES + (STAGE_INSUFFICIENT_TRACE,)

VALID_STAGE_STATUSES: frozenset[str] = frozenset({"pass", "fail", "missing"})

UNMATCHED_CATEGORIES: tuple[str, ...] = (
    "alias",
    "wrong_type",
    "annotation_gap_933",
    "no_evidence",
    "publication_title_false_positive",
    "cited_only_952",
    "other",
    "insufficient_trace",
)
_UNMATCHED_CATEGORY_SET: frozenset[str] = frozenset(UNMATCHED_CATEGORIES)

ACTOR_ACTIVITY_TYPES: tuple[str, ...] = (
    "campaign",
    "intrusion-set",
    "threat-actor",
)
_PASSAGE_MODES: frozenset[str] = frozenset({"same_passage", "different_passages"})

_TYPE_ALIASES: dict[str, str] = {
    "campaign": "campaign",
    "intrusion-set": "intrusion-set",
    "intrusion_set": "intrusion-set",
    "threat-actor": "threat-actor",
    "threat_actor": "threat-actor",
    "malware": "malware",
}

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Offline diagnostic harness only: no live LLM calls or pipeline runs are executed here.",
    "Synthetic baseline results validate harness logic and do not measure real-world model F1.",
    "Real-data #1377 replay and live api/worker.py multi-campaign fixes are tracked separately "
    "under #1366, #952, #933, #977, and #1372.",
    ADR_0060_NOTE,
)


def _norm_name(value: Any) -> str:
    """Normalize a campaign or entity name for case- and whitespace-insensitive comparison."""
    return " ".join(str(value or "").strip().lower().split())


def _norm_text_set(values: Sequence[Any] | None) -> tuple[str, ...]:
    """Return a sorted tuple of distinct normalized non-empty text strings."""
    if not values:
        return ()
    return tuple(sorted({_norm_name(v) for v in values if _norm_name(v)}))


def _norm_stix_type(value: Any) -> str:
    """Normalize a STIX object type string while preserving unknown labels."""
    raw = str(value or "").strip().lower()
    if not raw:
        return "unknown"
    return _TYPE_ALIASES.get(raw, raw.replace("_", "-"))


def _require_mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    """Ensure ``value`` is a mapping, raising ``ValueError`` otherwise."""
    if not isinstance(value, Mapping):
        raise ValueError(f"{field_name} must be a JSON object, got {type(value).__name__}.")
    return value


def _require_non_empty_str(value: Any, field_name: str) -> str:
    """Ensure ``value`` is a non-empty string after stripping whitespace."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _require_sequence(value: Any, field_name: str) -> Sequence[Any]:
    """Ensure ``value`` is a list or tuple (not a string/bytes/mapping)."""
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Sequence):
        raise ValueError(f"{field_name} must be a JSON array, got {type(value).__name__}.")
    return value


def _ratio(numerator: int, denominator: int) -> float:
    """Compute a rounded four-decimal ratio, returning 0.0 when denominator is zero."""
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 4)


def _f1(precision: float, recall: float) -> float:
    """Compute a rounded four-decimal F1 score from precision and recall."""
    if precision + recall <= 0.0:
        return 0.0
    return round(2.0 * precision * recall / (precision + recall), 4)


def _norm_relation_triple(item: Any) -> tuple[str, str, str]:
    """Normalize a relation triple given as a mapping or 3-element sequence."""
    if isinstance(item, Mapping):
        src = _norm_name(item.get("source"))
        rel = _norm_name(item.get("type") or item.get("relationship_type"))
        tgt = _norm_name(item.get("target"))
    elif isinstance(item, Sequence) and not isinstance(item, (str, bytes)) and len(item) == 3:
        src, rel, tgt = (_norm_name(item[0]), _norm_name(item[1]), _norm_name(item[2]))
    else:
        raise ValueError(f"Relation entry must be a mapping or 3-item array, got {item!r}.")
    if not (src and rel and tgt):
        raise ValueError(f"Relation triple fields must be non-empty, got {(src, rel, tgt)!r}.")
    return (src, rel, tgt)


def _parse_stage_entry(stage: str, raw: Any) -> StageTraceEntry:
    """Parse one funnel stage entry from a string status or mapping."""
    if isinstance(raw, str):
        status = raw.strip().lower()
        reason = ""
        detail = ""
        emitted_type = None
    elif isinstance(raw, Mapping):
        status = str(raw.get("status", "missing")).strip().lower()
        reason = str(raw.get("reason") or "").strip()
        detail = str(raw.get("detail") or "").strip()
        emitted_raw = raw.get("emitted_type")
        emitted_type = _norm_stix_type(emitted_raw) if emitted_raw is not None and str(emitted_raw).strip() else None
    else:
        raise ValueError(f"Stage {stage!r} entry must be a string or object, got {type(raw).__name__}.")
    if status not in VALID_STAGE_STATUSES:
        raise ValueError(
            f"Stage {stage!r} has invalid status {status!r}; expected one of {sorted(VALID_STAGE_STATUSES)}."
        )
    return StageTraceEntry(
        stage=stage,
        status=status,
        reason=reason,
        detail=detail,
        emitted_type=emitted_type,
    )


@dataclass(frozen=True)
class StageTraceEntry:
    """Recorded trace status for one expected campaign occurrence at one funnel stage."""

    stage: str
    status: str
    reason: str = ""
    detail: str = ""
    emitted_type: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this stage trace entry to a JSON-compatible dictionary."""
        return {
            "stage": self.stage,
            "status": self.status,
            "reason": self.reason,
            "detail": self.detail,
            "emitted_type": self.emitted_type,
        }


@dataclass(frozen=True)
class RetypingObservation:
    """Record of an annotated campaign emitted or overwritten under another STIX type."""

    doc_id: str
    campaign_name: str
    expected_type: str
    emitted_type: str
    stage: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this retyping observation to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "campaign_name": self.campaign_name,
            "expected_type": self.expected_type,
            "emitted_type": self.emitted_type,
            "stage": self.stage,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class FunnelOccurrenceResult:
    """End-to-end funnel outcome for one expected campaign occurrence in a document."""

    doc_id: str
    campaign_name: str
    canonical_name: str
    expected_type: str
    matched: bool
    emitted_type: str | None
    first_divergence_stage: str | None
    divergence_reason: str
    divergence_detail: str
    missing_stages: tuple[str, ...]
    stages: tuple[StageTraceEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this occurrence funnel outcome to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "campaign_name": self.campaign_name,
            "canonical_name": self.canonical_name,
            "expected_type": self.expected_type,
            "matched": self.matched,
            "emitted_type": self.emitted_type,
            "first_divergence_stage": self.first_divergence_stage,
            "divergence_reason": self.divergence_reason,
            "divergence_detail": self.divergence_detail,
            "missing_stages": list(self.missing_stages),
            "stages": [entry.to_dict() for entry in self.stages],
        }


@dataclass(frozen=True)
class UnmatchedPredictionResult:
    """Classification of one predicted campaign that did not match an expected campaign."""

    doc_id: str
    predicted_name: str
    canonical_name: str
    predicted_type: str
    category: str
    reason: str
    is_alias_of: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this unmatched prediction classification to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "predicted_name": self.predicted_name,
            "canonical_name": self.canonical_name,
            "predicted_type": self.predicted_type,
            "category": self.category,
            "reason": self.reason,
            "is_alias_of": self.is_alias_of,
        }


@dataclass(frozen=True)
class TypeBreakdown:
    """Counts separated across ``campaign``, ``intrusion-set``, ``threat-actor``, and other types."""

    campaign: int
    intrusion_set: int
    threat_actor: int
    other_types: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this actor/activity type breakdown to a JSON-compatible dictionary."""
        return {
            "campaign": self.campaign,
            "intrusion-set": self.intrusion_set,
            "threat-actor": self.threat_actor,
            "other_types": dict(sorted(self.other_types.items())),
        }


@dataclass(frozen=True)
class OccurrenceVsDistinctSummary:
    """Side-by-side counts distinguishing per-document occurrences from unique campaign names."""

    expected_occurrences: int
    predicted_occurrences: int
    matched_occurrences: int
    unmatched_expected_occurrences: int
    unmatched_predicted_occurrences: int
    expected_distinct_names: int
    predicted_distinct_names: int
    matched_distinct_names: int
    unmatched_predicted_distinct_names: int
    expected_names: tuple[str, ...]
    predicted_names: tuple[str, ...]
    matched_names: tuple[str, ...]
    occurrence_precision: float
    occurrence_recall: float
    occurrence_f1: float
    distinct_precision: float
    distinct_recall: float
    distinct_f1: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize occurrence and distinct-name metrics to a JSON-compatible dictionary."""
        return {
            "expected_occurrences": self.expected_occurrences,
            "predicted_occurrences": self.predicted_occurrences,
            "matched_occurrences": self.matched_occurrences,
            "unmatched_expected_occurrences": self.unmatched_expected_occurrences,
            "unmatched_predicted_occurrences": self.unmatched_predicted_occurrences,
            "expected_distinct_names": self.expected_distinct_names,
            "predicted_distinct_names": self.predicted_distinct_names,
            "matched_distinct_names": self.matched_distinct_names,
            "unmatched_predicted_distinct_names": self.unmatched_predicted_distinct_names,
            "expected_names": list(self.expected_names),
            "predicted_names": list(self.predicted_names),
            "matched_names": list(self.matched_names),
            "occurrence_precision": self.occurrence_precision,
            "occurrence_recall": self.occurrence_recall,
            "occurrence_f1": self.occurrence_f1,
            "distinct_precision": self.distinct_precision,
            "distinct_recall": self.distinct_recall,
            "distinct_f1": self.distinct_f1,
        }


@dataclass(frozen=True)
class ReportCampaignSummary:
    """Per-report expected, predicted, and matched campaign counts."""

    doc_id: str
    document_group: str
    document_version: str
    expected: int
    predicted: int
    matched: int
    unmatched_expected: int
    unmatched_predicted: int
    expected_distinct_names: int
    predicted_distinct_names: int
    matched_distinct_names: int
    precision: float
    recall: float
    f1: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-report campaign summary to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "document_group": self.document_group,
            "document_version": self.document_version,
            "expected": self.expected,
            "predicted": self.predicted,
            "matched": self.matched,
            "unmatched_expected": self.unmatched_expected,
            "unmatched_predicted": self.unmatched_predicted,
            "expected_distinct_names": self.expected_distinct_names,
            "predicted_distinct_names": self.predicted_distinct_names,
            "matched_distinct_names": self.matched_distinct_names,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class ReviewRebuildParityResult:
    """Pre/post review and rebuild parity check result for multi-campaign passages."""

    case_id: str
    passage_mode: str
    description: str
    before_campaign_count: int
    after_campaign_count: int
    campaign_names_preserved: bool
    quotes_preserved: bool
    relations_preserved: bool
    rejections_preserved: bool
    legacy_campaign_name_preserved: bool
    parity_ok: bool
    regressions: tuple[str, ...]
    diffs: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this review/rebuild parity result to a JSON-compatible dictionary."""
        return {
            "case_id": self.case_id,
            "passage_mode": self.passage_mode,
            "description": self.description,
            "before_campaign_count": self.before_campaign_count,
            "after_campaign_count": self.after_campaign_count,
            "campaign_names_preserved": self.campaign_names_preserved,
            "quotes_preserved": self.quotes_preserved,
            "relations_preserved": self.relations_preserved,
            "rejections_preserved": self.rejections_preserved,
            "legacy_campaign_name_preserved": self.legacy_campaign_name_preserved,
            "parity_ok": self.parity_ok,
            "regressions": list(self.regressions),
            "diffs": dict(self.diffs),
        }


@dataclass(frozen=True)
class CampaignF1DiagnosticsResult:
    """Complete result returned by the campaign F1 funnel diagnostics harness."""

    schema_version: str
    dataset_version: str
    evaluator_version: str
    source: str
    real_llm_executed: bool
    adr_0060_note: str
    aggregate: OccurrenceVsDistinctSummary
    per_report: tuple[ReportCampaignSummary, ...]
    stage_drop_counts: dict[str, int]
    unmatched_category_counts: dict[str, int]
    expected_type_breakdown: TypeBreakdown
    predicted_type_breakdown: TypeBreakdown
    retyping_observations: tuple[RetypingObservation, ...]
    occurrence_results: tuple[FunnelOccurrenceResult, ...]
    unmatched_predictions: tuple[UnmatchedPredictionResult, ...]
    review_rebuild_parity: tuple[ReviewRebuildParityResult, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full diagnostics result to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "dataset_version": self.dataset_version,
            "evaluator_version": self.evaluator_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "adr_0060_note": self.adr_0060_note,
            "aggregate": self.aggregate.to_dict(),
            "per_report": [report.to_dict() for report in self.per_report],
            "stage_drop_counts": dict(self.stage_drop_counts),
            "unmatched_category_counts": dict(self.unmatched_category_counts),
            "expected_type_breakdown": self.expected_type_breakdown.to_dict(),
            "predicted_type_breakdown": self.predicted_type_breakdown.to_dict(),
            "retyping_observations": [obs.to_dict() for obs in self.retyping_observations],
            "occurrence_results": [occ.to_dict() for occ in self.occurrence_results],
            "unmatched_predictions": [pred.to_dict() for pred in self.unmatched_predictions],
            "review_rebuild_parity": [case.to_dict() for case in self.review_rebuild_parity],
            "limitations": list(self.limitations),
        }


def find_first_divergence(
    stages: Mapping[str, Any] | None,
    *,
    matched: bool,
) -> tuple[str | None, str, str, tuple[str, ...], tuple[StageTraceEntry, ...], str | None]:
    """Identify the first funnel stage where an expected campaign diverged.

    Returns ``(first_divergence_stage, reason, detail, missing_stages, parsed_stages,
    observed_emitted_type)``.

    Stages are walked strictly in :data:`FUNNEL_STAGES` order.  If a stage
    explicitly fails before any missing stage, that stage is reported as the
    first divergence.  If trace data is missing before any failure (or if an
    unmatched occurrence has no failing stage), ``STAGE_INSUFFICIENT_TRACE`` is
    returned.
    """
    raw_stages = stages if isinstance(stages, Mapping) else {}
    if stages is not None and not isinstance(stages, Mapping):
        raise ValueError(f"stages must be a JSON object or null, got {type(stages).__name__}.")

    parsed: list[StageTraceEntry] = []
    missing_stages: list[str] = []
    observed_emitted_type: str | None = None
    first_fail: StageTraceEntry | None = None

    for stage in FUNNEL_STAGES:
        if stage not in raw_stages:
            entry = StageTraceEntry(stage=stage, status="missing", reason="stage_not_recorded")
            missing_stages.append(stage)
        else:
            entry = _parse_stage_entry(stage, raw_stages[stage])
            if entry.status == "missing":
                missing_stages.append(stage)
        parsed.append(entry)
        if entry.emitted_type is not None:
            observed_emitted_type = entry.emitted_type
        if first_fail is None and entry.status == "fail":
            first_fail = entry

    if matched:
        if missing_stages:
            return (
                STAGE_INSUFFICIENT_TRACE,
                "matched_with_incomplete_trace",
                f"Missing trace for stages: {', '.join(missing_stages)}.",
                tuple(missing_stages),
                tuple(parsed),
                observed_emitted_type,
            )
        return (None, "", "", (), tuple(parsed), observed_emitted_type)

    if first_fail is not None:
        first_missing_idx = FUNNEL_STAGES.index(missing_stages[0]) if missing_stages else len(FUNNEL_STAGES)
        fail_idx = FUNNEL_STAGES.index(first_fail.stage)
        if fail_idx < first_missing_idx:
            return (
                first_fail.stage,
                first_fail.reason or f"failed_at_{first_fail.stage}",
                first_fail.detail,
                tuple(missing_stages),
                tuple(parsed),
                observed_emitted_type,
            )

    if missing_stages:
        return (
            STAGE_INSUFFICIENT_TRACE,
            "missing_stage_trace",
            f"Incomplete trace before any failure; missing stages: {', '.join(missing_stages)}.",
            tuple(missing_stages),
            tuple(parsed),
            observed_emitted_type,
        )

    return (
        STAGE_INSUFFICIENT_TRACE,
        "all_stages_passed_but_unmatched",
        "All funnel stages reported pass, yet the occurrence is marked unmatched.",
        (),
        tuple(parsed),
        observed_emitted_type,
    )


def classify_unmatched_prediction(prediction: Mapping[str, Any]) -> tuple[str, str]:
    """Classify one unmatched predicted campaign into the #1366 taxonomy.

    Returns ``(category, reason)`` where ``category`` is guaranteed to belong to
    :data:`UNMATCHED_CATEGORIES`.
    """
    explicit = prediction.get("category")
    explicit_reason = str(prediction.get("reason") or "").strip()
    if explicit is not None and str(explicit).strip():
        category = str(explicit).strip().lower()
        if category not in _UNMATCHED_CATEGORY_SET:
            raise ValueError(
                f"Unknown unmatched prediction category {category!r}; "
                f"expected one of {list(UNMATCHED_CATEGORIES)}."
            )
        return (category, explicit_reason or f"classified_as_{category}")

    if prediction.get("trace_complete") is False:
        return ("insufficient_trace", explicit_reason or "incomplete_prediction_trace")

    if prediction.get("is_alias_of"):
        return ("alias", explicit_reason or f"alias_of:{prediction['is_alias_of']}")

    if prediction.get("cited_only") is True:
        return ("cited_only_952", explicit_reason or "cited_only_reference_952")

    if prediction.get("is_publication_title") is True:
        return ("publication_title_false_positive", explicit_reason or "publication_title_fp")

    if prediction.get("annotation_gap") is True:
        return ("annotation_gap_933", explicit_reason or "gold_annotation_gap_933")

    if prediction.get("has_evidence") is False:
        return ("no_evidence", explicit_reason or "missing_supporting_evidence")

    expected_type = prediction.get("expected_type")
    predicted_type = prediction.get("predicted_type")
    if expected_type and predicted_type and _norm_stix_type(expected_type) != _norm_stix_type(predicted_type):
        return (
            "wrong_type",
            explicit_reason or f"expected_{_norm_stix_type(expected_type)}_got_{_norm_stix_type(predicted_type)}",
        )

    if (
        prediction.get("has_evidence") is None
        and prediction.get("cited_only") is None
        and prediction.get("is_publication_title") is None
        and prediction.get("annotation_gap") is None
        and not prediction.get("is_alias_of")
        and not expected_type
    ):
        return ("insufficient_trace", explicit_reason or "no_classification_signals")

    return ("other", explicit_reason or "unclassified_false_positive")


def _extract_state_campaigns(state: Mapping[str, Any], field_name: str) -> dict[str, dict[str, Any]]:
    """Index campaigns in a review/rebuild state by normalized campaign name."""
    raw_campaigns = _require_sequence(state.get("campaigns", ()), f"{field_name}.campaigns")
    indexed: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(raw_campaigns):
        item = _require_mapping(entry, f"{field_name}.campaigns[{idx}]")
        name = _require_non_empty_str(item.get("name"), f"{field_name}.campaigns[{idx}].name")
        key = _norm_name(name)
        if key in indexed:
            raise ValueError(f"Duplicate campaign name {name!r} in {field_name}.campaigns.")
        raw_quotes = item.get("quotes")
        if raw_quotes is None:
            raw_quotes = item.get("evidence", ())
        quotes = _norm_text_set(_require_sequence(raw_quotes, f"{field_name}.campaigns[{idx}].quotes"))
        raw_rels = _require_sequence(item.get("relations", ()), f"{field_name}.campaigns[{idx}].relations")
        relations = tuple(sorted({_norm_relation_triple(rel) for rel in raw_rels}))
        rejected = bool(item.get("rejected", False))
        legacy_name_raw = item.get("legacy_campaign_name")
        if legacy_name_raw is None:
            legacy_name_raw = item.get("campaign_name")
        legacy_name = (
            _norm_name(legacy_name_raw)
            if legacy_name_raw is not None and str(legacy_name_raw).strip()
            else ""
        )
        passage_id = str(item.get("passage_id") or "").strip()
        indexed[key] = {
            "name": name,
            "quotes": quotes,
            "relations": relations,
            "rejected": rejected,
            "legacy_campaign_name": legacy_name,
            "passage_id": passage_id,
            "stix_type": _norm_stix_type(item.get("stix_type", "campaign")),
        }
    return indexed


def _extract_top_level_legacy_name(state: Mapping[str, Any], campaigns: Mapping[str, dict[str, Any]]) -> str:
    """Resolve the legacy ``campaign_name`` field from state top-level or primary campaign."""
    if "legacy_campaign_name" in state and state["legacy_campaign_name"] is not None:
        return _norm_name(state["legacy_campaign_name"])
    if "campaign_name" in state and state["campaign_name"] is not None:
        return _norm_name(state["campaign_name"])
    for key in sorted(campaigns):
        if campaigns[key]["legacy_campaign_name"]:
            return campaigns[key]["legacy_campaign_name"]
    return ""


def compare_campaign_review_rebuild(case_payload: Mapping[str, Any]) -> ReviewRebuildParityResult:
    """Compare pre-review and post-review/rebuild campaign state for parity.

    Verifies campaign names, supporting quotes/evidence, relations, rejections,
    and legacy ``campaign_name`` field preservation across both
    ``same_passage`` and ``different_passages`` multi-campaign cases.
    """
    case = _require_mapping(case_payload, "review_rebuild_case")
    case_id = _require_non_empty_str(case.get("case_id"), "review_rebuild_case.case_id")
    passage_mode = _require_non_empty_str(case.get("passage_mode"), f"{case_id}.passage_mode").lower()
    if passage_mode not in _PASSAGE_MODES:
        raise ValueError(
            f"{case_id}.passage_mode must be one of {sorted(_PASSAGE_MODES)}, got {passage_mode!r}."
        )
    description = str(case.get("description") or "").strip()

    before_state = _require_mapping(case.get("before"), f"{case_id}.before")
    after_state = _require_mapping(case.get("after"), f"{case_id}.after")
    before_campaigns = _extract_state_campaigns(before_state, f"{case_id}.before")
    after_campaigns = _extract_state_campaigns(after_state, f"{case_id}.after")

    before_passages = {c["passage_id"] for c in before_campaigns.values() if c["passage_id"]}
    if passage_mode == "same_passage" and len(before_passages) > 1:
        raise ValueError(
            f"{case_id} declares passage_mode='same_passage' but has multiple passage IDs: {sorted(before_passages)}."
        )
    if passage_mode == "different_passages" and len(before_campaigns) >= 2 and len(before_passages) < 2:
        raise ValueError(
            f"{case_id} declares passage_mode='different_passages' but fewer than 2 distinct passage IDs."
        )

    before_keys = set(before_campaigns)
    after_keys = set(after_campaigns)
    dropped_campaigns = sorted(before_keys - after_keys)
    added_campaigns = sorted(after_keys - before_keys)
    campaign_names_preserved = not dropped_campaigns and not added_campaigns

    missing_quotes: dict[str, list[str]] = {}
    added_quotes: dict[str, list[str]] = {}
    missing_relations: dict[str, list[list[str]]] = {}
    added_relations: dict[str, list[list[str]]] = {}
    rejection_mismatches: dict[str, dict[str, bool]] = {}
    legacy_field_mismatches: dict[str, dict[str, str]] = {}

    for key in sorted(before_keys | after_keys):
        b = before_campaigns.get(key)
        a = after_campaigns.get(key)
        if b is None or a is None:
            continue
        q_miss = sorted(set(b["quotes"]) - set(a["quotes"]))
        q_add = sorted(set(a["quotes"]) - set(b["quotes"]))
        if q_miss:
            missing_quotes[key] = q_miss
        if q_add:
            added_quotes[key] = q_add
        r_miss = [list(t) for t in sorted(set(b["relations"]) - set(a["relations"]))]
        r_add = [list(t) for t in sorted(set(a["relations"]) - set(b["relations"]))]
        if r_miss:
            missing_relations[key] = r_miss
        if r_add:
            added_relations[key] = r_add
        if b["rejected"] != a["rejected"]:
            rejection_mismatches[key] = {"before": b["rejected"], "after": a["rejected"]}
        if b["legacy_campaign_name"] != a["legacy_campaign_name"]:
            legacy_field_mismatches[key] = {
                "before": b["legacy_campaign_name"],
                "after": a["legacy_campaign_name"],
            }

    before_top_legacy = _extract_top_level_legacy_name(before_state, before_campaigns)
    after_top_legacy = _extract_top_level_legacy_name(after_state, after_campaigns)
    top_legacy_mismatch = before_top_legacy != after_top_legacy

    before_rejections = set(
        _norm_text_set(_require_sequence(before_state.get("rejections", ()), f"{case_id}.before.rejections"))
    )
    after_rejections = set(
        _norm_text_set(_require_sequence(after_state.get("rejections", ()), f"{case_id}.after.rejections"))
    )
    missing_state_rejections = sorted(before_rejections - after_rejections)
    added_state_rejections = sorted(after_rejections - before_rejections)

    quotes_preserved = not missing_quotes and not added_quotes and not dropped_campaigns
    relations_preserved = not missing_relations and not added_relations and not dropped_campaigns
    rejections_preserved = (
        not rejection_mismatches
        and not missing_state_rejections
        and not added_state_rejections
        and not dropped_campaigns
    )
    legacy_campaign_name_preserved = not legacy_field_mismatches and not top_legacy_mismatch

    regressions: list[str] = []
    if dropped_campaigns:
        if len(before_campaigns) >= 2 and len(after_campaigns) >= 1:
            regressions.append(f"dropped_secondary_campaign:{','.join(dropped_campaigns)}")
        else:
            regressions.append(f"dropped_campaign:{','.join(dropped_campaigns)}")
    if added_campaigns:
        regressions.append(f"unexpected_campaign_added:{','.join(added_campaigns)}")
    if missing_quotes or added_quotes:
        regressions.append("quote_parity_drift")
    if missing_relations or added_relations:
        regressions.append("relation_parity_drift")
    if rejection_mismatches or missing_state_rejections or added_state_rejections:
        regressions.append("rejection_parity_drift")
    if not legacy_campaign_name_preserved:
        regressions.append("legacy_campaign_name_drift")

    parity_ok = (
        campaign_names_preserved
        and quotes_preserved
        and relations_preserved
        and rejections_preserved
        and legacy_campaign_name_preserved
    )

    diffs: dict[str, Any] = {
        "dropped_campaigns": dropped_campaigns,
        "added_campaigns": added_campaigns,
        "missing_quotes": missing_quotes,
        "added_quotes": added_quotes,
        "missing_relations": missing_relations,
        "added_relations": added_relations,
        "rejection_mismatches": rejection_mismatches,
        "missing_state_rejections": missing_state_rejections,
        "added_state_rejections": added_state_rejections,
        "legacy_field_mismatches": legacy_field_mismatches,
        "top_level_legacy_campaign_name": {
            "before": before_top_legacy,
            "after": after_top_legacy,
            "preserved": not top_legacy_mismatch,
        },
    }

    return ReviewRebuildParityResult(
        case_id=case_id,
        passage_mode=passage_mode,
        description=description,
        before_campaign_count=len(before_campaigns),
        after_campaign_count=len(after_campaigns),
        campaign_names_preserved=campaign_names_preserved,
        quotes_preserved=quotes_preserved,
        relations_preserved=relations_preserved,
        rejections_preserved=rejections_preserved,
        legacy_campaign_name_preserved=legacy_campaign_name_preserved,
        parity_ok=parity_ok,
        regressions=tuple(regressions),
        diffs=diffs,
    )


def _build_type_breakdown(types: Sequence[str]) -> TypeBreakdown:
    """Partition normalized STIX type labels into core actor/activity buckets."""
    counter: Counter[str] = Counter(types)
    other = {k: v for k, v in counter.items() if k not in ACTOR_ACTIVITY_TYPES}
    return TypeBreakdown(
        campaign=counter.get("campaign", 0),
        intrusion_set=counter.get("intrusion-set", 0),
        threat_actor=counter.get("threat-actor", 0),
        other_types=other,
    )


def analyze_campaign_diagnostics(payload: Mapping[str, Any]) -> CampaignF1DiagnosticsResult:
    """Validate and run end-to-end campaign F1 funnel diagnostics on ``payload``.

    Accepts either synthetic fixtures built by
    :func:`build_synthetic_campaign_fixtures` or archived JSON trace payloads
    matching the same schema.
    """
    data = _require_mapping(payload, "payload")
    dataset_version = _require_non_empty_str(
        data.get("dataset_version", "unspecified-dataset"),
        "payload.dataset_version",
    )
    evaluator_version = _require_non_empty_str(
        data.get("evaluator_version", EVALUATOR_VERSION),
        "payload.evaluator_version",
    )
    source = _require_non_empty_str(data.get("source", EVALUATION_SOURCE_ARCHIVE), "payload.source")
    real_llm_executed = bool(data.get("real_llm_executed", False))

    raw_reports = _require_sequence(data.get("reports"), "payload.reports")
    if not raw_reports:
        raise ValueError("payload.reports must contain at least one report.")

    occurrence_results: list[FunnelOccurrenceResult] = []
    unmatched_predictions: list[UnmatchedPredictionResult] = []
    retyping_observations: list[RetypingObservation] = []
    report_summaries: list[ReportCampaignSummary] = []
    expected_types: list[str] = []
    predicted_types: list[str] = []

    expected_names_all: set[str] = set()
    predicted_names_all: set[str] = set()
    matched_names_all: set[str] = set()

    stage_drop_counter: Counter[str] = Counter()
    unmatched_category_counter: Counter[str] = Counter()

    seen_doc_ids: set[str] = set()

    for r_idx, raw_report in enumerate(raw_reports):
        report = _require_mapping(raw_report, f"reports[{r_idx}]")
        doc_id = _require_non_empty_str(report.get("doc_id"), f"reports[{r_idx}].doc_id")
        if doc_id in seen_doc_ids:
            raise ValueError(f"Duplicate report doc_id: {doc_id!r}.")
        seen_doc_ids.add(doc_id)

        document_group = str(report.get("document_group") or doc_id).strip()
        document_version = str(report.get("document_version") or "v1").strip()

        raw_expected = _require_sequence(report.get("expected_campaigns", ()), f"{doc_id}.expected_campaigns")
        raw_predicted = _require_sequence(report.get("predicted_campaigns", ()), f"{doc_id}.predicted_campaigns")

        rep_expected_names: set[str] = set()
        rep_predicted_names: set[str] = set()
        rep_matched_names: set[str] = set()
        rep_matched = 0

        for e_idx, raw_exp in enumerate(raw_expected):
            exp = _require_mapping(raw_exp, f"{doc_id}.expected_campaigns[{e_idx}]")
            name = _require_non_empty_str(exp.get("name"), f"{doc_id}.expected_campaigns[{e_idx}].name")
            canonical = _norm_name(exp.get("canonical_name") or name)
            expected_type = _norm_stix_type(exp.get("expected_type", "campaign"))
            matched = bool(exp.get("matched", False))

            (
                first_div_stage,
                div_reason,
                div_detail,
                missing_stages,
                parsed_stages,
                trace_emitted_type,
            ) = find_first_divergence(exp.get("stages"), matched=matched)

            emitted_raw = exp.get("emitted_type")
            emitted_type = (
                _norm_stix_type(emitted_raw)
                if emitted_raw is not None and str(emitted_raw).strip()
                else trace_emitted_type
            )

            if emitted_type and emitted_type != expected_type:
                retyping_stage = first_div_stage or "typing"
                retyping_observations.append(
                    RetypingObservation(
                        doc_id=doc_id,
                        campaign_name=name,
                        expected_type=expected_type,
                        emitted_type=emitted_type,
                        stage=retyping_stage,
                        reason=div_reason or f"retyped_{expected_type}_to_{emitted_type}",
                    )
                )

            if not matched and first_div_stage is not None:
                stage_drop_counter[first_div_stage] += 1
            elif matched and first_div_stage == STAGE_INSUFFICIENT_TRACE:
                stage_drop_counter[STAGE_INSUFFICIENT_TRACE] += 1

            expected_types.append(expected_type)
            rep_expected_names.add(canonical)
            expected_names_all.add(canonical)
            if matched:
                rep_matched += 1
                rep_matched_names.add(canonical)
                matched_names_all.add(canonical)
                rep_predicted_names.add(canonical)
                predicted_names_all.add(canonical)
                predicted_types.append(emitted_type or expected_type)

            occurrence_results.append(
                FunnelOccurrenceResult(
                    doc_id=doc_id,
                    campaign_name=name,
                    canonical_name=canonical,
                    expected_type=expected_type,
                    matched=matched,
                    emitted_type=emitted_type,
                    first_divergence_stage=first_div_stage,
                    divergence_reason=div_reason,
                    divergence_detail=div_detail,
                    missing_stages=missing_stages,
                    stages=parsed_stages,
                )
            )

        rep_unmatched_pred = 0
        for p_idx, raw_pred in enumerate(raw_predicted):
            pred = _require_mapping(raw_pred, f"{doc_id}.predicted_campaigns[{p_idx}]")
            pred_name = _require_non_empty_str(pred.get("name"), f"{doc_id}.predicted_campaigns[{p_idx}].name")
            pred_canonical = _norm_name(pred.get("canonical_name") or pred_name)
            pred_type = _norm_stix_type(pred.get("predicted_type", "campaign"))
            is_matched = bool(pred.get("matched", False))

            if is_matched:
                # Avoid double-counting when callers record matched entries in both lists.
                if pred_canonical not in rep_matched_names:
                    rep_matched_names.add(pred_canonical)
                    matched_names_all.add(pred_canonical)
                    rep_predicted_names.add(pred_canonical)
                    predicted_names_all.add(pred_canonical)
                    predicted_types.append(pred_type)
                continue

            category, reason = classify_unmatched_prediction(pred)
            unmatched_category_counter[category] += 1
            rep_unmatched_pred += 1
            rep_predicted_names.add(pred_canonical)
            predicted_names_all.add(pred_canonical)
            predicted_types.append(pred_type)
            alias_target = str(pred["is_alias_of"]).strip() if pred.get("is_alias_of") else None

            unmatched_predictions.append(
                UnmatchedPredictionResult(
                    doc_id=doc_id,
                    predicted_name=pred_name,
                    canonical_name=pred_canonical,
                    predicted_type=pred_type,
                    category=category,
                    reason=reason,
                    is_alias_of=alias_target,
                )
            )

        rep_expected_count = len(raw_expected)
        rep_predicted_count = rep_matched + rep_unmatched_pred
        rep_prec = _ratio(rep_matched, rep_predicted_count)
        rep_rec = _ratio(rep_matched, rep_expected_count)
        rep_f1 = _f1(rep_prec, rep_rec)

        report_summaries.append(
            ReportCampaignSummary(
                doc_id=doc_id,
                document_group=document_group,
                document_version=document_version,
                expected=rep_expected_count,
                predicted=rep_predicted_count,
                matched=rep_matched,
                unmatched_expected=rep_expected_count - rep_matched,
                unmatched_predicted=rep_unmatched_pred,
                expected_distinct_names=len(rep_expected_names),
                predicted_distinct_names=len(rep_predicted_names),
                matched_distinct_names=len(rep_matched_names),
                precision=rep_prec,
                recall=rep_rec,
                f1=rep_f1,
            )
        )

    total_expected = sum(r.expected for r in report_summaries)
    total_predicted = sum(r.predicted for r in report_summaries)
    total_matched = sum(r.matched for r in report_summaries)
    occ_prec = _ratio(total_matched, total_predicted)
    occ_rec = _ratio(total_matched, total_expected)
    occ_f1 = _f1(occ_prec, occ_rec)

    dist_prec = _ratio(len(matched_names_all), len(predicted_names_all))
    dist_rec = _ratio(len(matched_names_all), len(expected_names_all))
    dist_f1 = _f1(dist_prec, dist_rec)

    aggregate = OccurrenceVsDistinctSummary(
        expected_occurrences=total_expected,
        predicted_occurrences=total_predicted,
        matched_occurrences=total_matched,
        unmatched_expected_occurrences=total_expected - total_matched,
        unmatched_predicted_occurrences=total_predicted - total_matched,
        expected_distinct_names=len(expected_names_all),
        predicted_distinct_names=len(predicted_names_all),
        matched_distinct_names=len(matched_names_all),
        unmatched_predicted_distinct_names=len(predicted_names_all - matched_names_all),
        expected_names=tuple(sorted(expected_names_all)),
        predicted_names=tuple(sorted(predicted_names_all)),
        matched_names=tuple(sorted(matched_names_all)),
        occurrence_precision=occ_prec,
        occurrence_recall=occ_rec,
        occurrence_f1=occ_f1,
        distinct_precision=dist_prec,
        distinct_recall=dist_rec,
        distinct_f1=dist_f1,
    )

    stage_drop_counts = {stage: stage_drop_counter.get(stage, 0) for stage in ALL_OUTCOME_STAGES}
    unmatched_category_counts = {cat: unmatched_category_counter.get(cat, 0) for cat in UNMATCHED_CATEGORIES}

    raw_cases = _require_sequence(data.get("review_rebuild_cases", ()), "payload.review_rebuild_cases")
    parity_results = tuple(compare_campaign_review_rebuild(case) for case in raw_cases)

    raw_limitations = data.get("limitations")
    if raw_limitations is None:
        limitations = DEFAULT_LIMITATIONS
    else:
        limitations = tuple(str(item) for item in _require_sequence(raw_limitations, "payload.limitations"))

    return CampaignF1DiagnosticsResult(
        schema_version=SCHEMA_VERSION,
        dataset_version=dataset_version,
        evaluator_version=evaluator_version,
        source=source,
        real_llm_executed=real_llm_executed,
        adr_0060_note=ADR_0060_NOTE,
        aggregate=aggregate,
        per_report=tuple(report_summaries),
        stage_drop_counts=stage_drop_counts,
        unmatched_category_counts=unmatched_category_counts,
        expected_type_breakdown=_build_type_breakdown(expected_types),
        predicted_type_breakdown=_build_type_breakdown(predicted_types),
        retyping_observations=tuple(retyping_observations),
        occurrence_results=tuple(occurrence_results),
        unmatched_predictions=tuple(unmatched_predictions),
        review_rebuild_parity=parity_results,
        limitations=limitations,
    )


def _all_pass_stages() -> dict[str, str]:
    """Return a stage trace mapping where every funnel stage passed."""
    return {stage: "pass" for stage in FUNNEL_STAGES}


def _fail_at(stage: str, reason: str, *, detail: str = "", emitted_type: str | None = None) -> dict[str, Any]:
    """Build a synthetic stage trace passing before ``stage`` and failing at ``stage``."""
    trace: dict[str, Any] = {}
    reached_fail = False
    for name in FUNNEL_STAGES:
        if name == stage:
            entry: dict[str, Any] = {"status": "fail", "reason": reason}
            if detail:
                entry["detail"] = detail
            if emitted_type:
                entry["emitted_type"] = emitted_type
            trace[name] = entry
            reached_fail = True
        elif not reached_fail:
            trace[name] = "pass"
        else:
            trace[name] = "missing"
    return trace


def build_synthetic_campaign_fixtures() -> dict[str, Any]:
    """Build the bundled offline synthetic campaign diagnostic fixture (#1366).

    The fixture mirrors key patterns from the #1366 audit without referencing
    private reports or running any LLM:

    * **6 distinct expected campaign names repeated across 2 document versions
      (12 expected occurrences).**
    * Funnel losses across ``chunk_vote``, ``source_rank_elimination``,
      ``typing``, ``merge``, and ``insufficient_trace``.
    * Retyping observations (annotated campaign emitted as ``malware`` and
      ``threat-actor``).
    * Unmatched predicted campaigns spanning all taxonomy categories and
      separating ``campaign``, ``intrusion-set``, and ``threat-actor``.
    * Multi-campaign review/rebuild parity cases for both ``same_passage`` and
      ``different_passages``.
    """
    v1_expected = [
        {
            "name": "Operation Glass River",
            "expected_type": "campaign",
            "matched": True,
            "emitted_type": "campaign",
            "stages": _all_pass_stages(),
        },
        {
            "name": "Operation Amber Lantern",
            "expected_type": "campaign",
            "matched": False,
            "stages": _fail_at(
                "chunk_vote",
                "single_chunk_quorum_loss",
                detail="Proposed in 1 of 3 overlapping chunks; dropped by chunk vote.",
            ),
        },
        {
            "name": "Operation Copper Finch",
            "expected_type": "campaign",
            "matched": False,
            "emitted_type": "malware",
            "stages": _fail_at(
                "source_rank_elimination",
                "outranked_by_malware_source",
                detail="ADR-0092 precedence favored malware detector over campaign candidate.",
                emitted_type="malware",
            ),
        },
        {
            "name": "Operation Slate Compass",
            "expected_type": "campaign",
            "matched": False,
            "emitted_type": "threat-actor",
            "stages": _fail_at(
                "typing",
                "retyped_as_threat_actor",
                detail="Annotated campaign was emitted as threat-actor instead of campaign.",
                emitted_type="threat-actor",
            ),
        },
        {
            "name": "Operation Iron Spindle",
            "expected_type": "campaign",
            "matched": False,
            "stages": _fail_at(
                "merge",
                "collapsed_into_parent_cluster",
                detail="Merged into another campaign cluster during alias consolidation.",
            ),
        },
        {
            "name": "Operation Cedar Echo",
            "expected_type": "campaign",
            "matched": False,
            "stages": {
                "ingestion": "pass",
                "chunk_selection": "pass",
                "model_proposal": "missing",
            },
        },
    ]

    v2_expected = [
        {
            "name": "Operation Glass River",
            "expected_type": "campaign",
            "matched": True,
            "emitted_type": "campaign",
            "stages": _all_pass_stages(),
        },
        {
            "name": "Operation Amber Lantern",
            "expected_type": "campaign",
            "matched": True,
            "emitted_type": "campaign",
            "stages": _all_pass_stages(),
        },
        {
            "name": "Operation Copper Finch",
            "expected_type": "campaign",
            "matched": False,
            "emitted_type": "malware",
            "stages": _fail_at(
                "source_rank_elimination",
                "outranked_by_malware_source",
                detail="ADR-0092 precedence favored malware detector over campaign candidate.",
                emitted_type="malware",
            ),
        },
        {
            "name": "Operation Slate Compass",
            "expected_type": "campaign",
            "matched": False,
            "emitted_type": "threat-actor",
            "stages": _fail_at(
                "typing",
                "retyped_as_threat_actor",
                detail="Annotated campaign was emitted as threat-actor instead of campaign.",
                emitted_type="threat-actor",
            ),
        },
        {
            "name": "Operation Iron Spindle",
            "expected_type": "campaign",
            "matched": False,
            "stages": _fail_at(
                "filtering",
                "filtered_missing_quote_support",
                detail="Candidate lacked verbatim evidence quote at filtering gate.",
            ),
        },
        {
            "name": "Operation Cedar Echo",
            "expected_type": "campaign",
            "matched": False,
            "stages": _fail_at(
                "stix_build",
                "dropped_during_stix_mapping",
                detail="Retained through filtering but absent from built STIX bundle.",
            ),
        },
    ]

    v1_unmatched = [
        {
            "name": "Glass River Wave",
            "predicted_type": "campaign",
            "is_alias_of": "Operation Glass River",
            "reason": "surface_alias_not_linked_to_gold",
        },
        {
            "name": "Copper Finch",
            "predicted_type": "intrusion-set",
            "expected_type": "campaign",
            "reason": "emitted_as_intrusion_set_instead_of_campaign",
        },
        {
            "name": "Operation Quiet Harbor",
            "predicted_type": "campaign",
            "annotation_gap": True,
            "reason": "present_in_text_missing_from_gold_933",
        },
        {
            "name": "Operation Ghost Signal",
            "predicted_type": "campaign",
            "has_evidence": False,
            "reason": "no_verbatim_supporting_quote",
        },
    ]

    v2_unmatched = [
        {
            "name": "Annual Threat Landscape 2026",
            "predicted_type": "campaign",
            "is_publication_title": True,
            "reason": "report_title_extracted_as_campaign",
        },
        {
            "name": "Operation Old Beacon",
            "predicted_type": "campaign",
            "cited_only": True,
            "reason": "mentioned_only_in_reference_list_952",
        },
        {
            "name": "Velvet Kestrel Group",
            "predicted_type": "threat-actor",
            "has_evidence": True,
            "cited_only": False,
            "is_publication_title": False,
            "annotation_gap": False,
            "reason": "unannotated_actor_like_prediction",
        },
        {
            "name": "Unverified Trace Label",
            "predicted_type": "campaign",
            "trace_complete": False,
            "reason": "missing_upstream_trace_record",
        },
    ]

    review_rebuild_cases = [
        {
            "case_id": "same_passage_two_campaigns",
            "passage_mode": "same_passage",
            "description": "Two campaigns extracted from the same passage survive review and rebuild unchanged.",
            "before": {
                "legacy_campaign_name": "Operation Glass River",
                "rejections": ["publication title rejected"],
                "campaigns": [
                    {
                        "name": "Operation Glass River",
                        "passage_id": "p-01",
                        "stix_type": "campaign",
                        "legacy_campaign_name": "Operation Glass River",
                        "quotes": ["Operation Glass River and Operation Amber Lantern overlapped in Q2."],
                        "relations": [["Operation Glass River", "uses", "Cobalt Loader"]],
                        "rejected": False,
                    },
                    {
                        "name": "Operation Amber Lantern",
                        "passage_id": "p-01",
                        "stix_type": "campaign",
                        "legacy_campaign_name": "Operation Amber Lantern",
                        "quotes": ["Operation Glass River and Operation Amber Lantern overlapped in Q2."],
                        "relations": [["Operation Amber Lantern", "targets", "Energy"]],
                        "rejected": False,
                    },
                ],
            },
            "after": {
                "legacy_campaign_name": "Operation Glass River",
                "rejections": ["publication title rejected"],
                "campaigns": [
                    {
                        "name": "Operation Glass River",
                        "passage_id": "p-01",
                        "stix_type": "campaign",
                        "legacy_campaign_name": "Operation Glass River",
                        "quotes": ["Operation Glass River and Operation Amber Lantern overlapped in Q2."],
                        "relations": [["Operation Glass River", "uses", "Cobalt Loader"]],
                        "rejected": False,
                    },
                    {
                        "name": "Operation Amber Lantern",
                        "passage_id": "p-01",
                        "stix_type": "campaign",
                        "legacy_campaign_name": "Operation Amber Lantern",
                        "quotes": ["Operation Glass River and Operation Amber Lantern overlapped in Q2."],
                        "relations": [["Operation Amber Lantern", "targets", "Energy"]],
                        "rejected": False,
                    },
                ],
            },
        },
        {
            "case_id": "different_passages_two_campaigns",
            "passage_mode": "different_passages",
            "description": "Two campaigns in separate passages preserve names, quotes, relations, and rejections.",
            "before": {
                "legacy_campaign_name": "Operation Slate Compass",
                "rejections": ["cited-only reference suppressed"],
                "campaigns": [
                    {
                        "name": "Operation Slate Compass",
                        "passage_id": "p-03",
                        "stix_type": "campaign",
                        "legacy_campaign_name": "Operation Slate Compass",
                        "quotes": ["Operation Slate Compass began with spearphishing lures."],
                        "relations": [["Operation Slate Compass", "uses", "Phish Kit"]],
                        "rejected": False,
                    },
                    {
                        "name": "Operation Iron Spindle",
                        "passage_id": "p-09",
                        "stix_type": "campaign",
                        "legacy_campaign_name": "Operation Iron Spindle",
                        "quotes": ["Operation Iron Spindle targeted regional suppliers."],
                        "relations": [["Operation Iron Spindle", "targets", "Manufacturing"]],
                        "rejected": True,
                    },
                ],
            },
            "after": {
                "legacy_campaign_name": "Operation Slate Compass",
                "rejections": ["cited-only reference suppressed"],
                "campaigns": [
                    {
                        "name": "Operation Slate Compass",
                        "passage_id": "p-03",
                        "stix_type": "campaign",
                        "legacy_campaign_name": "Operation Slate Compass",
                        "quotes": ["Operation Slate Compass began with spearphishing lures."],
                        "relations": [["Operation Slate Compass", "uses", "Phish Kit"]],
                        "rejected": False,
                    },
                    {
                        "name": "Operation Iron Spindle",
                        "passage_id": "p-09",
                        "stix_type": "campaign",
                        "legacy_campaign_name": "Operation Iron Spindle",
                        "quotes": ["Operation Iron Spindle targeted regional suppliers."],
                        "relations": [["Operation Iron Spindle", "targets", "Manufacturing"]],
                        "rejected": True,
                    },
                ],
            },
        },
    ]

    return {
        "dataset_version": DEFAULT_SYNTHETIC_DATASET_VERSION,
        "evaluator_version": EVALUATOR_VERSION,
        "source": EVALUATION_SOURCE_SYNTHETIC,
        "real_llm_executed": False,
        "reports": [
            {
                "doc_id": "syn-report-v1",
                "document_group": "syn-report",
                "document_version": "v1",
                "expected_campaigns": v1_expected,
                "predicted_campaigns": v1_unmatched,
            },
            {
                "doc_id": "syn-report-v2",
                "document_group": "syn-report",
                "document_version": "v2",
                "expected_campaigns": v2_expected,
                "predicted_campaigns": v2_unmatched,
            },
        ],
        "review_rebuild_cases": review_rebuild_cases,
    }


def load_diagnostics_input(path: str | Path) -> dict[str, Any]:
    """Load an archived JSON diagnostics payload from disk and validate its top-level type."""
    target = Path(path)
    raw = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Diagnostics input {str(target)!r} must contain a top-level JSON object.")
    return raw


def run_diagnostics(input_path: str | Path | None = None) -> CampaignF1DiagnosticsResult:
    """Run campaign F1 diagnostics on ``input_path`` or the bundled synthetic fixtures."""
    payload = load_diagnostics_input(input_path) if input_path is not None else build_synthetic_campaign_fixtures()
    return analyze_campaign_diagnostics(payload)


def render_markdown_report(result: CampaignF1DiagnosticsResult) -> str:
    """Render a campaign F1 diagnostics result as structured Markdown tables."""
    agg = result.aggregate
    lines: list[str] = [
        "# Campaign F1 Funnel Diagnostics (#1366)",
        "",
        f"- **Dataset version:** `{result.dataset_version}`",
        f"- **Evaluator version:** `{result.evaluator_version}`",
        f"- **Source:** `{result.source}`",
        f"- **Real LLM executed:** `{str(result.real_llm_executed).lower()}`",
        f"- **Schema version:** `{result.schema_version}`",
        "",
        "## Aggregate counts (occurrences vs distinct campaign names)",
        "",
        "| Unit | Expected | Predicted | Matched | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
        (
            f"| Per-document occurrences | {agg.expected_occurrences} | {agg.predicted_occurrences} | "
            f"{agg.matched_occurrences} | {agg.occurrence_precision:.4f} | "
            f"{agg.occurrence_recall:.4f} | {agg.occurrence_f1:.4f} |"
        ),
        (
            f"| Distinct campaign names | {agg.expected_distinct_names} | {agg.predicted_distinct_names} | "
            f"{agg.matched_distinct_names} | {agg.distinct_precision:.4f} | "
            f"{agg.distinct_recall:.4f} | {agg.distinct_f1:.4f} |"
        ),
        "",
        "## Per-report counts",
        "",
        "| Report | Group | Version | Expected | Predicted | Matched | Distinct Exp | Precision | Recall | F1 |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for rep in result.per_report:
        lines.append(
            f"| `{rep.doc_id}` | `{rep.document_group}` | `{rep.document_version}` | "
            f"{rep.expected} | {rep.predicted} | {rep.matched} | {rep.expected_distinct_names} | "
            f"{rep.precision:.4f} | {rep.recall:.4f} | {rep.f1:.4f} |"
        )

    lines.extend(
        [
            "",
            "## Funnel first-divergence counts (unmatched expected occurrences)",
            "",
            f"Denominator: {agg.expected_occurrences} expected campaign occurrences "
            f"({agg.matched_occurrences} matched, {agg.unmatched_expected_occurrences} unmatched).",
            "",
            "| Stage | Count |",
            "|---|---:|",
        ]
    )
    for stage in ALL_OUTCOME_STAGES:
        lines.append(f"| `{stage}` | {result.stage_drop_counts.get(stage, 0)} |")

    lines.extend(
        [
            "",
            "## Unmatched predicted campaign classification",
            "",
            f"Denominator: {agg.unmatched_predicted_occurrences} unmatched predicted occurrences "
            f"(out of {agg.predicted_occurrences} total predicted).",
            "",
            "| Category | Count |",
            "|---|---:|",
        ]
    )
    for category in UNMATCHED_CATEGORIES:
        lines.append(f"| `{category}` | {result.unmatched_category_counts.get(category, 0)} |")

    exp_tb = result.expected_type_breakdown
    pred_tb = result.predicted_type_breakdown
    lines.extend(
        [
            "",
            "## STIX actor/activity type separation (#977 / #1372 / ADR-0142)",
            "",
            "| Side | `campaign` | `intrusion-set` | `threat-actor` | Other types |",
            "|---|---:|---:|---:|---|",
            (
                f"| Expected | {exp_tb.campaign} | {exp_tb.intrusion_set} | {exp_tb.threat_actor} | "
                f"{exp_tb.other_types or '{}'} |"
            ),
            (
                f"| Predicted | {pred_tb.campaign} | {pred_tb.intrusion_set} | {pred_tb.threat_actor} | "
                f"{pred_tb.other_types or '{}'} |"
            ),
            "",
            "### Retyping observations",
            "",
        ]
    )
    if result.retyping_observations:
        lines.extend(
            [
                "| Report | Campaign | Expected | Emitted | Stage | Reason |",
                "|---|---|---|---|---|---|",
            ]
        )
        for obs in result.retyping_observations:
            lines.append(
                f"| `{obs.doc_id}` | {obs.campaign_name} | `{obs.expected_type}` | "
                f"`{obs.emitted_type}` | `{obs.stage}` | `{obs.reason}` |"
            )
    else:
        lines.append("None recorded.")

    lines.extend(
        [
            "",
            "## Multi-campaign review/rebuild parity",
            "",
        ]
    )
    if result.review_rebuild_parity:
        lines.extend(
            [
                "| Case | Mode | Before | After | Names | Quotes | Relations | Rejections | "
                "Legacy `campaign_name` | Parity |",
                "|---|---|---:|---:|---|---|---|---|---|---|",
            ]
        )
        for case in result.review_rebuild_parity:
            lines.append(
                f"| `{case.case_id}` | `{case.passage_mode}` | {case.before_campaign_count} | "
                f"{case.after_campaign_count} | {case.campaign_names_preserved} | {case.quotes_preserved} | "
                f"{case.relations_preserved} | {case.rejections_preserved} | "
                f"{case.legacy_campaign_name_preserved} | {case.parity_ok} |"
            )
    else:
        lines.append("No review/rebuild parity cases provided.")

    lines.extend(["", "## Limitations", ""])
    for item in result.limitations:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
