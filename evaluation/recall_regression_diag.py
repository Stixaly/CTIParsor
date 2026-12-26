# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone constant-model recall regression diagnostics harness (#1365).

This pure-stdlib module compares baseline and candidate pipeline outputs for
``tools`` and ``iocs`` under identical normalization and one-to-one matching
rules (mirroring the Hungarian matching semantics of ``evaluation/metrics.py``).

Key invariants:

* **Separate historical cross-model comparisons from constant-model ones.**
  When ``baseline_meta.model != candidate_meta.model``, the pair is tagged
  ``model_changed=True`` and ``attributable_to_pipeline_only=False`` so model
  drift is never reported as a pipeline-only regression.  Differences in
  ``vision_config``, ``generation_params``, ``resources``, or ``input_hashes``
  are surfaced explicitly in ``unneutralized_config_diffs``.
* **One-to-one matching with primary vs alias distinction.**  Each predicted
  object matches at most one gold item and vice versa, maximizing primary-name
  matches before alias matches.
* **Explicit first-drop stage attribution.**  Every lost gold item is assigned
  one of ``FIRST_DROP_STAGES`` so regressions map directly to downstream
  tracking issues (``#983``, ``#971``, ``#1148``, ``#1383``, ``#1378``,
  ``#1384``, ``#1390``, ``#1391``, ``#1392``).
* **Explicit denominators and reconciliation.**  Precision, recall, and IoC
  audit metrics carry integer numerators and denominators, and every layer
  summary satisfies ``gained_count - lost_count == net_delta``.
* **Offline synthetic fixtures only.**  The bundled fixture builder sets
  ``source="synthetic_offline_fixture"`` and ``real_llm_executed=False``.
"""
from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "ctiparsor-recall-regression/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"

LAYERS: tuple[str, ...] = ("tools", "iocs")

FIRST_DROP_STAGES: tuple[str, ...] = (
    "ingestion_983",
    "extraction",
    "chunk_filter_971",
    "truncation_1148",
    "merge",
    "filtering",
    "stix_export",
    "matching_gap",
    "model_variation",
    "indeterminate",
)

TOOL_MISS_SOURCES: tuple[str, ...] = (
    "cyner",
    "spacy",
    "llm",
    "dictionary",
    "unknown",
)

TOOL_MISS_CATEGORIES: tuple[str, ...] = (
    "found_as_malware_1383",
    "absent_from_four_families_1378",
    "alias_merge_collision_1384",
    "other",
)

IOC_MISS_CATEGORIES: tuple[str, ...] = (
    "url_path_case_1390",
    "same_host_email_1391",
    "defanged_domain_ingestion_1392",
    "schemeless_url_path_1006_1033",
    "other",
)

_NEUTRALIZED_CHECK_FIELDS: tuple[str, ...] = (
    "model",
    "vision_config",
    "generation_params",
    "resources",
    "input_hashes",
)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    """Validate that ``value`` is a non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string, got {value!r}.")
    return value.strip()


def _require_str(value: Any, field_name: str) -> str:
    """Validate that ``value`` is a string."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string, got {value!r}.")
    return value


def _require_non_negative_int(value: Any, field_name: str) -> int:
    """Validate that ``value`` is a non-negative integer (excluding booleans)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer, got {value!r}.")
    return value


def _require_bool(value: Any, field_name: str) -> bool:
    """Validate that ``value`` is a boolean."""
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean, got {value!r}.")
    return value


def _require_mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    """Validate that ``value`` is a JSON-like mapping with string keys."""
    if not isinstance(value, Mapping):
        raise ValueError(f"{field_name} must be a mapping, got {type(value).__name__}.")
    for key in value:
        if not isinstance(key, str):
            raise ValueError(f"{field_name} keys must be strings, got {key!r}.")
    return value


def _require_str_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    """Validate that ``value`` is a sequence of strings and return a tuple."""
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise ValueError(f"{field_name} must be a sequence of strings, got {type(value).__name__}.")
    return tuple(_require_str(item, f"{field_name}[]") for item in value)


def _safe_ratio(numerator: int, denominator: int) -> float:
    """Compute ``numerator / denominator`` rounded to 4 decimals, or ``0.0`` if empty."""
    return round(numerator / denominator, 4) if denominator else 0.0


def _ratio_str(numerator: int, denominator: int) -> str:
    """Format a metric value with its explicit ``numerator/denominator`` pair."""
    return f"{_safe_ratio(numerator, denominator):.4f} ({numerator}/{denominator})"


def normalize_item_value(value: str, layer: str, ioc_type: str = "") -> str:
    """Normalize a tool or IoC surface value identically across baseline and candidate.

    Whitespace is collapsed on both layers.  Tools and non-URL IoCs are
    lowercased.  URLs (identified by ``ioc_type="url"`` or an explicit scheme)
    lowercase only the scheme and host so path-casing regressions
    (``url_path_case_1390``) remain visible under strict matching.
    """
    collapsed = " ".join(value.strip().split())
    if not collapsed:
        return ""
    if layer == "iocs" and (ioc_type.strip().lower() == "url" or "://" in collapsed):
        parts = urlsplit(collapsed)
        if parts.scheme and parts.netloc:
            rebuilt = f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path}"
            if parts.query:
                rebuilt = f"{rebuilt}?{parts.query}"
            if parts.fragment:
                rebuilt = f"{rebuilt}#{parts.fragment}"
            return rebuilt
    return collapsed.lower()


def _best_pairs(weight: list[list[int]]) -> list[tuple[int, int, int]]:
    """Compute maximum-weight one-to-one matching via the Hungarian algorithm.

    Mirrors ``evaluation/metrics.py._best_pairs`` so matches are deterministic
    and independent of input ordering.  Zero-weight entries are excluded.
    """
    if not weight or not weight[0]:
        return []
    transposed = len(weight) > len(weight[0])
    matrix = [list(row) for row in zip(*weight, strict=True)] if transposed else weight
    rows, cols = len(matrix), len(matrix[0])
    cost = [[-cell for cell in row] for row in matrix]
    inf = sum(abs(cell) for row in cost for cell in row) + 1
    u = [0] * (rows + 1)
    v = [0] * (cols + 1)
    p = [0] * (cols + 1)
    way = [0] * (cols + 1)
    for i in range(1, rows + 1):
        p[0] = i
        j0 = 0
        minv = [inf] * (cols + 1)
        used = [False] * (cols + 1)
        while True:
            used[j0] = True
            i0 = p[j0]
            delta = inf
            j1 = 0
            for j in range(1, cols + 1):
                if not used[j]:
                    cur = cost[i0 - 1][j - 1] - u[i0] - v[j]
                    if cur < minv[j]:
                        minv[j] = cur
                        way[j] = j0
                    if minv[j] < delta:
                        delta = minv[j]
                        j1 = j
            for j in range(cols + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while j0:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
    pairs: list[tuple[int, int, int]] = []
    for j in range(1, cols + 1):
        i = p[j] - 1
        col = j - 1
        if p[j] and matrix[i][col] > 0:
            pairs.append((col, i, matrix[i][col]) if transposed else (i, col, matrix[i][col]))
    return pairs


@dataclass(frozen=True)
class RunMetadata:
    """Execution metadata recorded for one baseline or candidate run."""

    run_id: str
    commit: str
    model: str
    vision_config: str
    generation_params: dict[str, Any] = field(default_factory=dict)
    resources: dict[str, Any] = field(default_factory=dict)
    input_hashes: dict[str, str] = field(default_factory=dict)
    label: str = ""

    def __post_init__(self) -> None:
        """Validate required metadata fields."""
        _require_non_empty_str(self.run_id, "run_id")
        _require_non_empty_str(self.commit, "commit")
        _require_non_empty_str(self.model, "model")
        _require_str(self.vision_config, "vision_config")
        _require_mapping(self.generation_params, "generation_params")
        _require_mapping(self.resources, "resources")
        _require_mapping(self.input_hashes, "input_hashes")
        _require_str(self.label, "label")

    def to_dict(self) -> dict[str, Any]:
        """Serialize run metadata to a JSON-compatible dictionary."""
        return {
            "run_id": self.run_id,
            "commit": self.commit,
            "model": self.model,
            "vision_config": self.vision_config,
            "generation_params": dict(self.generation_params),
            "resources": dict(self.resources),
            "input_hashes": dict(self.input_hashes),
            "label": self.label,
        }


@dataclass(frozen=True)
class GoldItem:
    """One gold-standard tool or IoC annotation for a report."""

    item_id: str
    layer: str
    value: str
    aliases: tuple[str, ...] = ()
    ioc_type: str = ""

    def __post_init__(self) -> None:
        """Validate gold item fields."""
        _require_non_empty_str(self.item_id, "item_id")
        if self.layer not in LAYERS:
            raise ValueError(f"layer must be one of {LAYERS}, got {self.layer!r}.")
        _require_non_empty_str(self.value, "value")
        _require_str(self.ioc_type, "ioc_type")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the gold item to a JSON-compatible dictionary."""
        return {
            "item_id": self.item_id,
            "layer": self.layer,
            "value": self.value,
            "aliases": list(self.aliases),
            "ioc_type": self.ioc_type,
        }


@dataclass(frozen=True)
class PredictedItem:
    """One predicted tool or IoC emitted by a baseline or candidate run."""

    item_id: str
    layer: str
    value: str
    aliases: tuple[str, ...] = ()
    source: str = "unknown"
    ioc_type: str = ""

    def __post_init__(self) -> None:
        """Validate predicted item fields."""
        _require_non_empty_str(self.item_id, "item_id")
        if self.layer not in LAYERS:
            raise ValueError(f"layer must be one of {LAYERS}, got {self.layer!r}.")
        _require_non_empty_str(self.value, "value")
        _require_non_empty_str(self.source, "source")
        _require_str(self.ioc_type, "ioc_type")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the predicted item to a JSON-compatible dictionary."""
        return {
            "item_id": self.item_id,
            "layer": self.layer,
            "value": self.value,
            "aliases": list(self.aliases),
            "source": self.source,
            "ioc_type": self.ioc_type,
        }


@dataclass(frozen=True)
class StageTrace:
    """Recorded first-drop stage and diagnostic metadata for a lost gold item."""

    gold_item_id: str
    first_drop_stage: str
    detail: str = ""
    tool_category: str = ""
    found_as_malware_source: str = ""
    present_as_file_or_domain: bool = False
    colliding_values: tuple[str, ...] = ()
    exported_object_value: str = ""
    ioc_category: str = ""
    case_variant_value: str = ""
    same_host_email: str = ""
    original_form: str = ""
    ingested_form: str = ""
    schemeless_extracted: bool = False
    schemeless_pattern_valid: bool = False
    schemeless_opencti_matched: bool = False

    def __post_init__(self) -> None:
        """Validate stage trace taxonomy values."""
        _require_non_empty_str(self.gold_item_id, "gold_item_id")
        if self.first_drop_stage not in FIRST_DROP_STAGES:
            raise ValueError(
                f"first_drop_stage must be one of {FIRST_DROP_STAGES}, got {self.first_drop_stage!r}."
            )
        if self.tool_category and self.tool_category not in TOOL_MISS_CATEGORIES:
            raise ValueError(
                f"tool_category must be empty or one of {TOOL_MISS_CATEGORIES}, got {self.tool_category!r}."
            )
        if self.found_as_malware_source and self.found_as_malware_source not in TOOL_MISS_SOURCES:
            raise ValueError(
                "found_as_malware_source must be empty or one of "
                f"{TOOL_MISS_SOURCES}, got {self.found_as_malware_source!r}."
            )
        if self.ioc_category and self.ioc_category not in IOC_MISS_CATEGORIES:
            raise ValueError(
                f"ioc_category must be empty or one of {IOC_MISS_CATEGORIES}, got {self.ioc_category!r}."
            )
        _require_bool(self.present_as_file_or_domain, "present_as_file_or_domain")
        _require_bool(self.schemeless_extracted, "schemeless_extracted")
        _require_bool(self.schemeless_pattern_valid, "schemeless_pattern_valid")
        _require_bool(self.schemeless_opencti_matched, "schemeless_opencti_matched")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the stage trace to a JSON-compatible dictionary."""
        return {
            "gold_item_id": self.gold_item_id,
            "first_drop_stage": self.first_drop_stage,
            "detail": self.detail,
            "tool_category": self.tool_category,
            "found_as_malware_source": self.found_as_malware_source,
            "present_as_file_or_domain": self.present_as_file_or_domain,
            "colliding_values": list(self.colliding_values),
            "exported_object_value": self.exported_object_value,
            "ioc_category": self.ioc_category,
            "case_variant_value": self.case_variant_value,
            "same_host_email": self.same_host_email,
            "original_form": self.original_form,
            "ingested_form": self.ingested_form,
            "schemeless_extracted": self.schemeless_extracted,
            "schemeless_pattern_valid": self.schemeless_pattern_valid,
            "schemeless_opencti_matched": self.schemeless_opencti_matched,
        }


@dataclass(frozen=True)
class IocAuditCounts:
    """Audit counters for schemeless URL paths, targeted rules, and IPv4 filtering."""

    schemeless_url_path_total: int = 0
    schemeless_url_path_extracted: int = 0
    schemeless_url_path_pattern_valid: int = 0
    schemeless_url_path_opencti_matched: int = 0
    targeted_rule_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    valid_ipv4_total: int = 0
    valid_ipv4_recalled: int = 0
    ambiguous_ipv4_candidates: int = 0
    ambiguous_ipv4_rejected: int = 0

    def __post_init__(self) -> None:
        """Validate non-negative audit counts and denominator bounds."""
        _require_non_negative_int(self.schemeless_url_path_total, "schemeless_url_path_total")
        _require_non_negative_int(self.schemeless_url_path_extracted, "schemeless_url_path_extracted")
        _require_non_negative_int(
            self.schemeless_url_path_pattern_valid, "schemeless_url_path_pattern_valid"
        )
        _require_non_negative_int(
            self.schemeless_url_path_opencti_matched, "schemeless_url_path_opencti_matched"
        )
        _require_non_negative_int(self.valid_ipv4_total, "valid_ipv4_total")
        _require_non_negative_int(self.valid_ipv4_recalled, "valid_ipv4_recalled")
        _require_non_negative_int(self.ambiguous_ipv4_candidates, "ambiguous_ipv4_candidates")
        _require_non_negative_int(self.ambiguous_ipv4_rejected, "ambiguous_ipv4_rejected")
        if self.schemeless_url_path_extracted > self.schemeless_url_path_total:
            raise ValueError("schemeless_url_path_extracted cannot exceed schemeless_url_path_total.")
        if self.schemeless_url_path_pattern_valid > self.schemeless_url_path_extracted:
            raise ValueError(
                "schemeless_url_path_pattern_valid cannot exceed schemeless_url_path_extracted."
            )
        if self.schemeless_url_path_opencti_matched > self.schemeless_url_path_pattern_valid:
            raise ValueError(
                "schemeless_url_path_opencti_matched cannot exceed schemeless_url_path_pattern_valid."
            )
        if self.valid_ipv4_recalled > self.valid_ipv4_total:
            raise ValueError("valid_ipv4_recalled cannot exceed valid_ipv4_total.")
        if self.ambiguous_ipv4_rejected > self.ambiguous_ipv4_candidates:
            raise ValueError("ambiguous_ipv4_rejected cannot exceed ambiguous_ipv4_candidates.")
        _require_mapping(self.targeted_rule_counts, "targeted_rule_counts")
        for rule_id, counts in self.targeted_rule_counts.items():
            mapping = _require_mapping(counts, f"targeted_rule_counts[{rule_id}]")
            for key in ("evaluated", "removed", "recovered", "sent_to_review"):
                if key in mapping:
                    _require_non_negative_int(mapping[key], f"targeted_rule_counts[{rule_id}].{key}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize IoC audit counters to a JSON-compatible dictionary."""
        rules_out: dict[str, dict[str, int]] = {}
        for rule_id in sorted(self.targeted_rule_counts):
            src = self.targeted_rule_counts[rule_id]
            rules_out[rule_id] = {
                "evaluated": int(src.get("evaluated", 0)),
                "removed": int(src.get("removed", 0)),
                "recovered": int(src.get("recovered", 0)),
                "sent_to_review": int(src.get("sent_to_review", 0)),
            }
        return {
            "schemeless_url_path_total": self.schemeless_url_path_total,
            "schemeless_url_path_extracted": self.schemeless_url_path_extracted,
            "schemeless_url_path_pattern_valid": self.schemeless_url_path_pattern_valid,
            "schemeless_url_path_opencti_matched": self.schemeless_url_path_opencti_matched,
            "targeted_rule_counts": rules_out,
            "valid_ipv4_total": self.valid_ipv4_total,
            "valid_ipv4_recalled": self.valid_ipv4_recalled,
            "ambiguous_ipv4_candidates": self.ambiguous_ipv4_candidates,
            "ambiguous_ipv4_rejected": self.ambiguous_ipv4_rejected,
        }


@dataclass(frozen=True)
class ReportComparisonInput:
    """Inputs required to compare baseline and candidate runs for one report."""

    report_id: str
    gold_tools: tuple[GoldItem, ...] = ()
    gold_iocs: tuple[GoldItem, ...] = ()
    baseline_tools: tuple[PredictedItem, ...] = ()
    candidate_tools: tuple[PredictedItem, ...] = ()
    baseline_iocs: tuple[PredictedItem, ...] = ()
    candidate_iocs: tuple[PredictedItem, ...] = ()
    lost_traces: tuple[StageTrace, ...] = ()
    ioc_audit_baseline: IocAuditCounts = field(default_factory=IocAuditCounts)
    ioc_audit_candidate: IocAuditCounts = field(default_factory=IocAuditCounts)

    def __post_init__(self) -> None:
        """Validate report identifier and layer consistency."""
        _require_non_empty_str(self.report_id, "report_id")
        seen_gold: set[str] = set()
        for item in self.gold_tools:
            if item.layer != "tools":
                raise ValueError(f"gold_tools item {item.item_id!r} must have layer='tools'.")
            if item.item_id in seen_gold:
                raise ValueError(f"Duplicate gold item_id {item.item_id!r} in report {self.report_id!r}.")
            seen_gold.add(item.item_id)
        for item in self.gold_iocs:
            if item.layer != "iocs":
                raise ValueError(f"gold_iocs item {item.item_id!r} must have layer='iocs'.")
            if item.item_id in seen_gold:
                raise ValueError(f"Duplicate gold item_id {item.item_id!r} in report {self.report_id!r}.")
            seen_gold.add(item.item_id)
        for pred in (*self.baseline_tools, *self.candidate_tools):
            if pred.layer != "tools":
                raise ValueError(f"tool prediction {pred.item_id!r} must have layer='tools'.")
        for pred in (*self.baseline_iocs, *self.candidate_iocs):
            if pred.layer != "iocs":
                raise ValueError(f"ioc prediction {pred.item_id!r} must have layer='iocs'.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report comparison input to a JSON-compatible dictionary."""
        return {
            "report_id": self.report_id,
            "gold_tools": [item.to_dict() for item in self.gold_tools],
            "gold_iocs": [item.to_dict() for item in self.gold_iocs],
            "baseline_tools": [item.to_dict() for item in self.baseline_tools],
            "candidate_tools": [item.to_dict() for item in self.candidate_tools],
            "baseline_iocs": [item.to_dict() for item in self.baseline_iocs],
            "candidate_iocs": [item.to_dict() for item in self.candidate_iocs],
            "lost_traces": [trace.to_dict() for trace in self.lost_traces],
            "ioc_audit_baseline": self.ioc_audit_baseline.to_dict(),
            "ioc_audit_candidate": self.ioc_audit_candidate.to_dict(),
        }


@dataclass(frozen=True)
class ComparisonPairInput:
    """One baseline-vs-candidate comparison pair across one or more reports."""

    pair_id: str
    description: str
    baseline_meta: RunMetadata
    candidate_meta: RunMetadata
    reports: tuple[ReportComparisonInput, ...]

    def __post_init__(self) -> None:
        """Validate pair identifier and non-empty report collection."""
        _require_non_empty_str(self.pair_id, "pair_id")
        _require_str(self.description, "description")
        if not self.reports:
            raise ValueError(f"Comparison pair {self.pair_id!r} must include at least one report.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the comparison pair input to a JSON-compatible dictionary."""
        return {
            "pair_id": self.pair_id,
            "description": self.description,
            "baseline_meta": self.baseline_meta.to_dict(),
            "candidate_meta": self.candidate_meta.to_dict(),
            "reports": [report.to_dict() for report in self.reports],
        }


@dataclass(frozen=True)
class MatchRecord:
    """One-to-one match linking a predicted item to a gold item."""

    gold_item_id: str
    gold_value: str
    pred_item_id: str
    pred_value: str
    match_kind: str
    matched_form: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the match record to a JSON-compatible dictionary."""
        return {
            "gold_item_id": self.gold_item_id,
            "gold_value": self.gold_value,
            "pred_item_id": self.pred_item_id,
            "pred_value": self.pred_value,
            "match_kind": self.match_kind,
            "matched_form": self.matched_form,
        }


@dataclass(frozen=True)
class LayerMetrics:
    """Precision, recall, and match counts with explicit denominators for one run and layer."""

    tp: int
    fp: int
    fn: int
    gold_total: int
    predicted_total: int
    primary_matches: int
    alias_matches: int

    @property
    def precision(self) -> float:
        """Precision rounded to 4 decimals (``tp / predicted_total``)."""
        return _safe_ratio(self.tp, self.predicted_total)

    @property
    def recall(self) -> float:
        """Recall rounded to 4 decimals (``tp / gold_total``)."""
        return _safe_ratio(self.tp, self.gold_total)

    @property
    def f1(self) -> float:
        """F1 score rounded to 4 decimals computed from unrounded counts."""
        denom = 2 * self.tp + self.fp + self.fn
        return _safe_ratio(2 * self.tp, denom)

    def to_dict(self) -> dict[str, Any]:
        """Serialize layer metrics including explicit denominators."""
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "gold_total": self.gold_total,
            "predicted_total": self.predicted_total,
            "precision": self.precision,
            "precision_ratio": f"{self.tp}/{self.predicted_total}",
            "recall": self.recall,
            "recall_ratio": f"{self.tp}/{self.gold_total}",
            "f1": self.f1,
            "primary_matches": self.primary_matches,
            "alias_matches": self.alias_matches,
        }


@dataclass(frozen=True)
class LayerDeltaSummary:
    """Reconciled baseline-vs-candidate delta summary for one layer."""

    layer: str
    baseline: LayerMetrics
    candidate: LayerMetrics
    common_ids: tuple[str, ...]
    gained_ids: tuple[str, ...]
    lost_ids: tuple[str, ...]
    never_found_ids: tuple[str, ...]

    @property
    def common_count(self) -> int:
        """Number of gold items matched by both baseline and candidate."""
        return len(self.common_ids)

    @property
    def gained_count(self) -> int:
        """Number of gold items matched by candidate only."""
        return len(self.gained_ids)

    @property
    def lost_count(self) -> int:
        """Number of gold items matched by baseline only."""
        return len(self.lost_ids)

    @property
    def never_found_count(self) -> int:
        """Number of gold items matched by neither run."""
        return len(self.never_found_ids)

    @property
    def net_delta(self) -> int:
        """Net change in matched gold items (``gained_count - lost_count``)."""
        return len(self.gained_ids) - len(self.lost_ids)

    @property
    def recall_delta(self) -> float:
        """Candidate recall minus baseline recall rounded to 4 decimals."""
        return round(self.candidate.recall - self.baseline.recall, 4)

    @property
    def precision_delta(self) -> float:
        """Candidate precision minus baseline precision rounded to 4 decimals."""
        return round(self.candidate.precision - self.baseline.precision, 4)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the layer delta summary to a JSON-compatible dictionary."""
        return {
            "layer": self.layer,
            "baseline": self.baseline.to_dict(),
            "candidate": self.candidate.to_dict(),
            "common_count": self.common_count,
            "gained_count": self.gained_count,
            "lost_count": self.lost_count,
            "never_found_count": self.never_found_count,
            "net_delta": self.net_delta,
            "recall_delta": self.recall_delta,
            "precision_delta": self.precision_delta,
            "common_ids": list(self.common_ids),
            "gained_ids": list(self.gained_ids),
            "lost_ids": list(self.lost_ids),
            "never_found_ids": list(self.never_found_ids),
        }


@dataclass(frozen=True)
class LostItemAttribution:
    """Attribution record for one gold item lost between baseline and candidate."""

    report_id: str
    layer: str
    gold_item_id: str
    gold_value: str
    baseline_match_kind: str
    first_drop_stage: str
    detail: str
    tool_category: str = ""
    found_as_malware_source: str = ""
    present_as_file_or_domain: bool = False
    colliding_values: tuple[str, ...] = ()
    exported_object_value: str = ""
    ioc_category: str = ""
    case_variant_value: str = ""
    same_host_email: str = ""
    original_form: str = ""
    ingested_form: str = ""
    schemeless_extracted: bool = False
    schemeless_pattern_valid: bool = False
    schemeless_opencti_matched: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize the lost-item attribution record to a JSON-compatible dictionary."""
        return {
            "report_id": self.report_id,
            "layer": self.layer,
            "gold_item_id": self.gold_item_id,
            "gold_value": self.gold_value,
            "baseline_match_kind": self.baseline_match_kind,
            "first_drop_stage": self.first_drop_stage,
            "detail": self.detail,
            "tool_category": self.tool_category,
            "found_as_malware_source": self.found_as_malware_source,
            "present_as_file_or_domain": self.present_as_file_or_domain,
            "colliding_values": list(self.colliding_values),
            "exported_object_value": self.exported_object_value,
            "ioc_category": self.ioc_category,
            "case_variant_value": self.case_variant_value,
            "same_host_email": self.same_host_email,
            "original_form": self.original_form,
            "ingested_form": self.ingested_form,
            "schemeless_extracted": self.schemeless_extracted,
            "schemeless_pattern_valid": self.schemeless_pattern_valid,
            "schemeless_opencti_matched": self.schemeless_opencti_matched,
        }


@dataclass(frozen=True)
class ToolMissBreakdown:
    """Breakdown of lost tools across #1383, #1378, and #1384 categories."""

    total_lost_tools: int
    found_as_malware_1383_total: int
    found_as_malware_1383_by_source: dict[str, int]
    absent_from_four_families_1378_total: int
    absent_from_four_families_1378_present_as_file_or_domain: int
    alias_merge_collision_1384_total: int
    other_total: int
    collisions: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the tool-miss breakdown to a JSON-compatible dictionary."""
        return {
            "total_lost_tools": self.total_lost_tools,
            "found_as_malware_1383_total": self.found_as_malware_1383_total,
            "found_as_malware_1383_by_source": dict(self.found_as_malware_1383_by_source),
            "absent_from_four_families_1378_total": self.absent_from_four_families_1378_total,
            "absent_from_four_families_1378_present_as_file_or_domain": (
                self.absent_from_four_families_1378_present_as_file_or_domain
            ),
            "alias_merge_collision_1384_total": self.alias_merge_collision_1384_total,
            "other_total": self.other_total,
            "collisions": [dict(entry) for entry in self.collisions],
        }


@dataclass(frozen=True)
class IocMissBreakdown:
    """Breakdown of lost IoCs and audit counters with explicit denominators."""

    total_lost_iocs: int
    url_path_case_1390_total: int
    same_host_email_1391_total: int
    defanged_domain_ingestion_1392_total: int
    schemeless_url_path_1006_1033_lost: int
    other_total: int
    defanged_examples: tuple[dict[str, str], ...]
    schemeless_url_path_audit: dict[str, Any]
    targeted_indicator_rule_1196_1278: dict[str, Any]
    ipv4_ambiguous_rejection_1226_1304: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the IoC-miss and audit breakdown to a JSON-compatible dictionary."""
        return {
            "total_lost_iocs": self.total_lost_iocs,
            "url_path_case_1390_total": self.url_path_case_1390_total,
            "same_host_email_1391_total": self.same_host_email_1391_total,
            "defanged_domain_ingestion_1392_total": self.defanged_domain_ingestion_1392_total,
            "schemeless_url_path_1006_1033_lost": self.schemeless_url_path_1006_1033_lost,
            "other_total": self.other_total,
            "defanged_examples": [dict(entry) for entry in self.defanged_examples],
            "schemeless_url_path_audit": self.schemeless_url_path_audit,
            "targeted_indicator_rule_1196_1278": self.targeted_indicator_rule_1196_1278,
            "ipv4_ambiguous_rejection_1226_1304": self.ipv4_ambiguous_rejection_1226_1304,
        }


@dataclass(frozen=True)
class ReportComparisonResult:
    """Evaluated recall regression result for one report."""

    report_id: str
    tools: LayerDeltaSummary
    iocs: LayerDeltaSummary
    baseline_tool_matches: tuple[MatchRecord, ...]
    candidate_tool_matches: tuple[MatchRecord, ...]
    baseline_ioc_matches: tuple[MatchRecord, ...]
    candidate_ioc_matches: tuple[MatchRecord, ...]
    lost_attributions: tuple[LostItemAttribution, ...]
    tool_breakdown: ToolMissBreakdown
    ioc_breakdown: IocMissBreakdown

    def to_dict(self) -> dict[str, Any]:
        """Serialize the per-report comparison result to a JSON-compatible dictionary."""
        return {
            "report_id": self.report_id,
            "tools": self.tools.to_dict(),
            "iocs": self.iocs.to_dict(),
            "baseline_tool_matches": [m.to_dict() for m in self.baseline_tool_matches],
            "candidate_tool_matches": [m.to_dict() for m in self.candidate_tool_matches],
            "baseline_ioc_matches": [m.to_dict() for m in self.baseline_ioc_matches],
            "candidate_ioc_matches": [m.to_dict() for m in self.candidate_ioc_matches],
            "lost_attributions": [a.to_dict() for a in self.lost_attributions],
            "tool_breakdown": self.tool_breakdown.to_dict(),
            "ioc_breakdown": self.ioc_breakdown.to_dict(),
        }


@dataclass(frozen=True)
class PairComparisonResult:
    """Aggregated regression diagnostics result for one baseline-vs-candidate pair."""

    pair_id: str
    description: str
    baseline_meta: RunMetadata
    candidate_meta: RunMetadata
    model_changed: bool
    unneutralized_config_diffs: dict[str, dict[str, Any]]
    attribution_status: str
    attributable_to_pipeline_only: bool
    attribution_reason: str
    reports: tuple[ReportComparisonResult, ...]
    totals_tools: LayerDeltaSummary
    totals_iocs: LayerDeltaSummary
    stage_counts: dict[str, int]
    tool_breakdown: ToolMissBreakdown
    ioc_breakdown: IocMissBreakdown

    def to_dict(self) -> dict[str, Any]:
        """Serialize the pair comparison result to a JSON-compatible dictionary."""
        return {
            "pair_id": self.pair_id,
            "description": self.description,
            "baseline_meta": self.baseline_meta.to_dict(),
            "candidate_meta": self.candidate_meta.to_dict(),
            "model_changed": self.model_changed,
            "unneutralized_config_diffs": dict(self.unneutralized_config_diffs),
            "attribution_status": self.attribution_status,
            "attributable_to_pipeline_only": self.attributable_to_pipeline_only,
            "attribution_reason": self.attribution_reason,
            "reports": [r.to_dict() for r in self.reports],
            "totals_tools": self.totals_tools.to_dict(),
            "totals_iocs": self.totals_iocs.to_dict(),
            "stage_counts": dict(self.stage_counts),
            "tool_breakdown": self.tool_breakdown.to_dict(),
            "ioc_breakdown": self.ioc_breakdown.to_dict(),
        }


@dataclass(frozen=True)
class DiagnosticSuiteResult:
    """Top-level result produced by running the recall regression diagnostics suite."""

    schema_version: str
    source: str
    real_llm_executed: bool
    caveats: tuple[str, ...]
    pairs: tuple[PairComparisonResult, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full diagnostics suite result to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "caveats": list(self.caveats),
            "pairs": [p.to_dict() for p in self.pairs],
        }


def match_layer_one_to_one(
    predictions: Sequence[PredictedItem],
    gold_items: Sequence[GoldItem],
    layer: str,
) -> tuple[LayerMetrics, tuple[MatchRecord, ...]]:
    """Match predicted items to gold items one-to-one for one layer.

    Primary-to-primary matches strictly outweigh alias matches so an exact
    canonical hit is always preferred over an alias collision.
    """
    if not predictions or not gold_items:
        tp = 0
        metrics = LayerMetrics(
            tp=tp,
            fp=len(predictions),
            fn=len(gold_items),
            gold_total=len(gold_items),
            predicted_total=len(predictions),
            primary_matches=0,
            alias_matches=0,
        )
        return metrics, ()

    pred_primary = [normalize_item_value(p.value, layer, p.ioc_type) for p in predictions]
    gold_primary = [normalize_item_value(g.value, layer, g.ioc_type) for g in gold_items]
    pred_forms = [
        {normalize_item_value(v, layer, p.ioc_type) for v in (p.value, *p.aliases)} - {""}
        for p in predictions
    ]
    gold_forms = [
        {normalize_item_value(v, layer, g.ioc_type) for v in (g.value, *g.aliases)} - {""}
        for g in gold_items
    ]

    alias_weight = len(predictions) + len(gold_items) + 1
    primary_weight = 2 * alias_weight
    weights: list[list[int]] = []
    for pi in range(len(predictions)):
        row: list[int] = []
        for gi in range(len(gold_items)):
            if pred_primary[pi] and pred_primary[pi] == gold_primary[gi]:
                row.append(primary_weight)
            elif pred_forms[pi] & gold_forms[gi]:
                row.append(alias_weight)
            else:
                row.append(0)
        weights.append(row)

    pairs = _best_pairs(weights)
    records: list[MatchRecord] = []
    primary_count = 0
    alias_count = 0
    for pi, gi, weight in sorted(pairs, key=lambda triple: gold_items[triple[1]].item_id):
        pred = predictions[pi]
        gold = gold_items[gi]
        if weight == primary_weight:
            match_kind = "primary"
            matched_form = pred_primary[pi]
            primary_count += 1
        else:
            match_kind = "alias"
            matched_form = sorted(pred_forms[pi] & gold_forms[gi])[0]
            alias_count += 1
        records.append(
            MatchRecord(
                gold_item_id=gold.item_id,
                gold_value=gold.value,
                pred_item_id=pred.item_id,
                pred_value=pred.value,
                match_kind=match_kind,
                matched_form=matched_form,
            )
        )

    tp = len(records)
    metrics = LayerMetrics(
        tp=tp,
        fp=len(predictions) - tp,
        fn=len(gold_items) - tp,
        gold_total=len(gold_items),
        predicted_total=len(predictions),
        primary_matches=primary_count,
        alias_matches=alias_count,
    )
    return metrics, tuple(records)


def _compute_config_diffs(
    baseline_meta: RunMetadata,
    candidate_meta: RunMetadata,
) -> tuple[bool, dict[str, dict[str, Any]], str, bool, str]:
    """Compare run metadata and classify whether regressions are pipeline-only attributable."""
    diffs: dict[str, dict[str, Any]] = {}
    if baseline_meta.commit != candidate_meta.commit:
        diffs["commit"] = {"baseline": baseline_meta.commit, "candidate": candidate_meta.commit}
    model_changed = baseline_meta.model.strip() != candidate_meta.model.strip()
    if model_changed:
        diffs["model"] = {"baseline": baseline_meta.model, "candidate": candidate_meta.model}
    if baseline_meta.vision_config != candidate_meta.vision_config:
        diffs["vision_config"] = {
            "baseline": baseline_meta.vision_config,
            "candidate": candidate_meta.vision_config,
        }
    if baseline_meta.generation_params != candidate_meta.generation_params:
        diffs["generation_params"] = {
            "baseline": dict(baseline_meta.generation_params),
            "candidate": dict(candidate_meta.generation_params),
        }
    if baseline_meta.resources != candidate_meta.resources:
        diffs["resources"] = {
            "baseline": dict(baseline_meta.resources),
            "candidate": dict(candidate_meta.resources),
        }
    if baseline_meta.input_hashes != candidate_meta.input_hashes:
        diffs["input_hashes"] = {
            "baseline": dict(baseline_meta.input_hashes),
            "candidate": dict(candidate_meta.input_hashes),
        }

    non_commit_diffs = [name for name in _NEUTRALIZED_CHECK_FIELDS if name in diffs]
    if model_changed:
        return (
            True,
            diffs,
            "non_attributable_cross_model",
            False,
            f"model_changed:{baseline_meta.model}->{candidate_meta.model}"
            + (
                f"; other_diffs={','.join(d for d in non_commit_diffs if d != 'model')}"
                if len(non_commit_diffs) > 1
                else ""
            ),
        )
    if non_commit_diffs:
        return (
            False,
            diffs,
            "confounded_config_diff",
            False,
            f"unneutralized_config_diffs:{','.join(non_commit_diffs)}",
        )
    return (
        False,
        diffs,
        "constant_model_controlled",
        True,
        "constant_model_and_config",
    )


def _sum_audit_counts(audits: Sequence[IocAuditCounts]) -> IocAuditCounts:
    """Aggregate IoC audit counts across reports."""
    rules: dict[str, dict[str, int]] = {}
    for audit in audits:
        for rule_id, vals in audit.targeted_rule_counts.items():
            target = rules.setdefault(
                rule_id,
                {"evaluated": 0, "removed": 0, "recovered": 0, "sent_to_review": 0},
            )
            for key in target:
                target[key] += int(vals.get(key, 0))
    return IocAuditCounts(
        schemeless_url_path_total=sum(a.schemeless_url_path_total for a in audits),
        schemeless_url_path_extracted=sum(a.schemeless_url_path_extracted for a in audits),
        schemeless_url_path_pattern_valid=sum(a.schemeless_url_path_pattern_valid for a in audits),
        schemeless_url_path_opencti_matched=sum(a.schemeless_url_path_opencti_matched for a in audits),
        targeted_rule_counts=rules,
        valid_ipv4_total=sum(a.valid_ipv4_total for a in audits),
        valid_ipv4_recalled=sum(a.valid_ipv4_recalled for a in audits),
        ambiguous_ipv4_candidates=sum(a.ambiguous_ipv4_candidates for a in audits),
        ambiguous_ipv4_rejected=sum(a.ambiguous_ipv4_rejected for a in audits),
    )


def _summarize_audit_side(audit: IocAuditCounts) -> dict[str, Any]:
    """Build ratio-annotated summary dictionaries for one side (baseline or candidate)."""
    rules_out: dict[str, dict[str, Any]] = {}
    for rule_id in sorted(audit.targeted_rule_counts):
        vals = audit.targeted_rule_counts[rule_id]
        evaluated = int(vals.get("evaluated", 0))
        removed = int(vals.get("removed", 0))
        recovered = int(vals.get("recovered", 0))
        sent = int(vals.get("sent_to_review", 0))
        rules_out[rule_id] = {
            "evaluated": evaluated,
            "removed": removed,
            "recovered": recovered,
            "sent_to_review": sent,
            "removed_ratio": f"{removed}/{evaluated}",
            "recovered_ratio": f"{recovered}/{evaluated}",
            "sent_to_review_ratio": f"{sent}/{evaluated}",
        }
    return {
        "schemeless_url_path": {
            "total": audit.schemeless_url_path_total,
            "extracted": audit.schemeless_url_path_extracted,
            "extracted_rate": _safe_ratio(audit.schemeless_url_path_extracted, audit.schemeless_url_path_total),
            "extracted_ratio": f"{audit.schemeless_url_path_extracted}/{audit.schemeless_url_path_total}",
            "pattern_valid": audit.schemeless_url_path_pattern_valid,
            "pattern_valid_rate": _safe_ratio(
                audit.schemeless_url_path_pattern_valid, audit.schemeless_url_path_total
            ),
            "pattern_valid_ratio": (
                f"{audit.schemeless_url_path_pattern_valid}/{audit.schemeless_url_path_total}"
            ),
            "opencti_matched": audit.schemeless_url_path_opencti_matched,
            "opencti_matched_rate": _safe_ratio(
                audit.schemeless_url_path_opencti_matched, audit.schemeless_url_path_total
            ),
            "opencti_matched_ratio": (
                f"{audit.schemeless_url_path_opencti_matched}/{audit.schemeless_url_path_total}"
            ),
        },
        "targeted_rules": rules_out,
        "ipv4": {
            "valid_total": audit.valid_ipv4_total,
            "valid_recalled": audit.valid_ipv4_recalled,
            "valid_recall": _safe_ratio(audit.valid_ipv4_recalled, audit.valid_ipv4_total),
            "valid_recall_ratio": f"{audit.valid_ipv4_recalled}/{audit.valid_ipv4_total}",
            "ambiguous_candidates": audit.ambiguous_ipv4_candidates,
            "ambiguous_rejected": audit.ambiguous_ipv4_rejected,
            "ambiguous_rejection_rate": _safe_ratio(
                audit.ambiguous_ipv4_rejected, audit.ambiguous_ipv4_candidates
            ),
            "ambiguous_rejection_ratio": (
                f"{audit.ambiguous_ipv4_rejected}/{audit.ambiguous_ipv4_candidates}"
            ),
        },
    }


def _build_tool_breakdown(lost_attributions: Sequence[LostItemAttribution]) -> ToolMissBreakdown:
    """Aggregate tool-miss categories across a list of lost-item attributions."""
    lost_tools = [a for a in lost_attributions if a.layer == "tools"]
    by_source: dict[str, int] = {source: 0 for source in TOOL_MISS_SOURCES}
    malware_total = 0
    absent_total = 0
    absent_file_or_domain = 0
    collision_total = 0
    other_total = 0
    collisions: list[dict[str, Any]] = []
    for item in lost_tools:
        if item.tool_category == "found_as_malware_1383":
            malware_total += 1
            src = item.found_as_malware_source or "unknown"
            by_source[src] = by_source.get(src, 0) + 1
        elif item.tool_category == "absent_from_four_families_1378":
            absent_total += 1
            if item.present_as_file_or_domain:
                absent_file_or_domain += 1
        elif item.tool_category == "alias_merge_collision_1384":
            collision_total += 1
            collisions.append(
                {
                    "report_id": item.report_id,
                    "gold_item_id": item.gold_item_id,
                    "gold_value": item.gold_value,
                    "colliding_values": list(item.colliding_values),
                    "exported_object_value": item.exported_object_value,
                }
            )
        else:
            other_total += 1
    return ToolMissBreakdown(
        total_lost_tools=len(lost_tools),
        found_as_malware_1383_total=malware_total,
        found_as_malware_1383_by_source=by_source,
        absent_from_four_families_1378_total=absent_total,
        absent_from_four_families_1378_present_as_file_or_domain=absent_file_or_domain,
        alias_merge_collision_1384_total=collision_total,
        other_total=other_total,
        collisions=tuple(collisions),
    )


def _build_ioc_breakdown(
    lost_attributions: Sequence[LostItemAttribution],
    baseline_audit: IocAuditCounts,
    candidate_audit: IocAuditCounts,
) -> IocMissBreakdown:
    """Aggregate IoC-miss categories and audit ratios across reports."""
    lost_iocs = [a for a in lost_attributions if a.layer == "iocs"]
    url_case = 0
    same_host_email = 0
    defanged = 0
    schemeless = 0
    other = 0
    defanged_examples: list[dict[str, str]] = []
    for item in lost_iocs:
        if item.ioc_category == "url_path_case_1390":
            url_case += 1
        elif item.ioc_category == "same_host_email_1391":
            same_host_email += 1
        elif item.ioc_category == "defanged_domain_ingestion_1392":
            defanged += 1
            defanged_examples.append(
                {
                    "report_id": item.report_id,
                    "gold_item_id": item.gold_item_id,
                    "original_form": item.original_form,
                    "ingested_form": item.ingested_form,
                }
            )
        elif item.ioc_category == "schemeless_url_path_1006_1033":
            schemeless += 1
        else:
            other += 1
    base_summary = _summarize_audit_side(baseline_audit)
    cand_summary = _summarize_audit_side(candidate_audit)
    return IocMissBreakdown(
        total_lost_iocs=len(lost_iocs),
        url_path_case_1390_total=url_case,
        same_host_email_1391_total=same_host_email,
        defanged_domain_ingestion_1392_total=defanged,
        schemeless_url_path_1006_1033_lost=schemeless,
        other_total=other,
        defanged_examples=tuple(defanged_examples),
        schemeless_url_path_audit={
            "baseline": base_summary["schemeless_url_path"],
            "candidate": cand_summary["schemeless_url_path"],
        },
        targeted_indicator_rule_1196_1278={
            "baseline": base_summary["targeted_rules"],
            "candidate": cand_summary["targeted_rules"],
        },
        ipv4_ambiguous_rejection_1226_1304={
            "baseline": base_summary["ipv4"],
            "candidate": cand_summary["ipv4"],
        },
    )


def _compare_layer(
    layer: str,
    gold_items: Sequence[GoldItem],
    baseline_preds: Sequence[PredictedItem],
    candidate_preds: Sequence[PredictedItem],
) -> tuple[LayerDeltaSummary, tuple[MatchRecord, ...], tuple[MatchRecord, ...]]:
    """Compute one-to-one matches and common/gained/lost sets for one report and layer."""
    base_metrics, base_matches = match_layer_one_to_one(baseline_preds, gold_items, layer)
    cand_metrics, cand_matches = match_layer_one_to_one(candidate_preds, gold_items, layer)
    base_ids = {m.gold_item_id for m in base_matches}
    cand_ids = {m.gold_item_id for m in cand_matches}
    all_gold_ids = {g.item_id for g in gold_items}
    summary = LayerDeltaSummary(
        layer=layer,
        baseline=base_metrics,
        candidate=cand_metrics,
        common_ids=tuple(sorted(base_ids & cand_ids)),
        gained_ids=tuple(sorted(cand_ids - base_ids)),
        lost_ids=tuple(sorted(base_ids - cand_ids)),
        never_found_ids=tuple(sorted(all_gold_ids - (base_ids | cand_ids))),
    )
    return summary, base_matches, cand_matches


def _sum_layer_deltas(layer: str, summaries: Sequence[LayerDeltaSummary]) -> LayerDeltaSummary:
    """Aggregate per-report layer delta summaries into pair-level totals."""
    base_metrics = LayerMetrics(
        tp=sum(s.baseline.tp for s in summaries),
        fp=sum(s.baseline.fp for s in summaries),
        fn=sum(s.baseline.fn for s in summaries),
        gold_total=sum(s.baseline.gold_total for s in summaries),
        predicted_total=sum(s.baseline.predicted_total for s in summaries),
        primary_matches=sum(s.baseline.primary_matches for s in summaries),
        alias_matches=sum(s.baseline.alias_matches for s in summaries),
    )
    cand_metrics = LayerMetrics(
        tp=sum(s.candidate.tp for s in summaries),
        fp=sum(s.candidate.fp for s in summaries),
        fn=sum(s.candidate.fn for s in summaries),
        gold_total=sum(s.candidate.gold_total for s in summaries),
        predicted_total=sum(s.candidate.predicted_total for s in summaries),
        primary_matches=sum(s.candidate.primary_matches for s in summaries),
        alias_matches=sum(s.candidate.alias_matches for s in summaries),
    )
    return LayerDeltaSummary(
        layer=layer,
        baseline=base_metrics,
        candidate=cand_metrics,
        common_ids=tuple(i for s in summaries for i in s.common_ids),
        gained_ids=tuple(i for s in summaries for i in s.gained_ids),
        lost_ids=tuple(i for s in summaries for i in s.lost_ids),
        never_found_ids=tuple(i for s in summaries for i in s.never_found_ids),
    )


def evaluate_report_pair(
    report: ReportComparisonInput,
    model_changed: bool,
) -> ReportComparisonResult:
    """Evaluate baseline vs candidate recall deltas and attributions for one report."""
    tools_delta, base_tool_m, cand_tool_m = _compare_layer(
        "tools", report.gold_tools, report.baseline_tools, report.candidate_tools
    )
    iocs_delta, base_ioc_m, cand_ioc_m = _compare_layer(
        "iocs", report.gold_iocs, report.baseline_iocs, report.candidate_iocs
    )

    trace_map = {t.gold_item_id: t for t in report.lost_traces}
    gold_map = {g.item_id: g for g in (*report.gold_tools, *report.gold_iocs)}
    base_match_map = {m.gold_item_id: m for m in (*base_tool_m, *base_ioc_m)}

    attributions: list[LostItemAttribution] = []
    for layer_delta in (tools_delta, iocs_delta):
        for gid in layer_delta.lost_ids:
            gold = gold_map[gid]
            base_match = base_match_map[gid]
            trace = trace_map.get(gid)
            if trace is None:
                stage = "model_variation" if model_changed else "indeterminate"
                attributions.append(
                    LostItemAttribution(
                        report_id=report.report_id,
                        layer=gold.layer,
                        gold_item_id=gid,
                        gold_value=gold.value,
                        baseline_match_kind=base_match.match_kind,
                        first_drop_stage=stage,
                        detail=(
                            "No trace recorded; pair changed models."
                            if model_changed
                            else "No trace recorded."
                        ),
                    )
                )
            else:
                attributions.append(
                    LostItemAttribution(
                        report_id=report.report_id,
                        layer=gold.layer,
                        gold_item_id=gid,
                        gold_value=gold.value,
                        baseline_match_kind=base_match.match_kind,
                        first_drop_stage=trace.first_drop_stage,
                        detail=trace.detail,
                        tool_category=trace.tool_category,
                        found_as_malware_source=trace.found_as_malware_source,
                        present_as_file_or_domain=trace.present_as_file_or_domain,
                        colliding_values=trace.colliding_values,
                        exported_object_value=trace.exported_object_value,
                        ioc_category=trace.ioc_category,
                        case_variant_value=trace.case_variant_value,
                        same_host_email=trace.same_host_email,
                        original_form=trace.original_form,
                        ingested_form=trace.ingested_form,
                        schemeless_extracted=trace.schemeless_extracted,
                        schemeless_pattern_valid=trace.schemeless_pattern_valid,
                        schemeless_opencti_matched=trace.schemeless_opencti_matched,
                    )
                )

    attr_tuple = tuple(attributions)
    return ReportComparisonResult(
        report_id=report.report_id,
        tools=tools_delta,
        iocs=iocs_delta,
        baseline_tool_matches=base_tool_m,
        candidate_tool_matches=cand_tool_m,
        baseline_ioc_matches=base_ioc_m,
        candidate_ioc_matches=cand_ioc_m,
        lost_attributions=attr_tuple,
        tool_breakdown=_build_tool_breakdown(attr_tuple),
        ioc_breakdown=_build_ioc_breakdown(
            attr_tuple,
            report.ioc_audit_baseline,
            report.ioc_audit_candidate,
        ),
    )


def evaluate_comparison_pair(pair: ComparisonPairInput) -> PairComparisonResult:
    """Evaluate a baseline-vs-candidate pair across all reports with attribution guards."""
    (
        model_changed,
        config_diffs,
        attribution_status,
        attributable,
        attribution_reason,
    ) = _compute_config_diffs(pair.baseline_meta, pair.candidate_meta)

    report_results = tuple(evaluate_report_pair(report, model_changed) for report in pair.reports)
    totals_tools = _sum_layer_deltas("tools", [r.tools for r in report_results])
    totals_iocs = _sum_layer_deltas("iocs", [r.iocs for r in report_results])

    all_lost = [attr for r in report_results for attr in r.lost_attributions]
    stage_counts: dict[str, int] = {stage: 0 for stage in FIRST_DROP_STAGES}
    for attr in all_lost:
        stage_counts[attr.first_drop_stage] += 1

    base_audit = _sum_audit_counts([r.ioc_audit_baseline for r in pair.reports])
    cand_audit = _sum_audit_counts([r.ioc_audit_candidate for r in pair.reports])
    return PairComparisonResult(
        pair_id=pair.pair_id,
        description=pair.description,
        baseline_meta=pair.baseline_meta,
        candidate_meta=pair.candidate_meta,
        model_changed=model_changed,
        unneutralized_config_diffs=config_diffs,
        attribution_status=attribution_status,
        attributable_to_pipeline_only=attributable,
        attribution_reason=attribution_reason,
        reports=report_results,
        totals_tools=totals_tools,
        totals_iocs=totals_iocs,
        stage_counts=stage_counts,
        tool_breakdown=_build_tool_breakdown(all_lost),
        ioc_breakdown=_build_ioc_breakdown(all_lost, base_audit, cand_audit),
    )


def run_recall_diagnostics(
    pairs: Sequence[ComparisonPairInput],
    *,
    source: str = EVALUATION_SOURCE,
    real_llm_executed: bool = False,
    caveats: Sequence[str] | None = None,
) -> DiagnosticSuiteResult:
    """Run recall regression diagnostics across one or more comparison pairs."""
    if not pairs:
        raise ValueError("At least one comparison pair is required.")
    _require_non_empty_str(source, "source")
    _require_bool(real_llm_executed, "real_llm_executed")
    default_caveats = (
        "Synthetic offline fixture only; real LLM runs were NOT executed (real_llm_executed=False)."
        if not real_llm_executed
        else "Evaluated from externally supplied JSON input; verify run metadata before acting.",
        "Cross-model pairs (model_changed=True) are never attributable to pipeline changes alone.",
        (
            "Real-data #1377 replay and fixes are tracked separately under "
            "#983, #971, #1148, #1383, #1378, #1384, #1390, #1391, and #1392."
        ),
    )
    pair_results = tuple(evaluate_comparison_pair(pair) for pair in pairs)
    return DiagnosticSuiteResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=real_llm_executed,
        caveats=tuple(caveats) if caveats is not None else default_caveats,
        pairs=pair_results,
    )


def build_synthetic_recall_fixtures() -> tuple[ComparisonPairInput, ...]:
    """Build curated offline synthetic fixtures for #1365 (``real_llm_executed=False``).

    Includes:
    1. A historical cross-model pair (``model_changed=True``) marked
       non-attributable to pipeline changes alone.
    2. A controlled constant-model pair (``model_changed=False``) spanning all
       tool/IoC categories, alias merge collision (``EMPIRE`` / ``EMPYRE``),
       primary vs alias matching, gained items, and every first-drop stage.
    """
    historical_pair = ComparisonPairInput(
        pair_id="historical-cross-model-1377",
        description="Historical cross-model comparison illustrating non-attributable recall drift.",
        baseline_meta=RunMetadata(
            run_id="hist-base-model-a",
            commit="1111111",
            model="synthetic-model-a",
            vision_config="off",
            generation_params={"temperature": 0.0, "seed": 13},
            resources={"gpu_mib": 16384, "workers": 1},
            input_hashes={"report-h1": "sha256:hist-a"},
            label="historical baseline",
        ),
        candidate_meta=RunMetadata(
            run_id="hist-cand-model-b",
            commit="2222222",
            model="synthetic-model-b",
            vision_config="auto",
            generation_params={"temperature": 0.0, "seed": 13},
            resources={"gpu_mib": 24576, "workers": 2},
            input_hashes={"report-h1": "sha256:hist-a"},
            label="historical candidate",
        ),
        reports=(
            ReportComparisonInput(
                report_id="report-h1",
                gold_tools=(
                    GoldItem("h-t1", "tools", "Cobalt Strike", ("CS",)),
                    GoldItem("h-t2", "tools", "PsExec"),
                ),
                gold_iocs=(
                    GoldItem("h-i1", "iocs", "https://hist.example.test/stage1", ioc_type="url"),
                    GoldItem("h-i2", "iocs", "198.51.100.10", ioc_type="ipv4-addr"),
                ),
                baseline_tools=(
                    PredictedItem("hb-t1", "tools", "Cobalt Strike", source="llm"),
                    PredictedItem("hb-t2", "tools", "PsExec", source="dictionary"),
                ),
                candidate_tools=(
                    PredictedItem("hc-t1", "tools", "Cobalt Strike", source="llm"),
                ),
                baseline_iocs=(
                    PredictedItem("hb-i1", "iocs", "https://hist.example.test/stage1", source="regex", ioc_type="url"),
                    PredictedItem("hb-i2", "iocs", "198.51.100.10", source="regex", ioc_type="ipv4-addr"),
                ),
                candidate_iocs=(
                    PredictedItem("hc-i1", "iocs", "198.51.100.10", source="regex", ioc_type="ipv4-addr"),
                ),
                lost_traces=(
                    StageTrace(
                        gold_item_id="h-t2",
                        first_drop_stage="model_variation",
                        detail="Model changed from synthetic-model-a to synthetic-model-b; not pipeline-only.",
                        tool_category="other",
                    ),
                    StageTrace(
                        gold_item_id="h-i1",
                        first_drop_stage="model_variation",
                        detail="Model and vision_config changed across historical runs.",
                        ioc_category="other",
                    ),
                ),
                ioc_audit_baseline=IocAuditCounts(
                    valid_ipv4_total=1,
                    valid_ipv4_recalled=1,
                    ambiguous_ipv4_candidates=1,
                    ambiguous_ipv4_rejected=1,
                ),
                ioc_audit_candidate=IocAuditCounts(
                    valid_ipv4_total=1,
                    valid_ipv4_recalled=1,
                    ambiguous_ipv4_candidates=1,
                    ambiguous_ipv4_rejected=1,
                ),
            ),
        ),
    )

    shared_params = {"temperature": 0.0, "seed": 13, "max_tokens": 2048}
    shared_resources = {"gpu_mib": 16384, "workers": 1}
    shared_hashes = {
        "report-r1": "sha256:r1-synth",
        "report-r2": "sha256:r2-synth",
    }

    controlled_pair = ComparisonPairInput(
        pair_id="constant-model-controlled-1365",
        description="Controlled constant-model fixture covering all drop stages and breakdown categories.",
        baseline_meta=RunMetadata(
            run_id="ctrl-base",
            commit="aaaa111",
            model="synthetic-constant-model",
            vision_config="auto",
            generation_params=shared_params,
            resources=shared_resources,
            input_hashes=shared_hashes,
            label="controlled baseline",
        ),
        candidate_meta=RunMetadata(
            run_id="ctrl-cand",
            commit="bbbb222",
            model="synthetic-constant-model",
            vision_config="auto",
            generation_params=shared_params,
            resources=shared_resources,
            input_hashes=shared_hashes,
            label="controlled candidate",
        ),
        reports=(
            ReportComparisonInput(
                report_id="report-r1",
                gold_tools=(
                    GoldItem("r1-t-common", "tools", "Mimikatz", ("Mimi",)),
                    GoldItem("r1-t-gained", "tools", "BloodHound"),
                    GoldItem("r1-t-mal-cyner", "tools", "Chisel"),
                    GoldItem("r1-t-mal-spacy", "tools", "Sliver"),
                    GoldItem("r1-t-mal-llm", "tools", "Rclone"),
                    GoldItem("r1-t-mal-dict", "tools", "Netcat"),
                    GoldItem("r1-t-empire", "tools", "EMPIRE"),
                    GoldItem("r1-t-empyre", "tools", "EMPYRE"),
                ),
                gold_iocs=(
                    GoldItem("r1-i-common", "iocs", "198.51.100.22", ioc_type="ipv4-addr"),
                    GoldItem("r1-i-gained", "iocs", "203.0.113.44", ioc_type="ipv4-addr"),
                    GoldItem("r1-i-urlcase", "iocs", "https://cdn.example.test/Payload.bin", ioc_type="url"),
                    GoldItem("r1-i-email", "iocs", "ops.example.test", ioc_type="domain-name"),
                    GoldItem("r1-i-defang", "iocs", "c2.example.test", ioc_type="domain-name"),
                    GoldItem("r1-i-schemeless", "iocs", "files.example.test/drop/a.bin", ioc_type="url"),
                ),
                baseline_tools=(
                    PredictedItem("b-r1-t-common", "tools", "Mimikatz", source="dictionary"),
                    PredictedItem("b-r1-t-mal-cyner", "tools", "Chisel", source="cyner"),
                    PredictedItem("b-r1-t-mal-spacy", "tools", "Sliver", source="spacy"),
                    PredictedItem("b-r1-t-mal-llm", "tools", "Rclone", source="llm"),
                    PredictedItem("b-r1-t-mal-dict", "tools", "Netcat", source="dictionary"),
                    PredictedItem("b-r1-t-empire", "tools", "EMPIRE", source="llm"),
                    PredictedItem("b-r1-t-empyre", "tools", "EMPYRE", source="llm"),
                ),
                candidate_tools=(
                    PredictedItem("c-r1-t-common", "tools", "Mimi", source="dictionary"),
                    PredictedItem("c-r1-t-gained", "tools", "BloodHound", source="llm"),
                    PredictedItem("c-r1-t-merged", "tools", "EMPIRE", aliases=("EMPYRE",), source="llm"),
                    PredictedItem("c-r1-t-fp", "tools", "FakeUtility", source="llm"),
                ),
                baseline_iocs=(
                    PredictedItem("b-r1-i-common", "iocs", "198.51.100.22", source="regex", ioc_type="ipv4-addr"),
                    PredictedItem(
                        "b-r1-i-urlcase",
                        "iocs",
                        "https://cdn.example.test/Payload.bin",
                        source="regex",
                        ioc_type="url",
                    ),
                    PredictedItem("b-r1-i-email", "iocs", "ops.example.test", source="regex", ioc_type="domain-name"),
                    PredictedItem("b-r1-i-defang", "iocs", "c2.example.test", source="regex", ioc_type="domain-name"),
                    PredictedItem(
                        "b-r1-i-schemeless",
                        "iocs",
                        "files.example.test/drop/a.bin",
                        source="regex",
                        ioc_type="url",
                    ),
                ),
                candidate_iocs=(
                    PredictedItem("c-r1-i-common", "iocs", "198.51.100.22", source="regex", ioc_type="ipv4-addr"),
                    PredictedItem("c-r1-i-gained", "iocs", "203.0.113.44", source="regex", ioc_type="ipv4-addr"),
                    PredictedItem(
                        "c-r1-i-urlcase",
                        "iocs",
                        "https://cdn.example.test/payload.bin",
                        source="regex",
                        ioc_type="url",
                    ),
                    PredictedItem("c-r1-i-fp", "iocs", "noise.example.invalid", source="regex", ioc_type="domain-name"),
                ),
                lost_traces=(
                    StageTrace(
                        gold_item_id="r1-t-mal-cyner",
                        first_drop_stage="extraction",
                        detail="Emitted as malware instead of tool by CyNER.",
                        tool_category="found_as_malware_1383",
                        found_as_malware_source="cyner",
                    ),
                    StageTrace(
                        gold_item_id="r1-t-mal-spacy",
                        first_drop_stage="filtering",
                        detail="Emitted as malware instead of tool by spaCy.",
                        tool_category="found_as_malware_1383",
                        found_as_malware_source="spacy",
                    ),
                    StageTrace(
                        gold_item_id="r1-t-mal-llm",
                        first_drop_stage="chunk_filter_971",
                        detail="Chunk filtered prior to tool reclassification; LLM labeled malware.",
                        tool_category="found_as_malware_1383",
                        found_as_malware_source="llm",
                    ),
                    StageTrace(
                        gold_item_id="r1-t-mal-dict",
                        first_drop_stage="stix_export",
                        detail="Exported as malware SDO from dictionary lookup.",
                        tool_category="found_as_malware_1383",
                        found_as_malware_source="dictionary",
                    ),
                    StageTrace(
                        gold_item_id="r1-t-empyre",
                        first_drop_stage="merge",
                        detail="EMPIRE and EMPYRE collapsed onto one exported EMPIRE object.",
                        tool_category="alias_merge_collision_1384",
                        colliding_values=("EMPIRE", "EMPYRE"),
                        exported_object_value="EMPIRE",
                    ),
                    StageTrace(
                        gold_item_id="r1-i-urlcase",
                        first_drop_stage="matching_gap",
                        detail="Candidate emitted lowercase path variant differing only by path casing.",
                        ioc_category="url_path_case_1390",
                        case_variant_value="https://cdn.example.test/payload.bin",
                    ),
                    StageTrace(
                        gold_item_id="r1-i-email",
                        first_drop_stage="extraction",
                        detail="Chunk contained an email address on the same host (admin@ops.example.test).",
                        ioc_category="same_host_email_1391",
                        same_host_email="admin@ops.example.test",
                    ),
                    StageTrace(
                        gold_item_id="r1-i-defang",
                        first_drop_stage="ingestion_983",
                        detail="Defanged domain truncated during ingestion normalization.",
                        ioc_category="defanged_domain_ingestion_1392",
                        original_form="c2[.]example[.]test",
                        ingested_form="c2.example",
                    ),
                    StageTrace(
                        gold_item_id="r1-i-schemeless",
                        first_drop_stage="stix_export",
                        detail="Extracted schemeless URL path produced an invalid OpenCTI match.",
                        ioc_category="schemeless_url_path_1006_1033",
                        schemeless_extracted=True,
                        schemeless_pattern_valid=True,
                        schemeless_opencti_matched=False,
                    ),
                ),
                ioc_audit_baseline=IocAuditCounts(
                    schemeless_url_path_total=4,
                    schemeless_url_path_extracted=4,
                    schemeless_url_path_pattern_valid=3,
                    schemeless_url_path_opencti_matched=3,
                    targeted_rule_counts={
                        "rule_1196_vendor_noise": {
                            "evaluated": 10,
                            "removed": 2,
                            "recovered": 1,
                            "sent_to_review": 1,
                        },
                        "rule_1278_example_domain": {
                            "evaluated": 6,
                            "removed": 1,
                            "recovered": 0,
                            "sent_to_review": 1,
                        },
                    },
                    valid_ipv4_total=5,
                    valid_ipv4_recalled=5,
                    ambiguous_ipv4_candidates=3,
                    ambiguous_ipv4_rejected=3,
                ),
                ioc_audit_candidate=IocAuditCounts(
                    schemeless_url_path_total=4,
                    schemeless_url_path_extracted=3,
                    schemeless_url_path_pattern_valid=2,
                    schemeless_url_path_opencti_matched=1,
                    targeted_rule_counts={
                        "rule_1196_vendor_noise": {
                            "evaluated": 10,
                            "removed": 4,
                            "recovered": 1,
                            "sent_to_review": 2,
                        },
                        "rule_1278_example_domain": {
                            "evaluated": 6,
                            "removed": 2,
                            "recovered": 1,
                            "sent_to_review": 0,
                        },
                    },
                    valid_ipv4_total=5,
                    valid_ipv4_recalled=4,
                    ambiguous_ipv4_candidates=3,
                    ambiguous_ipv4_rejected=2,
                ),
            ),
            ReportComparisonInput(
                report_id="report-r2",
                gold_tools=(
                    GoldItem("r2-t-common", "tools", "Impacket"),
                    GoldItem("r2-t-absent-file", "tools", "sharpdpapi.exe"),
                    GoldItem("r2-t-absent-plain", "tools", "Seatbelt"),
                    GoldItem("r2-t-indet", "tools", "Koadic"),
                    GoldItem("r2-t-never", "tools", "UnseenTool"),
                ),
                gold_iocs=(
                    GoldItem("r2-i-common", "iocs", "192.0.2.5", ioc_type="ipv4-addr"),
                    GoldItem("r2-i-trunc", "iocs", "drop.example.test", ioc_type="domain-name"),
                ),
                baseline_tools=(
                    PredictedItem("b-r2-t-common", "tools", "Impacket", source="dictionary"),
                    PredictedItem("b-r2-t-absent-file", "tools", "sharpdpapi.exe", source="llm"),
                    PredictedItem("b-r2-t-absent-plain", "tools", "Seatbelt", source="llm"),
                    PredictedItem("b-r2-t-indet", "tools", "Koadic", source="llm"),
                ),
                candidate_tools=(
                    PredictedItem("c-r2-t-common", "tools", "Impacket", source="dictionary"),
                ),
                baseline_iocs=(
                    PredictedItem("b-r2-i-common", "iocs", "192.0.2.5", source="regex", ioc_type="ipv4-addr"),
                    PredictedItem("b-r2-i-trunc", "iocs", "drop.example.test", source="regex", ioc_type="domain-name"),
                ),
                candidate_iocs=(
                    PredictedItem("c-r2-i-common", "iocs", "192.0.2.5", source="regex", ioc_type="ipv4-addr"),
                ),
                lost_traces=(
                    StageTrace(
                        gold_item_id="r2-t-absent-file",
                        first_drop_stage="extraction",
                        detail="Absent from all four tool families; present as file observable.",
                        tool_category="absent_from_four_families_1378",
                        present_as_file_or_domain=True,
                    ),
                    StageTrace(
                        gold_item_id="r2-t-absent-plain",
                        first_drop_stage="filtering",
                        detail="Absent from all four tool families and not present as file/domain.",
                        tool_category="absent_from_four_families_1378",
                        present_as_file_or_domain=False,
                    ),
                    StageTrace(
                        gold_item_id="r2-t-indet",
                        first_drop_stage="indeterminate",
                        detail="Insufficient trace evidence to isolate a single stage.",
                        tool_category="other",
                    ),
                    StageTrace(
                        gold_item_id="r2-i-trunc",
                        first_drop_stage="truncation_1148",
                        detail="Chunk truncated past token limit before IoC emission.",
                        ioc_category="other",
                    ),
                ),
                ioc_audit_baseline=IocAuditCounts(
                    schemeless_url_path_total=2,
                    schemeless_url_path_extracted=2,
                    schemeless_url_path_pattern_valid=2,
                    schemeless_url_path_opencti_matched=2,
                    valid_ipv4_total=2,
                    valid_ipv4_recalled=2,
                    ambiguous_ipv4_candidates=1,
                    ambiguous_ipv4_rejected=1,
                ),
                ioc_audit_candidate=IocAuditCounts(
                    schemeless_url_path_total=2,
                    schemeless_url_path_extracted=2,
                    schemeless_url_path_pattern_valid=1,
                    schemeless_url_path_opencti_matched=1,
                    valid_ipv4_total=2,
                    valid_ipv4_recalled=2,
                    ambiguous_ipv4_candidates=1,
                    ambiguous_ipv4_rejected=1,
                ),
            ),
        ),
    )

    return (historical_pair, controlled_pair)


def _parse_metadata(raw: Any, field_name: str) -> RunMetadata:
    """Parse a JSON mapping into ``RunMetadata``."""
    data = _require_mapping(raw, field_name)
    return RunMetadata(
        run_id=_require_non_empty_str(data.get("run_id"), f"{field_name}.run_id"),
        commit=_require_non_empty_str(data.get("commit"), f"{field_name}.commit"),
        model=_require_non_empty_str(data.get("model"), f"{field_name}.model"),
        vision_config=_require_str(data.get("vision_config", ""), f"{field_name}.vision_config"),
        generation_params=dict(_require_mapping(data.get("generation_params", {}), f"{field_name}.generation_params")),
        resources=dict(_require_mapping(data.get("resources", {}), f"{field_name}.resources")),
        input_hashes={
            k: _require_str(v, f"{field_name}.input_hashes.{k}")
            for k, v in _require_mapping(data.get("input_hashes", {}), f"{field_name}.input_hashes").items()
        },
        label=_require_str(data.get("label", ""), f"{field_name}.label"),
    )


def _parse_gold_items(raw: Any, layer: str, field_name: str) -> tuple[GoldItem, ...]:
    """Parse a JSON sequence into ``GoldItem`` instances."""
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        raise ValueError(f"{field_name} must be a list of gold items.")
    items: list[GoldItem] = []
    for idx, entry in enumerate(raw):
        data = _require_mapping(entry, f"{field_name}[{idx}]")
        items.append(
            GoldItem(
                item_id=_require_non_empty_str(data.get("item_id"), f"{field_name}[{idx}].item_id"),
                layer=_require_str(data.get("layer", layer), f"{field_name}[{idx}].layer"),
                value=_require_non_empty_str(data.get("value"), f"{field_name}[{idx}].value"),
                aliases=_require_str_tuple(data.get("aliases", ()), f"{field_name}[{idx}].aliases"),
                ioc_type=_require_str(data.get("ioc_type", ""), f"{field_name}[{idx}].ioc_type"),
            )
        )
    return tuple(items)


def _parse_predicted_items(raw: Any, layer: str, field_name: str) -> tuple[PredictedItem, ...]:
    """Parse a JSON sequence into ``PredictedItem`` instances."""
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        raise ValueError(f"{field_name} must be a list of predicted items.")
    items: list[PredictedItem] = []
    for idx, entry in enumerate(raw):
        data = _require_mapping(entry, f"{field_name}[{idx}]")
        items.append(
            PredictedItem(
                item_id=_require_non_empty_str(data.get("item_id"), f"{field_name}[{idx}].item_id"),
                layer=_require_str(data.get("layer", layer), f"{field_name}[{idx}].layer"),
                value=_require_non_empty_str(data.get("value"), f"{field_name}[{idx}].value"),
                aliases=_require_str_tuple(data.get("aliases", ()), f"{field_name}[{idx}].aliases"),
                source=_require_non_empty_str(data.get("source", "unknown"), f"{field_name}[{idx}].source"),
                ioc_type=_require_str(data.get("ioc_type", ""), f"{field_name}[{idx}].ioc_type"),
            )
        )
    return tuple(items)


def _parse_stage_traces(raw: Any, field_name: str) -> tuple[StageTrace, ...]:
    """Parse a JSON sequence into ``StageTrace`` instances."""
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        raise ValueError(f"{field_name} must be a list of stage traces.")
    traces: list[StageTrace] = []
    for idx, entry in enumerate(raw):
        data = _require_mapping(entry, f"{field_name}[{idx}]")
        traces.append(
            StageTrace(
                gold_item_id=_require_non_empty_str(data.get("gold_item_id"), f"{field_name}[{idx}].gold_item_id"),
                first_drop_stage=_require_non_empty_str(
                    data.get("first_drop_stage"), f"{field_name}[{idx}].first_drop_stage"
                ),
                detail=_require_str(data.get("detail", ""), f"{field_name}[{idx}].detail"),
                tool_category=_require_str(data.get("tool_category", ""), f"{field_name}[{idx}].tool_category"),
                found_as_malware_source=_require_str(
                    data.get("found_as_malware_source", ""),
                    f"{field_name}[{idx}].found_as_malware_source",
                ),
                present_as_file_or_domain=_require_bool(
                    data.get("present_as_file_or_domain", False),
                    f"{field_name}[{idx}].present_as_file_or_domain",
                ),
                colliding_values=_require_str_tuple(
                    data.get("colliding_values", ()), f"{field_name}[{idx}].colliding_values"
                ),
                exported_object_value=_require_str(
                    data.get("exported_object_value", ""),
                    f"{field_name}[{idx}].exported_object_value",
                ),
                ioc_category=_require_str(data.get("ioc_category", ""), f"{field_name}[{idx}].ioc_category"),
                case_variant_value=_require_str(
                    data.get("case_variant_value", ""), f"{field_name}[{idx}].case_variant_value"
                ),
                same_host_email=_require_str(
                    data.get("same_host_email", ""), f"{field_name}[{idx}].same_host_email"
                ),
                original_form=_require_str(data.get("original_form", ""), f"{field_name}[{idx}].original_form"),
                ingested_form=_require_str(data.get("ingested_form", ""), f"{field_name}[{idx}].ingested_form"),
                schemeless_extracted=_require_bool(
                    data.get("schemeless_extracted", False),
                    f"{field_name}[{idx}].schemeless_extracted",
                ),
                schemeless_pattern_valid=_require_bool(
                    data.get("schemeless_pattern_valid", False),
                    f"{field_name}[{idx}].schemeless_pattern_valid",
                ),
                schemeless_opencti_matched=_require_bool(
                    data.get("schemeless_opencti_matched", False),
                    f"{field_name}[{idx}].schemeless_opencti_matched",
                ),
            )
        )
    return tuple(traces)


def _parse_audit_counts(raw: Any, field_name: str) -> IocAuditCounts:
    """Parse a JSON mapping into ``IocAuditCounts``."""
    data = _require_mapping(raw, field_name)
    rules_raw = _require_mapping(data.get("targeted_rule_counts", {}), f"{field_name}.targeted_rule_counts")
    rules: dict[str, dict[str, int]] = {}
    for rule_id, vals in rules_raw.items():
        mapping = _require_mapping(vals, f"{field_name}.targeted_rule_counts.{rule_id}")
        rules[rule_id] = {
            key: _require_non_negative_int(
                mapping.get(key, 0),
                f"{field_name}.targeted_rule_counts.{rule_id}.{key}",
            )
            for key in ("evaluated", "removed", "recovered", "sent_to_review")
        }
    return IocAuditCounts(
        schemeless_url_path_total=_require_non_negative_int(
            data.get("schemeless_url_path_total", 0), f"{field_name}.schemeless_url_path_total"
        ),
        schemeless_url_path_extracted=_require_non_negative_int(
            data.get("schemeless_url_path_extracted", 0), f"{field_name}.schemeless_url_path_extracted"
        ),
        schemeless_url_path_pattern_valid=_require_non_negative_int(
            data.get("schemeless_url_path_pattern_valid", 0),
            f"{field_name}.schemeless_url_path_pattern_valid",
        ),
        schemeless_url_path_opencti_matched=_require_non_negative_int(
            data.get("schemeless_url_path_opencti_matched", 0),
            f"{field_name}.schemeless_url_path_opencti_matched",
        ),
        targeted_rule_counts=rules,
        valid_ipv4_total=_require_non_negative_int(
            data.get("valid_ipv4_total", 0), f"{field_name}.valid_ipv4_total"
        ),
        valid_ipv4_recalled=_require_non_negative_int(
            data.get("valid_ipv4_recalled", 0), f"{field_name}.valid_ipv4_recalled"
        ),
        ambiguous_ipv4_candidates=_require_non_negative_int(
            data.get("ambiguous_ipv4_candidates", 0), f"{field_name}.ambiguous_ipv4_candidates"
        ),
        ambiguous_ipv4_rejected=_require_non_negative_int(
            data.get("ambiguous_ipv4_rejected", 0), f"{field_name}.ambiguous_ipv4_rejected"
        ),
    )


def load_diagnostic_inputs_from_json(
    path: str | Path,
) -> tuple[tuple[ComparisonPairInput, ...], str, bool]:
    """Load and validate comparison pairs from a JSON file for offline replay.

    Returns ``(pairs, source, real_llm_executed)``.  Raises ``ValueError`` if
    the JSON structure or any field violates the harness schema.
    """
    payload_text = Path(path).read_text(encoding="utf-8")
    try:
        raw = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON input in {path}: {exc}") from exc

    root = _require_mapping(raw, "root")
    source = _require_non_empty_str(root.get("source", "external_json_input"), "source")
    real_llm_executed = _require_bool(root.get("real_llm_executed", False), "real_llm_executed")
    raw_pairs = root.get("pairs")
    if isinstance(raw_pairs, (str, bytes)) or not isinstance(raw_pairs, Sequence) or not raw_pairs:
        raise ValueError("pairs must be a non-empty list.")

    pairs: list[ComparisonPairInput] = []
    for pidx, raw_pair in enumerate(raw_pairs):
        pdata = _require_mapping(raw_pair, f"pairs[{pidx}]")
        raw_reports = pdata.get("reports")
        if isinstance(raw_reports, (str, bytes)) or not isinstance(raw_reports, Sequence) or not raw_reports:
            raise ValueError(f"pairs[{pidx}].reports must be a non-empty list.")
        reports: list[ReportComparisonInput] = []
        for ridx, raw_report in enumerate(raw_reports):
            rdata = _require_mapping(raw_report, f"pairs[{pidx}].reports[{ridx}]")
            prefix = f"pairs[{pidx}].reports[{ridx}]"
            reports.append(
                ReportComparisonInput(
                    report_id=_require_non_empty_str(rdata.get("report_id"), f"{prefix}.report_id"),
                    gold_tools=_parse_gold_items(rdata.get("gold_tools", ()), "tools", f"{prefix}.gold_tools"),
                    gold_iocs=_parse_gold_items(rdata.get("gold_iocs", ()), "iocs", f"{prefix}.gold_iocs"),
                    baseline_tools=_parse_predicted_items(
                        rdata.get("baseline_tools", ()), "tools", f"{prefix}.baseline_tools"
                    ),
                    candidate_tools=_parse_predicted_items(
                        rdata.get("candidate_tools", ()), "tools", f"{prefix}.candidate_tools"
                    ),
                    baseline_iocs=_parse_predicted_items(
                        rdata.get("baseline_iocs", ()), "iocs", f"{prefix}.baseline_iocs"
                    ),
                    candidate_iocs=_parse_predicted_items(
                        rdata.get("candidate_iocs", ()), "iocs", f"{prefix}.candidate_iocs"
                    ),
                    lost_traces=_parse_stage_traces(rdata.get("lost_traces", ()), f"{prefix}.lost_traces"),
                    ioc_audit_baseline=_parse_audit_counts(
                        rdata.get("ioc_audit_baseline", {}), f"{prefix}.ioc_audit_baseline"
                    ),
                    ioc_audit_candidate=_parse_audit_counts(
                        rdata.get("ioc_audit_candidate", {}), f"{prefix}.ioc_audit_candidate"
                    ),
                )
            )
        pairs.append(
            ComparisonPairInput(
                pair_id=_require_non_empty_str(pdata.get("pair_id"), f"pairs[{pidx}].pair_id"),
                description=_require_str(pdata.get("description", ""), f"pairs[{pidx}].description"),
                baseline_meta=_parse_metadata(pdata.get("baseline_meta"), f"pairs[{pidx}].baseline_meta"),
                candidate_meta=_parse_metadata(pdata.get("candidate_meta"), f"pairs[{pidx}].candidate_meta"),
                reports=tuple(reports),
            )
        )
    return tuple(pairs), source, real_llm_executed


def render_markdown_report(result: DiagnosticSuiteResult) -> str:
    """Render a structured Markdown diagnostics report with explicit denominators."""
    lines: list[str] = [
        "# Recall Regression Diagnostics (#1365)",
        "",
        (
            f"Schema: `{result.schema_version}` | Source: `{result.source}` | "
            f"`real_llm_executed={result.real_llm_executed}`"
        ),
        "",
    ]
    for caveat in result.caveats:
        lines.append(f"> Caveat: {caveat}")
    lines.append("")

    for pair in result.pairs:
        lines.extend(
            [
                f"## Pair: `{pair.pair_id}`",
                "",
                pair.description,
                "",
                (
                    f"- `model_changed={pair.model_changed}` | "
                    f"`attribution_status={pair.attribution_status}` | "
                    f"`attributable_to_pipeline_only={pair.attributable_to_pipeline_only}`"
                ),
                f"- Reason: `{pair.attribution_reason}`",
                (
                    f"- Baseline: `{pair.baseline_meta.run_id}` "
                    f"(commit `{pair.baseline_meta.commit}`, model `{pair.baseline_meta.model}`, "
                    f"vision `{pair.baseline_meta.vision_config}`)"
                ),
                (
                    f"- Candidate: `{pair.candidate_meta.run_id}` "
                    f"(commit `{pair.candidate_meta.commit}`, model `{pair.candidate_meta.model}`, "
                    f"vision `{pair.candidate_meta.vision_config}`)"
                ),
                "",
                "### Unneutralized Config Diffs",
                "",
                "| Field | Baseline | Candidate |",
                "|---|---|---|",
            ]
        )
        if pair.unneutralized_config_diffs:
            for key in sorted(pair.unneutralized_config_diffs):
                diff = pair.unneutralized_config_diffs[key]
                lines.append(f"| `{key}` | `{diff['baseline']}` | `{diff['candidate']}` |")
        else:
            lines.append("| (none) | - | - |")

        lines.extend(
            [
                "",
                "### Per-Report and Aggregate Deltas",
                "",
                (
                    "| Scope | Layer | Common | Gained | Lost | Net Delta (G-L) | "
                    "Baseline P | Baseline R | Candidate P | Candidate R | Base Pri/Alias | Cand Pri/Alias |"
                ),
                "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for report in pair.reports:
            for layer_delta in (report.tools, report.iocs):
                lines.append(
                    f"| `{report.report_id}` | `{layer_delta.layer}` | {layer_delta.common_count} | "
                    f"{layer_delta.gained_count} | {layer_delta.lost_count} | {layer_delta.net_delta:+d} | "
                    f"{_ratio_str(layer_delta.baseline.tp, layer_delta.baseline.predicted_total)} | "
                    f"{_ratio_str(layer_delta.baseline.tp, layer_delta.baseline.gold_total)} | "
                    f"{_ratio_str(layer_delta.candidate.tp, layer_delta.candidate.predicted_total)} | "
                    f"{_ratio_str(layer_delta.candidate.tp, layer_delta.candidate.gold_total)} | "
                    f"{layer_delta.baseline.primary_matches}/{layer_delta.baseline.alias_matches} | "
                    f"{layer_delta.candidate.primary_matches}/{layer_delta.candidate.alias_matches} |"
                )
        for layer_delta in (pair.totals_tools, pair.totals_iocs):
            lines.append(
                f"| **TOTAL** | `{layer_delta.layer}` | {layer_delta.common_count} | "
                f"{layer_delta.gained_count} | {layer_delta.lost_count} | {layer_delta.net_delta:+d} | "
                f"{_ratio_str(layer_delta.baseline.tp, layer_delta.baseline.predicted_total)} | "
                f"{_ratio_str(layer_delta.baseline.tp, layer_delta.baseline.gold_total)} | "
                f"{_ratio_str(layer_delta.candidate.tp, layer_delta.candidate.predicted_total)} | "
                f"{_ratio_str(layer_delta.candidate.tp, layer_delta.candidate.gold_total)} | "
                f"{layer_delta.baseline.primary_matches}/{layer_delta.baseline.alias_matches} | "
                f"{layer_delta.candidate.primary_matches}/{layer_delta.candidate.alias_matches} |"
            )

        lines.extend(
            [
                "",
                "### First-Drop Stage Attribution",
                "",
                "| Stage | Lost Items |",
                "|---|---:|",
            ]
        )
        for stage in FIRST_DROP_STAGES:
            lines.append(f"| `{stage}` | {pair.stage_counts.get(stage, 0)} |")

        tb = pair.tool_breakdown
        lines.extend(
            [
                "",
                "### Tool-Miss Breakdown",
                "",
                f"- Total lost tools: {tb.total_lost_tools}",
                (
                    f"- `found_as_malware_1383`: {tb.found_as_malware_1383_total} "
                    f"(cyner={tb.found_as_malware_1383_by_source.get('cyner', 0)}, "
                    f"spacy={tb.found_as_malware_1383_by_source.get('spacy', 0)}, "
                    f"llm={tb.found_as_malware_1383_by_source.get('llm', 0)}, "
                    f"dictionary={tb.found_as_malware_1383_by_source.get('dictionary', 0)}, "
                    f"unknown={tb.found_as_malware_1383_by_source.get('unknown', 0)})"
                ),
                (
                    f"- `absent_from_four_families_1378`: {tb.absent_from_four_families_1378_total} "
                    f"(present_as_file_or_domain={tb.absent_from_four_families_1378_present_as_file_or_domain})"
                ),
                f"- `alias_merge_collision_1384`: {tb.alias_merge_collision_1384_total}",
                f"- `other`: {tb.other_total}",
            ]
        )
        for col in tb.collisions:
            lines.append(
                f"  - Collision in `{col['report_id']}`: `{col['gold_value']}` lost; "
                f"{col['colliding_values']} -> `{col['exported_object_value']}`"
            )

        ib = pair.ioc_breakdown
        sl_b = ib.schemeless_url_path_audit["baseline"]
        sl_c = ib.schemeless_url_path_audit["candidate"]
        ip_b = ib.ipv4_ambiguous_rejection_1226_1304["baseline"]
        ip_c = ib.ipv4_ambiguous_rejection_1226_1304["candidate"]
        lines.extend(
            [
                "",
                "### IoC-Miss and Audit Breakdown",
                "",
                f"- Total lost IoCs: {ib.total_lost_iocs}",
                f"- `url_path_case_1390`: {ib.url_path_case_1390_total}",
                f"- `same_host_email_1391`: {ib.same_host_email_1391_total}",
                f"- `defanged_domain_ingestion_1392`: {ib.defanged_domain_ingestion_1392_total}",
                f"- `schemeless_url_path_1006_1033` (lost): {ib.schemeless_url_path_1006_1033_lost}",
                f"- `other`: {ib.other_total}",
            ]
        )
        for ex in ib.defanged_examples:
            lines.append(
                f"  - Defanged in `{ex['report_id']}`: `{ex['original_form']}` -> `{ex['ingested_form']}`"
            )
        lines.extend(
            [
                "",
                "| Audit Metric | Baseline | Candidate |",
                "|---|---:|---:|",
                (
                    f"| Schemeless URL path extracted (#1006/#1033) | "
                    f"{sl_b['extracted_rate']:.4f} ({sl_b['extracted_ratio']}) | "
                    f"{sl_c['extracted_rate']:.4f} ({sl_c['extracted_ratio']}) |"
                ),
                (
                    f"| Schemeless URL path pattern valid (#1006/#1033) | "
                    f"{sl_b['pattern_valid_rate']:.4f} ({sl_b['pattern_valid_ratio']}) | "
                    f"{sl_c['pattern_valid_rate']:.4f} ({sl_c['pattern_valid_ratio']}) |"
                ),
                (
                    f"| Schemeless URL path OpenCTI matched (#1006/#1033) | "
                    f"{sl_b['opencti_matched_rate']:.4f} ({sl_b['opencti_matched_ratio']}) | "
                    f"{sl_c['opencti_matched_rate']:.4f} ({sl_c['opencti_matched_ratio']}) |"
                ),
                (
                    f"| Valid IPv4 recall (#1226/#1304) | "
                    f"{ip_b['valid_recall']:.4f} ({ip_b['valid_recall_ratio']}) | "
                    f"{ip_c['valid_recall']:.4f} ({ip_c['valid_recall_ratio']}) |"
                ),
                (
                    f"| Ambiguous IPv4 rejected (#1226/#1304) | "
                    f"{ip_b['ambiguous_rejection_rate']:.4f} ({ip_b['ambiguous_rejection_ratio']}) | "
                    f"{ip_c['ambiguous_rejection_rate']:.4f} ({ip_c['ambiguous_rejection_ratio']}) |"
                ),
                "",
            ]
        )

        rule_ids = sorted(
            set(ib.targeted_indicator_rule_1196_1278["baseline"])
            | set(ib.targeted_indicator_rule_1196_1278["candidate"])
        )
        if rule_ids:
            lines.extend(
                [
                    "#### Targeted Indicator Rules (#1196/#1278)",
                    "",
                    "| Rule | Side | Evaluated | Removed | Recovered | Sent to Review |",
                    "|---|---|---:|---:|---:|---:|",
                ]
            )
            for rule_id in rule_ids:
                for side in ("baseline", "candidate"):
                    entry = ib.targeted_indicator_rule_1196_1278[side].get(
                        rule_id,
                        {"evaluated": 0, "removed": 0, "recovered": 0, "sent_to_review": 0},
                    )
                    lines.append(
                        f"| `{rule_id}` | `{side}` | {entry['evaluated']} | "
                        f"{entry['removed']} | {entry['recovered']} | {entry['sent_to_review']} |"
                    )
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"
