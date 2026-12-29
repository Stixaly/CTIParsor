# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for table-row file/hash grouping (#1387).

This module is pure stdlib and runs offline on either:

* the bundled synthetic fixture dataset returned by
  :func:`build_synthetic_table_fixtures` (``real_pipeline_executed=False``), or
* a table-row JSON payload loaded via :func:`load_table_eval_input`.

Current pipeline context (read-only reference):

* ``pipeline/stage4_stix_mapping.py`` emits separate STIX 2.1 ``file`` SCOs
  for ``EntityType.FILE`` and each hash entity (``MD5``, ``SHA1``, ``SHA256``,
  ``SHA512``), even when they come from the same table row.
* ``pipeline/stage4_stix_mapping.py`` emits one Indicator pattern per ``file``
  SCO in priority order ``SHA-256 > SHA-1 > MD5 > SHA-512 > name``.
* ``pipeline/stage2_extraction.py`` validates digest lengths
  (32/40/64/128 hex characters), excludes non-file fingerprints such as
  ``imphash``/``ja3``/``ssdeep``/``tlsh``, and handles wrapped hashes under
  ``#1375``.
* X.509 certificate thumbprints are excluded from file observables under the
  ``#1379`` boundary.

Design invariants:

* **Strict row-local grouping.** Rows are grouped only when
  ``reliable_table=True``. Two rows that share the same filename with different
  hashes are **never** merged on name alone.
* **No fabricated hashes.** Empty, placeholder, truncated, or malformed hash
  cells are never padded or invented.
* **Explicit abstention.** Contradictory headers, algorithm mismatches,
  conflicting same-algorithm columns, invalid hex values, wrapped incomplete
  digests, and unreliable layouts keep values separate with explicit reasons.
* **Full cell provenance.** Every grouped or separate ``file`` SCO preserves
  ``source_file``, ``sheet_or_page``, ``row_index``, ``col_index``, ``header``,
  and verbatim ``raw_written_form`` for every contributing cell.
* **Deterministic rebuild and order stability.** SCO identifiers and row
  decisions are deterministic functions of canonical content and independent of
  row order.
* **No custom top-level exception classes.** Validation errors raise standard
  ``ValueError``.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-table-file-hash-eval/1"
EVALUATOR_VERSION = "table_file_hash_eval/1.0"
DEFAULT_DATASET_NAME = "synthetic-table-file-hash-v1"
SOURCE_SYNTHETIC = "synthetic_offline_fixture"
SOURCE_JSON_INPUT = "json_input"

ADR_0060_NOTE = (
    "Diagnostics only under ADR-0060: no threshold, heuristic, or pipeline "
    "default was tuned or modified."
)

SUPPORTED_FORMATS: tuple[str, ...] = ("csv", "xlsx", "pdf")
HASH_ALGO_BY_LENGTH: dict[int, str] = {
    32: "MD5",
    40: "SHA-1",
    64: "SHA-256",
    128: "SHA-512",
}
HASH_PATTERN_PRIORITY: tuple[str, ...] = ("SHA-256", "SHA-1", "MD5", "SHA-512")

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Offline evaluation harness only: no Stage 2 or Stage 4 pipeline code is executed.",
    "Synthetic fixtures validate grouping invariants and edge cases only "
    "(real_pipeline_executed=False); real corpus evaluation remains separate.",
    "Indicator pattern counts mirror the current single-pattern-per-SCO rule in "
    "pipeline/stage4_stix_mapping.py (SHA-256 > SHA-1 > MD5 > SHA-512 > name).",
    "Wrapped-hash disambiguation across adjacent table rows remains bounded by #1375; "
    "truncated digests are never fabricated.",
    "X.509 certificate thumbprints are excluded from file objects under the #1379 boundary.",
    ADR_0060_NOTE,
)

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_WS_RE = re.compile(r"\s+")
_PLACEHOLDER_VALUES = frozenset({"", "-", "--", "n/a", "na", "none", "null", "tbd", "unknown"})
_NON_FILE_HEADER_TOKENS = frozenset(
    {
        "imphash",
        "ja3",
        "ja3s",
        "ja4",
        "commit",
        "guid",
        "uuid",
        "ssdeep",
        "tlsh",
    }
)
_CERT_HEADER_RE = re.compile(
    r"(?:x\.?509|cert(?:ificate)?|thumbprint|authenticode\s+sig|signer\s+hash)",
    re.IGNORECASE,
)
_NAME_HEADER_RE = re.compile(
    r"^(?:file\s*name|filename|file|name|sample\s*name|artifact\s*name|nom(?:\s+de\s+fichier)?)$",
    re.IGNORECASE,
)
_SHA512_HEADER_RE = re.compile(r"sha[\s_-]*512", re.IGNORECASE)
_SHA256_HEADER_RE = re.compile(r"sha[\s_-]*256", re.IGNORECASE)
_SHA1_HEADER_RE = re.compile(r"sha[\s_-]*1(?!\d)", re.IGNORECASE)
_MD5_HEADER_RE = re.compile(r"md[\s_-]*5(?!\d)", re.IGNORECASE)
_GENERIC_HASH_HEADER_RE = re.compile(r"^(?:hash|digest|checksum|ioc\s*hash|empreinte)$", re.IGNORECASE)
_TRUNCATION_MARKERS = ("...", "\u2026", "[truncated]", "(truncated)")


def _synthetic_hex(tag: str, length: int) -> str:
    """Build a clearly synthetic, repeating hex digest of the exact requested length.

    Uses only repeating 2-character hex motifs derived from ``tag`` so fixtures
    are unmistakably dummy test data and remain deterministic across platforms.
    """
    hex_chars = "0123456789abcdef"
    seed = sum(ord(ch) for ch in tag)
    motif = "".join(hex_chars[(seed + idx * 3) % 16] for idx in range(4))
    repeats = (length // len(motif)) + 1
    return (motif * repeats)[:length]


def _canonical_sco_id(name: str | None, hashes: Mapping[str, str]) -> str:
    """Generate a deterministic STIX-2.1-shaped ``file--<uuid>`` identifier.

    The identifier depends solely on the normalized ``name`` and sorted
    ``hashes`` dictionary, so rebuilds and row-order shuffles stay identical.
    """
    canonical = json.dumps(
        {
            "type": "file",
            "name": name,
            "hashes": {k: hashes[k] for k in sorted(hashes)},
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return (
        f"file--{digest[0:8]}-{digest[8:12]}-5{digest[13:16]}-"
        f"a{digest[17:20]}-{digest[20:32]}"
    )


def _indicator_pattern(name: str | None, hashes: Mapping[str, str]) -> str | None:
    """Build the single STIX Indicator pattern matching Stage 4 priority rules.

    Mirrors ``pipeline/stage4_stix_mapping.py``:
    ``SHA-256 > SHA-1 > MD5 > SHA-512 > name``.
    """
    for algo in HASH_PATTERN_PRIORITY:
        value = hashes.get(algo)
        if value:
            if algo == "MD5":
                return f"[file:hashes.MD5 = '{value}']"
            return f"[file:hashes.'{algo}' = '{value}']"
    if name:
        escaped = name.replace("\\", "\\\\").replace("'", "\\'")
        return f"[file:name = '{escaped}']"
    return None


def _is_placeholder(value: str) -> bool:
    """Return True when a cell value represents an empty or placeholder entry."""
    return value.strip().casefold() in _PLACEHOLDER_VALUES


def classify_header(header: str) -> str:
    """Classify a table column header into a canonical extraction role.

    Returns one of: ``"certificate"``, ``"non_file_fingerprint"``, ``"name"``,
    ``"MD5"``, ``"SHA-1"``, ``"SHA-256"``, ``"SHA-512"``, ``"hash_generic"``,
    or ``"other"``.
    """
    cleaned = " ".join(header.strip().split())
    if not cleaned:
        return "other"
    if _CERT_HEADER_RE.search(cleaned):
        return "certificate"
    tokens = set(re.findall(r"[a-z0-9]+", cleaned.casefold()))
    if tokens & _NON_FILE_HEADER_TOKENS:
        return "non_file_fingerprint"
    if _SHA512_HEADER_RE.search(cleaned):
        return "SHA-512"
    if _SHA256_HEADER_RE.search(cleaned):
        return "SHA-256"
    if _SHA1_HEADER_RE.search(cleaned):
        return "SHA-1"
    if _MD5_HEADER_RE.search(cleaned):
        return "MD5"
    if _NAME_HEADER_RE.match(cleaned):
        return "name"
    if _GENERIC_HASH_HEADER_RE.match(cleaned):
        return "hash_generic"
    return "other"


def validate_hash_cell(
    raw_value: str,
    header_role: str,
) -> tuple[str | None, str | None, str | None, bool]:
    """Validate a hash cell strictly without fabricating missing characters.

    Returns ``(algorithm, normalized_hex, abstain_reason, was_wrapped)``.
    For empty or placeholder cells returns ``(None, None, None, False)``.
    """
    if _is_placeholder(raw_value):
        return None, None, None, False

    was_wrapped = "\n" in raw_value or "\r" in raw_value
    lowered = raw_value.casefold()
    if any(marker in lowered for marker in _TRUNCATION_MARKERS):
        reason = "wrapped_incomplete_hash" if was_wrapped else "truncated_hash_value"
        return None, None, reason, was_wrapped

    compact = _WS_RE.sub("", raw_value.strip())
    if not _HEX_RE.match(compact):
        return None, None, "invalid_hex_digest", was_wrapped

    detected_algo = HASH_ALGO_BY_LENGTH.get(len(compact))
    if detected_algo is None:
        reason = "wrapped_incomplete_hash" if was_wrapped else "invalid_hash_length"
        return None, None, reason, was_wrapped

    if header_role in ("MD5", "SHA-1", "SHA-256", "SHA-512") and detected_algo != header_role:
        return None, None, "header_algorithm_mismatch", was_wrapped

    return detected_algo, compact.lower(), None, was_wrapped


def normalize_name_cell(raw_value: str) -> tuple[str | None, bool]:
    """Normalize a filename cell while flagging multi-line wrapped names."""
    if _is_placeholder(raw_value):
        return None, False
    was_wrapped = "\n" in raw_value or "\r" in raw_value
    normalized = _WS_RE.sub("", raw_value.strip()) if was_wrapped else raw_value.strip()
    return (normalized or None), was_wrapped


@dataclass(frozen=True)
class CellProvenance:
    """Exact source provenance for a single table cell contributing to a file SCO."""

    source_file: str
    sheet_or_page: str
    row_index: int
    col_index: int
    header: str
    raw_written_form: str
    was_wrapped: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this cell provenance record to a JSON-compatible dict."""
        return {
            "source_file": self.source_file,
            "sheet_or_page": self.sheet_or_page,
            "row_index": self.row_index,
            "col_index": self.col_index,
            "header": self.header,
            "raw_written_form": self.raw_written_form,
            "was_wrapped": self.was_wrapped,
        }


@dataclass(frozen=True)
class TableRow:
    """Input representation of one table row from CSV, XLSX, or reliable PDF output."""

    row_id: str
    source_format: str
    source_file: str
    sheet_or_page: str
    row_index: int
    headers: tuple[str, ...]
    cells: tuple[str, ...]
    reliable_table: bool = True
    gold_group_expected: bool | None = None
    gold_expected_name: str | None = None
    gold_expected_hashes: dict[str, str] | None = None
    gold_expected_abstain_reason: str | None = None
    gold_is_certificate: bool = False
    referenced_by_indicator: bool = False
    note: str = ""

    def __post_init__(self) -> None:
        """Validate basic structural invariants for a table row."""
        if not self.row_id.strip():
            raise ValueError("row_id must be non-empty")
        if self.source_format not in SUPPORTED_FORMATS:
            raise ValueError(
                f"row {self.row_id}: unsupported source_format {self.source_format!r}; "
                f"expected one of {SUPPORTED_FORMATS}"
            )
        if len(self.headers) != len(self.cells):
            raise ValueError(
                f"row {self.row_id}: headers length ({len(self.headers)}) "
                f"!= cells length ({len(self.cells)})"
            )
        if self.row_index < 0:
            raise ValueError(f"row {self.row_id}: row_index must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this table row to a JSON-compatible dictionary."""
        return {
            "row_id": self.row_id,
            "source_format": self.source_format,
            "source_file": self.source_file,
            "sheet_or_page": self.sheet_or_page,
            "row_index": self.row_index,
            "headers": list(self.headers),
            "cells": list(self.cells),
            "reliable_table": self.reliable_table,
            "gold_group_expected": self.gold_group_expected,
            "gold_expected_name": self.gold_expected_name,
            "gold_expected_hashes": (
                dict(self.gold_expected_hashes)
                if self.gold_expected_hashes is not None
                else None
            ),
            "gold_expected_abstain_reason": self.gold_expected_abstain_reason,
            "gold_is_certificate": self.gold_is_certificate,
            "referenced_by_indicator": self.referenced_by_indicator,
            "note": self.note,
        }


@dataclass(frozen=True)
class FileObservable:
    """STIX 2.1 ``file`` SCO emitted by either baseline or grouped mode."""

    sco_id: str
    name: str | None
    hashes: dict[str, str]
    provenance: tuple[CellProvenance, ...]
    source_row_id: str
    mode: str

    def indicator_pattern(self) -> str | None:
        """Return the single Stage-4-style Indicator pattern for this SCO."""
        return _indicator_pattern(self.name, self.hashes)

    def to_stix_dict(self) -> dict[str, Any]:
        """Return a minimal STIX 2.1 ``file`` observable mapping."""
        obj: dict[str, Any] = {"type": "file", "spec_version": "2.1", "id": self.sco_id}
        if self.name is not None:
            obj["name"] = self.name
        if self.hashes:
            obj["hashes"] = {k: self.hashes[k] for k in sorted(self.hashes)}
        return obj

    def to_dict(self) -> dict[str, Any]:
        """Serialize this observable record including provenance."""
        return {
            "sco_id": self.sco_id,
            "type": "file",
            "name": self.name,
            "hashes": {k: self.hashes[k] for k in sorted(self.hashes)},
            "indicator_pattern": self.indicator_pattern(),
            "source_row_id": self.source_row_id,
            "mode": self.mode,
            "provenance": [p.to_dict() for p in self.provenance],
        }


@dataclass(frozen=True)
class RowDecision:
    """Baseline vs grouped evaluation decision for one table row."""

    row_id: str
    source_format: str
    action: str
    abstention_reason: str | None
    file_objects: tuple[FileObservable, ...]
    baseline_objects: tuple[FileObservable, ...]
    discarded_values: tuple[dict[str, Any], ...]
    orphan_refs: int
    rebuild_stable: bool
    gold_outcome: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this row decision to a JSON-compatible dictionary."""
        return {
            "row_id": self.row_id,
            "source_format": self.source_format,
            "action": self.action,
            "abstention_reason": self.abstention_reason,
            "file_objects": [o.to_dict() for o in self.file_objects],
            "baseline_objects": [o.to_dict() for o in self.baseline_objects],
            "discarded_values": list(self.discarded_values),
            "orphan_refs": self.orphan_refs,
            "rebuild_stable": self.rebuild_stable,
            "gold_outcome": self.gold_outcome,
        }


@dataclass(frozen=True)
class DatasetMetrics:
    """Aggregate offline evaluation metrics comparing baseline and grouped modes."""

    total_rows: int
    labelled_rows: int
    correct_groupings: int
    improper_groupings: int
    missed_groupings: int
    correct_separations: int
    certificate_exclusions: int
    missed_certificate_exclusions: int
    improper_certificate_merges: int
    duplicate_name_groups_checked: int
    duplicate_name_improper_merges: int
    baseline_file_object_count: int
    grouped_file_object_count: int
    object_reduction_count: int
    object_reduction_ratio: float | None
    baseline_ioc_values: int
    grouped_ioc_values: int
    ioc_recall_baseline: float | None
    ioc_recall_grouped: float | None
    ioc_recall_delta: float | None
    baseline_indicator_patterns: int
    grouped_indicator_patterns: int
    indicator_pattern_delta: int
    orphan_ref_count: int
    rebuild_unstable_count: int
    grouping_precision: float | None
    grouping_precision_status: str
    grouping_recall: float | None
    grouping_recall_status: str
    abstention_counts: dict[str, int]
    by_format: dict[str, dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        """Serialize aggregate metrics to a JSON-compatible dictionary."""
        return {
            "total_rows": self.total_rows,
            "labelled_rows": self.labelled_rows,
            "correct_groupings": self.correct_groupings,
            "improper_groupings": self.improper_groupings,
            "missed_groupings": self.missed_groupings,
            "correct_separations": self.correct_separations,
            "certificate_exclusions": self.certificate_exclusions,
            "missed_certificate_exclusions": self.missed_certificate_exclusions,
            "improper_certificate_merges": self.improper_certificate_merges,
            "duplicate_name_groups_checked": self.duplicate_name_groups_checked,
            "duplicate_name_improper_merges": self.duplicate_name_improper_merges,
            "baseline_file_object_count": self.baseline_file_object_count,
            "grouped_file_object_count": self.grouped_file_object_count,
            "object_reduction_count": self.object_reduction_count,
            "object_reduction_ratio": self.object_reduction_ratio,
            "baseline_ioc_values": self.baseline_ioc_values,
            "grouped_ioc_values": self.grouped_ioc_values,
            "ioc_recall_baseline": self.ioc_recall_baseline,
            "ioc_recall_grouped": self.ioc_recall_grouped,
            "ioc_recall_delta": self.ioc_recall_delta,
            "baseline_indicator_patterns": self.baseline_indicator_patterns,
            "grouped_indicator_patterns": self.grouped_indicator_patterns,
            "indicator_pattern_delta": self.indicator_pattern_delta,
            "orphan_ref_count": self.orphan_ref_count,
            "rebuild_unstable_count": self.rebuild_unstable_count,
            "grouping_precision": self.grouping_precision,
            "grouping_precision_status": self.grouping_precision_status,
            "grouping_recall": self.grouping_recall,
            "grouping_recall_status": self.grouping_recall_status,
            "abstention_counts": dict(self.abstention_counts),
            "by_format": dict(self.by_format),
        }


@dataclass(frozen=True)
class EvaluationReport:
    """Complete serializable output of an offline table file/hash evaluation run."""

    schema_version: str
    evaluator_version: str
    dataset_name: str
    dataset_source: str
    seed: int
    real_pipeline_executed: bool
    adr_0060_note: str
    limitations: tuple[str, ...]
    metrics: DatasetMetrics
    decisions: tuple[RowDecision, ...]
    shuffled_order_stable: bool
    metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "dataset_name": self.dataset_name,
            "dataset_source": self.dataset_source,
            "seed": self.seed,
            "real_pipeline_executed": self.real_pipeline_executed,
            "adr_0060_note": self.adr_0060_note,
            "limitations": list(self.limitations),
            "metrics": self.metrics.to_dict(),
            "decisions": [d.to_dict() for d in self.decisions],
            "shuffled_order_stable": self.shuffled_order_stable,
            "metadata": dict(self.metadata),
        }


def _safe_ratio(numerator: int, denominator: int) -> tuple[float | None, str]:
    """Return ``(numerator / denominator, 'measured')`` or ``(None, 'not_measurable')``."""
    if denominator <= 0:
        return None, "not_measurable"
    return round(numerator / denominator, 6), "measured"


def _row_baseline_and_parsed(
    row: TableRow,
) -> tuple[
    list[tuple[str, CellProvenance]],
    list[tuple[str, str, CellProvenance]],
    list[dict[str, Any]],
    list[str],
    list[FileObservable],
    bool,
]:
    """Parse one row into names, validated hashes, discards, abstentions, and baseline SCOs."""
    names: list[tuple[str, CellProvenance]] = []
    hashes: list[tuple[str, str, CellProvenance]] = []
    discards: list[dict[str, Any]] = []
    abstentions: list[str] = []
    baseline_objects: list[FileObservable] = []
    has_cert_cell = False

    for col_index, (header, raw_cell) in enumerate(zip(row.headers, row.cells, strict=True)):
        role = classify_header(header)
        if _is_placeholder(raw_cell):
            continue

        if role == "certificate":
            has_cert_cell = True
            discards.append(
                {
                    "col_index": col_index,
                    "header": header,
                    "raw_written_form": raw_cell,
                    "reason": "certificate_thumbprint_excluded",
                }
            )
            continue

        if role == "non_file_fingerprint":
            discards.append(
                {
                    "col_index": col_index,
                    "header": header,
                    "raw_written_form": raw_cell,
                    "reason": "non_file_fingerprint_excluded",
                }
            )
            continue

        if role == "name":
            norm_name, was_wrapped = normalize_name_cell(raw_cell)
            if norm_name is None:
                continue
            prov = CellProvenance(
                source_file=row.source_file,
                sheet_or_page=row.sheet_or_page,
                row_index=row.row_index,
                col_index=col_index,
                header=header,
                raw_written_form=raw_cell,
                was_wrapped=was_wrapped,
            )
            names.append((norm_name, prov))
            baseline_objects.append(
                FileObservable(
                    sco_id=_canonical_sco_id(norm_name, {}),
                    name=norm_name,
                    hashes={},
                    provenance=(prov,),
                    source_row_id=row.row_id,
                    mode="baseline",
                )
            )
            continue

        if role in ("MD5", "SHA-1", "SHA-256", "SHA-512", "hash_generic"):
            algo, norm_hex, reason, was_wrapped = validate_hash_cell(raw_cell, role)
            if reason is not None:
                abstentions.append(reason)
                discards.append(
                    {
                        "col_index": col_index,
                        "header": header,
                        "raw_written_form": raw_cell,
                        "reason": reason,
                    }
                )
                continue
            if algo is None or norm_hex is None:
                continue
            prov = CellProvenance(
                source_file=row.source_file,
                sheet_or_page=row.sheet_or_page,
                row_index=row.row_index,
                col_index=col_index,
                header=header,
                raw_written_form=raw_cell,
                was_wrapped=was_wrapped,
            )
            hashes.append((algo, norm_hex, prov))
            baseline_objects.append(
                FileObservable(
                    sco_id=_canonical_sco_id(None, {algo: norm_hex}),
                    name=None,
                    hashes={algo: norm_hex},
                    provenance=(prov,),
                    source_row_id=row.row_id,
                    mode="baseline",
                )
            )

    return names, hashes, discards, abstentions, baseline_objects, has_cert_cell


def _separate_objects(
    row: TableRow,
    names: Sequence[tuple[str, CellProvenance]],
    hashes: Sequence[tuple[str, str, CellProvenance]],
) -> tuple[FileObservable, ...]:
    """Emit separate STIX ``file`` SCOs for each parsed name and hash value."""
    objects: list[FileObservable] = []
    for norm_name, prov in names:
        objects.append(
            FileObservable(
                sco_id=_canonical_sco_id(norm_name, {}),
                name=norm_name,
                hashes={},
                provenance=(prov,),
                source_row_id=row.row_id,
                mode="grouped",
            )
        )
    for algo, norm_hex, prov in hashes:
        objects.append(
            FileObservable(
                sco_id=_canonical_sco_id(None, {algo: norm_hex}),
                name=None,
                hashes={algo: norm_hex},
                provenance=(prov,),
                source_row_id=row.row_id,
                mode="grouped",
            )
        )
    return tuple(objects)


def _evaluate_gold_outcome(
    row: TableRow,
    action: str,
    file_objects: Sequence[FileObservable],
) -> str:
    """Compare one row's decision against its optional gold expectation."""
    if row.gold_is_certificate:
        if action == "excluded_certificate":
            return "correct_certificate_exclusion"
        if action == "grouped":
            return "improper_certificate_merge"
        return "missed_certificate_exclusion"

    if row.gold_group_expected is None:
        return "unlabelled"

    if row.gold_group_expected:
        if action != "grouped":
            return "missed_group"
        if len(file_objects) != 1:
            return "improper_group"
        sco = file_objects[0]
        if row.gold_expected_name is not None and sco.name != row.gold_expected_name:
            return "improper_group"
        if row.gold_expected_hashes is not None:
            expected_lower = {k: v.lower() for k, v in row.gold_expected_hashes.items()}
            if {k: v.lower() for k, v in sco.hashes.items()} != expected_lower:
                return "improper_group"
        return "correct_group"

    if action == "grouped":
        return "improper_group"
    return "correct_separate"


def _compute_row_decision(row: TableRow) -> RowDecision:
    """Evaluate grouping vs separation for a single table row."""
    names, hashes, discards, abstentions, baseline_objects, has_cert_cell = _row_baseline_and_parsed(row)

    # Pure certificate rows (#1379 boundary) are excluded completely.
    if has_cert_cell and not names and not hashes:
        action = "excluded_certificate"
        reason: str | None = "certificate_thumbprint_excluded"
        file_objects: tuple[FileObservable, ...] = ()
    elif not row.reliable_table:
        action = "abstained"
        reason = "unreliable_table_layout"
        file_objects = _separate_objects(row, names, hashes)
    else:
        distinct_names = {n for n, _ in names}
        hashes_by_algo: dict[str, set[str]] = defaultdict(set)
        for algo, digest, _ in hashes:
            hashes_by_algo[algo].add(digest)
        conflicting_algos = [algo for algo, vals in hashes_by_algo.items() if len(vals) > 1]

        if len(distinct_names) > 1:
            abstentions.append("contradictory_name_columns")
        if conflicting_algos:
            abstentions.append("conflicting_same_algo_hash")

        if abstentions:
            action = "abstained"
            reason = abstentions[0]
            file_objects = _separate_objects(row, names, hashes)
        elif (names and hashes) or len(hashes) > 1:
            chosen_name = names[0][0] if names else None
            merged_hashes = {algo: digest for algo, digest, _ in hashes}
            prov_items = tuple(p for _, p in names) + tuple(p for _, _, p in hashes)
            sco = FileObservable(
                sco_id=_canonical_sco_id(chosen_name, merged_hashes),
                name=chosen_name,
                hashes=merged_hashes,
                provenance=prov_items,
                source_row_id=row.row_id,
                mode="grouped",
            )
            action = "grouped"
            reason = None
            file_objects = (sco,)
        else:
            action = "kept_separate"
            reason = None
            file_objects = _separate_objects(row, names, hashes)

    # Verify every baseline object value remains reachable on at least one grouped SCO
    # (orphan ref check for Indicator/relationship remapping).
    orphan_refs = 0
    if row.referenced_by_indicator and file_objects:
        emitted_ids = {o.sco_id for o in file_objects}
        for base_obj in baseline_objects:
            target = next(
                (
                    o.sco_id
                    for o in file_objects
                    if (base_obj.name is not None and o.name == base_obj.name)
                    or any(o.hashes.get(k) == v for k, v in base_obj.hashes.items())
                ),
                None,
            )
            if target is None or target not in emitted_ids:
                orphan_refs += 1

    gold_outcome = _evaluate_gold_outcome(row, action, file_objects)
    return RowDecision(
        row_id=row.row_id,
        source_format=row.source_format,
        action=action,
        abstention_reason=reason,
        file_objects=file_objects,
        baseline_objects=tuple(baseline_objects),
        discarded_values=tuple(discards),
        orphan_refs=orphan_refs,
        rebuild_stable=True,
        gold_outcome=gold_outcome,
    )


def evaluate_row(row: TableRow) -> RowDecision:
    """Evaluate one table row and verify deterministic rebuild stability."""
    first = _compute_row_decision(row)
    second = _compute_row_decision(row)
    stable = (
        first.action == second.action
        and first.abstention_reason == second.abstention_reason
        and tuple(o.sco_id for o in first.file_objects) == tuple(o.sco_id for o in second.file_objects)
    )
    if stable:
        return first
    return RowDecision(
        row_id=first.row_id,
        source_format=first.source_format,
        action=first.action,
        abstention_reason=first.abstention_reason,
        file_objects=first.file_objects,
        baseline_objects=first.baseline_objects,
        discarded_values=first.discarded_values,
        orphan_refs=first.orphan_refs,
        rebuild_stable=False,
        gold_outcome=first.gold_outcome,
    )


def _count_distinct_ioc_values(objects: Sequence[FileObservable]) -> int:
    """Count distinct observable values (names and algorithm:digest pairs) across SCOs."""
    seen: set[tuple[str, str]] = set()
    for obj in objects:
        if obj.name is not None:
            seen.add(("name", obj.name))
        for algo, digest in obj.hashes.items():
            seen.add((algo, digest))
    return len(seen)


def _count_distinct_row_ioc_values(row: TableRow) -> int:
    """Count valid non-certificate, non-fingerprint observable values present in a row."""
    names, hashes, _discards, _abstentions, _base, _has_cert = _row_baseline_and_parsed(row)
    seen: set[tuple[str, str]] = set()
    for norm_name, _ in names:
        seen.add(("name", norm_name))
    for algo, digest, _ in hashes:
        seen.add((algo, digest))
    return len(seen)


def _check_duplicate_name_isolation(decisions: Sequence[RowDecision]) -> tuple[int, int]:
    """Verify distinct rows sharing a filename with different hashes never merge SCO IDs."""
    grouped_by_name: dict[str, list[FileObservable]] = defaultdict(list)
    for decision in decisions:
        for obj in decision.file_objects:
            if obj.name is not None and obj.hashes:
                grouped_by_name[obj.name.casefold()].append(obj)

    checked = 0
    improper_merges = 0
    for objs in grouped_by_name.values():
        if len(objs) < 2:
            continue
        checked += 1
        for i in range(len(objs)):
            for j in range(i + 1, len(objs)):
                left, right = objs[i], objs[j]
                if left.hashes != right.hashes and left.sco_id == right.sco_id:
                    improper_merges += 1
    return checked, improper_merges


def build_synthetic_table_fixtures() -> list[TableRow]:
    """Return the bundled deterministic synthetic evaluation dataset (20 rows).

    Covers CSV, XLSX-like grids, and PDF-like reliable tables plus edge cases:
    complete rows, missing hashes, duplicate filenames with different hashes,
    wrapped complete and truncated hashes (#1375), header/algorithm mismatch,
    conflicting same-algorithm columns, contradictory name columns, unreliable
    PDF layout, X.509 certificate thumbprint exclusions (#1379), non-file
    fingerprint exclusions (``imphash``), invalid hex, hash-only rows, generic
    ``Hash`` headers, and SHA-512 rows.
    """
    md5_a = _synthetic_hex("dropper-a-md5", 32)
    sha1_a = _synthetic_hex("dropper-a-sha1", 40)
    sha256_a = _synthetic_hex("dropper-a-sha256", 64)
    sha512_a = _synthetic_hex("dropper-a-sha512", 128)

    md5_b = _synthetic_hex("svchost-b-md5", 32)
    sha256_b = _synthetic_hex("svchost-b-sha256", 64)
    md5_c = _synthetic_hex("svchost-c-md5", 32)
    sha256_c = _synthetic_hex("svchost-c-sha256", 64)

    md5_pdf = _synthetic_hex("pdf-loader-md5", 32)
    sha256_pdf = _synthetic_hex("pdf-loader-sha256", 64)
    sha256_wrap = _synthetic_hex("pdf-wrap-sha256", 64)
    sha256_wrap_cell = f"{sha256_wrap[:32]}\n{sha256_wrap[32:]}"
    sha256_trunc_cell = f"{sha256_wrap[:24]}\n{sha256_wrap[24:48]}..."

    sha256_alt = _synthetic_hex("conflict-alt-sha256", 64)
    sha256_cert_row = _synthetic_hex("signed-bin-sha256", 64)
    cert_sha1 = _synthetic_hex("x509-cert-sha1", 40)
    cert_sha256 = _synthetic_hex("x509-cert-sha256", 64)
    imphash_dummy = _synthetic_hex("imphash-dummy", 32)
    md5_hash_only = _synthetic_hex("hash-only-md5", 32)
    sha256_hash_only = _synthetic_hex("hash-only-sha256", 64)
    sha256_generic = _synthetic_hex("generic-col-sha256", 64)
    md5_mismatch_as_sha256 = _synthetic_hex("mismatch-sha256", 64)
    md5_unrel = _synthetic_hex("unrel-md5", 32)
    sha256_unrel = _synthetic_hex("unrel-sha256", 64)

    return [
        TableRow(
            row_id="csv_complete_01",
            source_format="csv",
            source_file="ioc_appendix.csv",
            sheet_or_page="sheet1",
            row_index=1,
            headers=("Name", "MD5", "SHA-256"),
            cells=("dropper.exe", md5_a, sha256_a),
            gold_group_expected=True,
            gold_expected_name="dropper.exe",
            gold_expected_hashes={"MD5": md5_a, "SHA-256": sha256_a},
            referenced_by_indicator=True,
            note="Complete unambiguous CSV row.",
        ),
        TableRow(
            row_id="xlsx_complete_02",
            source_format="xlsx",
            source_file="indicators.xlsx",
            sheet_or_page="Files",
            row_index=2,
            headers=("Filename", "MD5", "SHA-1", "SHA-256"),
            cells=("dropper.dll", md5_a.upper(), sha1_a.upper(), sha256_a.upper()),
            gold_group_expected=True,
            gold_expected_name="dropper.dll",
            gold_expected_hashes={"MD5": md5_a, "SHA-1": sha1_a, "SHA-256": sha256_a},
            referenced_by_indicator=True,
            note="Complete XLSX row with uppercase digests.",
        ),
        TableRow(
            row_id="pdf_complete_03",
            source_format="pdf",
            source_file="advisory.pdf",
            sheet_or_page="page_4",
            row_index=1,
            headers=("File Name", "SHA256", "MD5"),
            cells=("loader.bin", sha256_pdf, md5_pdf),
            gold_group_expected=True,
            gold_expected_name="loader.bin",
            gold_expected_hashes={"SHA-256": sha256_pdf, "MD5": md5_pdf},
            referenced_by_indicator=True,
            note="Reliable PDF table row with reordered columns.",
        ),
        TableRow(
            row_id="csv_missing_hash_04",
            source_format="csv",
            source_file="ioc_appendix.csv",
            sheet_or_page="sheet1",
            row_index=2,
            headers=("Name", "MD5", "SHA-256"),
            cells=("beacon.exe", "N/A", sha256_a),
            gold_group_expected=True,
            gold_expected_name="beacon.exe",
            gold_expected_hashes={"SHA-256": sha256_a},
            referenced_by_indicator=True,
            note="Missing MD5 cell must stay absent and never be fabricated.",
        ),
        TableRow(
            row_id="csv_only_name_05",
            source_format="csv",
            source_file="ioc_appendix.csv",
            sheet_or_page="sheet1",
            row_index=3,
            headers=("Name", "MD5", "SHA-256"),
            cells=("config.dat", "", ""),
            gold_group_expected=False,
            referenced_by_indicator=True,
            note="Filename-only row stays a single named file SCO.",
        ),
        TableRow(
            row_id="xlsx_dup_name_a_06",
            source_format="xlsx",
            source_file="indicators.xlsx",
            sheet_or_page="Files",
            row_index=3,
            headers=("Filename", "MD5", "SHA-256"),
            cells=("svchost.exe", md5_b, sha256_b),
            gold_group_expected=True,
            gold_expected_name="svchost.exe",
            gold_expected_hashes={"MD5": md5_b, "SHA-256": sha256_b},
            referenced_by_indicator=True,
            note="First svchost.exe row with hash set B.",
        ),
        TableRow(
            row_id="xlsx_dup_name_b_07",
            source_format="xlsx",
            source_file="indicators.xlsx",
            sheet_or_page="Files",
            row_index=4,
            headers=("Filename", "MD5", "SHA-256"),
            cells=("svchost.exe", md5_c, sha256_c),
            gold_group_expected=True,
            gold_expected_name="svchost.exe",
            gold_expected_hashes={"MD5": md5_c, "SHA-256": sha256_c},
            referenced_by_indicator=True,
            note="Second svchost.exe row with different hash set C; must not merge with row 06.",
        ),
        TableRow(
            row_id="pdf_wrapped_complete_08",
            source_format="pdf",
            source_file="advisory.pdf",
            sheet_or_page="page_5",
            row_index=1,
            headers=("File Name", "SHA-256"),
            cells=("agent.dll", sha256_wrap_cell),
            gold_group_expected=True,
            gold_expected_name="agent.dll",
            gold_expected_hashes={"SHA-256": sha256_wrap},
            referenced_by_indicator=True,
            note="Complete 64-hex SHA-256 wrapped cleanly across two PDF lines (#1375).",
        ),
        TableRow(
            row_id="pdf_wrapped_truncated_09",
            source_format="pdf",
            source_file="advisory.pdf",
            sheet_or_page="page_5",
            row_index=2,
            headers=("File Name", "SHA-256"),
            cells=("partial.dll", sha256_trunc_cell),
            gold_group_expected=False,
            gold_expected_abstain_reason="wrapped_incomplete_hash",
            referenced_by_indicator=True,
            note="Truncated wrapped SHA-256 must abstain without fabricating missing hex.",
        ),
        TableRow(
            row_id="csv_header_algo_mismatch_10",
            source_format="csv",
            source_file="ioc_appendix.csv",
            sheet_or_page="sheet1",
            row_index=4,
            headers=("Name", "MD5"),
            cells=("mislabelled.exe", md5_mismatch_as_sha256),
            gold_group_expected=False,
            gold_expected_abstain_reason="header_algorithm_mismatch",
            referenced_by_indicator=True,
            note="64-hex SHA-256 digest under an MD5 header must abstain.",
        ),
        TableRow(
            row_id="xlsx_conflicting_same_algo_11",
            source_format="xlsx",
            source_file="indicators.xlsx",
            sheet_or_page="Files",
            row_index=5,
            headers=("Filename", "SHA-256", "SHA-256"),
            cells=("conflict.exe", sha256_a, sha256_alt),
            gold_group_expected=False,
            gold_expected_abstain_reason="conflicting_same_algo_hash",
            referenced_by_indicator=True,
            note="Two different SHA-256 digests in one row must abstain and stay separate.",
        ),
        TableRow(
            row_id="csv_contradictory_names_12",
            source_format="csv",
            source_file="ioc_appendix.csv",
            sheet_or_page="sheet1",
            row_index=5,
            headers=("Filename", "Name", "SHA-256"),
            cells=("alpha.exe", "beta.exe", sha256_a),
            gold_group_expected=False,
            gold_expected_abstain_reason="contradictory_name_columns",
            referenced_by_indicator=True,
            note="Two distinct filenames in one row must abstain and stay separate.",
        ),
        TableRow(
            row_id="pdf_unreliable_table_13",
            source_format="pdf",
            source_file="scanned.pdf",
            sheet_or_page="page_2",
            row_index=1,
            headers=("File Name", "MD5", "SHA-256"),
            cells=("merged_layout.exe", md5_unrel, sha256_unrel),
            reliable_table=False,
            gold_group_expected=False,
            gold_expected_abstain_reason="unreliable_table_layout",
            referenced_by_indicator=True,
            note="Unreliable PDF table extraction must keep values separate.",
        ),
        TableRow(
            row_id="csv_cert_thumbprint_only_14",
            source_format="csv",
            source_file="certs.csv",
            sheet_or_page="sheet1",
            row_index=1,
            headers=("Subject", "Certificate Thumbprint", "X.509 SHA-256"),
            cells=("Example Code Signing CA", cert_sha1, cert_sha256),
            gold_is_certificate=True,
            gold_expected_abstain_reason="certificate_thumbprint_excluded",
            note="Standalone X.509 certificate row must be excluded (#1379 boundary).",
        ),
        TableRow(
            row_id="xlsx_file_with_cert_col_15",
            source_format="xlsx",
            source_file="indicators.xlsx",
            sheet_or_page="Signed",
            row_index=1,
            headers=("Filename", "SHA-256", "X.509 Thumbprint"),
            cells=("signed_loader.exe", sha256_cert_row, cert_sha1),
            gold_group_expected=True,
            gold_expected_name="signed_loader.exe",
            gold_expected_hashes={"SHA-256": sha256_cert_row},
            referenced_by_indicator=True,
            note="File hash is grouped while X.509 thumbprint column is excluded (#1379).",
        ),
        TableRow(
            row_id="csv_non_file_imphash_16",
            source_format="csv",
            source_file="ioc_appendix.csv",
            sheet_or_page="sheet1",
            row_index=6,
            headers=("Name", "MD5", "Imphash"),
            cells=("packed.exe", md5_a, imphash_dummy),
            gold_group_expected=True,
            gold_expected_name="packed.exe",
            gold_expected_hashes={"MD5": md5_a},
            referenced_by_indicator=True,
            note="Non-file fingerprint (imphash) is excluded from file.hashes.",
        ),
        TableRow(
            row_id="csv_invalid_hex_17",
            source_format="csv",
            source_file="ioc_appendix.csv",
            sheet_or_page="sheet1",
            row_index=7,
            headers=("Name", "MD5"),
            cells=("typo.exe", "zzzz" + md5_a[4:]),
            gold_group_expected=False,
            gold_expected_abstain_reason="invalid_hex_digest",
            referenced_by_indicator=True,
            note="Non-hex characters in hash cell must abstain and not produce a bogus hash.",
        ),
        TableRow(
            row_id="pdf_hash_only_multi_18",
            source_format="pdf",
            source_file="advisory.pdf",
            sheet_or_page="page_6",
            row_index=1,
            headers=("MD5", "SHA-256"),
            cells=(md5_hash_only, sha256_hash_only),
            gold_group_expected=True,
            gold_expected_name=None,
            gold_expected_hashes={"MD5": md5_hash_only, "SHA-256": sha256_hash_only},
            referenced_by_indicator=True,
            note="Hash-only table row groups both digests on one file SCO.",
        ),
        TableRow(
            row_id="csv_generic_hash_col_19",
            source_format="csv",
            source_file="ioc_appendix.csv",
            sheet_or_page="sheet1",
            row_index=8,
            headers=("Filename", "Hash"),
            cells=("helper.bin", sha256_generic),
            gold_group_expected=True,
            gold_expected_name="helper.bin",
            gold_expected_hashes={"SHA-256": sha256_generic},
            referenced_by_indicator=True,
            note="Generic Hash header resolves algorithm by exact hex length.",
        ),
        TableRow(
            row_id="xlsx_sha512_row_20",
            source_format="xlsx",
            source_file="indicators.xlsx",
            sheet_or_page="Files",
            row_index=6,
            headers=("Filename", "SHA-512"),
            cells=("archive.tar", sha512_a),
            gold_group_expected=True,
            gold_expected_name="archive.tar",
            gold_expected_hashes={"SHA-512": sha512_a},
            referenced_by_indicator=True,
            note="Complete row with 128-hex SHA-512 digest.",
        ),
    ]


def _parse_optional_bool(value: Any, field: str, row_id: str) -> bool | None:
    """Validate an optional boolean field from JSON input."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise ValueError(f"row {row_id}: {field} must be a boolean or null")


def load_table_eval_input(path: str | Path) -> tuple[str, list[TableRow], dict[str, Any]]:
    """Load and validate table rows from a JSON evaluation payload.

    Expected shape::

        {
          "dataset_name": "optional-name",
          "metadata": {},
          "rows": [
            {
              "row_id": "r1",
              "source_format": "csv",
              "source_file": "table.csv",
              "sheet_or_page": "sheet1",
              "row_index": 1,
              "headers": ["Name", "MD5", "SHA-256"],
              "cells": ["sample.exe", "...", "..."]
            }
          ]
        }
    """
    raw_text = Path(path).read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    if not isinstance(payload, Mapping):
        raise ValueError("input JSON root must be an object")

    raw_rows = payload.get("rows")
    if not isinstance(raw_rows, list):
        raise ValueError("input JSON must contain a 'rows' list")

    dataset_name = str(payload.get("dataset_name") or Path(path).stem)
    raw_meta = payload.get("metadata")
    metadata: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}

    rows: list[TableRow] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw_rows):
        if not isinstance(entry, Mapping):
            raise ValueError(f"rows[{idx}] must be an object")
        row_id = str(entry.get("row_id") or "").strip()
        if not row_id:
            raise ValueError(f"rows[{idx}].row_id must be a non-empty string")
        if row_id in seen_ids:
            raise ValueError(f"duplicate row_id: {row_id!r}")
        seen_ids.add(row_id)

        headers = entry.get("headers")
        cells = entry.get("cells")
        if not isinstance(headers, list) or not all(isinstance(h, str) for h in headers):
            raise ValueError(f"row {row_id}: headers must be a list of strings")
        if not isinstance(cells, list) or not all(isinstance(c, str) for c in cells):
            raise ValueError(f"row {row_id}: cells must be a list of strings")

        row_index = entry.get("row_index", idx)
        if isinstance(row_index, bool) or not isinstance(row_index, int):
            raise ValueError(f"row {row_id}: row_index must be an integer")

        gold_hashes = entry.get("gold_expected_hashes")
        parsed_gold_hashes: dict[str, str] | None = None
        if gold_hashes is not None:
            if not isinstance(gold_hashes, Mapping) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in gold_hashes.items()
            ):
                raise ValueError(f"row {row_id}: gold_expected_hashes must map strings to strings")
            parsed_gold_hashes = dict(gold_hashes)

        reliable_val = _parse_optional_bool(entry.get("reliable_table", True), "reliable_table", row_id)
        is_cert_val = _parse_optional_bool(
            entry.get("gold_is_certificate", False),
            "gold_is_certificate",
            row_id,
        )
        ref_val = _parse_optional_bool(
            entry.get("referenced_by_indicator", False),
            "referenced_by_indicator",
            row_id,
        )

        rows.append(
            TableRow(
                row_id=row_id,
                source_format=str(entry.get("source_format") or ""),
                source_file=str(entry.get("source_file") or ""),
                sheet_or_page=str(entry.get("sheet_or_page") or ""),
                row_index=row_index,
                headers=tuple(headers),
                cells=tuple(cells),
                reliable_table=True if reliable_val is None else reliable_val,
                gold_group_expected=_parse_optional_bool(
                    entry.get("gold_group_expected"),
                    "gold_group_expected",
                    row_id,
                ),
                gold_expected_name=(
                    str(entry["gold_expected_name"])
                    if entry.get("gold_expected_name") is not None
                    else None
                ),
                gold_expected_hashes=parsed_gold_hashes,
                gold_expected_abstain_reason=(
                    str(entry["gold_expected_abstain_reason"])
                    if entry.get("gold_expected_abstain_reason") is not None
                    else None
                ),
                gold_is_certificate=False if is_cert_val is None else is_cert_val,
                referenced_by_indicator=False if ref_val is None else ref_val,
                note=str(entry.get("note") or ""),
            )
        )
    return dataset_name, rows, metadata


def _aggregate_metrics(
    rows: Sequence[TableRow],
    decisions: Sequence[RowDecision],
) -> DatasetMetrics:
    """Compute aggregate and per-format evaluation metrics from row decisions."""
    outcome_counts = Counter(d.gold_outcome for d in decisions)
    abstention_counts = Counter(
        d.abstention_reason for d in decisions if d.abstention_reason is not None
    )

    correct_groupings = outcome_counts["correct_group"]
    improper_groupings = outcome_counts["improper_group"] + outcome_counts["improper_certificate_merge"]
    missed_groupings = outcome_counts["missed_group"]
    correct_separations = outcome_counts["correct_separate"]
    certificate_exclusions = outcome_counts["correct_certificate_exclusion"]
    missed_cert = outcome_counts["missed_certificate_exclusion"]
    improper_cert_merges = outcome_counts["improper_certificate_merge"]
    labelled_rows = sum(1 for d in decisions if d.gold_outcome != "unlabelled")

    baseline_obj_count = sum(len(d.baseline_objects) for d in decisions)
    grouped_obj_count = sum(len(d.file_objects) for d in decisions)
    reduction_count = baseline_obj_count - grouped_obj_count
    reduction_ratio, _ = _safe_ratio(reduction_count, baseline_obj_count)

    total_row_iocs = sum(_count_distinct_row_ioc_values(r) for r in rows)
    baseline_ioc_values = sum(_count_distinct_ioc_values(d.baseline_objects) for d in decisions)
    grouped_ioc_values = sum(_count_distinct_ioc_values(d.file_objects) for d in decisions)
    recall_baseline, _ = _safe_ratio(baseline_ioc_values, total_row_iocs)
    recall_grouped, _ = _safe_ratio(grouped_ioc_values, total_row_iocs)
    recall_delta = (
        round(recall_grouped - recall_baseline, 6)
        if recall_grouped is not None and recall_baseline is not None
        else None
    )

    baseline_patterns = sum(
        1 for d in decisions for o in d.baseline_objects if o.indicator_pattern() is not None
    )
    grouped_patterns = sum(
        1 for d in decisions for o in d.file_objects if o.indicator_pattern() is not None
    )

    orphan_ref_count = sum(d.orphan_refs for d in decisions)
    rebuild_unstable_count = sum(1 for d in decisions if not d.rebuild_stable)
    dup_checked, dup_improper = _check_duplicate_name_isolation(decisions)

    prec, prec_status = _safe_ratio(correct_groupings, correct_groupings + improper_groupings)
    rec, rec_status = _safe_ratio(correct_groupings, correct_groupings + missed_groupings)

    by_format: dict[str, dict[str, Any]] = {}
    for fmt in SUPPORTED_FORMATS:
        fmt_decisions = [d for d in decisions if d.source_format == fmt]
        if not fmt_decisions:
            continue
        fmt_outcomes = Counter(d.gold_outcome for d in fmt_decisions)
        by_format[fmt] = {
            "rows": len(fmt_decisions),
            "correct_groupings": fmt_outcomes["correct_group"],
            "improper_groupings": (
                fmt_outcomes["improper_group"] + fmt_outcomes["improper_certificate_merge"]
            ),
            "missed_groupings": fmt_outcomes["missed_group"],
            "correct_separations": fmt_outcomes["correct_separate"],
            "certificate_exclusions": fmt_outcomes["correct_certificate_exclusion"],
            "baseline_file_objects": sum(len(d.baseline_objects) for d in fmt_decisions),
            "grouped_file_objects": sum(len(d.file_objects) for d in fmt_decisions),
        }

    return DatasetMetrics(
        total_rows=len(rows),
        labelled_rows=labelled_rows,
        correct_groupings=correct_groupings,
        improper_groupings=improper_groupings,
        missed_groupings=missed_groupings,
        correct_separations=correct_separations,
        certificate_exclusions=certificate_exclusions,
        missed_certificate_exclusions=missed_cert,
        improper_certificate_merges=improper_cert_merges,
        duplicate_name_groups_checked=dup_checked,
        duplicate_name_improper_merges=dup_improper,
        baseline_file_object_count=baseline_obj_count,
        grouped_file_object_count=grouped_obj_count,
        object_reduction_count=reduction_count,
        object_reduction_ratio=reduction_ratio,
        baseline_ioc_values=baseline_ioc_values,
        grouped_ioc_values=grouped_ioc_values,
        ioc_recall_baseline=recall_baseline,
        ioc_recall_grouped=recall_grouped,
        ioc_recall_delta=recall_delta,
        baseline_indicator_patterns=baseline_patterns,
        grouped_indicator_patterns=grouped_patterns,
        indicator_pattern_delta=grouped_patterns - baseline_patterns,
        orphan_ref_count=orphan_ref_count,
        rebuild_unstable_count=rebuild_unstable_count,
        grouping_precision=prec,
        grouping_precision_status=prec_status,
        grouping_recall=rec,
        grouping_recall_status=rec_status,
        abstention_counts=dict(sorted(abstention_counts.items())),
        by_format=by_format,
    )


def evaluate_rows(
    rows: Sequence[TableRow],
    *,
    dataset_name: str = DEFAULT_DATASET_NAME,
    dataset_source: str = SOURCE_SYNTHETIC,
    seed: int = 13,
    metadata: Mapping[str, Any] | None = None,
) -> EvaluationReport:
    """Evaluate a sequence of table rows with rebuild and row-order invariance checks."""
    decisions = tuple(evaluate_row(row) for row in rows)
    metrics = _aggregate_metrics(rows, decisions)

    # Check deterministic row-order stability using a seeded shuffle.
    rng = random.Random(seed)  # noqa: S311 - deterministic shuffle check for offline evaluation
    shuffled_rows = list(rows)
    rng.shuffle(shuffled_rows)
    shuffled_map = {d.row_id: d for d in (evaluate_row(r) for r in shuffled_rows)}
    shuffled_stable = all(
        d.action == shuffled_map[d.row_id].action
        and d.abstention_reason == shuffled_map[d.row_id].abstention_reason
        and tuple(o.sco_id for o in d.file_objects)
        == tuple(o.sco_id for o in shuffled_map[d.row_id].file_objects)
        for d in decisions
    )

    return EvaluationReport(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        dataset_name=dataset_name,
        dataset_source=dataset_source,
        seed=seed,
        real_pipeline_executed=False,
        adr_0060_note=ADR_0060_NOTE,
        limitations=DEFAULT_LIMITATIONS,
        metrics=metrics,
        decisions=decisions,
        shuffled_order_stable=shuffled_stable,
        metadata=dict(metadata or {}),
    )


def evaluate_table_file_hash(
    input_path: str | Path | None = None,
    *,
    seed: int = 13,
) -> EvaluationReport:
    """Run the offline table file/hash evaluation harness from JSON or synthetic fixtures."""
    if input_path is None:
        return evaluate_rows(
            build_synthetic_table_fixtures(),
            dataset_name=DEFAULT_DATASET_NAME,
            dataset_source=SOURCE_SYNTHETIC,
            seed=seed,
        )
    dataset_name, rows, metadata = load_table_eval_input(input_path)
    return evaluate_rows(
        rows,
        dataset_name=dataset_name,
        dataset_source=SOURCE_JSON_INPUT,
        seed=seed,
        metadata=metadata,
    )


def _fmt_ratio(value: float | None, status: str | None = None) -> str:
    """Format an optional ratio cleanly for Markdown output."""
    if value is None:
        return status or "not_measurable"
    return f"{value:.3f}"


def render_markdown_report(report: EvaluationReport) -> str:
    """Render an :class:`EvaluationReport` as a concise Markdown summary."""
    m = report.metrics
    lines: list[str] = [
        "# Table-Row File/Hash Grouping Evaluation (#1387)",
        "",
        f"- **Dataset:** `{report.dataset_name}` (`{report.dataset_source}`)",
        f"- **Seed:** `{report.seed}`",
        f"- **Real pipeline executed:** `{report.real_pipeline_executed}`",
        f"- **Shuffled-order stability:** `{report.shuffled_order_stable}`",
        "",
        "## Summary metrics",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Total rows | {m.total_rows} |",
        f"| Labelled rows | {m.labelled_rows} |",
        f"| Correct groupings | {m.correct_groupings} |",
        f"| Improper groupings | {m.improper_groupings} |",
        f"| Missed groupings | {m.missed_groupings} |",
        f"| Correct separations | {m.correct_separations} |",
        f"| Certificate exclusions (#1379) | {m.certificate_exclusions} |",
        f"| Duplicate-name groups checked | {m.duplicate_name_groups_checked} |",
        f"| Duplicate-name improper merges | {m.duplicate_name_improper_merges} |",
        f"| Grouping precision | {_fmt_ratio(m.grouping_precision, m.grouping_precision_status)} |",
        f"| Grouping recall | {_fmt_ratio(m.grouping_recall, m.grouping_recall_status)} |",
        f"| Baseline `file` SCO count | {m.baseline_file_object_count} |",
        f"| Grouped `file` SCO count | {m.grouped_file_object_count} |",
        f"| Object reduction | {m.object_reduction_count} ({_fmt_ratio(m.object_reduction_ratio)}) |",
        f"| Observable-value recall (baseline) | {_fmt_ratio(m.ioc_recall_baseline)} |",
        f"| Observable-value recall (grouped) | {_fmt_ratio(m.ioc_recall_grouped)} |",
        f"| Single-pattern Indicator count (baseline) | {m.baseline_indicator_patterns} |",
        f"| Single-pattern Indicator count (grouped) | {m.grouped_indicator_patterns} |",
        f"| Orphan ref count | {m.orphan_ref_count} |",
        f"| Rebuild unstable count | {m.rebuild_unstable_count} |",
        "",
    ]

    if m.by_format:
        lines.extend(
            [
                "## Breakdown by source format",
                "",
                "| Format | Rows | Correct | Improper | Missed | Separated | Cert excl. | Baseline SCOs "
                "| Grouped SCOs |",
                "|---|--:|--:|--:|--:|--:|--:|--:|--:|",
            ]
        )
        for fmt, stats in m.by_format.items():
            lines.append(
                f"| `{fmt}` | {stats['rows']} | {stats['correct_groupings']} | "
                f"{stats['improper_groupings']} | {stats['missed_groupings']} | "
                f"{stats['correct_separations']} | {stats['certificate_exclusions']} | "
                f"{stats['baseline_file_objects']} | {stats['grouped_file_objects']} |"
            )
        lines.append("")

    if m.abstention_counts:
        lines.extend(["## Abstention and exclusion reasons", "", "| Reason | Count |", "|---|--:|"])
        for reason, count in m.abstention_counts.items():
            lines.append(f"| `{reason}` | {count} |")
        lines.append("")

    lines.extend(["## Limitations", ""])
    for item in report.limitations:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
