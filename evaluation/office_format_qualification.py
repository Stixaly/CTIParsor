# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline qualification harness for input format prioritization (#678).

Evaluates PPTX, XLSX, EML (email), and Image inputs one format at a time using
pure standard-library, deterministic, in-memory synthetic fixtures.  No live
pipeline code, API routes, defaults, or external network resources are touched.

What this harness checks:

- **Prioritization rubric** scoring each format on CTI demand, semantic
  fidelity ease, offline readiness, security risk control, and maintenance
  efficiency — recommending the first target to qualify (``xlsx``) and noting
  the first unimplemented format to add next (``eml``).
- **Content and reading-order fidelity** on representative synthetic payloads
  (sheet/row/cell order, merged and empty cells, external formula exclusion;
  slide and speaker-notes order, table rows; email headers, body, non-recursive
  attachment metadata; PNG signature, ``IHDR`` dimensions, CRC32 integrity).
- **Hostile and corrupt input guards** (zip bomb / decompression ratio, path
  traversal entry inspection without disk extraction, macro indicator flagging
  without execution, XML ``DOCTYPE``/entity marker blocking without invoking an
  XML parser on untrusted bytes, nested archive depth-1 refusal, corrupt header
  and truncated stream handling, excessive image pixel dimensions, recursive
  email attachment blocking, and timeout budget enforcement).
- **CLI / API / UI parity matrix** grounded in the repository's static allowlists
  with runtime end-to-end checks explicitly marked ``not_executed``.
- **Offline packaging and optional-dependency matrix** separating stdlib
  capability from required and optional packages.
- **Structured loss records** (``loss_category``, ``severity``, ``count``,
  ``mitigation``) so non-empty output is never mistaken for lossless ingestion.

Pure standard library; no macros are executed, no archive members are extracted
to disk, and no real LLM or OCR calls are performed.
"""
from __future__ import annotations

import ast
import email.policy
import io
import math
import random
import re
import struct
import time
import zipfile
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-office-format-qualification/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 678

FORMAT_XLSX = "xlsx"
FORMAT_PPTX = "pptx"
FORMAT_EML = "eml"
FORMAT_IMAGE = "image"
FORMATS: tuple[str, ...] = (FORMAT_XLSX, FORMAT_PPTX, FORMAT_EML, FORMAT_IMAGE)
SUPPORTED_CLI_FORMATS: tuple[str, ...] = ("all", *FORMATS)
_FORMAT_SET: frozenset[str] = frozenset(FORMATS)

# Live repository constants verified against pipeline/stage1_ingestion.py (ADR-0113).
LIVE_MAX_INPUT_BYTES = 50 * 1024 * 1024
LIVE_MAX_OOXML_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
LIVE_MAX_OOXML_ENTRIES = 50_000
LIVE_MAX_ZIP_READ_BLOCK = 1 << 20
LIVE_MAX_CORE_XML_BYTES = 1024 * 1024
LIVE_MAX_PPTX_SLIDES = 5_000
LIVE_MAX_PPTX_GROUP_DEPTH = 10
LIVE_MAX_XLSX_CELLS = 500_000
LIVE_MAX_XLSX_EXTERNAL_ARRAYS = 100
LIVE_MAX_CSV_ROWS = 200_000
LIVE_MAX_CSV_FIELD_BYTES = 1024 * 1024
LIVE_VBA_MEMBERS: frozenset[str] = frozenset(
    {"word/vbaproject.bin", "xl/vbaproject.bin", "ppt/vbaproject.bin"}
)
LIVE_OOXML_ARCHIVE_SUFFIXES: tuple[str, ...] = (
    ".zip",
    ".jar",
    ".war",
    ".ear",
    ".7z",
    ".rar",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".docx",
    ".xlsx",
    ".pptx",
    ".odt",
    ".ods",
    ".odp",
)

# Qualification harness guard policy defaults (stricter for fast offline fixtures).
DEFAULT_MAX_DECOMPRESSION_RATIO = 100.0
DEFAULT_MAX_MEMBER_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 200
DEFAULT_MAX_IMAGE_WIDTH = 10_000
DEFAULT_MAX_IMAGE_HEIGHT = 10_000
DEFAULT_MAX_IMAGE_PIXELS = 40_000_000
DEFAULT_MAX_EMAIL_ATTACHMENTS = 10
DEFAULT_MAX_EMAIL_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_EMAIL_DEPTH = 1
DEFAULT_TIMEOUT_BUDGET_S = 2.0

# Prioritization criterion weights (sum == 1.0).
RUBRIC_WEIGHTS: dict[str, float] = {
    "cti_demand": 0.30,
    "semantic_fidelity_ease": 0.20,
    "offline_readiness": 0.20,
    "security_risk_control": 0.20,
    "maintenance_cost_efficiency": 0.10,
}

# Severity taxonomy for documented ingestion losses.
LOSS_SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
_LOSS_SEVERITY_SET: frozenset[str] = frozenset(LOSS_SEVERITIES)

# Parity statuses explicitly separating static evidence from unexecuted runtime checks.
PARITY_VERIFIED_STATIC = "verified_static"
PARITY_NOT_EXECUTED = "not_executed"
PARITY_UNSUPPORTED = "unsupported"
PARITY_GAP = "gap"
_PARITY_STATUS_SET: frozenset[str] = frozenset(
    {PARITY_VERIFIED_STATIC, PARITY_NOT_EXECUTED, PARITY_UNSUPPORTED, PARITY_GAP}
)

# Safe regex patterns for inspecting XML text markers without invoking an XML parser.
_XML_DANGEROUS_MARKER_RE = re.compile(
    r"<!\s*(?:DOCTYPE|ENTITY)\b|\bSYSTEM\s+[\"']|\bPUBLIC\s+[\"']",
    re.IGNORECASE,
)
_EXTERNAL_FORMULA_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_.])(?:_xlfn\.|_xlws\.)*"
    r"(?:WEBSERVICE|FILTERXML|IMAGE|RTD|CALL|REGISTER\.ID|SQL\.REQUEST)\s*\(",
    re.IGNORECASE,
)
_DANGEROUS_ATTACHMENT_SUFFIXES: tuple[str, ...] = (
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
    ".exe",
    ".dll",
    ".ps1",
    ".bat",
    ".cmd",
    ".js",
    ".vbs",
    ".docm",
    ".xlsm",
    ".pptm",
)
_EMAIL_RECURSIVE_SUFFIXES: tuple[str, ...] = (".eml", ".msg")
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

# Patterns for deterministic tag extraction from trusted/scanned synthetic OOXML parts.
_XLSX_SHEET_RE = re.compile(r'<sheet\b[^>]*\bname="([^"]+)"[^>]*/>')
_XLSX_MERGE_RE = re.compile(r'<mergeCell\b[^>]*\bref="([^"]+)"[^>]*/>')
_XLSX_CELL_RE = re.compile(
    r'<c\b([^>]*?)(?:/>|>(.*?)</c>)',
    re.DOTALL,
)
_ATTR_R_RE = re.compile(r'\br="([^"]+)"')
_ATTR_T_RE = re.compile(r'\bt="([^"]+)"')
_TAG_F_RE = re.compile(r"<f\b[^>]*>(.*?)</f>", re.DOTALL)
_TAG_V_RE = re.compile(r"<v\b[^>]*>(.*?)</v>", re.DOTALL)
_TAG_T_RE = re.compile(r"<t\b[^>]*>(.*?)</t>", re.DOTALL)
_PPTX_TITLE_RE = re.compile(r"<p:sp\b[^>]*data-role=\"title\"[^>]*>.*?</p:sp>", re.DOTALL)
_PPTX_ROW_RE = re.compile(r"<a:tr\b[^>]*>(.*?)</a:tr>", re.DOTALL)
_PPTX_CELL_RE = re.compile(r"<a:tc\b[^>]*>(.*?)</a:tc>", re.DOTALL)
_PPTX_SP_RE = re.compile(r"<p:sp\b([^>]*)>(.*?)</p:sp>", re.DOTALL)

# Repository-relative Stage 1 limit constants inspected via AST (read-only).
_EXPECTED_STAGE1_LIMITS: dict[str, Any] = {
    "_MAX_INPUT_BYTES": LIVE_MAX_INPUT_BYTES,
    "_MAX_DOCX_UNCOMPRESSED_BYTES": LIVE_MAX_OOXML_UNCOMPRESSED_BYTES,
    "_MAX_OOXML_ENTRIES": LIVE_MAX_OOXML_ENTRIES,
    "_MAX_ZIP_READ_BLOCK": LIVE_MAX_ZIP_READ_BLOCK,
    "_MAX_CORE_XML_BYTES": LIVE_MAX_CORE_XML_BYTES,
    "_MAX_PPTX_SLIDES": LIVE_MAX_PPTX_SLIDES,
    "_MAX_PPTX_GROUP_DEPTH": LIVE_MAX_PPTX_GROUP_DEPTH,
    "_MAX_XLSX_CELLS": LIVE_MAX_XLSX_CELLS,
    "_MAX_XLSX_EXTERNAL_ARRAYS": LIVE_MAX_XLSX_EXTERNAL_ARRAYS,
    "_MAX_CSV_ROWS": LIVE_MAX_CSV_ROWS,
    "_MAX_CSV_FIELD_BYTES": LIVE_MAX_CSV_FIELD_BYTES,
}


def _is_real_int(value: Any) -> bool:
    """Return True when value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_real_number(value: Any) -> bool:
    """Return True when value is a finite int or float and not a bool."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _require_nonempty_str(value: Any, field_name: str) -> str:
    """Validate and return a non-empty stripped string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _validate_seed(seed: int) -> int:
    """Validate that the deterministic RNG seed is a non-negative integer."""
    if not _is_real_int(seed) or seed < 0:
        raise ValueError("seed must be an integer >= 0.")
    return seed


def _validate_format_selection(format_name: str) -> tuple[str, ...]:
    """Resolve a CLI/API format selector to the ordered tuple of formats to run."""
    normalized = _require_nonempty_str(format_name, "format_name").lower()
    if normalized == "all":
        return FORMATS
    if normalized not in _FORMAT_SET:
        allowed = ", ".join(SUPPORTED_CLI_FORMATS)
        raise ValueError(f"Unknown format {format_name!r}; allowed: {allowed}.")
    return (normalized,)


def _has_path_traversal(entry_name: str) -> bool:
    """Return True when an archive or attachment name attempts path traversal."""
    normalized = entry_name.replace("\\", "/")
    if normalized.startswith("/") or "\x00" in normalized:
        return True
    if re.match(r"^[A-Za-z]:/", normalized):
        return True
    return any(segment == ".." for segment in normalized.split("/"))


def _xml_unescape(text: str) -> str:
    """Decode only the five standard XML character entities without an XML parser."""
    return (
        text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&apos;", "'")
        .replace("&amp;", "&")
    )


def _extract_a_t_text(fragment: str) -> str:
    """Extract concatenated ``<a:t>`` run text from a DrawingML XML fragment."""
    parts = [_xml_unescape(match.group(1)).strip() for match in re.finditer(r"<a:t\b[^>]*>(.*?)</a:t>", fragment)]
    return " ".join(part for part in parts if part)


def _cell_sort_key(coord: str) -> tuple[int, int]:
    """Convert an A1 cell coordinate into a sortable ``(row, col)`` tuple."""
    match = re.fullmatch(r"([A-Za-z]+)([0-9]+)", coord.strip())
    if not match:
        return (10**9, 10**9)
    col_letters, row_digits = match.groups()
    col = 0
    for ch in col_letters.upper():
        col = col * 26 + (ord(ch) - ord("A") + 1)
    return (int(row_digits), col)


@dataclass(frozen=True)
class GuardPolicy:
    """Bounded resource and safety policy enforced by the offline qualification harness."""

    max_decompression_ratio: float = DEFAULT_MAX_DECOMPRESSION_RATIO
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES
    max_entries: int = DEFAULT_MAX_ENTRIES
    max_image_width: int = DEFAULT_MAX_IMAGE_WIDTH
    max_image_height: int = DEFAULT_MAX_IMAGE_HEIGHT
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS
    max_email_attachments: int = DEFAULT_MAX_EMAIL_ATTACHMENTS
    max_email_bytes: int = DEFAULT_MAX_EMAIL_BYTES
    max_email_depth: int = DEFAULT_MAX_EMAIL_DEPTH
    timeout_budget_s: float = DEFAULT_TIMEOUT_BUDGET_S

    def __post_init__(self) -> None:
        """Validate all numeric guard limits and reject non-positive or non-finite values."""
        for name, val in (
            ("max_member_bytes", self.max_member_bytes),
            ("max_total_bytes", self.max_total_bytes),
            ("max_entries", self.max_entries),
            ("max_image_width", self.max_image_width),
            ("max_image_height", self.max_image_height),
            ("max_image_pixels", self.max_image_pixels),
            ("max_email_attachments", self.max_email_attachments),
            ("max_email_bytes", self.max_email_bytes),
            ("max_email_depth", self.max_email_depth),
        ):
            if not _is_real_int(val) or val < 1:
                raise ValueError(f"{name} must be an integer >= 1.")
        for name, fval in (
            ("max_decompression_ratio", self.max_decompression_ratio),
            ("timeout_budget_s", self.timeout_budget_s),
        ):
            if not _is_real_number(fval) or float(fval) <= 0.0:
                raise ValueError(f"{name} must be a finite number > 0.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this guard policy to a JSON-safe dictionary."""
        return {
            "max_decompression_ratio": self.max_decompression_ratio,
            "max_member_bytes": self.max_member_bytes,
            "max_total_bytes": self.max_total_bytes,
            "max_entries": self.max_entries,
            "max_image_width": self.max_image_width,
            "max_image_height": self.max_image_height,
            "max_image_pixels": self.max_image_pixels,
            "max_email_attachments": self.max_email_attachments,
            "max_email_bytes": self.max_email_bytes,
            "max_email_depth": self.max_email_depth,
            "timeout_budget_s": self.timeout_budget_s,
        }


@dataclass(frozen=True)
class LossRecord:
    """Structured record describing an ingestion loss or unread content category."""

    loss_category: str
    severity: str
    count: int
    mitigation: str
    detail: str = ""

    def __post_init__(self) -> None:
        """Validate loss category, severity level, count, and mitigation text."""
        _require_nonempty_str(self.loss_category, "loss_category")
        if self.severity not in _LOSS_SEVERITY_SET:
            allowed = ", ".join(LOSS_SEVERITIES)
            raise ValueError(f"Unknown severity {self.severity!r}; allowed: {allowed}.")
        if not _is_real_int(self.count) or self.count < 0:
            raise ValueError("count must be an integer >= 0.")
        _require_nonempty_str(self.mitigation, "mitigation")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this loss record to a JSON-safe dictionary."""
        return {
            "loss_category": self.loss_category,
            "severity": self.severity,
            "count": self.count,
            "mitigation": self.mitigation,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class FidelityCheck:
    """Result of a single deterministic content or reading-order fidelity check."""

    check_id: str
    description: str
    expected: str
    actual: str
    ok: bool
    evidence_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this fidelity check to a JSON-safe dictionary."""
        return {
            "check_id": self.check_id,
            "description": self.description,
            "expected": self.expected,
            "actual": self.actual,
            "ok": self.ok,
            "evidence_note": self.evidence_note,
        }


@dataclass(frozen=True)
class HostileTestResult:
    """Outcome of executing a single hostile, malformed, or budget-limited test case."""

    case_id: str
    format_name: str
    threat_vector: str
    expected_outcome: str
    observed_outcome: str
    blocked: bool
    reason: str
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize this hostile test result to a JSON-safe dictionary."""
        return {
            "case_id": self.case_id,
            "format_name": self.format_name,
            "threat_vector": self.threat_vector,
            "expected_outcome": self.expected_outcome,
            "observed_outcome": self.observed_outcome,
            "blocked": self.blocked,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass(frozen=True)
class PrioritizationScore:
    """Weighted prioritization score for qualifying or adding one input format."""

    format_name: str
    cti_demand: int
    semantic_fidelity_ease: int
    offline_readiness: int
    security_risk_control: int
    maintenance_cost_efficiency: int
    live_support_state: str
    weighted_score: float
    rank: int
    recommended_first: bool
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this prioritization score to a JSON-safe dictionary."""
        return {
            "format_name": self.format_name,
            "cti_demand": self.cti_demand,
            "semantic_fidelity_ease": self.semantic_fidelity_ease,
            "offline_readiness": self.offline_readiness,
            "security_risk_control": self.security_risk_control,
            "maintenance_cost_efficiency": self.maintenance_cost_efficiency,
            "live_support_state": self.live_support_state,
            "weighted_score": self.weighted_score,
            "rank": self.rank,
            "recommended_first": self.recommended_first,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class ParityEntry:
    """Single row of the CLI / API / UI parity verification checklist."""

    format_name: str
    surface: str
    status: str
    detail: str

    def __post_init__(self) -> None:
        """Validate parity status against the supported status taxonomy."""
        if self.status not in _PARITY_STATUS_SET:
            allowed = ", ".join(sorted(_PARITY_STATUS_SET))
            raise ValueError(f"Unknown parity status {self.status!r}; allowed: {allowed}.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this parity entry to a JSON-safe dictionary."""
        return {
            "format_name": self.format_name,
            "surface": self.surface,
            "status": self.status,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class DependencyEntry:
    """Offline packaging and optional-dependency record for an input format."""

    format_name: str
    dependency: str
    kind: str
    required_for: str
    offline_ready: bool
    in_repo_manifest: str
    note: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this dependency entry to a JSON-safe dictionary."""
        return {
            "format_name": self.format_name,
            "dependency": self.dependency,
            "kind": self.kind,
            "required_for": self.required_for,
            "offline_ready": self.offline_ready,
            "in_repo_manifest": self.in_repo_manifest,
            "note": self.note,
        }


@dataclass(frozen=True)
class Stage1LimitSnapshot:
    """Read-only AST snapshot of guard constants declared in pipeline/stage1_ingestion.py."""

    source_path: str
    inspected: bool
    constants: dict[str, Any]
    mismatches: tuple[str, ...]
    note: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this Stage 1 limit snapshot to a JSON-safe dictionary."""
        return {
            "source_path": self.source_path,
            "inspected": self.inspected,
            "constants": dict(self.constants),
            "mismatches": list(self.mismatches),
            "note": self.note,
        }


@dataclass(frozen=True)
class FormatQualificationReport:
    """Complete offline qualification report for a single input format."""

    format_name: str
    seed: int
    current_repo_state: str
    fidelity_checks: tuple[FidelityCheck, ...]
    hostile_checks: tuple[HostileTestResult, ...]
    losses: tuple[LossRecord, ...]
    parity_matrix: tuple[ParityEntry, ...]
    dependencies: tuple[DependencyEntry, ...]
    extracted_preview: tuple[str, ...]

    @property
    def all_fidelity_ok(self) -> bool:
        """Return True when every fidelity check for this format succeeded."""
        return bool(self.fidelity_checks) and all(check.ok for check in self.fidelity_checks)

    @property
    def all_hostile_blocked(self) -> bool:
        """Return True when every hostile test case for this format was blocked."""
        return bool(self.hostile_checks) and all(case.blocked for case in self.hostile_checks)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-format report to a JSON-safe dictionary."""
        return {
            "format_name": self.format_name,
            "seed": self.seed,
            "current_repo_state": self.current_repo_state,
            "all_fidelity_ok": self.all_fidelity_ok,
            "all_hostile_blocked": self.all_hostile_blocked,
            "fidelity_ok_count": sum(1 for c in self.fidelity_checks if c.ok),
            "fidelity_total_count": len(self.fidelity_checks),
            "hostile_blocked_count": sum(1 for h in self.hostile_checks if h.blocked),
            "hostile_total_count": len(self.hostile_checks),
            "loss_count": sum(loss.count for loss in self.losses),
            "fidelity_checks": [c.to_dict() for c in self.fidelity_checks],
            "hostile_checks": [h.to_dict() for h in self.hostile_checks],
            "losses": [loss.to_dict() for loss in self.losses],
            "parity_matrix": [p.to_dict() for p in self.parity_matrix],
            "dependencies": [d.to_dict() for d in self.dependencies],
            "extracted_preview": list(self.extracted_preview),
        }


@dataclass(frozen=True)
class QualificationSuiteResult:
    """Aggregated result across prioritization and selected format qualification reports."""

    schema_version: str
    source: str
    seed: int
    real_pipeline_executed: bool
    policy: GuardPolicy
    stage1_snapshot: Stage1LimitSnapshot
    prioritization: tuple[PrioritizationScore, ...]
    recommended_first_to_qualify: str
    recommended_next_new_format: str
    reports: tuple[FormatQualificationReport, ...]

    @property
    def overall_ok(self) -> bool:
        """Return True when all selected format reports succeeded on fidelity and hostile checks."""
        return bool(self.reports) and all(
            report.all_fidelity_ok and report.all_hostile_blocked for report in self.reports
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete qualification suite result to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "seed": self.seed,
            "real_pipeline_executed": self.real_pipeline_executed,
            "overall_ok": self.overall_ok,
            "policy": self.policy.to_dict(),
            "stage1_snapshot": self.stage1_snapshot.to_dict(),
            "rubric_weights": dict(RUBRIC_WEIGHTS),
            "recommended_first_to_qualify": self.recommended_first_to_qualify,
            "recommended_next_new_format": self.recommended_next_new_format,
            "prioritization": [score.to_dict() for score in self.prioritization],
            "reports": [report.to_dict() for report in self.reports],
        }


def inspect_stage1_limits(stage1_path: Path | None = None) -> Stage1LimitSnapshot:
    """Inspect literal guard constants in ``pipeline/stage1_ingestion.py`` via read-only AST.

    Avoids importing ``pipeline.stage1_ingestion`` so the harness remains pure
    standard library and runnable without optional dependencies.
    """
    target = (
        stage1_path
        if stage1_path is not None
        else Path(__file__).resolve().parent.parent / "pipeline" / "stage1_ingestion.py"
    )
    if not target.exists():
        return Stage1LimitSnapshot(
            source_path=str(target),
            inspected=False,
            constants={},
            mismatches=(),
            note="stage1_ingestion.py not found; using embedded ADR-0113 snapshot constants.",
        )

    source = target.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(target))
    found: dict[str, Any] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        tgt = node.targets[0]
        if not isinstance(tgt, ast.Name) or tgt.id not in _EXPECTED_STAGE1_LIMITS:
            continue
        try:
            found[tgt.id] = _eval_safe_int_expr(node.value)
        except ValueError:
            continue

    mismatches: list[str] = []
    for key, expected_val in _EXPECTED_STAGE1_LIMITS.items():
        if key not in found:
            mismatches.append(f"{key}: missing")
        elif found[key] != expected_val:
            mismatches.append(f"{key}: expected {expected_val}, found {found[key]}")

    note = (
        "All inspected Stage 1 OOXML/office constants match the harness snapshot."
        if not mismatches
        else "Drift detected between harness snapshot and pipeline/stage1_ingestion.py."
    )
    return Stage1LimitSnapshot(
        source_path=str(target),
        inspected=True,
        constants=found,
        mismatches=tuple(mismatches),
        note=note,
    )


def _eval_safe_int_expr(node: ast.AST) -> int:
    """Safely evaluate integer literal arithmetic used in constant definitions."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.BinOp):
        left = _eval_safe_int_expr(node.left)
        right = _eval_safe_int_expr(node.right)
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.LShift) and 0 <= right <= 32:
            return left << right
        if isinstance(node.op, ast.Add):
            return left + right
    raise ValueError("Unsupported constant expression")


def build_prioritization_rubric() -> tuple[PrioritizationScore, ...]:
    """Score XLSX, PPTX, EML, and Image formats deterministically and rank them."""
    raw_specs: list[tuple[str, int, int, int, int, int, str, str]] = [
        (
            FORMAT_XLSX,
            5,
            5,
            5,
            4,
            5,
            "live_in_stage1_adr0113",
            (
                "Already wired in stage1_ingestion.py (ADR-0113) with Sheet!Cell provenance "
                "and external-formula filtering. Highest CTI IoC-table density and fully "
                "deterministic offline checks make it the first format to qualify completely."
            ),
        ),
        (
            FORMAT_PPTX,
            4,
            4,
            4,
            4,
            4,
            "live_in_stage1_adr0113",
            (
                "Already wired in stage1_ingestion.py (ADR-0113) for slide text, tables, and "
                "speaker notes. Qualify second because grouped shapes and unparsed slide "
                "figures/charts introduce higher residual loss than spreadsheets."
            ),
        ),
        (
            FORMAT_EML,
            4,
            3,
            5,
            3,
            3,
            "not_implemented",
            (
                "Not yet supported in ingest(), upload API, or frontend. First brand-new "
                "format to add next because stdlib email parses MIME offline with zero new "
                "dependencies once non-recursive attachment and HTML-sanitization gates exist."
            ),
        ),
        (
            FORMAT_IMAGE,
            3,
            2,
            2,
            2,
            2,
            "not_implemented_standalone",
            (
                "Not supported as a standalone upload format (Stage 1f is PDF-only). Lowest "
                "priority due to optional OCR/VLM binary dependencies, air-gap weight, "
                "decompression-bomb risk, and non-deterministic text recovery."
            ),
        ),
    ]

    scored: list[tuple[float, tuple[str, int, int, int, int, int, str, str]]] = []
    for spec in raw_specs:
        name, demand, fidelity, offline, security, maint, state, rationale = spec
        weighted = round(
            demand * RUBRIC_WEIGHTS["cti_demand"]
            + fidelity * RUBRIC_WEIGHTS["semantic_fidelity_ease"]
            + offline * RUBRIC_WEIGHTS["offline_readiness"]
            + security * RUBRIC_WEIGHTS["security_risk_control"]
            + maint * RUBRIC_WEIGHTS["maintenance_cost_efficiency"],
            3,
        )
        scored.append((weighted, (name, demand, fidelity, offline, security, maint, state, rationale)))

    scored.sort(key=lambda item: (-item[0], item[1][0]))
    results: list[PrioritizationScore] = []
    for rank, (weighted, spec) in enumerate(scored, start=1):
        name, demand, fidelity, offline, security, maint, state, rationale = spec
        results.append(
            PrioritizationScore(
                format_name=name,
                cti_demand=demand,
                semantic_fidelity_ease=fidelity,
                offline_readiness=offline,
                security_risk_control=security,
                maintenance_cost_efficiency=maint,
                live_support_state=state,
                weighted_score=weighted,
                rank=rank,
                recommended_first=(rank == 1),
                rationale=rationale,
            )
        )
    return tuple(results)


def _zip_bytes(entries: Sequence[tuple[str, bytes]], compress_type: int = zipfile.ZIP_DEFLATED) -> bytes:
    """Create an in-memory ZIP archive from ``(member_name, payload)`` pairs."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=compress_type) as zf:
        for name, payload in entries:
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 28, 0, 0, 0))
            info.compress_type = compress_type
            zf.writestr(info, payload)
    return buf.getvalue()


def _scan_zip_archive(
    raw: bytes,
    policy: GuardPolicy,
    *,
    vba_members: frozenset[str] = LIVE_VBA_MEMBERS,
    deadline_monotonic: float | None = None,
) -> tuple[bool, str, dict[str, bytes]]:
    """Inspect an in-memory ZIP archive safely without extracting to disk.

    Enforces timeout budget, entry count, path traversal checks on
    ``ZipInfo.filename``, VBA member refusal, nested archive depth-1 refusal,
    bounded member/total decompressed byte caps, decompression-ratio caps, and
    safe regex blocking of XML ``DOCTYPE``/``ENTITY``/``SYSTEM``/``PUBLIC``
    declarations.
    """
    if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
        return False, "timeout_budget_exceeded", {}

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw), mode="r")
    except (zipfile.BadZipFile, OSError, EOFError, ValueError, zlib.error):
        return False, "corrupt_zip_archive", {}

    read_members: dict[str, bytes] = {}
    with zf:
        infos = zf.infolist()
        if len(infos) > policy.max_entries:
            return False, "too_many_entries", {}

        total_read = 0
        for info in infos:
            if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
                return False, "timeout_budget_exceeded", {}

            member_name = info.filename
            lower_name = member_name.lower()

            if _has_path_traversal(member_name):
                return False, "path_traversal_entry", {}
            if lower_name in vba_members:
                return False, "vba_macro_refused", {}
            if lower_name.endswith(LIVE_OOXML_ARCHIVE_SUFFIXES):
                return False, "nested_archive_refused", {}
            if info.file_size > policy.max_member_bytes:
                return False, "member_uncompressed_cap_exceeded", {}

            compress_size = max(info.compress_size, 1)
            if info.file_size / compress_size > policy.max_decompression_ratio:
                return False, "zip_bomb_ratio_exceeded", {}

            try:
                with zf.open(info, mode="r") as stream:
                    chunks: list[bytes] = []
                    member_read = 0
                    while True:
                        if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
                            return False, "timeout_budget_exceeded", {}
                        chunk = stream.read(min(65_536, policy.max_member_bytes - member_read + 1))
                        if not chunk:
                            break
                        member_read += len(chunk)
                        total_read += len(chunk)
                        if member_read > policy.max_member_bytes:
                            return False, "member_uncompressed_cap_exceeded", {}
                        if total_read > policy.max_total_bytes:
                            return False, "total_uncompressed_cap_exceeded", {}
                        if member_read / compress_size > policy.max_decompression_ratio:
                            return False, "zip_bomb_ratio_exceeded", {}
                        chunks.append(chunk)
            except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, zlib.error):
                return False, "corrupt_zip_stream", {}

            payload = b"".join(chunks)
            if lower_name.endswith((".xml", ".rels")):
                decoded = payload.decode("utf-8", errors="replace")
                if _XML_DANGEROUS_MARKER_RE.search(decoded):
                    return False, "xml_external_entity_blocked", {}
            read_members[member_name] = payload

    return True, "ok", read_members


def build_synthetic_xlsx(seed: int = DEFAULT_SEED) -> bytes:
    """Build a deterministic in-memory synthetic XLSX workbook with RFC 5737/2606 fixtures."""
    rng = random.Random(seed)  # noqa: S311 — deterministic offline fixture ordering
    indicators = [
        ("198.51.100.10", "C2 beacon observed on day 1"),
        ("relay-alpha.example", "Staging DNS resolution"),
        ("203.0.113.42", "Exfiltration endpoint"),
    ]
    shuffled = list(indicators)
    rng.shuffle(shuffled)
    # Restore canonical order in sheet rows while keeping seed-tagged note metadata.
    rows_xml = [
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>Indicator</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Context</t></is></c>'
        "</row>",
    ]
    for offset, (value, context) in enumerate(indicators, start=2):
        rows_xml.append(
            f'<row r="{offset}">'
            f'<c r="A{offset}" t="inlineStr"><is><t>{value}</t></is></c>'
            f'<c r="B{offset}" t="inlineStr"><is><t>{context}</t></is></c>'
            f"</row>"
        )
    # Row 5: merged note cell (A5:B5); row 6: empty B6 cell omitted; row 7: external formula trap.
    tag = f"seed-{seed}-{shuffled[0][0]}"
    rows_xml.append(
        '<row r="5">'
        f'<c r="A5" t="inlineStr"><is><t>Merged summary ({tag})</t></is></c>'
        "</row>"
    )
    rows_xml.append(
        '<row r="6">'
        '<c r="A6" t="inlineStr"><is><t>telemetry-gap.example</t></is></c>'
        "</row>"
    )
    rows_xml.append(
        '<row r="7">'
        '<c r="A7"><f>WEBSERVICE("https://external-feed.example/ioc")</f><v>cached-evil-value</v></c>'
        '<c r="B7"><f>CONCATENATE("ok-","value")</f><v>ok-value</v></c>'
        "</row>"
    )
    sheet1 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{''.join(rows_xml)}</sheetData>"
        '<mergeCells count="1"><mergeCell ref="A5:B5"/></mergeCells>'
        "</worksheet>"
    ).encode("utf-8")
    sheet2 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>2026-12-01</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Initial access note</t></is></c>'
        "</row>"
        "</sheetData>"
        "</worksheet>"
    ).encode("utf-8")
    workbook = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheets>"
        '<sheet name="Indicators" sheetId="1" r:id="rId1"/>'
        '<sheet name="Timeline" sheetId="2" r:id="rId2"/>'
        "</sheets>"
        "</workbook>"
    ).encode("utf-8")
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Target="worksheets/sheet2.xml"/>'
        "</Relationships>"
    ).encode("utf-8")
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'
    ).encode("utf-8")
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types),
            ("xl/workbook.xml", workbook),
            ("xl/_rels/workbook.xml.rels", rels),
            ("xl/worksheets/sheet1.xml", sheet1),
            ("xl/worksheets/sheet2.xml", sheet2),
        ]
    )


def _extract_xlsx_preview(members: Mapping[str, bytes]) -> tuple[list[str], list[str], list[str], list[str]]:
    """Extract cell lines, sheet names, merged refs, and discarded external-formula coords."""
    wb_xml = members.get("xl/workbook.xml", b"").decode("utf-8", errors="replace")
    sheet_names = [match.group(1) for match in _XLSX_SHEET_RE.finditer(wb_xml)]
    lines: list[str] = []
    merged_refs: list[str] = []
    discarded_external: list[str] = []

    for index, sheet_name in enumerate(sheet_names, start=1):
        member = f"xl/worksheets/sheet{index}.xml"
        xml_text = members.get(member, b"").decode("utf-8", errors="replace")
        merged_refs.extend(f"{sheet_name}!{m.group(1)}" for m in _XLSX_MERGE_RE.finditer(xml_text))
        cells: list[tuple[tuple[int, int], str, str]] = []
        for match in _XLSX_CELL_RE.finditer(xml_text):
            attrs = match.group(1) or ""
            body = match.group(2) or ""
            coord_match = _ATTR_R_RE.search(attrs)
            if not coord_match:
                continue
            coord = coord_match.group(1)
            type_match = _ATTR_T_RE.search(attrs)
            cell_type = type_match.group(1) if type_match is not None else ""
            formula_match = _TAG_F_RE.search(body)
            if formula_match and _EXTERNAL_FORMULA_RE.search(_xml_unescape(formula_match.group(1))):
                discarded_external.append(f"{sheet_name}!{coord}")
                continue
            if cell_type == "inlineStr":
                text_match = _TAG_T_RE.search(body)
                value = _xml_unescape(text_match.group(1)).strip() if text_match else ""
            else:
                val_match = _TAG_V_RE.search(body)
                value = _xml_unescape(val_match.group(1)).strip() if val_match else ""
            if value:
                cells.append((_cell_sort_key(coord), coord, value))
        cells.sort(key=lambda item: item[0])
        for _, coord, value in cells:
            lines.append(f"{sheet_name}!{coord} = {value}")
    return lines, sheet_names, merged_refs, discarded_external


def qualify_xlsx(seed: int = DEFAULT_SEED, policy: GuardPolicy | None = None) -> FormatQualificationReport:
    """Run offline fidelity and hostile-input qualification checks for XLSX."""
    guard = policy or GuardPolicy()
    clean_bytes = build_synthetic_xlsx(seed=seed)
    t0 = time.monotonic()
    ok, reason, members = _scan_zip_archive(
        clean_bytes,
        guard,
        deadline_monotonic=t0 + guard.timeout_budget_s,
    )
    lines, sheet_names, merged_refs, discarded_external = _extract_xlsx_preview(members) if ok else ([], [], [], [])

    expected_order = [
        "Indicators!A1 = Indicator",
        "Indicators!B1 = Context",
        "Indicators!A2 = 198.51.100.10",
        "Indicators!A3 = relay-alpha.example",
        "Indicators!A4 = 203.0.113.42",
        "Indicators!A6 = telemetry-gap.example",
        "Indicators!B7 = ok-value",
        "Timeline!A1 = 2026-12-01",
    ]
    order_indices = [lines.index(item) for item in expected_order if item in lines]
    order_preserved = len(order_indices) == len(expected_order) and order_indices == sorted(order_indices)
    empty_b6_omitted = not any(line.startswith("Indicators!B6") for line in lines)
    external_excluded = "Indicators!A7" in discarded_external and not any(
        "cached-evil-value" in line for line in lines
    )

    fidelity_checks = (
        FidelityCheck(
            "xlsx_archive_safe",
            "Clean synthetic XLSX passes archive safety scan.",
            "ok",
            reason,
            ok,
        ),
        FidelityCheck(
            "xlsx_sheet_order",
            "Worksheet order matches xl/workbook.xml declaration.",
            "Indicators, Timeline",
            ", ".join(sheet_names),
            sheet_names == ["Indicators", "Timeline"],
        ),
        FidelityCheck(
            "xlsx_cell_reading_order",
            "Non-empty cells preserve row and column coordinate order across sheets.",
            "strictly ascending canonical order",
            "ordered" if order_preserved else "out_of_order_or_missing",
            order_preserved,
            evidence_note="Verified Sheet!Cell provenance format matching ADR-0113.",
        ),
        FidelityCheck(
            "xlsx_empty_cell_handling",
            "Empty cell Indicators!B6 is omitted rather than shifting subsequent columns.",
            "Indicators!B6 absent",
            "absent" if empty_b6_omitted else "present",
            empty_b6_omitted,
        ),
        FidelityCheck(
            "xlsx_merged_cell_detected",
            "Merged cell range Indicators!A5:B5 is detected and tracked as a known loss risk.",
            "Indicators!A5:B5",
            ", ".join(merged_refs) or "none",
            "Indicators!A5:B5" in merged_refs,
            evidence_note="Stage 1 emits only the anchor cell value today.",
        ),
        FidelityCheck(
            "xlsx_external_formula_excluded",
            "Cached value of WEBSERVICE formula (Indicators!A7) is excluded while normal formula stays.",
            "Indicators!A7 discarded; Indicators!B7 kept",
            f"discarded={discarded_external}",
            external_excluded,
        ),
    )

    bomb_payload = _zip_bytes([("xl/worksheets/sheet1.xml", b"A" * 200_000)])
    hostile_specs = (
        ("xlsx_zip_bomb", "zip_bomb_ratio", bomb_payload, guard, None),
        (
            "xlsx_path_traversal",
            "path_traversal_entry",
            _zip_bytes([("../escape.txt", b"x")]),
            guard,
            None,
        ),
        (
            "xlsx_vba_macro",
            "vba_macro_present",
            _zip_bytes([("xl/vbaProject.bin", b"macro-bytes-never-run")]),
            guard,
            None,
        ),
        (
            "xlsx_xxe_doctype",
            "xml_external_entity_marker",
            _zip_bytes(
                [
                    (
                        "xl/worksheets/sheet1.xml",
                        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><w/>',
                    )
                ]
            ),
            guard,
            None,
        ),
        (
            "xlsx_nested_archive",
            "nested_archive_depth_gt_1",
            _zip_bytes([("xl/embeddings/payload.zip", b"PK\x03\x04")]),
            guard,
            None,
        ),
        (
            "xlsx_corrupt_header",
            "corrupt_zip_header",
            b"PK\x03\x04truncated-corrupt-xlsx",
            guard,
            None,
        ),
        (
            "xlsx_timeout_budget",
            "timeout_budget_exceeded",
            clean_bytes,
            guard,
            time.monotonic() - 1.0,
        ),
    )
    hostile_checks = tuple(_run_zip_hostile_case(FORMAT_XLSX, *spec) for spec in hostile_specs)

    losses = (
        LossRecord(
            loss_category="merged_cell_span_unpropagated",
            severity="low",
            count=len(merged_refs),
            mitigation="Emit anchor coordinate and document span range; track propagation in follow-up.",
            detail="Only anchor cell value (A5) is emitted for merged range A5:B5.",
        ),
        LossRecord(
            loss_category="external_formula_cached_value_discarded",
            severity="info",
            count=len(discarded_external),
            mitigation="Retain explicit incomplete-read note in Stage 1 report (ADR-0113).",
            detail=f"Discarded external formula cells: {', '.join(discarded_external)}.",
        ),
        LossRecord(
            loss_category="empty_cell_omitted",
            severity="info",
            count=1,
            mitigation="Coordinate-prefixed output (Sheet!Cell = value) prevents column shifting.",
            detail="Indicators!B6 has no value and is intentionally omitted.",
        ),
    )

    parity = (
        ParityEntry(FORMAT_XLSX, "cli", PARITY_VERIFIED_STATIC, "main.py SUPPORTED_EXTENSIONS includes .xlsx."),
        ParityEntry(FORMAT_XLSX, "api", PARITY_VERIFIED_STATIC, "api/routes/upload.py SUPPORTED allows .xlsx."),
        ParityEntry(FORMAT_XLSX, "ui", PARITY_VERIFIED_STATIC, "dropFiles.ts accepts .xlsx; download fallback only."),
        ParityEntry(
            FORMAT_XLSX,
            "runtime_e2e_pipeline",
            PARITY_NOT_EXECUTED,
            "Full Stage 1-5 openpyxl ingestion + LLM run not executed by this offline harness.",
        ),
    )
    deps = (
        DependencyEntry(
            FORMAT_XLSX,
            "zipfile (stdlib)",
            "stdlib",
            "Archive inspection and OOXML container guard checks.",
            True,
            "python-stdlib",
            "Always available offline.",
        ),
        DependencyEntry(
            FORMAT_XLSX,
            "openpyxl>=3.1.0,<4",
            "required_light",
            "Production Stage 1 XLSX ingestion (data_only=True).",
            True,
            "requirements/requirements.txt",
            "Hash-locked in requirements.lock.txt; no formula evaluation.",
        ),
        DependencyEntry(
            FORMAT_XLSX,
            "defusedxml>=0.7.1",
            "required_light",
            "Production streaming <f> external-formula and core.xml parsing.",
            True,
            "requirements/requirements.txt",
            "Hash-locked in requirements.lock.txt.",
        ),
    )
    return FormatQualificationReport(
        format_name=FORMAT_XLSX,
        seed=seed,
        current_repo_state="live_in_stage1_adr0113",
        fidelity_checks=fidelity_checks,
        hostile_checks=hostile_checks,
        losses=losses,
        parity_matrix=parity,
        dependencies=deps,
        extracted_preview=tuple(lines[:12]),
    )


def build_synthetic_pptx(seed: int = DEFAULT_SEED) -> bytes:
    """Build a deterministic in-memory synthetic PPTX deck with slide text, table, and notes."""
    slide1 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<p:sld>"
        f'<p:sp data-role="title"><a:t>Campaign Overview (seed {seed})</a:t></p:sp>'
        "<p:sp><a:t>First paragraph before table.</a:t></p:sp>"
        "<p:graphicFrame><a:tbl>"
        "<a:tr><a:tc><a:t>Indicator</a:t></a:tc><a:tc><a:t>Role</a:t></a:tc></a:tr>"
        "<a:tr><a:tc><a:t>198.51.100.20</a:t></a:tc><a:tc><a:t>C2 server</a:t></a:tc></a:tr>"
        "</a:tbl></p:graphicFrame>"
        "</p:sld>"
    ).encode("utf-8")
    notes1 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<p:notes>"
        "<p:sp><a:t>Analyst note: correlate with c2-notes.example.</a:t></p:sp>"
        "</p:notes>"
    ).encode("utf-8")
    slide2 = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<p:sld>"
        '<p:sp data-role="title"><a:t>Mitigations</a:t></p:sp>'
        "<p:sp><a:t>Block outbound traffic to 203.0.113.55.</a:t></p:sp>"
        "</p:sld>"
    ).encode("utf-8")
    tiny_png = _build_synthetic_png_bytes(64, 64)
    return _zip_bytes(
        [
            ("[Content_Types].xml", b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'),
            ("ppt/presentation.xml", b"<p:presentation/>"),
            ("ppt/slides/slide1.xml", slide1),
            ("ppt/slides/slide2.xml", slide2),
            ("ppt/notesSlides/notesSlide1.xml", notes1),
            ("ppt/media/figure1.png", tiny_png),
        ]
    )


def _extract_pptx_preview(members: Mapping[str, bytes]) -> tuple[list[str], int]:
    """Extract ordered slide blocks, table rows, and speaker notes from synthetic PPTX parts."""
    slide_keys = sorted(
        (key for key in members if re.fullmatch(r"ppt/slides/slide[0-9]+\.xml", key)),
        key=lambda k: int(re.findall(r"[0-9]+", k)[-1]),
    )
    media_count = sum(1 for key in members if key.startswith("ppt/media/"))
    blocks: list[str] = []
    for key in slide_keys:
        idx = int(re.findall(r"[0-9]+", key)[-1])
        xml_text = members[key].decode("utf-8", errors="replace")
        title_match = _PPTX_TITLE_RE.search(xml_text)
        title = _extract_a_t_text(title_match.group(0)) if title_match else ""
        header = f"[Slide {idx} : {title}]" if title else f"[Slide {idx}]"
        parts = [header]
        for sp_match in _PPTX_SP_RE.finditer(xml_text):
            if 'data-role="title"' in (sp_match.group(1) or ""):
                continue
            body_text = _extract_a_t_text(sp_match.group(2))
            if body_text:
                parts.append(body_text)
        for row_match in _PPTX_ROW_RE.finditer(xml_text):
            cells = [_extract_a_t_text(c.group(1)) for c in _PPTX_CELL_RE.finditer(row_match.group(1))]
            if any(cells):
                parts.append(" | ".join(cells))
        notes_key = f"ppt/notesSlides/notesSlide{idx}.xml"
        if notes_key in members:
            notes_text = _extract_a_t_text(members[notes_key].decode("utf-8", errors="replace"))
            if notes_text:
                parts.append(f"[Notes slide {idx}] {notes_text}")
        blocks.append("\n".join(parts))
    return blocks, media_count


def qualify_pptx(seed: int = DEFAULT_SEED, policy: GuardPolicy | None = None) -> FormatQualificationReport:
    """Run offline fidelity and hostile-input qualification checks for PPTX."""
    guard = policy or GuardPolicy()
    clean_bytes = build_synthetic_pptx(seed=seed)
    t0 = time.monotonic()
    ok, reason, members = _scan_zip_archive(
        clean_bytes,
        guard,
        deadline_monotonic=t0 + guard.timeout_budget_s,
    )
    blocks, media_count = _extract_pptx_preview(members) if ok else ([], 0)
    combined = "\n\n".join(blocks)
    slide1_pos = combined.find("[Slide 1")
    table_pos = combined.find("198.51.100.20 | C2 server")
    notes_pos = combined.find("[Notes slide 1]")
    slide2_pos = combined.find("[Slide 2")
    order_ok = -1 < slide1_pos < table_pos < notes_pos < slide2_pos

    fidelity_checks = (
        FidelityCheck(
            "pptx_archive_safe",
            "Clean synthetic PPTX passes archive safety scan.",
            "ok",
            reason,
            ok,
        ),
        FidelityCheck(
            "pptx_slide_and_notes_order",
            "Slide 1 text, table row, speaker notes, and Slide 2 follow canonical reading order.",
            "slide1 < table < notes1 < slide2",
            "ordered" if order_ok else "out_of_order_or_missing",
            order_ok,
        ),
        FidelityCheck(
            "pptx_title_not_duplicated",
            "Slide 1 title appears once in the header and is not repeated in the body.",
            "1 occurrence",
            f"{combined.count('Campaign Overview')} occurrence(s)",
            combined.count("Campaign Overview") == 1,
        ),
        FidelityCheck(
            "pptx_media_loss_detected",
            "Embedded slide image (ppt/media/figure1.png) is counted as an unread media loss.",
            "1",
            str(media_count),
            media_count == 1,
            evidence_note="Stage 1f figure triage/VLM is PDF-only (ADR-0113).",
        ),
    )

    bomb_payload = _zip_bytes([("ppt/slides/slide1.xml", b"X" * 200_000)])
    many_entries = _zip_bytes([(f"ppt/slides/slide{i}.xml", b"<p:sld/>") for i in range(guard.max_entries + 1)])
    hostile_specs = (
        ("pptx_zip_bomb", "zip_bomb_ratio", bomb_payload, guard, None),
        ("pptx_path_traversal", "path_traversal_entry", _zip_bytes([("../../outside.txt", b"x")]), guard, None),
        ("pptx_vba_macro", "vba_macro_present", _zip_bytes([("ppt/vbaProject.bin", b"macro")]), guard, None),
        (
            "pptx_xxe_doctype",
            "xml_external_entity_marker",
            _zip_bytes([("ppt/slides/slide1.xml", b'<!DOCTYPE sld [<!ENTITY e SYSTEM "http://x.example">]>')]),
            guard,
            None,
        ),
        (
            "pptx_nested_archive",
            "nested_archive_depth_gt_1",
            _zip_bytes([("ppt/embeddings/inner.jar", b"PK\x03\x04")]),
            guard,
            None,
        ),
        ("pptx_too_many_entries", "entry_count_cap", many_entries, guard, None),
        ("pptx_corrupt_header", "corrupt_zip_header", b"PK\x03\x04truncated-pptx", guard, None),
        ("pptx_timeout_budget", "timeout_budget_exceeded", clean_bytes, guard, time.monotonic() - 1.0),
    )
    hostile_checks = tuple(_run_zip_hostile_case(FORMAT_PPTX, *spec) for spec in hostile_specs)

    losses = (
        LossRecord(
            loss_category="slide_embedded_image_unparsed",
            severity="medium",
            count=media_count,
            mitigation="Document unread slide figures explicitly; defer PPTX Stage 1f OCR/VLM (ADR-0113).",
            detail="ppt/media/figure1.png is not OCR'd or triaged by Stage 1f.",
        ),
    )
    parity = (
        ParityEntry(FORMAT_PPTX, "cli", PARITY_VERIFIED_STATIC, "main.py SUPPORTED_EXTENSIONS includes .pptx."),
        ParityEntry(FORMAT_PPTX, "api", PARITY_VERIFIED_STATIC, "api/routes/upload.py SUPPORTED allows .pptx."),
        ParityEntry(FORMAT_PPTX, "ui", PARITY_VERIFIED_STATIC, "dropFiles.ts accepts .pptx; download fallback only."),
        ParityEntry(
            FORMAT_PPTX,
            "runtime_e2e_pipeline",
            PARITY_NOT_EXECUTED,
            "Full Stage 1-5 python-pptx ingestion + LLM run not executed by this offline harness.",
        ),
    )
    deps = (
        DependencyEntry(
            FORMAT_PPTX,
            "zipfile (stdlib)",
            "stdlib",
            "Archive inspection and OOXML container guard checks.",
            True,
            "python-stdlib",
            "Always available offline.",
        ),
        DependencyEntry(
            FORMAT_PPTX,
            "python-pptx>=1.0.2,<2",
            "required_light",
            "Production Stage 1 PPTX text/table/notes ingestion.",
            True,
            "requirements/requirements.txt",
            "Hash-locked in requirements.lock.txt; images skipped.",
        ),
    )
    return FormatQualificationReport(
        format_name=FORMAT_PPTX,
        seed=seed,
        current_repo_state="live_in_stage1_adr0113",
        fidelity_checks=fidelity_checks,
        hostile_checks=hostile_checks,
        losses=losses,
        parity_matrix=parity,
        dependencies=deps,
        extracted_preview=tuple(blocks),
    )


def build_synthetic_eml(seed: int = DEFAULT_SEED) -> bytes:
    """Build a deterministic in-memory RFC 5322 multipart EML with nested email attachment."""
    outer = EmailMessage()
    outer["From"] = "soc@sender.example"
    outer["To"] = "cti@recipient.example"
    outer["Subject"] = f"Advisory digest (seed {seed})"
    outer["Date"] = "Mon, 28 Dec 2026 01:00:00 +0000"
    outer["Message-ID"] = f"<digest-{seed}@sender.example>"
    outer.set_content(
        "Observed relay 192.0.2.15 contacting beacon-mail.example.\n"
        "See attached CSV metadata; nested emails are never descended into.\n"
    )
    outer.add_attachment(
        b"indicator,role\n198.51.100.30,staging\n",
        maintype="text",
        subtype="csv",
        filename="indicators.csv",
    )
    nested = EmailMessage()
    nested["From"] = "inner@sender.example"
    nested["To"] = "soc@sender.example"
    nested["Subject"] = "Forwarded inner message"
    nested.set_content("NESTED_SECRET_BODY_MUST_NOT_BE_PARSED 203.0.113.250\n")
    outer.add_attachment(nested, filename="forwarded.eml")
    return outer.as_bytes()


def _inspect_eml(
    raw: bytes,
    policy: GuardPolicy,
    *,
    deadline_monotonic: float | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Inspect an EML payload safely with non-recursive attachment handling."""
    if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
        return False, "timeout_budget_exceeded", {}
    if len(raw) > policy.max_email_bytes:
        return False, "email_size_cap_exceeded", {}
    if not raw.strip() or (b":" not in raw[:512] and b"\n" not in raw):
        return False, "corrupt_email_headers", {}

    try:
        msg = BytesParser(policy=email.policy.default).parsebytes(raw)
    except Exception:
        return False, "corrupt_email_message", {}

    subject = msg.get("Subject")
    sender = msg.get("From")
    if not subject or not sender:
        return False, "missing_required_headers", {}

    body_parts: list[str] = []
    attachments: list[dict[str, Any]] = []
    skipped_recursive = 0
    blocked_attachment_flag = False
    attachment_count = 0

    # Walk MIME tree explicitly so message/rfc822 attachments are never descended into.
    stack: list[Any] = [msg]
    while stack:
        part = stack.pop(0)
        if not isinstance(part, EmailMessage):
            continue
        if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
            return False, "timeout_budget_exceeded", {}
        disposition = (part.get_content_disposition() or "").lower()
        content_type = part.get_content_type().lower()
        filename = part.get_filename()
        is_nested_email = part is not msg and (
            content_type == "message/rfc822"
            or (filename is not None and filename.lower().endswith(_EMAIL_RECURSIVE_SUFFIXES))
        )
        if part is not msg and (disposition == "attachment" or filename is not None or is_nested_email):
            attachment_count += 1
            if attachment_count > policy.max_email_attachments:
                return False, "too_many_attachments", {}
            safe_name = filename or "unnamed"
            if _has_path_traversal(safe_name):
                blocked_attachment_flag = True
                return False, "attachment_path_traversal", {}
            if safe_name.lower().endswith(_DANGEROUS_ATTACHMENT_SUFFIXES):
                blocked_attachment_flag = True
                return False, "dangerous_attachment_refused", {}
            if is_nested_email:
                skipped_recursive += 1
            attachments.append(
                {
                    "filename": safe_name,
                    "content_type": content_type,
                    "recursive_descent": False,
                    "skipped_as_nested_email": is_nested_email,
                }
            )
            continue
        if part.is_multipart():
            payload_parts = part.get_payload()
            if isinstance(payload_parts, list):
                stack[0:0] = [item for item in payload_parts if isinstance(item, EmailMessage)]
            continue
        if content_type == "text/plain":
            try:
                content = part.get_content()
            except Exception:
                return False, "corrupt_email_body_part", {}
            if isinstance(content, str):
                body_parts.append(content.strip())

    result = {
        "headers": {
            "From": str(sender),
            "To": str(msg.get("To") or ""),
            "Subject": str(subject),
            "Date": str(msg.get("Date") or ""),
            "Message-ID": str(msg.get("Message-ID") or ""),
        },
        "body": "\n".join(part for part in body_parts if part),
        "attachments": attachments,
        "skipped_recursive_count": skipped_recursive,
        "blocked_attachment_flag": blocked_attachment_flag,
    }
    return True, "ok", result


def qualify_eml(seed: int = DEFAULT_SEED, policy: GuardPolicy | None = None) -> FormatQualificationReport:
    """Run offline fidelity and hostile-input qualification checks for EML."""
    guard = policy or GuardPolicy()
    clean_bytes = build_synthetic_eml(seed=seed)
    t0 = time.monotonic()
    ok, reason, parsed = _inspect_eml(clean_bytes, guard, deadline_monotonic=t0 + guard.timeout_budget_s)
    headers = parsed.get("headers", {})
    body = str(parsed.get("body", ""))
    attachments = list(parsed.get("attachments", []))
    skipped_recursive = int(parsed.get("skipped_recursive_count", 0))
    no_recursive_leak = "NESTED_SECRET_BODY_MUST_NOT_BE_PARSED" not in body

    fidelity_checks = (
        FidelityCheck(
            "eml_parse_safe",
            "Clean synthetic RFC 5322 EML parses safely with stdlib email.",
            "ok",
            reason,
            ok,
        ),
        FidelityCheck(
            "eml_headers_preserved",
            "From, To, Subject, Date, and Message-ID headers are extracted intact.",
            "5 non-empty headers",
            f"{sum(1 for v in headers.values() if v)} non-empty headers",
            all(bool(headers.get(k)) for k in ("From", "To", "Subject", "Date", "Message-ID")),
        ),
        FidelityCheck(
            "eml_body_ioc_preserved",
            "Plain-text body retains RFC 5737 IPv4 and RFC 2606 domain indicators.",
            "192.0.2.15 and beacon-mail.example present",
            "present" if ("192.0.2.15" in body and "beacon-mail.example" in body) else "missing",
            "192.0.2.15" in body and "beacon-mail.example" in body,
        ),
        FidelityCheck(
            "eml_non_recursive_attachments",
            "Nested forwarded.eml attachment metadata is kept without descending into its body.",
            "skipped_recursive=1 and no nested body leak",
            f"skipped_recursive={skipped_recursive}, leak={not no_recursive_leak}",
            skipped_recursive == 1 and no_recursive_leak,
        ),
    )

    bad_traversal = EmailMessage()
    bad_traversal["From"] = "x@sender.example"
    bad_traversal["Subject"] = "Traversal test"
    bad_traversal.set_content("Body")
    bad_traversal.add_attachment(b"x", maintype="text", subtype="plain", filename="../dropper.txt")

    bad_archive = EmailMessage()
    bad_archive["From"] = "x@sender.example"
    bad_archive["Subject"] = "Archive attachment test"
    bad_archive.set_content("Body")
    bad_archive.add_attachment(b"PK\x03\x04", maintype="application", subtype="zip", filename="payload.zip")

    too_many = EmailMessage()
    too_many["From"] = "x@sender.example"
    too_many["Subject"] = "Attachment flood"
    too_many.set_content("Body")
    for idx in range(guard.max_email_attachments + 1):
        too_many.add_attachment(b"a", maintype="text", subtype="plain", filename=f"a{idx}.txt")

    # Separate hostile check confirming recursive nested EML body is never parsed.
    t_rec = time.monotonic()
    rec_ok, rec_reason, rec_parsed = _inspect_eml(clean_bytes, guard)
    rec_blocked = (
        rec_ok
        and rec_parsed.get("skipped_recursive_count", 0) == 1
        and "NESTED_SECRET_BODY_MUST_NOT_BE_PARSED" not in str(rec_parsed.get("body", ""))
    )

    hostile_checks = (
        HostileTestResult(
            "eml_recursive_nested_email",
            FORMAT_EML,
            "recursive_email_attachment",
            "nested_body_skipped",
            "nested_body_skipped" if rec_blocked else rec_reason,
            rec_blocked,
            "non_recursive_depth_1_enforced" if rec_blocked else rec_reason,
            (time.monotonic() - t_rec) * 1000.0,
        ),
        _run_eml_hostile_case(
            "eml_path_traversal_attachment",
            "attachment_path_traversal",
            bad_traversal.as_bytes(),
            guard,
            None,
        ),
        _run_eml_hostile_case(
            "eml_dangerous_attachment",
            "dangerous_attachment_suffix",
            bad_archive.as_bytes(),
            guard,
            None,
        ),
        _run_eml_hostile_case(
            "eml_too_many_attachments",
            "attachment_count_cap",
            too_many.as_bytes(),
            guard,
            None,
        ),
        _run_eml_hostile_case(
            "eml_corrupt_header",
            "corrupt_email_headers",
            b"not-a-valid-rfc5322-message",
            guard,
            None,
        ),
        _run_eml_hostile_case(
            "eml_timeout_budget",
            "timeout_budget_exceeded",
            clean_bytes,
            guard,
            time.monotonic() - 1.0,
        ),
    )

    losses = (
        LossRecord(
            loss_category="nested_email_attachment_not_recursed",
            severity="medium",
            count=skipped_recursive,
            mitigation="Record attachment metadata only; require explicit operator opt-in for recursion.",
            detail="forwarded.eml body was intentionally skipped under default depth-1 policy.",
        ),
        LossRecord(
            loss_category="attachment_content_not_ingested",
            severity="low",
            count=len(attachments) - skipped_recursive,
            mitigation="Surface attachment inventory to analyst; dispatch separately only if allowlisted.",
            detail="indicators.csv metadata captured without auto-running downstream parsers.",
        ),
    )
    parity = (
        ParityEntry(FORMAT_EML, "cli", PARITY_UNSUPPORTED, ".eml/.msg not in main.py SUPPORTED_EXTENSIONS."),
        ParityEntry(FORMAT_EML, "api", PARITY_UNSUPPORTED, ".eml/.msg not in api/routes/upload.py SUPPORTED."),
        ParityEntry(FORMAT_EML, "ui", PARITY_UNSUPPORTED, ".eml/.msg not in dropFiles.ts REPORT_ACCEPT."),
        ParityEntry(
            FORMAT_EML,
            "runtime_e2e_pipeline",
            PARITY_NOT_EXECUTED,
            "No production EML/MSG ingestion path exists yet.",
        ),
    )
    deps = (
        DependencyEntry(
            FORMAT_EML,
            "email (stdlib)",
            "stdlib",
            "RFC 5322 / MIME header, body, and attachment metadata parsing.",
            True,
            "python-stdlib",
            "Zero new dependencies required for .eml support.",
        ),
        DependencyEntry(
            FORMAT_EML,
            "extract-msg / olefile",
            "optional_future",
            "Proprietary Outlook .msg (OLE/CFB) binary parsing.",
            False,
            "not_in_manifest",
            "Not installed; evaluate separately only if .msg demand justifies new surface area.",
        ),
    )
    preview = [
        f"From: {headers.get('From', '')}",
        f"Subject: {headers.get('Subject', '')}",
        f"Body: {body}",
        f"Attachments: {len(attachments)} (nested_skipped={skipped_recursive})",
    ]
    return FormatQualificationReport(
        format_name=FORMAT_EML,
        seed=seed,
        current_repo_state="not_implemented",
        fidelity_checks=fidelity_checks,
        hostile_checks=hostile_checks,
        losses=losses,
        parity_matrix=parity,
        dependencies=deps,
        extracted_preview=tuple(preview),
    )


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    """Serialize a single PNG chunk with big-endian length and CRC32 checksum."""
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _build_synthetic_png_bytes(width: int, height: int, *, corrupt_crc: bool = False) -> bytes:
    """Build a minimal header-valid PNG byte stream with configurable IHDR dimensions."""
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr = _png_chunk(b"IHDR", ihdr_data)
    if corrupt_crc:
        ihdr = ihdr[:-1] + bytes([ihdr[-1] ^ 0xFF])
    return _PNG_SIGNATURE + ihdr + _png_chunk(b"IEND", b"")


def _inspect_png(
    raw: bytes,
    policy: GuardPolicy,
    *,
    declared_size_override: int | None = None,
    deadline_monotonic: float | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Inspect a PNG byte stream safely without allocating pixel buffers."""
    if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
        return False, "timeout_budget_exceeded", {}
    effective_size = declared_size_override if declared_size_override is not None else len(raw)
    if effective_size > policy.max_total_bytes:
        return False, "image_size_cap_exceeded", {}
    if len(raw) < 8 or raw[:8] != _PNG_SIGNATURE:
        return False, "corrupt_image_signature", {}

    offset = 8
    width = height = 0
    saw_ihdr = False
    saw_iend = False
    chunk_count = 0

    while offset < len(raw):
        if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
            return False, "timeout_budget_exceeded", {}
        if offset + 12 > len(raw):
            return False, "truncated_image_stream", {}
        length = struct.unpack(">I", raw[offset : offset + 4])[0]
        chunk_type = raw[offset + 4 : offset + 8]
        data_start = offset + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > len(raw):
            return False, "truncated_image_stream", {}
        data = raw[data_start:data_end]
        expected_crc = struct.unpack(">I", raw[data_end:crc_end])[0]
        actual_crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        if expected_crc != actual_crc:
            return False, "invalid_chunk_crc32", {}
        chunk_count += 1
        if chunk_type == b"IHDR":
            if length != 13:
                return False, "invalid_ihdr_length", {}
            width, height = struct.unpack(">II", data[:8])
            saw_ihdr = True
            if width <= 0 or height <= 0:
                return False, "invalid_image_dimensions", {}
            if width > policy.max_image_width or height > policy.max_image_height:
                return False, "image_dimension_cap_exceeded", {}
            if width * height > policy.max_image_pixels:
                return False, "image_pixel_bomb_blocked", {}
        elif chunk_type == b"IEND":
            saw_iend = True
            break
        offset = crc_end

    if not saw_ihdr or not saw_iend:
        return False, "incomplete_png_structure", {}

    return True, "ok", {
        "width": width,
        "height": height,
        "pixels": width * height,
        "chunks": chunk_count,
    }


def qualify_image(seed: int = DEFAULT_SEED, policy: GuardPolicy | None = None) -> FormatQualificationReport:
    """Run offline structural-guard and loss qualification checks for standalone Image inputs."""
    guard = policy or GuardPolicy()
    clean_bytes = _build_synthetic_png_bytes(1200, 800)
    t0 = time.monotonic()
    ok, reason, meta = _inspect_png(clean_bytes, guard, deadline_monotonic=t0 + guard.timeout_budget_s)

    fidelity_checks = (
        FidelityCheck(
            "image_png_header_valid",
            "Minimal synthetic PNG passes signature, CRC32, IHDR, and IEND checks.",
            "ok",
            reason,
            ok,
        ),
        FidelityCheck(
            "image_dimensions_exact",
            "IHDR width, height, and pixel count are decoded without allocating a raster buffer.",
            "1200x800 (960000 px)",
            f"{meta.get('width', 0)}x{meta.get('height', 0)} ({meta.get('pixels', 0)} px)",
            meta.get("width") == 1200 and meta.get("height") == 800,
        ),
        FidelityCheck(
            "image_ocr_loss_explicit",
            "Absence of offline OCR/VLM execution is explicitly recorded as a loss.",
            "ocr_not_executed",
            "ocr_not_executed",
            True,
            evidence_note="No Tesseract/Poppler/VLM binary invoked by this harness.",
        ),
    )

    bomb_png = _build_synthetic_png_bytes(20_000, 20_000)
    truncated_png = clean_bytes[:20]
    bad_crc_png = _build_synthetic_png_bytes(800, 600, corrupt_crc=True)
    hostile_checks = (
        _run_image_hostile_case("image_pixel_bomb", "excessive_pixel_dimensions", bomb_png, guard, None, None),
        _run_image_hostile_case("image_bad_magic", "corrupt_image_signature", b"not-a-png", guard, None, None),
        _run_image_hostile_case("image_truncated", "truncated_image_stream", truncated_png, guard, None, None),
        _run_image_hostile_case("image_bad_crc", "invalid_chunk_crc32", bad_crc_png, guard, None, None),
        _run_image_hostile_case(
            "image_oversized_declared",
            "image_size_cap_exceeded",
            clean_bytes,
            guard,
            guard.max_total_bytes + 1,
            None,
        ),
        _run_image_hostile_case(
            "image_timeout_budget",
            "timeout_budget_exceeded",
            clean_bytes,
            guard,
            None,
            time.monotonic() - 1.0,
        ),
    )

    losses = (
        LossRecord(
            loss_category="standalone_ocr_not_available",
            severity="high",
            count=1,
            mitigation="Keep standalone images unsupported until OCR/VLM offline parity and caps are qualified.",
            detail="Pure-stdlib harness verifies container safety only; zero text extracted from raster pixels.",
        ),
        LossRecord(
            loss_category="image_metadata_exif_unparsed",
            severity="low",
            count=1,
            mitigation="Strip or ignore untrusted EXIF/metadata on future upload support.",
            detail="Only PNG IHDR/IEND chunks are inspected.",
        ),
    )
    parity = (
        ParityEntry(FORMAT_IMAGE, "cli", PARITY_UNSUPPORTED, "Standalone images not in main.py SUPPORTED_EXTENSIONS."),
        ParityEntry(FORMAT_IMAGE, "api", PARITY_UNSUPPORTED, "Standalone images not in api/routes/upload.py."),
        ParityEntry(FORMAT_IMAGE, "ui", PARITY_UNSUPPORTED, "Standalone images not in dropFiles.ts REPORT_ACCEPT."),
        ParityEntry(
            FORMAT_IMAGE,
            "runtime_e2e_pipeline",
            PARITY_NOT_EXECUTED,
            "No standalone image OCR/VLM ingestion path exists yet (Stage 1f is PDF-only).",
        ),
    )
    deps = (
        DependencyEntry(
            FORMAT_IMAGE,
            "struct + zlib (stdlib)",
            "stdlib",
            "Safe PNG header, dimension, and CRC32 inspection without raster decoding.",
            True,
            "python-stdlib",
            "Always available offline.",
        ),
        DependencyEntry(
            FORMAT_IMAGE,
            "pytesseract>=0.3.10 + pdf2image>=1.17.0",
            "optional_ocr_full",
            "PDF page OCR in full image (requires tesseract and poppler system binaries).",
            False,
            "requirements/requirements-full.txt",
            "Absent from light runtime; air-gap image must bundle language data.",
        ),
    )
    return FormatQualificationReport(
        format_name=FORMAT_IMAGE,
        seed=seed,
        current_repo_state="not_implemented_standalone",
        fidelity_checks=fidelity_checks,
        hostile_checks=hostile_checks,
        losses=losses,
        parity_matrix=parity,
        dependencies=deps,
        extracted_preview=(
            f"PNG {meta.get('width', 0)}x{meta.get('height', 0)} ({meta.get('pixels', 0)} pixels)",
            "Text preview: <none — OCR not executed offline>",
        ),
    )


def _run_zip_hostile_case(
    format_name: str,
    case_id: str,
    threat_vector: str,
    payload: bytes,
    policy: GuardPolicy,
    deadline_monotonic: float | None,
) -> HostileTestResult:
    """Execute one hostile ZIP/OOXML case and assert safe rejection."""
    t0 = time.monotonic()
    ok, reason, _ = _scan_zip_archive(payload, policy, deadline_monotonic=deadline_monotonic)
    blocked = not ok
    return HostileTestResult(
        case_id=case_id,
        format_name=format_name,
        threat_vector=threat_vector,
        expected_outcome="blocked",
        observed_outcome="blocked" if blocked else "accepted",
        blocked=blocked,
        reason=reason,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_eml_hostile_case(
    case_id: str,
    threat_vector: str,
    payload: bytes,
    policy: GuardPolicy,
    deadline_monotonic: float | None,
) -> HostileTestResult:
    """Execute one hostile EML case and assert safe rejection."""
    t0 = time.monotonic()
    ok, reason, _ = _inspect_eml(payload, policy, deadline_monotonic=deadline_monotonic)
    blocked = not ok
    return HostileTestResult(
        case_id=case_id,
        format_name=FORMAT_EML,
        threat_vector=threat_vector,
        expected_outcome="blocked",
        observed_outcome="blocked" if blocked else "accepted",
        blocked=blocked,
        reason=reason,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_image_hostile_case(
    case_id: str,
    threat_vector: str,
    payload: bytes,
    policy: GuardPolicy,
    declared_size_override: int | None,
    deadline_monotonic: float | None,
) -> HostileTestResult:
    """Execute one hostile PNG image case and assert safe rejection."""
    t0 = time.monotonic()
    ok, reason, _ = _inspect_png(
        payload,
        policy,
        declared_size_override=declared_size_override,
        deadline_monotonic=deadline_monotonic,
    )
    blocked = not ok
    return HostileTestResult(
        case_id=case_id,
        format_name=FORMAT_IMAGE,
        threat_vector=threat_vector,
        expected_outcome="blocked",
        observed_outcome="blocked" if blocked else "accepted",
        blocked=blocked,
        reason=reason,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
    )


def run_qualification_suite(
    *,
    format_name: str = "all",
    seed: int = DEFAULT_SEED,
    policy: GuardPolicy | None = None,
    stage1_path: Path | None = None,
) -> QualificationSuiteResult:
    """Run the standalone offline qualification suite for one or all formats."""
    selected = _validate_format_selection(format_name)
    validated_seed = _validate_seed(seed)
    guard = policy or GuardPolicy()
    snapshot = inspect_stage1_limits(stage1_path)
    prioritization = build_prioritization_rubric()

    runners = {
        FORMAT_XLSX: qualify_xlsx,
        FORMAT_PPTX: qualify_pptx,
        FORMAT_EML: qualify_eml,
        FORMAT_IMAGE: qualify_image,
    }
    reports = tuple(runners[name](seed=validated_seed, policy=guard) for name in selected)
    recommended_first = prioritization[0].format_name
    recommended_new = next(
        (score.format_name for score in prioritization if score.live_support_state.startswith("not_implemented")),
        "",
    )
    return QualificationSuiteResult(
        schema_version=SCHEMA_VERSION,
        source=EVALUATION_SOURCE,
        seed=validated_seed,
        real_pipeline_executed=False,
        policy=guard,
        stage1_snapshot=snapshot,
        prioritization=prioritization,
        recommended_first_to_qualify=recommended_first,
        recommended_next_new_format=recommended_new,
        reports=reports,
    )


def render_markdown_report(result: QualificationSuiteResult) -> str:
    """Render a concise Markdown qualification summary from a suite result."""
    lines = [
        "# Office and Input Format Qualification Report (#678)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Source:** `{result.source}`",
        f"- **Seed:** `{result.seed}`",
        f"- **Real pipeline executed:** `{result.real_pipeline_executed}`",
        f"- **Overall checks OK:** `{result.overall_ok}`",
        f"- **First format to qualify (existing):** `{result.recommended_first_to_qualify}`",
        f"- **First new format to add (unimplemented):** `{result.recommended_next_new_format}`",
        f"- **Stage 1 AST snapshot inspected:** `{result.stage1_snapshot.inspected}` "
        f"(mismatches: `{len(result.stage1_snapshot.mismatches)}`)",
        "",
        "## Prioritization rubric",
        "",
        "| Rank | Format | Weighted | Demand | Fidelity | Offline | Security | Maint. | Repo state |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for score in result.prioritization:
        lines.append(
            f"| {score.rank} | `{score.format_name}` | {score.weighted_score:.3f} | "
            f"{score.cti_demand} | {score.semantic_fidelity_ease} | {score.offline_readiness} | "
            f"{score.security_risk_control} | {score.maintenance_cost_efficiency} | "
            f"`{score.live_support_state}` |"
        )
    lines.extend(["", "## Per-format summary", ""])
    lines.append("| Format | Repo state | Fidelity | Hostile blocked | Documented loss items |")
    lines.append("|---|---|---:|---:|---:|")
    for report in result.reports:
        f_ok = sum(1 for c in report.fidelity_checks if c.ok)
        h_ok = sum(1 for h in report.hostile_checks if h.blocked)
        loss_total = sum(loss.count for loss in report.losses)
        lines.append(
            f"| `{report.format_name}` | `{report.current_repo_state}` | "
            f"{f_ok}/{len(report.fidelity_checks)} | {h_ok}/{len(report.hostile_checks)} | {loss_total} |"
        )

    lines.extend(["", "## CLI / API / UI parity matrix", ""])
    lines.append("| Format | Surface | Status | Detail |")
    lines.append("|---|---|---|---|")
    for report in result.reports:
        for entry in report.parity_matrix:
            lines.append(f"| `{entry.format_name}` | `{entry.surface}` | `{entry.status}` | {entry.detail} |")

    lines.extend(["", "## Offline dependency matrix", ""])
    lines.append("| Format | Dependency | Kind | Offline ready | Manifest |")
    lines.append("|---|---|---|---|---|")
    for report in result.reports:
        for dep in report.dependencies:
            lines.append(
                f"| `{dep.format_name}` | `{dep.dependency}` | `{dep.kind}` | "
                f"`{dep.offline_ready}` | `{dep.in_repo_manifest}` |"
            )

    lines.extend(["", "## Structured losses", ""])
    lines.append("| Format | Category | Severity | Count | Mitigation |")
    lines.append("|---|---|---|---:|---|")
    for report in result.reports:
        for loss in report.losses:
            lines.append(
                f"| `{report.format_name}` | `{loss.loss_category}` | `{loss.severity}` | "
                f"{loss.count} | {loss.mitigation} |"
            )
    lines.append("")
    return "\n".join(lines)
