# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline evaluation harness for CVSS/OpenCTI, KEV, and EPSS enrichment (#1143).

This module is pure stdlib and performs zero network calls.  It evaluates:

* **Legacy and OpenCTI CVSS compatibility.**  Checks via read-only AST
  inspection what ``pipeline/stage4_stix_mapping.py`` currently emits
  (``x_cvss_v3_score`` and ``x_cvss_v3_vector``) and verifies that adding
  OpenCTI-compatible properties (``x_opencti_cvss_base_score``,
  ``x_opencti_cvss_base_severity``, ``x_opencti_cvss_vector_string``) keeps
  the legacy surface identical and avoids emitting ``null`` custom properties.
* **Offline, dated KEV (CISA) and EPSS (FIRST) simulation.**  Loads optional
  local snapshot files (JSON for KEV, JSON or CSV for EPSS) with explicit
  ``snapshot_date`` values and checks staleness against ``--as-of`` and
  ``--max-age-days``.
* **Strict tri-state semantics.**  Distinguishes everywhere between:
  ``absent_from_kev`` (catalog loaded, CVE not listed), ``source_not_loaded``
  (offline / no file supplied), ``score_zero`` (valid numeric ``0.0``, distinct
  from ``None``), and ``stale_snapshot`` (snapshot older than freshness window).
* **Provenance separation.**  Every enriched field is explicitly tagged with
  ``origin="external_enrichment"``, ``source``, and ``snapshot_date`` so it is
  never conflated with ``report_extracted`` facts.
* **GHSA-only boundary (#1401).**  Non-CVE advisories such as ``GHSA-*`` are
  never fabricated into CVE IDs, never given NVD CVE URLs, and never queried
  against KEV or EPSS snapshots.
* **No custom top-level exception classes.**  Validation failures raise stdlib
  ``ValueError``.
"""
from __future__ import annotations

import ast
import csv
import io
import json
import math
import random
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-vuln-cvss-kev-epss-eval/1"
EVALUATOR_VERSION = "vuln_cvss_kev_epss_eval/1.0"
DEFAULT_DATASET_VERSION = "synthetic-vuln-cvss-kev-epss-v1"
DEFAULT_AS_OF_DATE = "2026-12-28"
DEFAULT_MAX_AGE_DAYS = 30
DEFAULT_SEED = 1143
MAX_INPUT_BYTES = 20 * 1024 * 1024
FIRST_CVE_YEAR = 1999

SOURCE_SYNTHETIC = "synthetic_offline_fixture"
SOURCE_EXTERNAL_INPUT = "external_input_file"

ORIGIN_REPORT_EXTRACTED = "report_extracted"
ORIGIN_EXTERNAL_ENRICHMENT = "external_enrichment"

FEED_CIRCL_NVD = "circl_nvd"
FEED_CISA_KEV = "cisa_kev"
FEED_FIRST_EPSS = "first_epss"

STATUS_MATCHED = "matched"
STATUS_ABSENT_FROM_KEV = "absent_from_kev"
STATUS_ABSENT_FROM_EPSS = "absent_from_epss"
STATUS_SOURCE_NOT_LOADED = "source_not_loaded"
STATUS_STALE_SNAPSHOT = "stale_snapshot"
STATUS_SCORE_ZERO = "score_zero"
STATUS_EXCLUDED_NON_CVE = "excluded_non_cve"
STATUS_INVALID_ID = "invalid_id"
STATUS_MISSING = "missing"

ID_KIND_CVE = "cve"
ID_KIND_GHSA = "ghsa"
ID_KIND_INVALID = "invalid"

LEGACY_CVSS_PROPS: tuple[str, ...] = ("x_cvss_v3_score", "x_cvss_v3_vector")
OPENCTI_CVSS_PROPS: tuple[str, ...] = (
    "x_opencti_cvss_base_score",
    "x_opencti_cvss_base_severity",
    "x_opencti_cvss_vector_string",
)
KEV_PROPS: tuple[str, ...] = ("x_opencti_cisa_kev",)
EPSS_PROPS: tuple[str, ...] = (
    "x_ctiparsor_epss_score",
    "x_ctiparsor_epss_percentile",
)

# Standard OASIS STIX 2.1 namespace UUIDv5 for deterministic SCO/SDO IDs in offline simulation.
_STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
_CVE_RE = re.compile(r"^CVE-([0-9]{4})-([0-9]{4,12})$")
_GHSA_RE = re.compile(
    r"^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$",
    re.IGNORECASE,
)
_ISO_DATE_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})"
    r"(?:[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})?)?$"
)
_EPSS_COMMENT_DATE_RE = re.compile(r"score_date\s*[:=]\s*([0-9]{4}-[0-9]{2}-[0-9]{2})", re.IGNORECASE)

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Offline evaluation harness only: zero network calls are made (network_calls_executed=0).",
    "No live LLM calls or pipeline runs are executed (real_llm_executed=False).",
    "Live pipeline/stage4_stix_mapping.py and pipeline/stage2f_cve_enrichment.py "
    "are inspected read-only and never modified.",
    "Synthetic fixtures validate tri-state semantics, provenance separation, GHSA-only exclusion, "
    "and OpenCTI/legacy CVSS compatibility; they do not measure live feed availability.",
)


def parse_iso_date(value: str, field_name: str = "date") -> date:
    """Parse a strict ISO-8601 date or datetime string into a ``datetime.date``."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string, got {type(value).__name__}")
    stripped = value.strip()
    match = _ISO_DATE_RE.match(stripped)
    if not match:
        raise ValueError(f"invalid ISO date for {field_name}: {value!r}")
    year, month, day = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    try:
        return date(year, month, day)
    except ValueError as exc:
        raise ValueError(f"invalid calendar date for {field_name}: {value!r}") from exc


def _parse_finite_float(
    raw: Any,
    *,
    low: float,
    high: float,
    field_name: str,
    allow_none: bool = True,
) -> float | None:
    """Parse a finite numeric float within ``[low, high]``, rejecting booleans and NaN/Inf."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        if allow_none:
            return None
        raise ValueError(f"{field_name} is required and cannot be empty")
    if isinstance(raw, bool):
        raise ValueError(f"{field_name} must be numeric, not bool")
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be numeric, got {raw!r}") from exc
    if not math.isfinite(val):
        raise ValueError(f"{field_name} must be finite, got {raw!r}")
    if val < low or val > high:
        raise ValueError(f"{field_name} must be within [{low}, {high}], got {val}")
    return val


def _read_bounded_text(path: Path, label: str) -> str:
    """Read a UTF-8 file after checking existence and byte-size cap."""
    if not path.exists() or not path.is_file():
        raise ValueError(f"{label} not found: {path}")
    size = path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"{label} exceeds maximum size of {MAX_INPUT_BYTES} bytes: {size}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"failed to read {label} {path}: {exc}") from exc


def _deterministic_stix_id(sdo_type: str, key: str) -> str:
    """Generate a deterministic STIX 2.1 identifier for offline simulation."""
    digest = uuid.uuid5(_STIX_NAMESPACE, f"{sdo_type}:{key}")
    return f"{sdo_type}--{digest}"


def is_valid_cve(identifier: str, *, max_year: int | None = None) -> bool:
    """Return True when ``identifier`` is a well-formed CVE ID with a plausible year."""
    if not isinstance(identifier, str) or not identifier.isascii():
        return False
    norm = identifier.strip().upper()
    match = _CVE_RE.match(norm)
    if not match:
        return False
    year = int(match.group(1))
    upper = max_year if max_year is not None else datetime.now(timezone.utc).year + 1
    return FIRST_CVE_YEAR <= year <= upper


def is_ghsa_id(identifier: str) -> bool:
    """Return True when ``identifier`` matches the canonical GitHub Security Advisory format."""
    if not isinstance(identifier, str) or not identifier.isascii():
        return False
    return bool(_GHSA_RE.match(identifier.strip()))


def classify_vulnerability_id(identifier: str, *, max_year: int | None = None) -> str:
    """Classify an advisory identifier as ``cve``, ``ghsa``, or ``invalid``."""
    if is_valid_cve(identifier, max_year=max_year):
        return ID_KIND_CVE
    if is_ghsa_id(identifier):
        return ID_KIND_GHSA
    return ID_KIND_INVALID


def cvss_v3_severity(score: float | None) -> str | None:
    """Map a CVSS v3.x base score in ``[0.0, 10.0]`` to its qualitative severity label.

    Preserves ``0.0`` as ``"NONE"`` rather than treating zero as missing.
    """
    if score is None or isinstance(score, bool):
        return None
    if not isinstance(score, (int, float)) or not math.isfinite(score):
        return None
    if score < 0.0 or score > 10.0:
        return None
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def _snapshot_age_and_stale(
    snapshot_date: str | None,
    as_of: date,
    max_age_days: int,
) -> tuple[int | None, bool]:
    """Compute snapshot age in days and whether it exceeds ``max_age_days``."""
    if snapshot_date is None:
        return None, False
    snap = parse_iso_date(snapshot_date, "snapshot_date")
    age = (as_of - snap).days
    return age, age > max_age_days


@dataclass(frozen=True)
class Stage4VulnerabilitySurface:
    """Read-only AST summary of vulnerability custom properties in ``stage4_stix_mapping.py``."""

    stage4_path: str
    inspected: bool
    emits_x_cvss_v3_score: bool
    emits_x_cvss_v3_vector: bool
    emits_x_opencti_cvss_base_score: bool
    emits_x_opencti_cvss_base_severity: bool
    emits_x_opencti_cvss_vector_string: bool
    emits_kev_properties: bool
    emits_epss_properties: bool
    observed_keys: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the read-only AST inspection summary."""
        return {
            "stage4_path": self.stage4_path,
            "inspected": self.inspected,
            "emits_x_cvss_v3_score": self.emits_x_cvss_v3_score,
            "emits_x_cvss_v3_vector": self.emits_x_cvss_v3_vector,
            "emits_x_opencti_cvss_base_score": self.emits_x_opencti_cvss_base_score,
            "emits_x_opencti_cvss_base_severity": self.emits_x_opencti_cvss_base_severity,
            "emits_x_opencti_cvss_vector_string": self.emits_x_opencti_cvss_vector_string,
            "emits_kev_properties": self.emits_kev_properties,
            "emits_epss_properties": self.emits_epss_properties,
            "observed_keys": list(self.observed_keys),
        }


def inspect_stage4_vulnerability_surface(repo_root: Path | None = None) -> Stage4VulnerabilitySurface:
    """Inspect ``pipeline/stage4_stix_mapping.py`` via read-only AST parsing.

    Documents which CVSS, OpenCTI, KEV, and EPSS property keys the live Stage 4
    mapper currently emits without importing ``pipeline`` or modifying any file.
    """
    root = repo_root if repo_root is not None else Path(__file__).resolve().parent.parent
    stage4_file = root / "pipeline" / "stage4_stix_mapping.py"
    if not stage4_file.exists():
        return Stage4VulnerabilitySurface(
            stage4_path=str(stage4_file),
            inspected=False,
            emits_x_cvss_v3_score=False,
            emits_x_cvss_v3_vector=False,
            emits_x_opencti_cvss_base_score=False,
            emits_x_opencti_cvss_base_severity=False,
            emits_x_opencti_cvss_vector_string=False,
            emits_kev_properties=False,
            emits_epss_properties=False,
            observed_keys=(),
        )

    source = stage4_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(stage4_file))
    tracked = set(LEGACY_CVSS_PROPS) | set(OPENCTI_CVSS_PROPS) | set(KEV_PROPS) | set(EPSS_PROPS)
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in tracked:
            found.add(node.value)

    return Stage4VulnerabilitySurface(
        stage4_path="pipeline/stage4_stix_mapping.py",
        inspected=True,
        emits_x_cvss_v3_score="x_cvss_v3_score" in found,
        emits_x_cvss_v3_vector="x_cvss_v3_vector" in found,
        emits_x_opencti_cvss_base_score="x_opencti_cvss_base_score" in found,
        emits_x_opencti_cvss_base_severity="x_opencti_cvss_base_severity" in found,
        emits_x_opencti_cvss_vector_string="x_opencti_cvss_vector_string" in found,
        emits_kev_properties=any(key in found for key in KEV_PROPS),
        emits_epss_properties=any(key in found for key in EPSS_PROPS),
        observed_keys=tuple(sorted(found)),
    )


@dataclass(frozen=True)
class KevEntry:
    """One CISA Known Exploited Vulnerabilities (KEV) catalog entry."""

    cve_id: str
    date_added: str | None = None
    vendor_project: str | None = None
    product: str | None = None
    vulnerability_name: str | None = None
    known_ransomware_campaign_use: str | None = None
    due_date: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this KEV entry."""
        return {
            "cve_id": self.cve_id,
            "date_added": self.date_added,
            "vendor_project": self.vendor_project,
            "product": self.product,
            "vulnerability_name": self.vulnerability_name,
            "known_ransomware_campaign_use": self.known_ransomware_campaign_use,
            "due_date": self.due_date,
        }


@dataclass(frozen=True)
class KevSnapshot:
    """Offline, dated CISA KEV catalog snapshot."""

    loaded: bool
    snapshot_date: str | None
    source_path: str | None
    entries: Mapping[str, KevEntry]
    warnings: tuple[str, ...] = ()

    def age_days(self, as_of: date) -> int | None:
        """Return snapshot age in days relative to ``as_of``, or ``None`` when unloaded."""
        age, _ = _snapshot_age_and_stale(self.snapshot_date, as_of, 0)
        return age

    def is_stale(self, as_of: date, max_age_days: int) -> bool:
        """Return True when loaded and older than ``max_age_days`` relative to ``as_of``."""
        if not self.loaded or self.snapshot_date is None:
            return False
        _, stale = _snapshot_age_and_stale(self.snapshot_date, as_of, max_age_days)
        return stale

    def to_dict(self) -> dict[str, Any]:
        """Serialize snapshot metadata without dumping every catalog row."""
        return {
            "loaded": self.loaded,
            "snapshot_date": self.snapshot_date,
            "source_path": self.source_path,
            "entry_count": len(self.entries),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class EpssEntry:
    """One FIRST EPSS score row, preserving ``0.0`` as a valid score."""

    cve_id: str
    score: float
    percentile: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this EPSS entry."""
        return {
            "cve_id": self.cve_id,
            "score": self.score,
            "percentile": self.percentile,
        }


@dataclass(frozen=True)
class EpssSnapshot:
    """Offline, dated FIRST EPSS snapshot."""

    loaded: bool
    snapshot_date: str | None
    source_path: str | None
    entries: Mapping[str, EpssEntry]
    warnings: tuple[str, ...] = ()

    def age_days(self, as_of: date) -> int | None:
        """Return snapshot age in days relative to ``as_of``, or ``None`` when unloaded."""
        age, _ = _snapshot_age_and_stale(self.snapshot_date, as_of, 0)
        return age

    def is_stale(self, as_of: date, max_age_days: int) -> bool:
        """Return True when loaded and older than ``max_age_days`` relative to ``as_of``."""
        if not self.loaded or self.snapshot_date is None:
            return False
        _, stale = _snapshot_age_and_stale(self.snapshot_date, as_of, max_age_days)
        return stale

    def to_dict(self) -> dict[str, Any]:
        """Serialize snapshot metadata without dumping every score row."""
        return {
            "loaded": self.loaded,
            "snapshot_date": self.snapshot_date,
            "source_path": self.source_path,
            "entry_count": len(self.entries),
            "warnings": list(self.warnings),
        }


def unloaded_kev_snapshot() -> KevSnapshot:
    """Return an explicit offline/unloaded KEV snapshot sentinel."""
    return KevSnapshot(loaded=False, snapshot_date=None, source_path=None, entries={})


def unloaded_epss_snapshot() -> EpssSnapshot:
    """Return an explicit offline/unloaded EPSS snapshot sentinel."""
    return EpssSnapshot(loaded=False, snapshot_date=None, source_path=None, entries={})


def load_kev_snapshot(path: str | Path | None) -> KevSnapshot:
    """Load an offline CISA KEV catalog JSON file.

    Returns an unloaded snapshot when ``path`` is ``None``.  Raises
    ``ValueError`` on missing files, malformed JSON, or invalid rows.
    """
    if path is None:
        return unloaded_kev_snapshot()
    file_path = Path(path)
    raw_text = _read_bounded_text(file_path, "KEV snapshot file")
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed KEV JSON in {file_path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"KEV snapshot root must be a JSON object in {file_path}")

    raw_date = payload.get("snapshot_date") or payload.get("dateReleased")
    if not isinstance(raw_date, str) or not raw_date.strip():
        raise ValueError(f"KEV snapshot missing required snapshot_date/dateReleased in {file_path}")
    snapshot_date = parse_iso_date(raw_date, "KEV snapshot_date").isoformat()

    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError(f"KEV snapshot missing 'vulnerabilities' list in {file_path}")

    entries: dict[str, KevEntry] = {}
    warnings: list[str] = []
    for idx, row in enumerate(vulns):
        if not isinstance(row, dict):
            raise ValueError(f"KEV entry #{idx} must be an object in {file_path}")
        raw_id = row.get("cveID") or row.get("cve_id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise ValueError(f"KEV entry #{idx} missing cveID in {file_path}")
        norm_id = raw_id.strip().upper()
        if not is_valid_cve(norm_id):
            warnings.append(f"Skipped non-CVE KEV row #{idx}: {raw_id!r}")
            continue
        date_added = row.get("dateAdded") or row.get("date_added")
        if date_added is not None:
            date_added = parse_iso_date(str(date_added), f"KEV[{norm_id}].dateAdded").isoformat()
        due_date = row.get("dueDate") or row.get("due_date")
        if due_date is not None:
            due_date = parse_iso_date(str(due_date), f"KEV[{norm_id}].dueDate").isoformat()
        entries[norm_id] = KevEntry(
            cve_id=norm_id,
            date_added=date_added,
            vendor_project=str(row["vendorProject"]) if row.get("vendorProject") is not None else None,
            product=str(row["product"]) if row.get("product") is not None else None,
            vulnerability_name=(
                str(row["vulnerabilityName"]) if row.get("vulnerabilityName") is not None else None
            ),
            known_ransomware_campaign_use=(
                str(row["knownRansomwareCampaignUse"])
                if row.get("knownRansomwareCampaignUse") is not None
                else None
            ),
            due_date=due_date,
        )

    return KevSnapshot(
        loaded=True,
        snapshot_date=snapshot_date,
        source_path=str(file_path),
        entries=entries,
        warnings=tuple(warnings),
    )


def _parse_epss_json(payload: Any, file_path: Path) -> EpssSnapshot:
    """Parse an EPSS JSON snapshot payload."""
    if not isinstance(payload, dict):
        raise ValueError(f"EPSS snapshot root must be a JSON object in {file_path}")
    raw_date = payload.get("snapshot_date") or payload.get("score_date")
    if not isinstance(raw_date, str) or not raw_date.strip():
        raise ValueError(f"EPSS snapshot missing required snapshot_date/score_date in {file_path}")
    snapshot_date = parse_iso_date(raw_date, "EPSS snapshot_date").isoformat()

    rows = payload.get("scores")
    if rows is None:
        rows = payload.get("data")
    if not isinstance(rows, list):
        raise ValueError(f"EPSS snapshot missing 'scores' or 'data' list in {file_path}")

    entries: dict[str, EpssEntry] = {}
    warnings: list[str] = []
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"EPSS entry #{idx} must be an object in {file_path}")
        raw_id = row.get("cve") or row.get("cve_id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise ValueError(f"EPSS entry #{idx} missing cve identifier in {file_path}")
        norm_id = raw_id.strip().upper()
        if not is_valid_cve(norm_id):
            warnings.append(f"Skipped non-CVE EPSS row #{idx}: {raw_id!r}")
            continue
        score = _parse_finite_float(
            row.get("epss") if "epss" in row else row.get("score"),
            low=0.0,
            high=1.0,
            field_name=f"EPSS[{norm_id}].epss",
            allow_none=False,
        )
        if score is None:
            raise ValueError(f"EPSS[{norm_id}].epss is required and cannot be empty")
        percentile = _parse_finite_float(
            row.get("percentile"),
            low=0.0,
            high=1.0,
            field_name=f"EPSS[{norm_id}].percentile",
            allow_none=True,
        )
        entries[norm_id] = EpssEntry(cve_id=norm_id, score=score, percentile=percentile)

    return EpssSnapshot(
        loaded=True,
        snapshot_date=snapshot_date,
        source_path=str(file_path),
        entries=entries,
        warnings=tuple(warnings),
    )


def _parse_epss_csv(raw_text: str, file_path: Path) -> EpssSnapshot:
    """Parse a FIRST EPSS CSV snapshot (with optional leading ``#`` metadata line)."""
    lines = raw_text.splitlines()
    snapshot_date: str | None = None
    data_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            match = _EPSS_COMMENT_DATE_RE.search(stripped)
            if match:
                snapshot_date = parse_iso_date(match.group(1), "EPSS score_date").isoformat()
            continue
        data_lines.append(line)

    if not data_lines:
        raise ValueError(f"EPSS CSV file contains no header or rows: {file_path}")

    reader = csv.DictReader(io.StringIO("\n".join(data_lines)))
    if not reader.fieldnames:
        raise ValueError(f"EPSS CSV file missing header row: {file_path}")
    lower_fields = {f.strip().lower(): f for f in reader.fieldnames if f is not None}
    cve_col = lower_fields.get("cve") or lower_fields.get("cve_id")
    epss_col = lower_fields.get("epss") or lower_fields.get("score")
    pctl_col = lower_fields.get("percentile")
    date_col = lower_fields.get("score_date") or lower_fields.get("snapshot_date")
    if not cve_col or not epss_col:
        raise ValueError(
            f"EPSS CSV missing required columns 'cve' and 'epss' in {file_path}: {reader.fieldnames}"
        )

    entries: dict[str, EpssEntry] = {}
    warnings: list[str] = []
    for idx, row in enumerate(reader):
        raw_id = row.get(cve_col)
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise ValueError(f"EPSS CSV row #{idx} missing CVE identifier in {file_path}")
        norm_id = raw_id.strip().upper()
        if not is_valid_cve(norm_id):
            warnings.append(f"Skipped non-CVE EPSS CSV row #{idx}: {raw_id!r}")
            continue
        if snapshot_date is None and date_col and row.get(date_col):
            snapshot_date = parse_iso_date(str(row[date_col]), "EPSS CSV score_date").isoformat()
        score = _parse_finite_float(
            row.get(epss_col),
            low=0.0,
            high=1.0,
            field_name=f"EPSS CSV[{norm_id}].epss",
            allow_none=False,
        )
        if score is None:
            raise ValueError(f"EPSS CSV[{norm_id}].epss is required and cannot be empty")
        percentile = _parse_finite_float(
            row.get(pctl_col) if pctl_col else None,
            low=0.0,
            high=1.0,
            field_name=f"EPSS CSV[{norm_id}].percentile",
            allow_none=True,
        )
        entries[norm_id] = EpssEntry(cve_id=norm_id, score=score, percentile=percentile)

    if snapshot_date is None:
        raise ValueError(
            f"EPSS CSV missing score_date comment header or score_date column in {file_path}"
        )

    return EpssSnapshot(
        loaded=True,
        snapshot_date=snapshot_date,
        source_path=str(file_path),
        entries=entries,
        warnings=tuple(warnings),
    )


def load_epss_snapshot(path: str | Path | None) -> EpssSnapshot:
    """Load an offline FIRST EPSS snapshot from JSON or CSV.

    Returns an unloaded snapshot when ``path`` is ``None``.  Raises
    ``ValueError`` on missing files, malformed JSON/CSV, or invalid scores.
    """
    if path is None:
        return unloaded_epss_snapshot()
    file_path = Path(path)
    raw_text = _read_bounded_text(file_path, "EPSS snapshot file")
    suffix = file_path.suffix.lower()
    stripped = raw_text.lstrip()
    if suffix == ".json" or stripped.startswith("{"):
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"malformed EPSS JSON in {file_path}: {exc}") from exc
        return _parse_epss_json(payload, file_path)
    if suffix == ".csv" or stripped.startswith("#") or "," in raw_text.splitlines()[0]:
        return _parse_epss_csv(raw_text, file_path)
    raise ValueError(f"unsupported EPSS snapshot format in {file_path}")


@dataclass(frozen=True)
class EnrichedField:
    """Provenance record for a single externally enriched STIX property."""

    property_name: str
    value: Any
    origin: str
    source: str
    snapshot_date: str | None
    stale: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this provenance entry."""
        return {
            "property_name": self.property_name,
            "value": self.value,
            "origin": self.origin,
            "source": self.source,
            "snapshot_date": self.snapshot_date,
            "stale": self.stale,
        }


@dataclass(frozen=True)
class VulnerabilityInput:
    """One vulnerability record supplied to the offline evaluator."""

    case_id: str
    description: str
    identifier: str
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_snapshot_date: str | None = None
    report_description: str | None = None
    expected_id_kind: str | None = None
    expected_kev_status: str | None = None
    expected_epss_status: str | None = None
    expected_kev_in_catalog: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this vulnerability input record."""
        return {
            "case_id": self.case_id,
            "description": self.description,
            "identifier": self.identifier,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cvss_snapshot_date": self.cvss_snapshot_date,
            "report_description": self.report_description,
            "expected_id_kind": self.expected_id_kind,
            "expected_kev_status": self.expected_kev_status,
            "expected_epss_status": self.expected_epss_status,
            "expected_kev_in_catalog": self.expected_kev_in_catalog,
        }


@dataclass(frozen=True)
class EvaluationScenario:
    """A self-contained evaluation scenario pairing inputs with dated snapshots."""

    scenario_id: str
    description: str
    items: tuple[VulnerabilityInput, ...]
    kev_snapshot: KevSnapshot
    epss_snapshot: EpssSnapshot

    def to_dict(self) -> dict[str, Any]:
        """Serialize scenario metadata and item records."""
        return {
            "scenario_id": self.scenario_id,
            "description": self.description,
            "items": [item.to_dict() for item in self.items],
            "kev_snapshot": self.kev_snapshot.to_dict(),
            "epss_snapshot": self.epss_snapshot.to_dict(),
        }


def build_synthetic_scenarios(
    *,
    as_of_date: str = DEFAULT_AS_OF_DATE,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    seed: int = DEFAULT_SEED,
) -> tuple[EvaluationScenario, ...]:
    """Build deterministic offline synthetic scenarios covering all #1143 invariants."""
    as_of = parse_iso_date(as_of_date, "as_of_date")
    rng = random.Random(seed)  # noqa: S311 — deterministic synthetic fixture ordering only
    fresh_offset = min(3, max(0, max_age_days // 10))
    fresh_date = date.fromordinal(as_of.toordinal() - fresh_offset).isoformat()
    stale_kev_date = date.fromordinal(as_of.toordinal() - (max_age_days + 15)).isoformat()
    stale_epss_date = date.fromordinal(as_of.toordinal() - (max_age_days + 30)).isoformat()
    synth_tag = f"synth-{rng.randint(1000, 9999)}"

    fresh_kev = KevSnapshot(
        loaded=True,
        snapshot_date=fresh_date,
        source_path=f"synthetic://cisa-kev/{synth_tag}",
        entries={
            "CVE-2024-3094": KevEntry(
                cve_id="CVE-2024-3094",
                date_added="2024-04-01",
                vendor_project="SyntheticVendor",
                product="CompressionLib",
                vulnerability_name="Synthetic Critical RCE",
                known_ransomware_campaign_use="Unknown",
                due_date="2024-04-22",
            ),
        },
    )
    fresh_epss = EpssSnapshot(
        loaded=True,
        snapshot_date=fresh_date,
        source_path=f"synthetic://first-epss/{synth_tag}",
        entries={
            "CVE-2024-3094": EpssEntry(cve_id="CVE-2024-3094", score=0.9421, percentile=0.9982),
            "CVE-2024-5001": EpssEntry(cve_id="CVE-2024-5001", score=0.1234, percentile=0.812),
            "CVE-2024-5002": EpssEntry(cve_id="CVE-2024-5002", score=0.0, percentile=0.0),
        },
    )
    stale_kev = KevSnapshot(
        loaded=True,
        snapshot_date=stale_kev_date,
        source_path=f"synthetic://cisa-kev-stale/{synth_tag}",
        entries={
            "CVE-2024-6001": KevEntry(
                cve_id="CVE-2024-6001",
                date_added="2024-06-15",
                vendor_project="SyntheticEdge",
                product="Gateway",
                vulnerability_name="Synthetic Stale KEV Entry",
            ),
        },
    )
    stale_epss = EpssSnapshot(
        loaded=True,
        snapshot_date=stale_epss_date,
        source_path=f"synthetic://first-epss-stale/{synth_tag}",
        entries={
            "CVE-2024-6001": EpssEntry(cve_id="CVE-2024-6001", score=0.512, percentile=0.945),
        },
    )

    return (
        EvaluationScenario(
            scenario_id="full_cvss_kev_epss_match",
            description="Critical CVSS v3.1 score with fresh CISA KEV and FIRST EPSS matches.",
            items=(
                VulnerabilityInput(
                    case_id="scn-01-full-match",
                    description="CVSS 9.8 CRITICAL + fresh KEV + fresh EPSS.",
                    identifier="CVE-2024-3094",
                    cvss_score=9.8,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    cvss_snapshot_date=fresh_date,
                    report_description="Synthetic report mentioning CVE-2024-3094.",
                    expected_id_kind=ID_KIND_CVE,
                    expected_kev_status=STATUS_MATCHED,
                    expected_epss_status=STATUS_MATCHED,
                    expected_kev_in_catalog=True,
                ),
            ),
            kev_snapshot=fresh_kev,
            epss_snapshot=fresh_epss,
        ),
        EvaluationScenario(
            scenario_id="cvss_only_absent_from_kev",
            description="Fresh snapshots loaded, CVE absent from KEV (distinct from not loaded).",
            items=(
                VulnerabilityInput(
                    case_id="scn-02-absent-kev-with-epss",
                    description="CVSS 7.5 HIGH, absent from KEV, matched EPSS.",
                    identifier="CVE-2024-5001",
                    cvss_score=7.5,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    cvss_snapshot_date=fresh_date,
                    expected_id_kind=ID_KIND_CVE,
                    expected_kev_status=STATUS_ABSENT_FROM_KEV,
                    expected_epss_status=STATUS_MATCHED,
                    expected_kev_in_catalog=False,
                ),
                VulnerabilityInput(
                    case_id="scn-02b-absent-both",
                    description="CVSS 5.4 MEDIUM without vector, absent from both KEV and EPSS.",
                    identifier="CVE-2024-5009",
                    cvss_score=5.4,
                    cvss_vector=None,
                    cvss_snapshot_date=fresh_date,
                    expected_id_kind=ID_KIND_CVE,
                    expected_kev_status=STATUS_ABSENT_FROM_KEV,
                    expected_epss_status=STATUS_ABSENT_FROM_EPSS,
                    expected_kev_in_catalog=False,
                ),
            ),
            kev_snapshot=fresh_kev,
            epss_snapshot=fresh_epss,
        ),
        EvaluationScenario(
            scenario_id="genuine_score_zero",
            description="Valid numeric 0.0 CVSS and EPSS scores preserved as score_zero.",
            items=(
                VulnerabilityInput(
                    case_id="scn-03-score-zero",
                    description="CVSS 0.0 (NONE) and EPSS 0.0 preserved, never dropped as missing.",
                    identifier="CVE-2024-5002",
                    cvss_score=0.0,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                    cvss_snapshot_date=fresh_date,
                    expected_id_kind=ID_KIND_CVE,
                    expected_kev_status=STATUS_ABSENT_FROM_KEV,
                    expected_epss_status=STATUS_SCORE_ZERO,
                    expected_kev_in_catalog=False,
                ),
            ),
            kev_snapshot=fresh_kev,
            epss_snapshot=fresh_epss,
        ),
        EvaluationScenario(
            scenario_id="offline_no_file_mode",
            description="No local KEV/EPSS files loaded: tri-state source_not_loaded.",
            items=(
                VulnerabilityInput(
                    case_id="scn-04-offline-unloaded",
                    description="Offline run with neither KEV nor EPSS snapshot loaded.",
                    identifier="CVE-2024-3094",
                    cvss_score=9.8,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    cvss_snapshot_date=fresh_date,
                    expected_id_kind=ID_KIND_CVE,
                    expected_kev_status=STATUS_SOURCE_NOT_LOADED,
                    expected_epss_status=STATUS_SOURCE_NOT_LOADED,
                    expected_kev_in_catalog=None,
                ),
            ),
            kev_snapshot=unloaded_kev_snapshot(),
            epss_snapshot=unloaded_epss_snapshot(),
        ),
        EvaluationScenario(
            scenario_id="stale_snapshot_warning",
            description="KEV and EPSS snapshots older than max_age_days trigger stale_snapshot.",
            items=(
                VulnerabilityInput(
                    case_id="scn-05-stale-snapshots",
                    description="Matched CVE inside stale KEV and EPSS snapshots.",
                    identifier="CVE-2024-6001",
                    cvss_score=8.8,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                    cvss_snapshot_date=fresh_date,
                    expected_id_kind=ID_KIND_CVE,
                    expected_kev_status=STATUS_STALE_SNAPSHOT,
                    expected_epss_status=STATUS_STALE_SNAPSHOT,
                    expected_kev_in_catalog=True,
                ),
            ),
            kev_snapshot=stale_kev,
            epss_snapshot=stale_epss,
        ),
        EvaluationScenario(
            scenario_id="ghsa_only_boundary",
            description="GHSA-only advisory (#1401) excluded from CVE fabrication and KEV/EPSS.",
            items=(
                VulnerabilityInput(
                    case_id="scn-06-ghsa-only",
                    description="GHSA advisory without CVE alias stays excluded_non_cve.",
                    identifier="GHSA-2222-3333-4444",
                    cvss_score=None,
                    cvss_vector=None,
                    report_description="Synthetic GHSA-only advisory note.",
                    expected_id_kind=ID_KIND_GHSA,
                    expected_kev_status=STATUS_EXCLUDED_NON_CVE,
                    expected_epss_status=STATUS_EXCLUDED_NON_CVE,
                    expected_kev_in_catalog=None,
                ),
                VulnerabilityInput(
                    case_id="scn-06b-invalid-cve",
                    description="Placeholder CVE-0000-1234 rejected as invalid_id.",
                    identifier="CVE-0000-1234",
                    cvss_score=None,
                    cvss_vector=None,
                    expected_id_kind=ID_KIND_INVALID,
                    expected_kev_status=STATUS_INVALID_ID,
                    expected_epss_status=STATUS_INVALID_ID,
                    expected_kev_in_catalog=None,
                ),
            ),
            kev_snapshot=fresh_kev,
            epss_snapshot=fresh_epss,
        ),
    )


def load_input_scenario(
    input_path: str | Path,
    *,
    kev_snapshot: KevSnapshot,
    epss_snapshot: EpssSnapshot,
) -> tuple[EvaluationScenario, ...]:
    """Load an external JSON vulnerability input payload for offline evaluation."""
    file_path = Path(input_path)
    raw_text = _read_bounded_text(file_path, "input JSON file")
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed input JSON in {file_path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"input JSON root must be an object in {file_path}")
    raw_items = payload.get("vulnerabilities")
    if not isinstance(raw_items, list):
        raise ValueError(f"input JSON missing 'vulnerabilities' list in {file_path}")

    items: list[VulnerabilityInput] = []
    for idx, row in enumerate(raw_items):
        if not isinstance(row, dict):
            raise ValueError(f"vulnerability item #{idx} must be an object in {file_path}")
        raw_id = row.get("identifier") or row.get("id") or row.get("cve_id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise ValueError(f"vulnerability item #{idx} missing identifier in {file_path}")
        cvss_score = _parse_finite_float(
            row.get("cvss_score"),
            low=0.0,
            high=10.0,
            field_name=f"vulnerabilities[{idx}].cvss_score",
            allow_none=True,
        )
        raw_vec = row.get("cvss_vector")
        cvss_vector = str(raw_vec).strip() if isinstance(raw_vec, str) and raw_vec.strip() else None
        raw_cvss_date = row.get("cvss_snapshot_date")
        cvss_date = (
            parse_iso_date(str(raw_cvss_date), f"vulnerabilities[{idx}].cvss_snapshot_date").isoformat()
            if raw_cvss_date is not None
            else None
        )
        items.append(
            VulnerabilityInput(
                case_id=str(row.get("case_id") or f"input-{idx:03d}"),
                description=str(row.get("description") or f"Input item {idx}"),
                identifier=raw_id.strip(),
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
                cvss_snapshot_date=cvss_date,
                report_description=(
                    str(row["report_description"]) if row.get("report_description") is not None else None
                ),
                expected_id_kind=row.get("expected_id_kind"),
                expected_kev_status=row.get("expected_kev_status"),
                expected_epss_status=row.get("expected_epss_status"),
                expected_kev_in_catalog=row.get("expected_kev_in_catalog"),
            )
        )

    return (
        EvaluationScenario(
            scenario_id="external_input",
            description=f"Loaded from {file_path.name}",
            items=tuple(items),
            kev_snapshot=kev_snapshot,
            epss_snapshot=epss_snapshot,
        ),
    )


@dataclass(frozen=True)
class VulnerabilityEvalResult:
    """Detailed evaluation outcome for one vulnerability record."""

    scenario_id: str
    case_id: str
    identifier: str
    normalized_id: str
    id_kind: str
    report_origin: str
    cvss_score: float | None
    cvss_vector: str | None
    cvss_severity: str | None
    cvss_status: str
    kev_status: str
    kev_in_catalog: bool | None
    kev_stale: bool
    kev_age_days: int | None
    epss_status: str
    epss_score: float | None
    epss_percentile: float | None
    epss_stale: bool
    epss_age_days: int | None
    enriched_fields: tuple[EnrichedField, ...]
    stix_object: dict[str, Any] | None
    legacy_compat_ok: bool
    provenance_ok: bool
    bundle_errors: tuple[str, ...]
    warnings: tuple[str, ...]
    mismatches: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this vulnerability evaluation outcome."""
        return {
            "scenario_id": self.scenario_id,
            "case_id": self.case_id,
            "identifier": self.identifier,
            "normalized_id": self.normalized_id,
            "id_kind": self.id_kind,
            "report_origin": self.report_origin,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cvss_severity": self.cvss_severity,
            "cvss_status": self.cvss_status,
            "kev_status": self.kev_status,
            "kev_in_catalog": self.kev_in_catalog,
            "kev_stale": self.kev_stale,
            "kev_age_days": self.kev_age_days,
            "epss_status": self.epss_status,
            "epss_score": self.epss_score,
            "epss_percentile": self.epss_percentile,
            "epss_stale": self.epss_stale,
            "epss_age_days": self.epss_age_days,
            "enriched_fields": [f.to_dict() for f in self.enriched_fields],
            "stix_object": self.stix_object,
            "legacy_compat_ok": self.legacy_compat_ok,
            "provenance_ok": self.provenance_ok,
            "bundle_errors": list(self.bundle_errors),
            "warnings": list(self.warnings),
            "mismatches": list(self.mismatches),
        }


def validate_stix_vulnerability_bundle(bundle: Mapping[str, Any]) -> tuple[str, ...]:
    """Validate a simulated STIX 2.1 vulnerability bundle with pure stdlib checks."""
    errors: list[str] = []
    if bundle.get("type") != "bundle":
        errors.append("bundle.type must be 'bundle'")
    bundle_id = bundle.get("id")
    if not isinstance(bundle_id, str) or not bundle_id.startswith("bundle--"):
        errors.append("bundle.id must start with 'bundle--'")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        errors.append("bundle.objects must be a list")
        return tuple(errors)

    seen_ids: set[str] = set()
    for idx, obj in enumerate(objects):
        if not isinstance(obj, dict):
            errors.append(f"objects[{idx}] must be a dict")
            continue
        obj_id = obj.get("id")
        if not isinstance(obj_id, str) or "--" not in obj_id:
            errors.append(f"objects[{idx}].id is invalid")
            continue
        if obj_id in seen_ids:
            errors.append(f"duplicate STIX object id: {obj_id}")
        seen_ids.add(obj_id)

        if obj.get("type") != "vulnerability":
            errors.append(f"{obj_id}: unexpected type {obj.get('type')!r}")
            continue
        if obj.get("spec_version") != "2.1":
            errors.append(f"{obj_id}: spec_version must be '2.1'")
        for required in ("name", "created", "modified"):
            if not isinstance(obj.get(required), str) or not obj.get(required):
                errors.append(f"{obj_id}: missing required field '{required}'")

        for key, value in obj.items():
            if key.startswith("x_") and value is None:
                errors.append(f"{obj_id}: custom property '{key}' must not be null")

        name = str(obj.get("name") or "")
        ext_refs = obj.get("external_references") or []
        if is_ghsa_id(name):
            for ref in ext_refs:
                if isinstance(ref, dict) and ref.get("source_name") == "cve":
                    errors.append(f"{obj_id}: GHSA advisory must not fabricate a 'cve' external_reference")

        has_legacy_score = "x_cvss_v3_score" in obj
        has_opencti_score = "x_opencti_cvss_base_score" in obj
        if has_legacy_score and has_opencti_score:
            if obj["x_cvss_v3_score"] != obj["x_opencti_cvss_base_score"]:
                errors.append(f"{obj_id}: legacy and OpenCTI CVSS scores disagree")
        if "x_cvss_v3_vector" in obj and "x_opencti_cvss_vector_string" in obj:
            if obj["x_cvss_v3_vector"] != obj["x_opencti_cvss_vector_string"]:
                errors.append(f"{obj_id}: legacy and OpenCTI CVSS vectors disagree")

        prov = obj.get("x_ctiparsor_enrichment_provenance")
        if prov is not None:
            if not isinstance(prov, dict):
                errors.append(f"{obj_id}: x_ctiparsor_enrichment_provenance must be a dict")
            else:
                for prop_name, meta in prov.items():
                    if not isinstance(meta, dict):
                        errors.append(f"{obj_id}: provenance for '{prop_name}' must be a dict")
                        continue
                    if meta.get("origin") != ORIGIN_EXTERNAL_ENRICHMENT:
                        errors.append(
                            f"{obj_id}: provenance origin for '{prop_name}' must be '{ORIGIN_EXTERNAL_ENRICHMENT}'"
                        )
                    if not meta.get("source"):
                        errors.append(f"{obj_id}: provenance for '{prop_name}' missing source")

    return tuple(errors)


def _evaluate_item(
    scenario: EvaluationScenario,
    item: VulnerabilityInput,
    *,
    as_of: date,
    max_age_days: int,
) -> VulnerabilityEvalResult:
    """Evaluate one vulnerability item against its scenario snapshots."""
    norm_id = item.identifier.strip().upper()
    id_kind = classify_vulnerability_id(norm_id, max_year=as_of.year + 1)
    warnings: list[str] = []
    enriched: list[EnrichedField] = []
    mismatches: list[str] = []

    kev_age = scenario.kev_snapshot.age_days(as_of)
    kev_stale = scenario.kev_snapshot.is_stale(as_of, max_age_days)
    epss_age = scenario.epss_snapshot.age_days(as_of)
    epss_stale = scenario.epss_snapshot.is_stale(as_of, max_age_days)

    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_severity: str | None = None
    cvss_status = STATUS_MISSING

    if item.cvss_score is not None:
        cvss_score = float(item.cvss_score)
        cvss_severity = cvss_v3_severity(cvss_score)
        cvss_status = STATUS_SCORE_ZERO if cvss_score == 0.0 else STATUS_MATCHED
        if item.cvss_vector:
            cvss_vector = item.cvss_vector.strip()

    kev_in_catalog: bool | None = None
    kev_status: str
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_status: str

    if id_kind == ID_KIND_GHSA:
        kev_status = STATUS_EXCLUDED_NON_CVE
        epss_status = STATUS_EXCLUDED_NON_CVE
        warnings.append(f"{norm_id}: GHSA-only advisory excluded from CVE/KEV/EPSS lookup (#1401)")
    elif id_kind == ID_KIND_INVALID:
        kev_status = STATUS_INVALID_ID
        epss_status = STATUS_INVALID_ID
        warnings.append(f"{item.identifier!r}: invalid vulnerability identifier rejected")
    else:
        # KEV lookup with strict tri-state semantics
        if not scenario.kev_snapshot.loaded:
            kev_status = STATUS_SOURCE_NOT_LOADED
            kev_in_catalog = None
        else:
            kev_entry = scenario.kev_snapshot.entries.get(norm_id)
            kev_in_catalog = kev_entry is not None
            if kev_stale:
                kev_status = STATUS_STALE_SNAPSHOT
                warnings.append(
                    f"{norm_id}: KEV snapshot {scenario.kev_snapshot.snapshot_date} "
                    f"is stale ({kev_age}d > {max_age_days}d)"
                )
            elif kev_entry is not None:
                kev_status = STATUS_MATCHED
            else:
                kev_status = STATUS_ABSENT_FROM_KEV

        # EPSS lookup with strict tri-state + score_zero semantics
        if not scenario.epss_snapshot.loaded:
            epss_status = STATUS_SOURCE_NOT_LOADED
        else:
            epss_entry = scenario.epss_snapshot.entries.get(norm_id)
            if epss_stale:
                warnings.append(
                    f"{norm_id}: EPSS snapshot {scenario.epss_snapshot.snapshot_date} "
                    f"is stale ({epss_age}d > {max_age_days}d)"
                )
            if epss_entry is None:
                epss_status = STATUS_STALE_SNAPSHOT if epss_stale else STATUS_ABSENT_FROM_EPSS
            else:
                epss_score = epss_entry.score
                epss_percentile = epss_entry.percentile
                if epss_score == 0.0:
                    epss_status = STATUS_SCORE_ZERO
                elif epss_stale:
                    epss_status = STATUS_STALE_SNAPSHOT
                else:
                    epss_status = STATUS_MATCHED

    stix_object: dict[str, Any] | None = None
    legacy_compat_ok = True
    provenance_ok = True
    bundle_errors: tuple[str, ...] = ()

    if id_kind in (ID_KIND_CVE, ID_KIND_GHSA):
        ts = f"{as_of.isoformat()}T00:00:00.000Z"
        sdo_id = _deterministic_stix_id("vulnerability", f"{scenario.scenario_id}:{item.case_id}:{norm_id}")
        ext_refs: list[dict[str, str]] = []
        if id_kind == ID_KIND_CVE:
            ext_refs.append(
                {
                    "source_name": "cve",
                    "external_id": norm_id,
                    "url": f"https://nvd.nist.gov/vuln/detail/{norm_id}",
                }
            )
        else:
            ext_refs.append(
                {
                    "source_name": "ghsa",
                    "external_id": norm_id,
                    "url": f"https://github.com/advisories/{norm_id}",
                }
            )

        sdo: dict[str, Any] = {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": sdo_id,
            "created": ts,
            "modified": ts,
            "name": norm_id,
            "external_references": ext_refs,
        }
        if item.report_description:
            sdo["description"] = item.report_description

        provenance_map: dict[str, dict[str, Any]] = {}

        def _record_enrichment(
            prop: str,
            value: Any,
            *,
            source: str,
            snapshot_date: str | None,
            stale: bool = False,
        ) -> None:
            sdo[prop] = value
            ef = EnrichedField(
                property_name=prop,
                value=value,
                origin=ORIGIN_EXTERNAL_ENRICHMENT,
                source=source,
                snapshot_date=snapshot_date,
                stale=stale,
            )
            enriched.append(ef)
            provenance_map[prop] = {
                "origin": ORIGIN_EXTERNAL_ENRICHMENT,
                "source": source,
                "snapshot_date": snapshot_date,
                "stale": stale,
            }

        if id_kind == ID_KIND_CVE and cvss_score is not None:
            cvss_snap = item.cvss_snapshot_date or as_of.isoformat()
            # Legacy stable surface (#1143 requirement)
            _record_enrichment("x_cvss_v3_score", cvss_score, source=FEED_CIRCL_NVD, snapshot_date=cvss_snap)
            # OpenCTI-compatible surface
            _record_enrichment(
                "x_opencti_cvss_base_score", cvss_score, source=FEED_CIRCL_NVD, snapshot_date=cvss_snap
            )
            if cvss_severity is not None:
                _record_enrichment(
                    "x_opencti_cvss_base_severity",
                    cvss_severity,
                    source=FEED_CIRCL_NVD,
                    snapshot_date=cvss_snap,
                )
            if cvss_vector is not None:
                _record_enrichment("x_cvss_v3_vector", cvss_vector, source=FEED_CIRCL_NVD, snapshot_date=cvss_snap)
                _record_enrichment(
                    "x_opencti_cvss_vector_string",
                    cvss_vector,
                    source=FEED_CIRCL_NVD,
                    snapshot_date=cvss_snap,
                )

        if id_kind == ID_KIND_CVE and scenario.kev_snapshot.loaded and kev_in_catalog is not None:
            _record_enrichment(
                "x_opencti_cisa_kev",
                kev_in_catalog,
                source=FEED_CISA_KEV,
                snapshot_date=scenario.kev_snapshot.snapshot_date,
                stale=kev_stale,
            )

        if id_kind == ID_KIND_CVE and epss_score is not None:
            _record_enrichment(
                "x_ctiparsor_epss_score",
                epss_score,
                source=FEED_FIRST_EPSS,
                snapshot_date=scenario.epss_snapshot.snapshot_date,
                stale=epss_stale,
            )
            if epss_percentile is not None:
                _record_enrichment(
                    "x_ctiparsor_epss_percentile",
                    epss_percentile,
                    source=FEED_FIRST_EPSS,
                    snapshot_date=scenario.epss_snapshot.snapshot_date,
                    stale=epss_stale,
                )

        if provenance_map:
            sdo["x_ctiparsor_enrichment_provenance"] = provenance_map

        # Legacy backwards-compatibility check
        if id_kind == ID_KIND_CVE and cvss_score is not None:
            legacy_compat_ok = (
                sdo.get("x_cvss_v3_score") == cvss_score
                and sdo.get("x_opencti_cvss_base_score") == cvss_score
                and (
                    (
                        cvss_vector is None
                        and "x_cvss_v3_vector" not in sdo
                        and "x_opencti_cvss_vector_string" not in sdo
                    )
                    or (
                        cvss_vector is not None
                        and sdo.get("x_cvss_v3_vector") == cvss_vector
                        and sdo.get("x_opencti_cvss_vector_string") == cvss_vector
                    )
                )
            )
        # Provenance separation check: every emitted enriched property must be tagged external_enrichment
        provenance_ok = all(
            f.origin == ORIGIN_EXTERNAL_ENRICHMENT and bool(f.source) and bool(f.snapshot_date)
            for f in enriched
        )
        stix_object = sdo
        temp_bundle = {
            "type": "bundle",
            "id": _deterministic_stix_id("bundle", f"{scenario.scenario_id}:{item.case_id}"),
            "objects": [sdo],
        }
        bundle_errors = validate_stix_vulnerability_bundle(temp_bundle)

    if item.expected_id_kind is not None and id_kind != item.expected_id_kind:
        mismatches.append(f"id_kind expected {item.expected_id_kind!r}, got {id_kind!r}")
    if item.expected_kev_status is not None and kev_status != item.expected_kev_status:
        mismatches.append(f"kev_status expected {item.expected_kev_status!r}, got {kev_status!r}")
    if item.expected_epss_status is not None and epss_status != item.expected_epss_status:
        mismatches.append(f"epss_status expected {item.expected_epss_status!r}, got {epss_status!r}")
    if item.expected_kev_in_catalog is not None and kev_in_catalog != item.expected_kev_in_catalog:
        mismatches.append(
            f"kev_in_catalog expected {item.expected_kev_in_catalog!r}, got {kev_in_catalog!r}"
        )

    return VulnerabilityEvalResult(
        scenario_id=scenario.scenario_id,
        case_id=item.case_id,
        identifier=item.identifier,
        normalized_id=norm_id,
        id_kind=id_kind,
        report_origin=ORIGIN_REPORT_EXTRACTED,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cvss_severity=cvss_severity,
        cvss_status=cvss_status,
        kev_status=kev_status,
        kev_in_catalog=kev_in_catalog,
        kev_stale=kev_stale,
        kev_age_days=kev_age,
        epss_status=epss_status,
        epss_score=epss_score,
        epss_percentile=epss_percentile,
        epss_stale=epss_stale,
        epss_age_days=epss_age,
        enriched_fields=tuple(enriched),
        stix_object=stix_object,
        legacy_compat_ok=legacy_compat_ok,
        provenance_ok=provenance_ok,
        bundle_errors=bundle_errors,
        warnings=tuple(warnings),
        mismatches=tuple(mismatches),
    )


@dataclass(frozen=True)
class EvalMetrics:
    """Aggregated deterministic metrics across all evaluated vulnerability records."""

    total_scenarios: int
    total_vulnerabilities: int
    cve_count: int
    ghsa_excluded_count: int
    invalid_id_count: int
    cvss_present_count: int
    cvss_score_zero_count: int
    kev_matched_count: int
    kev_absent_count: int
    kev_source_not_loaded_count: int
    kev_stale_count: int
    epss_matched_count: int
    epss_score_zero_count: int
    epss_absent_count: int
    epss_source_not_loaded_count: int
    epss_stale_count: int
    legacy_compat_ok_count: int
    provenance_ok_count: int
    bundle_valid_count: int
    bundle_error_count: int
    mismatch_count: int
    fabricated_cve_count: int
    null_custom_prop_count: int

    def to_dict(self) -> dict[str, int]:
        """Serialize aggregate evaluation metrics."""
        return {
            "total_scenarios": self.total_scenarios,
            "total_vulnerabilities": self.total_vulnerabilities,
            "cve_count": self.cve_count,
            "ghsa_excluded_count": self.ghsa_excluded_count,
            "invalid_id_count": self.invalid_id_count,
            "cvss_present_count": self.cvss_present_count,
            "cvss_score_zero_count": self.cvss_score_zero_count,
            "kev_matched_count": self.kev_matched_count,
            "kev_absent_count": self.kev_absent_count,
            "kev_source_not_loaded_count": self.kev_source_not_loaded_count,
            "kev_stale_count": self.kev_stale_count,
            "epss_matched_count": self.epss_matched_count,
            "epss_score_zero_count": self.epss_score_zero_count,
            "epss_absent_count": self.epss_absent_count,
            "epss_source_not_loaded_count": self.epss_source_not_loaded_count,
            "epss_stale_count": self.epss_stale_count,
            "legacy_compat_ok_count": self.legacy_compat_ok_count,
            "provenance_ok_count": self.provenance_ok_count,
            "bundle_valid_count": self.bundle_valid_count,
            "bundle_error_count": self.bundle_error_count,
            "mismatch_count": self.mismatch_count,
            "fabricated_cve_count": self.fabricated_cve_count,
            "null_custom_prop_count": self.null_custom_prop_count,
        }


@dataclass(frozen=True)
class EvaluationReport:
    """Top-level report returned by :func:`evaluate_vuln_cvss_kev_epss`."""

    schema_version: str
    evaluator_version: str
    dataset_version: str
    evaluation_source: str
    as_of_date: str
    max_age_days: int
    seed: int
    network_calls_executed: int
    real_llm_executed: bool
    stage4_surface: Stage4VulnerabilitySurface
    metrics: EvalMetrics
    results: tuple[VulnerabilityEvalResult, ...]
    bundle: dict[str, Any]
    bundle_errors: tuple[str, ...]
    warnings: tuple[str, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report as JSON-safe primitives."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "dataset_version": self.dataset_version,
            "evaluation_source": self.evaluation_source,
            "as_of_date": self.as_of_date,
            "max_age_days": self.max_age_days,
            "seed": self.seed,
            "network_calls_executed": self.network_calls_executed,
            "real_llm_executed": self.real_llm_executed,
            "stage4_surface": self.stage4_surface.to_dict(),
            "metrics": self.metrics.to_dict(),
            "results": [r.to_dict() for r in self.results],
            "bundle": self.bundle,
            "bundle_errors": list(self.bundle_errors),
            "warnings": list(self.warnings),
            "limitations": list(self.limitations),
        }


def evaluate_vuln_cvss_kev_epss(
    input_path: str | Path | None = None,
    *,
    kev_file: str | Path | None = None,
    epss_file: str | Path | None = None,
    as_of_date: str = DEFAULT_AS_OF_DATE,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    seed: int = DEFAULT_SEED,
    repo_root: Path | None = None,
) -> EvaluationReport:
    """Run the offline CVSS/OpenCTI, KEV, and EPSS evaluation harness."""
    if max_age_days < 0:
        raise ValueError(f"max_age_days must be non-negative, got {max_age_days}")
    as_of = parse_iso_date(as_of_date, "as_of_date")
    stage4_surface = inspect_stage4_vulnerability_surface(repo_root=repo_root)

    if input_path is not None:
        kev_snap = load_kev_snapshot(kev_file)
        epss_snap = load_epss_snapshot(epss_file)
        scenarios = load_input_scenario(input_path, kev_snapshot=kev_snap, epss_snapshot=epss_snap)
        source = SOURCE_EXTERNAL_INPUT
        dataset_version = Path(input_path).name
    else:
        scenarios = build_synthetic_scenarios(
            as_of_date=as_of.isoformat(),
            max_age_days=max_age_days,
            seed=seed,
        )
        if kev_file is not None or epss_file is not None:
            override_kev = load_kev_snapshot(kev_file) if kev_file is not None else None
            override_epss = load_epss_snapshot(epss_file) if epss_file is not None else None
            scenarios = tuple(
                EvaluationScenario(
                    scenario_id=scn.scenario_id,
                    description=scn.description,
                    items=scn.items,
                    kev_snapshot=override_kev if override_kev is not None else scn.kev_snapshot,
                    epss_snapshot=override_epss if override_epss is not None else scn.epss_snapshot,
                )
                for scn in scenarios
            )
        source = SOURCE_SYNTHETIC
        dataset_version = DEFAULT_DATASET_VERSION

    results: list[VulnerabilityEvalResult] = []
    warnings: list[str] = []
    bundle_objects: list[dict[str, Any]] = []

    for scn in scenarios:
        warnings.extend(scn.kev_snapshot.warnings)
        warnings.extend(scn.epss_snapshot.warnings)
        for item in scn.items:
            res = _evaluate_item(scn, item, as_of=as_of, max_age_days=max_age_days)
            results.append(res)
            warnings.extend(res.warnings)
            if res.stix_object is not None:
                bundle_objects.append(res.stix_object)

    bundle = {
        "type": "bundle",
        "id": _deterministic_stix_id("bundle", f"{dataset_version}:{as_of.isoformat()}:{seed}"),
        "objects": bundle_objects,
    }
    bundle_errors = validate_stix_vulnerability_bundle(bundle)

    fabricated_cve_count = 0
    null_custom_prop_count = 0
    for obj in bundle_objects:
        if is_ghsa_id(str(obj.get("name") or "")):
            if any(
                isinstance(ref, dict) and ref.get("source_name") == "cve"
                for ref in obj.get("external_references") or []
            ):
                fabricated_cve_count += 1
        for k, v in obj.items():
            if k.startswith("x_") and v is None:
                null_custom_prop_count += 1

    metrics = EvalMetrics(
        total_scenarios=len(scenarios),
        total_vulnerabilities=len(results),
        cve_count=sum(1 for r in results if r.id_kind == ID_KIND_CVE),
        ghsa_excluded_count=sum(1 for r in results if r.id_kind == ID_KIND_GHSA),
        invalid_id_count=sum(1 for r in results if r.id_kind == ID_KIND_INVALID),
        cvss_present_count=sum(1 for r in results if r.cvss_score is not None),
        cvss_score_zero_count=sum(1 for r in results if r.cvss_status == STATUS_SCORE_ZERO),
        kev_matched_count=sum(1 for r in results if r.kev_in_catalog is True),
        kev_absent_count=sum(1 for r in results if r.kev_in_catalog is False),
        kev_source_not_loaded_count=sum(1 for r in results if r.kev_status == STATUS_SOURCE_NOT_LOADED),
        kev_stale_count=sum(1 for r in results if r.kev_stale and r.id_kind == ID_KIND_CVE),
        epss_matched_count=sum(1 for r in results if r.epss_score is not None),
        epss_score_zero_count=sum(1 for r in results if r.epss_status == STATUS_SCORE_ZERO),
        epss_absent_count=sum(1 for r in results if r.epss_status == STATUS_ABSENT_FROM_EPSS),
        epss_source_not_loaded_count=sum(1 for r in results if r.epss_status == STATUS_SOURCE_NOT_LOADED),
        epss_stale_count=sum(1 for r in results if r.epss_stale and r.id_kind == ID_KIND_CVE),
        legacy_compat_ok_count=sum(1 for r in results if r.legacy_compat_ok),
        provenance_ok_count=sum(1 for r in results if r.provenance_ok),
        bundle_valid_count=sum(1 for r in results if not r.bundle_errors),
        bundle_error_count=len(bundle_errors) + sum(len(r.bundle_errors) for r in results),
        mismatch_count=sum(len(r.mismatches) for r in results),
        fabricated_cve_count=fabricated_cve_count,
        null_custom_prop_count=null_custom_prop_count,
    )

    return EvaluationReport(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        dataset_version=dataset_version,
        evaluation_source=source,
        as_of_date=as_of.isoformat(),
        max_age_days=max_age_days,
        seed=seed,
        network_calls_executed=0,
        real_llm_executed=False,
        stage4_surface=stage4_surface,
        metrics=metrics,
        results=tuple(results),
        bundle=bundle,
        bundle_errors=bundle_errors,
        warnings=tuple(warnings),
        limitations=DEFAULT_LIMITATIONS,
    )


def render_markdown_report(report: EvaluationReport) -> str:
    """Render an :class:`EvaluationReport` as a concise Markdown summary."""
    s4 = report.stage4_surface
    m = report.metrics
    lines = [
        "# Vulnerability CVSS/OpenCTI, KEV, and EPSS Offline Evaluation (#1143)",
        "",
        f"- **Source:** `{report.evaluation_source}` (`{report.dataset_version}`)",
        f"- **As-of date:** `{report.as_of_date}` (freshness window: `{report.max_age_days}` days)",
        f"- **Seed:** `{report.seed}` | **Network calls:** `{report.network_calls_executed}` "
        f"| **Real LLM executed:** `{report.real_llm_executed}`",
        "",
        "## Live Stage 4 AST surface (read-only)",
        "",
        f"- Inspected `{s4.stage4_path}`: `{s4.inspected}`",
        f"- Legacy `x_cvss_v3_score`: `{s4.emits_x_cvss_v3_score}` | `x_cvss_v3_vector`: `{s4.emits_x_cvss_v3_vector}`",
        f"- OpenCTI `x_opencti_cvss_base_score`: `{s4.emits_x_opencti_cvss_base_score}` "
        f"| `x_opencti_cvss_base_severity`: `{s4.emits_x_opencti_cvss_base_severity}` "
        f"| `x_opencti_cvss_vector_string`: `{s4.emits_x_opencti_cvss_vector_string}`",
        f"- KEV emitted: `{s4.emits_kev_properties}` | EPSS emitted: `{s4.emits_epss_properties}`",
        "",
        "## Summary metrics",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Total scenarios | {m.total_scenarios} |",
        f"| Total vulnerabilities | {m.total_vulnerabilities} |",
        f"| Valid CVEs | {m.cve_count} |",
        f"| GHSA-only excluded (#1401) | {m.ghsa_excluded_count} |",
        f"| Invalid IDs rejected | {m.invalid_id_count} |",
        f"| CVSS present (incl. `0.0`) | {m.cvss_present_count} |",
        f"| CVSS `score_zero` (`0.0`) | {m.cvss_score_zero_count} |",
        f"| KEV matched / absent / not loaded / stale | "
        f"{m.kev_matched_count} / {m.kev_absent_count} / "
        f"{m.kev_source_not_loaded_count} / {m.kev_stale_count} |",
        f"| EPSS matched / `score_zero` / absent / not loaded / stale | "
        f"{m.epss_matched_count} / {m.epss_score_zero_count} / {m.epss_absent_count} / "
        f"{m.epss_source_not_loaded_count} / {m.epss_stale_count} |",
        f"| Legacy compat OK | {m.legacy_compat_ok_count}/{m.total_vulnerabilities} |",
        f"| Provenance OK | {m.provenance_ok_count}/{m.total_vulnerabilities} |",
        f"| Bundle errors | {m.bundle_error_count} |",
        f"| Fabricated CVEs | {m.fabricated_cve_count} |",
        f"| Null `x_*` properties | {m.null_custom_prop_count} |",
        f"| Expected-status mismatches | {m.mismatch_count} |",
        "",
        "## Per-case results",
        "",
        "| Scenario | Case | ID | Kind | CVSS | KEV | EPSS | Origin checks |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in report.results:
        cvss_str = f"{r.cvss_score} ({r.cvss_severity})" if r.cvss_score is not None else "missing"
        epss_str = f"{r.epss_status} ({r.epss_score})" if r.epss_score is not None else r.epss_status
        kev_str = f"{r.kev_status} (in={r.kev_in_catalog})"
        row_ok = r.legacy_compat_ok and r.provenance_ok and not r.bundle_errors and not r.mismatches
        checks = "OK" if row_ok else "FAIL"
        lines.append(
            f"| `{r.scenario_id}` | `{r.case_id}` | `{r.normalized_id}` | `{r.id_kind}` | "
            f"{cvss_str} | `{kev_str}` | `{epss_str}` | {checks} |"
        )

    if report.warnings:
        lines.extend(["", "## Warnings", ""])
        for w in report.warnings:
            lines.append(f"- {w}")

    lines.extend(["", "## Limitations", ""])
    for lim in report.limitations:
        lines.append(f"- {lim}")

    return "\n".join(lines) + "\n"
