# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline external STIX relation evidence verifier (#1425).

Enables a recipient to audit relationship evidence in a STIX 2.1 bundle
without access to CTIParsor's database, internal APIs, or optional runtime
dependencies.  Pure standard library, deterministic, and offline.

Three progressive verification modes are supported:

1. ``bundle_only`` — structural checks only: ``source_ref`` / ``target_ref``
   resolution, ``x_inferred_from`` premise DAG traversal, and TLP restriction
   detection.  Source quotes cannot be verified without the source text.
2. ``bundle_plus_source`` — adds verbatim and tolerant quote localization,
   ambiguity detection (multiple candidate occurrences), mechanical polarity
   cue comparison, and endpoint binding checks against the provided source
   text.
3. ``bundle_plus_normalized_text_with_offset_map`` — locates quotes in a
   normalized source text (e.g., PDF extraction output) and maps matched
   spans back to original character offsets, pages, sections, and table cells
   via an explicit offset map.

Core invariant:

- **Mechanical checks never constitute analyst validation.**  Every relation
  result and report explicitly carries
  ``mechanical_pass_not_analyst_validation=True``.  A located verbatim quote
  proves only textual presence; it does not validate attribution, causality,
  or semantic support, so pure mechanical audits never emit
  ``support_label="supported"``.
- **TLP:RED fail-closed handling.**  When a relation, endpoint, or source
  carries a ``TLP:RED`` restriction (or explicit source restriction marker),
  the verifier emits ``source_restricted_tlp`` and never includes quote text
  or source excerpts in outputs, logs, or deduplication keys.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-external-evidence-verifier/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 1425
MAX_INPUT_BYTES = 50 * 1024 * 1024

QUOTE_JOIN = "[...]"
MIN_QUOTE_WORDS = 3

# Verification modes (progressive capability tiers).
MODE_BUNDLE_ONLY = "bundle_only"
MODE_BUNDLE_PLUS_SOURCE = "bundle_plus_source"
MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP = "bundle_plus_normalized_text_with_offset_map"
VERIFICATION_MODES: tuple[str, ...] = (
    MODE_BUNDLE_ONLY,
    MODE_BUNDLE_PLUS_SOURCE,
    MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP,
)
_MODE_SET: frozenset[str] = frozenset(VERIFICATION_MODES)

# Required verification outcomes.
OUTCOME_EVIDENCE_FOUND_EXACT = "evidence_found_exact"
OUTCOME_EVIDENCE_FOUND_TOLERANT = "evidence_found_tolerant"
OUTCOME_AMBIGUOUS_PASSAGE = "ambiguous_passage"
OUTCOME_SOURCE_ABSENT = "source_absent"
OUTCOME_SOURCE_RESTRICTED_TLP = "source_restricted_tlp"
OUTCOME_BROKEN_REFERENCE = "broken_reference"
OUTCOME_MISSING_PREMISE = "missing_premise"
OUTCOME_POLARITY_MISMATCH = "polarity_mismatch"
OUTCOME_ENDPOINT_MISMATCH = "endpoint_mismatch"
OUTCOMES: tuple[str, ...] = (
    OUTCOME_EVIDENCE_FOUND_EXACT,
    OUTCOME_EVIDENCE_FOUND_TOLERANT,
    OUTCOME_AMBIGUOUS_PASSAGE,
    OUTCOME_SOURCE_ABSENT,
    OUTCOME_SOURCE_RESTRICTED_TLP,
    OUTCOME_BROKEN_REFERENCE,
    OUTCOME_MISSING_PREMISE,
    OUTCOME_POLARITY_MISMATCH,
    OUTCOME_ENDPOINT_MISMATCH,
)
_OUTCOME_SET: frozenset[str] = frozenset(OUTCOMES)

# Support taxonomy (kept separate from mechanical quote-location results).
SUPPORT_SUPPORTED = "supported"
SUPPORT_CONTRADICTED = "contradicted"
SUPPORT_INSUFFICIENT = "insufficient"
SUPPORT_MIXED = "mixed"
SUPPORT_UNKNOWN = "unknown"
SUPPORT_LABELS: tuple[str, ...] = (
    SUPPORT_SUPPORTED,
    SUPPORT_CONTRADICTED,
    SUPPORT_INSUFFICIENT,
    SUPPORT_MIXED,
    SUPPORT_UNKNOWN,
)
_SUPPORT_LABEL_SET: frozenset[str] = frozenset(SUPPORT_LABELS)

# Standard OASIS STIX 2.1 TLP:RED marking-definition ID (exact match only).
TLP_RED_MARKING_ID = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"
TLP_RED_MARKING_IDS: frozenset[str] = frozenset({TLP_RED_MARKING_ID})

# Standard STIX 2.1 TLP:CLEAR/GREEN/AMBER/AMBER+STRICT IDs for fixture realism.
TLP_CLEAR_MARKING_ID = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
TLP_GREEN_MARKING_ID = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
TLP_AMBER_MARKING_ID = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"

# Text normalization tables mirroring pipeline/evidence_span.py (pure stdlib copy).
_CHAR_MAP: dict[str, str] = {
    "\u2019": "'",  # right single quote
    "\u2018": "'",  # left single quote
    "\u201c": '"',  # left double quote
    "\u201d": '"',  # right double quote
    "\u2013": "-",  # en dash
    "\u2014": "-",  # em dash
    "\u2212": "-",  # minus sign
    "\u00a0": " ",  # no-break space
    "\u2009": " ",  # thin space
    "\u202f": " ",  # narrow no-break space
    "\u200b": " ",  # zero-width space
    "\u2007": " ",  # figure space
}

_LIGATURES: dict[str, str] = {
    "\ufb00": "ff",
    "\ufb01": "fi",
    "\ufb02": "fl",
    "\ufb03": "ffi",
    "\ufb04": "ffl",
}

_MD_LINK_RE = re.compile(r"\[([^\[\]\n]*)\]\([^)\s]*\)?")
_CUT_WORD_RE = re.compile(r"(?<=[^\W\d_])[\u2010\u2011\u00ad][ \t]*\r?\n[ \t]*(?=[^\W\d_])")
_WORD_RE = re.compile(r"[^\W_]+")
_CUT_MARKER = "\x02"

# Mechanical negation cue patterns (linear regexes; never analyst judgment).
_NEGATION_RE = re.compile(
    r"\b(?:"
    r"no\s+evidence|no\s+longer|does\s+not|did\s+not|do\s+not|"
    r"is\s+not|was\s+not|were\s+not|are\s+not|cannot|could\s+not|"
    r"has\s+not|have\s+not|had\s+not|will\s+not|would\s+not|"
    r"not\s+attributed|not\s+linked|not\s+observed|not\s+used|"
    r"not\s+targeted|not\s+related|falsely\s+attributed|"
    r"never|denies|denied|refutes|refuted|disproves|disproved|"
    r"unrelated|neither|without"
    r")\b",
    re.IGNORECASE,
)

# Verb phrases for asymmetric endpoint ordering cues in mechanical binding checks.
_VERB_CUES: dict[str, tuple[str, ...]] = {
    "uses": ("uses", "used", "using", "deploys", "deployed", "employs", "employed"),
    "targets": ("targets", "targeted", "targeting", "attacks", "attacked"),
    "attributed-to": ("attributed to", "linked to", "operated by", "conducted by"),
    "indicates": ("indicates", "indicator for", "associated with"),
    "drops": ("drops", "dropped", "dropping"),
    "downloads": ("downloads", "downloaded", "downloading"),
    "exploits": ("exploits", "exploited", "exploiting"),
    "communicates-with": ("communicates with", "communicated with", "connects to", "connected to"),
    "delivers": ("delivers", "delivered", "delivering"),
    "authored-by": ("authored by", "written by", "developed by"),
    "originates-from": ("originates from", "originated from"),
    "exfiltrates-to": ("exfiltrates to", "exfiltrated to"),
    "beacons-to": ("beacons to", "beaconed to"),
    "controls": ("controls", "controlled"),
    "hosts": ("hosts", "hosted"),
}

# Structural STIX object types ignored when checking alternative named-entity endpoints.
_METADATA_TYPES: frozenset[str] = frozenset(
    {"marking-definition", "relationship", "sighting", "report", "note", "opinion"}
)

# Relationships that normally omit an inline quote (structural or external-reference edges).
_STRUCTURAL_REL_TYPES: frozenset[str] = frozenset({"based-on"})

# Default limitations reported alongside every verification output.
DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Mechanical checks verify object resolution, quote presence, offset/cell mapping, "
    "and premise DAG integrity only; they do not replace analyst validation of attribution "
    "or semantic support.",
    "Negation-cue and endpoint-order checks are deterministic heuristics and may miss "
    "implicit coreference, passive voice, or complex discourse structure.",
    "TLP:RED and explicitly restricted sources are redacted fail-closed and never copied "
    "into exported verification reports.",
    "Bundled synthetic scenarios and dual-reader annotations are an offline scaffold, not "
    "a live human inter-annotator study.",
)


def _is_real_int(value: Any) -> bool:
    """Return True when value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_real_float_or_int(value: Any) -> bool:
    """Return True when value is a numeric int/float and not a bool."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _require_nonempty_str(value: Any, field_name: str) -> str:
    """Validate and return a stripped non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _optional_nonempty_str(value: Any, field_name: str) -> str | None:
    """Validate an optional string, returning None when omitted or blank."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string or None.")
    stripped = value.strip()
    return stripped or None


def _is_blank(char: str) -> bool:
    """Return True for whitespace or space-equivalent characters in ``_CHAR_MAP``."""
    return char.isspace() or _CHAR_MAP.get(char) == " "


def _sha256_text(text: str) -> str:
    """Return the lowercase SHA-256 hex digest of UTF-8 encoded text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalise_with_map(text: str) -> tuple[str, list[int]]:
    """Normalize text for tolerant matching while mapping back to original offsets.

    Handles typographic quotes, dashes, exotic spaces, Unicode ligatures,
    Markdown links (keeping anchor text), end-of-line hyphenated cuts, and
    lowercasing (including length-changing Unicode casefolds such as U+0130).
    """
    if not text:
        return "", []

    norm_chars: list[str] = []
    index_map: list[int] = []

    skip: dict[int, int] = {}
    for match in _MD_LINK_RE.finditer(text):
        skip[match.start()] = match.start() + 1
        skip[match.end(1)] = match.end()
    cuts = {match.start(): match.end() for match in _CUT_WORD_RE.finditer(text)}

    idx = 0
    length = len(text)
    while idx < length:
        if idx in skip:
            idx = skip[idx]
            continue
        if idx in cuts:
            norm_chars.append(_CUT_MARKER)
            index_map.append(idx)
            idx = cuts[idx]
            continue
        char = text[idx]
        if char in _LIGATURES:
            for repl in _LIGATURES[char]:
                norm_chars.append(repl)
                index_map.append(idx)
            idx += 1
        elif _is_blank(char):
            if not norm_chars or norm_chars[-1] != " ":
                norm_chars.append(" ")
                index_map.append(idx)
            while idx < length and _is_blank(text[idx]) and idx not in skip:
                idx += 1
        elif char in _CHAR_MAP:
            norm_chars.append(_CHAR_MAP[char])
            index_map.append(idx)
            idx += 1
        else:
            for lowered in char.lower():
                norm_chars.append(lowered)
                index_map.append(idx)
            idx += 1

    return "".join(norm_chars), index_map


def _word_count(text: str) -> int:
    """Count alphanumeric word tokens in text."""
    return len(_WORD_RE.findall(text))


def _find_all_exact(needle: str, haystack: str) -> list[tuple[int, int]]:
    """Return all non-overlapping ``(start, end)`` exact matches of needle in haystack."""
    if not needle or not haystack:
        return []
    matches: list[tuple[int, int]] = []
    pos = 0
    step = len(needle)
    while True:
        found = haystack.find(needle, pos)
        if found == -1:
            break
        matches.append((found, found + step))
        pos = found + step
    return matches


def _find_all_normalised(needle: str, norm_text: str) -> list[tuple[int, int]]:
    """Return all non-overlapping matches of normalized needle inside normalized text."""
    if not needle or not norm_text:
        return []
    matches: list[tuple[int, int]] = []
    if _CUT_MARKER not in norm_text:
        pos = 0
        step = len(needle)
        while True:
            found = norm_text.find(needle, pos)
            if found == -1:
                break
            matches.append((found, found + step))
            pos = found + step
        return matches

    pattern = "".join(
        f"[{re.escape(ch)}{_CUT_MARKER}]" if ch in " -" else f"{re.escape(ch)}{_CUT_MARKER}?"
        for ch in needle
    )
    compiled = re.compile(pattern)
    for match in compiled.finditer(norm_text):
        matches.append((match.start(), match.end()))
    return matches


def _sentence_bounds(text: str) -> list[tuple[int, int]]:
    """Split text into ``(start, end)`` sentence/table-line spans."""
    if not text:
        return []
    bounds: list[tuple[int, int]] = []
    length = len(text)
    start = 0
    while start < length and text[start].isspace():
        start += 1
    idx = start
    while idx < length:
        if text[idx] in ".!?" and idx + 1 < length and text[idx + 1].isspace():
            if text[start : idx + 1].strip():
                bounds.append((start, idx + 1))
            nxt = idx + 1
            while nxt < length and text[nxt].isspace():
                nxt += 1
            start = nxt
            idx = nxt
        elif text[idx] == "\n":
            # Treat newlines in pipe-delimited table rows or blank lines as boundaries.
            is_table_break = "|" in text[start:idx]
            nxt = idx + 1
            while nxt < length and text[nxt] in " \t\r":
                nxt += 1
            if is_table_break or (nxt < length and text[nxt] == "\n"):
                end = idx
                while end > start and text[end - 1].isspace():
                    end -= 1
                if end > start:
                    bounds.append((start, end))
                while nxt < length and text[nxt].isspace():
                    nxt += 1
                start = nxt
                idx = nxt
            else:
                idx += 1
        else:
            idx += 1
    if start < length:
        end = length
        while end > start and text[end - 1].isspace():
            end -= 1
        if end > start:
            bounds.append((start, end))
    return bounds


def _enclosing_sentence(text: str, start: int, end: int) -> str:
    """Return the sentence or table row enclosing ``text[start:end]``."""
    for s_start, s_end in _sentence_bounds(text):
        if s_start <= start < s_end:
            return text[s_start:s_end]
    return text[start:end]


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    """Compute precision, recall, and F1, returning None for zero denominators."""
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    elif precision == 0.0 or recall == 0.0:
        f1 = 0.0
    else:
        f1 = None
    return precision, recall, f1


def _safe_rate(numerator: int, denominator: int) -> float | None:
    """Compute ``numerator / denominator`` rounded to 4 decimals, or None if zero."""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


@dataclass(frozen=True)
class OffsetMapEntry:
    """Single mapping entry from a normalized text range to original coordinates."""

    norm_start: int
    norm_end: int
    orig_start: int
    orig_end: int
    page: int | None = None
    table_id: str | None = None
    row: int | None = None
    col: int | None = None
    cell_id: str | None = None
    section: str | None = None

    def __post_init__(self) -> None:
        """Validate offset ranges and optional page/table coordinates."""
        for name, val in (
            ("norm_start", self.norm_start),
            ("norm_end", self.norm_end),
            ("orig_start", self.orig_start),
            ("orig_end", self.orig_end),
        ):
            if not _is_real_int(val) or val < 0:
                raise ValueError(f"{name} must be an integer >= 0.")
        if self.norm_end < self.norm_start:
            raise ValueError("norm_end must be >= norm_start.")
        if self.orig_end < self.orig_start:
            raise ValueError("orig_end must be >= orig_start.")
        for name, opt_val in (("page", self.page), ("row", self.row), ("col", self.col)):
            if opt_val is not None and (not _is_real_int(opt_val) or opt_val < 1):
                raise ValueError(f"{name} must be an integer >= 1 or None.")
        for name, sval in (
            ("table_id", self.table_id),
            ("cell_id", self.cell_id),
            ("section", self.section),
        ):
            _optional_nonempty_str(sval, name)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this offset map entry to a JSON-safe dictionary."""
        return {
            "norm_start": self.norm_start,
            "norm_end": self.norm_end,
            "orig_start": self.orig_start,
            "orig_end": self.orig_end,
            "page": self.page,
            "table_id": self.table_id,
            "row": self.row,
            "col": self.col,
            "cell_id": self.cell_id,
            "section": self.section,
        }


@dataclass(frozen=True)
class SourceLocation:
    """Localized quote span inside source text with optional recovered coordinates."""

    start: int
    end: int
    match_kind: str
    coverage: float
    orig_start: int | None = None
    orig_end: int | None = None
    page: int | None = None
    table_id: str | None = None
    row: int | None = None
    col: int | None = None
    cell_id: str | None = None
    section: str | None = None
    offset_map_recovered: bool = False

    def __post_init__(self) -> None:
        """Validate match coordinates and metadata."""
        if not _is_real_int(self.start) or self.start < 0:
            raise ValueError("start must be an integer >= 0.")
        if not _is_real_int(self.end) or self.end < self.start:
            raise ValueError("end must be an integer >= start.")
        if self.match_kind not in {"exact", "tolerant"}:
            raise ValueError("match_kind must be 'exact' or 'tolerant'.")
        if not _is_real_float_or_int(self.coverage) or not (0.0 <= float(self.coverage) <= 1.0):
            raise ValueError("coverage must be between 0.0 and 1.0.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this source location to a JSON-safe dictionary."""
        return {
            "start": self.start,
            "end": self.end,
            "match_kind": self.match_kind,
            "coverage": round(float(self.coverage), 4),
            "orig_start": self.orig_start,
            "orig_end": self.orig_end,
            "page": self.page,
            "table_id": self.table_id,
            "row": self.row,
            "col": self.col,
            "cell_id": self.cell_id,
            "section": self.section,
            "offset_map_recovered": self.offset_map_recovered,
        }


@dataclass(frozen=True)
class PremiseCheck:
    """Result of traversing ``x_inferred_from`` premise edges as a DAG."""

    inference_rule: str | None
    declared_premise_ids: tuple[str, ...]
    resolved_premise_ids: tuple[str, ...]
    missing_premise_ids: tuple[str, ...]
    cycle_detected: bool
    max_depth: int
    dag_valid: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this premise DAG verification result to a dictionary."""
        return {
            "inference_rule": self.inference_rule,
            "declared_premise_ids": list(self.declared_premise_ids),
            "resolved_premise_ids": list(self.resolved_premise_ids),
            "missing_premise_ids": list(self.missing_premise_ids),
            "cycle_detected": self.cycle_detected,
            "max_depth": self.max_depth,
            "dag_valid": self.dag_valid,
        }


@dataclass(frozen=True)
class RelationAuditResult:
    """Per-relationship mechanical audit result, separated from analyst judgment."""

    relationship_id: str
    scenario_id: str | None
    mode: str
    source_ref: str
    target_ref: str
    relationship_type: str
    outcome: str
    refs_resolved: bool
    missing_refs: tuple[str, ...]
    evidence_present: bool
    evidence_match_kind: str | None
    candidate_locations: tuple[SourceLocation, ...]
    location_count: int
    premise_check: PremiseCheck
    declared_polarity: str | None
    detected_quote_polarity: str | None
    polarity_check_status: str
    endpoint_check_status: str
    tlp_restricted: bool
    excerpt_redacted: bool
    source_text_included: bool
    source_binding_id: str | None
    declared_assertion_source: str | None
    mechanical_checks_ok: bool
    mechanical_pass_not_analyst_validation: bool
    analyst_validation_status: str
    support_label: str
    evidence_key: str
    notes: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate outcome, mode, support label, and analyst-separation invariants."""
        if self.mode not in _MODE_SET:
            raise ValueError(f"Unknown mode {self.mode!r}.")
        if self.outcome not in _OUTCOME_SET:
            raise ValueError(f"Unknown outcome {self.outcome!r}.")
        if self.support_label not in _SUPPORT_LABEL_SET:
            raise ValueError(f"Unknown support_label {self.support_label!r}.")
        if not self.mechanical_pass_not_analyst_validation:
            raise ValueError("mechanical_pass_not_analyst_validation must always be True.")
        if self.tlp_restricted and self.source_text_included:
            raise ValueError("Restricted TLP sources must never include source text.")
        if self.tlp_restricted and not self.excerpt_redacted:
            raise ValueError("Restricted TLP sources must set excerpt_redacted=True.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this relationship audit result to a JSON-safe dictionary."""
        return {
            "relationship_id": self.relationship_id,
            "scenario_id": self.scenario_id,
            "mode": self.mode,
            "source_ref": self.source_ref,
            "target_ref": self.target_ref,
            "relationship_type": self.relationship_type,
            "outcome": self.outcome,
            "refs_resolved": self.refs_resolved,
            "missing_refs": list(self.missing_refs),
            "evidence_present": self.evidence_present,
            "evidence_match_kind": self.evidence_match_kind,
            "candidate_locations": [loc.to_dict() for loc in self.candidate_locations],
            "location_count": self.location_count,
            "premise_check": self.premise_check.to_dict(),
            "declared_polarity": self.declared_polarity,
            "detected_quote_polarity": self.detected_quote_polarity,
            "polarity_check_status": self.polarity_check_status,
            "endpoint_check_status": self.endpoint_check_status,
            "tlp_restricted": self.tlp_restricted,
            "excerpt_redacted": self.excerpt_redacted,
            "source_text_included": self.source_text_included,
            "source_binding_id": self.source_binding_id,
            "declared_assertion_source": self.declared_assertion_source,
            "mechanical_checks_ok": self.mechanical_checks_ok,
            "mechanical_pass_not_analyst_validation": self.mechanical_pass_not_analyst_validation,
            "analyst_validation_status": self.analyst_validation_status,
            "support_label": self.support_label,
            "evidence_key": self.evidence_key,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class BundleVerificationReport:
    """Offline verification report for a single STIX 2.1 bundle."""

    schema_version: str
    mode: str
    bundle_id: str | None
    source_sha256: str | None
    source_binding_id: str | None
    source_restricted_tlp: bool
    source_text_included: bool
    object_count: int
    relationship_count: int
    outcome_counts: dict[str, int]
    support_label_counts: dict[str, int]
    results: tuple[RelationAuditResult, ...]
    mechanical_pass_not_analyst_validation: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this bundle verification report to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "mode": self.mode,
            "bundle_id": self.bundle_id,
            "source_sha256": self.source_sha256,
            "source_binding_id": self.source_binding_id,
            "source_restricted_tlp": self.source_restricted_tlp,
            "source_text_included": self.source_text_included,
            "object_count": self.object_count,
            "relationship_count": self.relationship_count,
            "outcome_counts": dict(self.outcome_counts),
            "support_label_counts": dict(self.support_label_counts),
            "results": [res.to_dict() for res in self.results],
            "mechanical_pass_not_analyst_validation": self.mechanical_pass_not_analyst_validation,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class GoldRelationAnnotation:
    """Expected audit properties for one relationship in an evaluation scenario."""

    scenario_id: str
    relationship_id: str
    expected_outcome: str
    expected_support_label: str
    expected_evidence_present: bool
    expected_attribution_source: str | None = None
    expected_source_binding_id: str | None = None
    expected_page: int | None = None
    expected_cell_id: str | None = None

    def __post_init__(self) -> None:
        """Validate gold outcome and support taxonomy labels."""
        _require_nonempty_str(self.scenario_id, "scenario_id")
        _require_nonempty_str(self.relationship_id, "relationship_id")
        if self.expected_outcome not in _OUTCOME_SET:
            raise ValueError(f"Unknown expected_outcome {self.expected_outcome!r}.")
        if self.expected_support_label not in _SUPPORT_LABEL_SET:
            raise ValueError(f"Unknown expected_support_label {self.expected_support_label!r}.")
        if not isinstance(self.expected_evidence_present, bool):
            raise ValueError("expected_evidence_present must be a boolean.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this gold relation annotation to a dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "relationship_id": self.relationship_id,
            "expected_outcome": self.expected_outcome,
            "expected_support_label": self.expected_support_label,
            "expected_evidence_present": self.expected_evidence_present,
            "expected_attribution_source": self.expected_attribution_source,
            "expected_source_binding_id": self.expected_source_binding_id,
            "expected_page": self.expected_page,
            "expected_cell_id": self.expected_cell_id,
        }


@dataclass(frozen=True)
class ReaderAnnotation:
    """Single human/scaffold reader judgment on one relationship."""

    reader_id: str
    scenario_id: str
    relationship_id: str
    support_label: str
    note: str = ""

    def __post_init__(self) -> None:
        """Validate reader identifiers and support label."""
        _require_nonempty_str(self.reader_id, "reader_id")
        _require_nonempty_str(self.scenario_id, "scenario_id")
        _require_nonempty_str(self.relationship_id, "relationship_id")
        if self.support_label not in _SUPPORT_LABEL_SET:
            raise ValueError(f"Unknown reader support_label {self.support_label!r}.")

    def pair_key(self) -> str:
        """Return the canonical key aligning two readers on the same relation."""
        return f"{self.scenario_id}:{self.relationship_id}"

    def to_dict(self) -> dict[str, Any]:
        """Serialize this reader annotation to a dictionary."""
        return {
            "reader_id": self.reader_id,
            "scenario_id": self.scenario_id,
            "relationship_id": self.relationship_id,
            "support_label": self.support_label,
            "note": self.note,
        }


@dataclass(frozen=True)
class InterReaderAgreement:
    """Dual-reader agreement metrics (raw agreement and Cohen's kappa)."""

    reader_a_id: str
    reader_b_id: str
    paired_count: int
    agreement_count: int
    raw_agreement_rate: float | None
    cohens_kappa: float | None
    confusion_matrix: dict[str, dict[str, int]]
    disagreement_keys: tuple[str, ...]
    scaffold_only: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this inter-reader agreement summary to a dictionary."""
        return {
            "reader_a_id": self.reader_a_id,
            "reader_b_id": self.reader_b_id,
            "paired_count": self.paired_count,
            "agreement_count": self.agreement_count,
            "raw_agreement_rate": self.raw_agreement_rate,
            "cohens_kappa": self.cohens_kappa,
            "confusion_matrix": {
                row: dict(cols) for row, cols in self.confusion_matrix.items()
            },
            "disagreement_keys": list(self.disagreement_keys),
            "scaffold_only": self.scaffold_only,
        }


@dataclass(frozen=True)
class VerificationScenario:
    """Portable offline verification scenario pairing a STIX bundle with source data."""

    scenario_id: str
    description: str
    bundle: dict[str, Any]
    source_text: str | None = None
    normalized_text: str | None = None
    offset_map: tuple[OffsetMapEntry, ...] = ()
    source_binding_id: str | None = None
    source_restricted_tlp: bool = False
    gold_annotations: tuple[GoldRelationAnnotation, ...] = ()
    reader_a_annotations: tuple[ReaderAnnotation, ...] = ()
    reader_b_annotations: tuple[ReaderAnnotation, ...] = ()

    def __post_init__(self) -> None:
        """Validate scenario metadata and bundle structure."""
        _require_nonempty_str(self.scenario_id, "scenario_id")
        _require_nonempty_str(self.description, "description")
        if not isinstance(self.bundle, dict) or not isinstance(self.bundle.get("objects"), list):
            raise ValueError("bundle must be a JSON object containing an 'objects' list.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario (redacting source text when TLP:RED restricted)."""
        return {
            "scenario_id": self.scenario_id,
            "description": self.description,
            "bundle_id": self.bundle.get("id"),
            "source_binding_id": self.source_binding_id,
            "source_restricted_tlp": self.source_restricted_tlp,
            "has_source_text": self.source_text is not None,
            "has_normalized_text": self.normalized_text is not None,
            "offset_map_count": len(self.offset_map),
            "gold_annotations": [ann.to_dict() for ann in self.gold_annotations],
        }


@dataclass(frozen=True)
class ModeMetrics:
    """Aggregated evaluation metrics for one verification mode."""

    mode: str
    scenario_count: int
    relation_count: int
    outcome_counts: dict[str, int]
    outcome_accuracy: float | None
    citation_presence_exact_count: int
    citation_presence_exact_rate: float | None
    citation_presence_tolerant_count: int
    citation_presence_tolerant_rate: float | None
    citation_presence_any_count: int
    citation_presence_any_rate: float | None
    dedup_evidence_tp: int
    dedup_evidence_fp: int
    dedup_evidence_fn: int
    dedup_evidence_precision: float | None
    dedup_evidence_recall: float | None
    dedup_evidence_f1: float | None
    dedup_duplicates_collapsed: int
    completeness_count: int
    completeness_rate: float | None
    support_label_counts: dict[str, int]
    attribution_checked_count: int
    attribution_correct_count: int
    attribution_accuracy: float | None
    source_binding_checked_count: int
    source_binding_correct_count: int
    source_binding_accuracy: float | None
    redacted_restricted_count: int
    unredacted_restricted_leaks: int
    order_invariant: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize these aggregated mode metrics to a JSON-safe dictionary."""
        return {
            "mode": self.mode,
            "scenario_count": self.scenario_count,
            "relation_count": self.relation_count,
            "outcome_counts": dict(self.outcome_counts),
            "outcome_accuracy": self.outcome_accuracy,
            "citation_presence_exact_count": self.citation_presence_exact_count,
            "citation_presence_exact_rate": self.citation_presence_exact_rate,
            "citation_presence_tolerant_count": self.citation_presence_tolerant_count,
            "citation_presence_tolerant_rate": self.citation_presence_tolerant_rate,
            "citation_presence_any_count": self.citation_presence_any_count,
            "citation_presence_any_rate": self.citation_presence_any_rate,
            "dedup_evidence_tp": self.dedup_evidence_tp,
            "dedup_evidence_fp": self.dedup_evidence_fp,
            "dedup_evidence_fn": self.dedup_evidence_fn,
            "dedup_evidence_precision": self.dedup_evidence_precision,
            "dedup_evidence_recall": self.dedup_evidence_recall,
            "dedup_evidence_f1": self.dedup_evidence_f1,
            "dedup_duplicates_collapsed": self.dedup_duplicates_collapsed,
            "completeness_count": self.completeness_count,
            "completeness_rate": self.completeness_rate,
            "support_label_counts": dict(self.support_label_counts),
            "attribution_checked_count": self.attribution_checked_count,
            "attribution_correct_count": self.attribution_correct_count,
            "attribution_accuracy": self.attribution_accuracy,
            "source_binding_checked_count": self.source_binding_checked_count,
            "source_binding_correct_count": self.source_binding_correct_count,
            "source_binding_accuracy": self.source_binding_accuracy,
            "redacted_restricted_count": self.redacted_restricted_count,
            "unredacted_restricted_leaks": self.unredacted_restricted_leaks,
            "order_invariant": self.order_invariant,
        }


@dataclass(frozen=True)
class ExternalEvidenceEvalResult:
    """Top-level evaluation result across verification modes and scenarios."""

    schema_version: str
    source: str
    seed: int
    modes: tuple[str, ...]
    mode_metrics: tuple[ModeMetrics, ...]
    reports_by_mode: dict[str, tuple[BundleVerificationReport, ...]]
    inter_reader_agreement: InterReaderAgreement | None
    mechanical_pass_not_analyst_validation: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation result to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "seed": self.seed,
            "modes": list(self.modes),
            "mode_metrics": [metric.to_dict() for metric in self.mode_metrics],
            "reports_by_mode": {
                mode: [report.to_dict() for report in reports]
                for mode, reports in self.reports_by_mode.items()
            },
            "inter_reader_agreement": (
                self.inter_reader_agreement.to_dict()
                if self.inter_reader_agreement is not None
                else None
            ),
            "mechanical_pass_not_analyst_validation": self.mechanical_pass_not_analyst_validation,
            "limitations": list(self.limitations),
        }


def _collect_red_marking_ids(objects: Sequence[Mapping[str, Any]]) -> frozenset[str]:
    """Identify every marking-definition ID representing TLP:RED."""
    red_ids = set(TLP_RED_MARKING_IDS)
    for obj in objects:
        if obj.get("type") != "marking-definition":
            continue
        obj_id = obj.get("id")
        if not isinstance(obj_id, str) or not obj_id:
            continue
        name = obj.get("name")
        if isinstance(name, str) and name.strip().upper() == "TLP:RED":
            red_ids.add(obj_id)
            continue
        definition = obj.get("definition")
        if isinstance(definition, Mapping):
            tlp = definition.get("tlp")
            if isinstance(tlp, str) and tlp.strip().lower() == "red":
                red_ids.add(obj_id)
    return frozenset(red_ids)


def _object_is_tlp_red(obj: Mapping[str, Any], red_ids: frozenset[str]) -> bool:
    """Return True if a STIX object carries a TLP:RED marking or explicit restriction flag."""
    if obj.get("x_source_restricted") is True:
        return True
    markings = obj.get("object_marking_refs")
    if isinstance(markings, list):
        for ref in markings:
            if isinstance(ref, str) and ref in red_ids:
                return True
    return False


def _object_surface_forms(obj: Mapping[str, Any]) -> tuple[str, ...]:
    """Collect candidate display names, aliases, values, and external IDs for an object."""
    forms: list[str] = []
    for key in ("name", "value", "command_line", "path"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            forms.append(val.strip())
    aliases = obj.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and alias.strip():
                forms.append(alias.strip())
    ext_refs = obj.get("external_references")
    if isinstance(ext_refs, list):
        for ref in ext_refs:
            if isinstance(ref, Mapping):
                ext_id = ref.get("external_id")
                if isinstance(ext_id, str) and ext_id.strip():
                    forms.append(ext_id.strip())
    deduped: list[str] = []
    seen: set[str] = set()
    for form in forms:
        folded = form.casefold()
        if len(folded) < 2 or folded in seen:
            continue
        seen.add(folded)
        deduped.append(form)
    return tuple(deduped)


def _find_surface_positions(sentence: str, surfaces: Sequence[str]) -> list[int]:
    """Return start offsets where any surface form appears in sentence as a bounded token."""
    sentence_low = sentence.casefold()
    hits: list[int] = []
    for surface in surfaces:
        escaped = re.escape(surface.casefold())
        pattern = re.compile(rf"(?<!\w){escaped}(?!\w)")
        for match in pattern.finditer(sentence_low):
            hits.append(match.start())
    return sorted(hits)


def _check_premise_dag(
    sro: Mapping[str, Any],
    objects_by_id: Mapping[str, Mapping[str, Any]],
) -> PremiseCheck:
    """Traverse ``x_inferred_from`` references iteratively and detect gaps or cycles."""
    raw_rule = sro.get("x_inference_rule")
    rule = raw_rule.strip() if isinstance(raw_rule, str) and raw_rule.strip() else None
    raw_premises = sro.get("x_inferred_from")
    if not isinstance(raw_premises, list) or not raw_premises:
        return PremiseCheck(
            inference_rule=rule,
            declared_premise_ids=(),
            resolved_premise_ids=(),
            missing_premise_ids=(),
            cycle_detected=False,
            max_depth=0,
            dag_valid=True,
        )

    declared: tuple[str, ...] = tuple(str(pid) for pid in raw_premises if isinstance(pid, str))
    resolved: list[str] = []
    missing: list[str] = []
    seen_missing: set[str] = set()
    seen_resolved: set[str] = set()
    cycle_detected = False
    max_depth = 0

    def _visit(node_id: str, depth: int, active_path: set[str]) -> None:
        nonlocal cycle_detected, max_depth
        if node_id in active_path:
            cycle_detected = True
            return
        if node_id not in objects_by_id:
            if node_id not in seen_missing:
                seen_missing.add(node_id)
                missing.append(node_id)
            return
        if depth > max_depth:
            max_depth = depth
        if depth > 0 and node_id not in seen_resolved:
            seen_resolved.add(node_id)
            resolved.append(node_id)
        node = objects_by_id[node_id]
        children = node.get("x_inferred_from")
        if isinstance(children, list) and children:
            next_path = active_path | {node_id}
            for child in children:
                if isinstance(child, str):
                    _visit(child, depth + 1, next_path)

    root_id = str(sro.get("id") or "")
    active = {root_id} if root_id else set()
    for pid in declared:
        _visit(pid, 1, active)

    dag_valid = (not missing) and (not cycle_detected)
    return PremiseCheck(
        inference_rule=rule,
        declared_premise_ids=declared,
        resolved_premise_ids=tuple(resolved),
        missing_premise_ids=tuple(missing),
        cycle_detected=cycle_detected,
        max_depth=max_depth,
        dag_valid=dag_valid,
    )


def _apply_offset_map(
    start: int,
    end: int,
    offset_map: Sequence[OffsetMapEntry],
) -> dict[str, Any]:
    """Resolve normalized span ``[start, end)`` to original coordinates via offset map."""
    overlapping = [
        entry for entry in offset_map if entry.norm_start < end and entry.norm_end > start
    ]
    if not overlapping:
        return {
            "orig_start": None,
            "orig_end": None,
            "page": None,
            "table_id": None,
            "row": None,
            "col": None,
            "cell_id": None,
            "section": None,
            "offset_map_recovered": False,
        }
    overlapping.sort(key=lambda entry: (entry.norm_start, entry.norm_end))
    first = overlapping[0]
    last = overlapping[-1]
    return {
        "orig_start": first.orig_start,
        "orig_end": last.orig_end,
        "page": first.page,
        "table_id": first.table_id,
        "row": first.row,
        "col": first.col,
        "cell_id": first.cell_id,
        "section": first.section,
        "offset_map_recovered": True,
    }


def _locate_quote_candidates(
    quote: str,
    text: str,
    offset_map: Sequence[OffsetMapEntry],
    use_offset_map: bool,
) -> tuple[str | None, list[SourceLocation]]:
    """Locate all exact or tolerant occurrences of quote inside text.

    Returns ``(match_kind, locations)`` where ``match_kind`` is ``"exact"``,
    ``"tolerant"``, or ``None`` when no match is found.
    """
    parts = [part.strip() for part in quote.split(QUOTE_JOIN) if part.strip()]
    if not parts:
        return None, []
    total_words = sum(_word_count(part) for part in parts)
    if total_words < MIN_QUOTE_WORDS:
        return None, []

    if len(parts) == 1:
        exact_spans = _find_all_exact(parts[0], text)
        if exact_spans:
            locations: list[SourceLocation] = []
            for start, end in exact_spans:
                mapped = (
                    _apply_offset_map(start, end, offset_map)
                    if use_offset_map
                    else {}
                )
                locations.append(
                    SourceLocation(
                        start=start,
                        end=end,
                        match_kind="exact",
                        coverage=1.0,
                        **mapped,
                    )
                )
            return "exact", locations

        norm_quote, _ = _normalise_with_map(parts[0])
        norm_quote = norm_quote.strip(" ")
        norm_text, index_map = _normalise_with_map(text)
        tol_spans = _find_all_normalised(norm_quote, norm_text)
        if tol_spans:
            tol_locations: list[SourceLocation] = []
            for n_start, n_end in tol_spans:
                orig_s = index_map[n_start]
                orig_e = min(index_map[n_end - 1] + 1, len(text))
                mapped = (
                    _apply_offset_map(orig_s, orig_e, offset_map)
                    if use_offset_map
                    else {}
                )
                tol_locations.append(
                    SourceLocation(
                        start=orig_s,
                        end=orig_e,
                        match_kind="tolerant",
                        coverage=1.0,
                        **mapped,
                    )
                )
            return "tolerant", tol_locations
        return None, []

    # Multi-part joined quote: locate each part independently.
    part_kinds: list[str] = []
    part_locs: list[list[SourceLocation]] = []
    for part in parts:
        kind, locs = _locate_quote_candidates(part, text, offset_map, use_offset_map)
        if kind is None or not locs:
            return None, []
        part_kinds.append(kind)
        part_locs.append(locs)
    combined_kind = "exact" if all(k == "exact" for k in part_kinds) else "tolerant"
    if any(len(locs) > 1 for locs in part_locs):
        flattened = [loc for locs in part_locs for loc in locs]
        flattened.sort(key=lambda loc: (loc.start, loc.end))
        return combined_kind, flattened
    starts = [locs[0].start for locs in part_locs]
    ends = [locs[0].end for locs in part_locs]
    span_start, span_end = min(starts), max(ends)
    mapped = _apply_offset_map(span_start, span_end, offset_map) if use_offset_map else {}
    return combined_kind, [
        SourceLocation(
            start=span_start,
            end=span_end,
            match_kind=combined_kind,
            coverage=1.0,
            **mapped,
        )
    ]


def _detect_quote_polarity(sentence: str) -> str:
    """Heuristically classify sentence polarity via deterministic negation cues."""
    return "denied" if _NEGATION_RE.search(sentence) else "affirmed"


def _check_endpoint_binding(
    sro: Mapping[str, Any],
    source_obj: Mapping[str, Any],
    target_obj: Mapping[str, Any],
    sentence: str,
    objects_by_id: Mapping[str, Mapping[str, Any]],
) -> tuple[str, tuple[str, ...]]:
    """Mechanically check whether both endpoints appear in sentence with consistent order."""
    rel_type = str(sro.get("relationship_type") or "")
    source_surfaces = _object_surface_forms(source_obj)
    target_surfaces = _object_surface_forms(target_obj)
    source_hits = _find_surface_positions(sentence, source_surfaces)
    target_hits = _find_surface_positions(sentence, target_surfaces)

    notes: list[str] = []
    if not source_hits or not target_hits:
        missing_roles: list[str] = []
        if not source_hits:
            missing_roles.append("source")
        if not target_hits:
            missing_roles.append("target")
        # Report any alternative same-type object appearing in the sentence.
        alt_names: list[str] = []
        for role_name, obj, hits in (
            ("source", source_obj, source_hits),
            ("target", target_obj, target_hits),
        ):
            if hits:
                continue
            expected_type = obj.get("type")
            for other_id, other in objects_by_id.items():
                if other_id == obj.get("id") or other.get("type") != expected_type:
                    continue
                if other.get("type") in _METADATA_TYPES:
                    continue
                other_surfaces = _object_surface_forms(other)
                if _find_surface_positions(sentence, other_surfaces):
                    alt_names.append(f"{role_name}:{other.get('name') or other_id}")
        notes.append(f"endpoint_absent_from_passage:{','.join(missing_roles)}")
        if alt_names:
            notes.append(f"alternative_object_in_passage:{','.join(sorted(alt_names))}")
        return "mismatch", tuple(notes)

    cues = _VERB_CUES.get(rel_type, ())
    if cues:
        sentence_low = sentence.casefold()
        cue_pos: int | None = None
        for cue in cues:
            match = re.search(rf"(?<!\w){re.escape(cue)}(?!\w)", sentence_low)
            if match is not None:
                cue_pos = match.start()
                break
        if cue_pos is not None:
            src_pos = source_hits[0]
            tgt_pos = target_hits[0]
            if src_pos > cue_pos and tgt_pos < cue_pos:
                notes.append(f"endpoint_order_swapped_around_verb:{rel_type}")
                return "swapped", tuple(notes)

    return "bound", tuple(notes)


def _evidence_key_for(
    rel_id: str,
    source_ref: str,
    rel_type: str,
    target_ref: str,
    quote: str | None,
    tlp_restricted: bool,
) -> str:
    """Build a deterministic privacy-safe deduplication key for one relation check."""
    if tlp_restricted:
        quote_digest = _sha256_text(quote or "")[:16]
        return f"redacted:{source_ref}|{rel_type}|{target_ref}|{quote_digest}"
    norm_quote = _normalise_with_map(quote or "")[0].strip(" ") if quote else ""
    payload = f"{source_ref}|{rel_type}|{target_ref}|{norm_quote}"
    digest = _sha256_text(payload)[:16]
    return f"{source_ref}|{rel_type}|{target_ref}|{digest}"


def _mechanical_support_label(outcome: str) -> str:
    """Map a mechanical audit outcome to its conservative support label.

    Crucially, a located quote never implies ``"supported"`` without human
    analyst judgment, so found quotes map to ``"unknown"``.
    """
    if outcome in {OUTCOME_POLARITY_MISMATCH, OUTCOME_ENDPOINT_MISMATCH}:
        return SUPPORT_CONTRADICTED
    if outcome == OUTCOME_AMBIGUOUS_PASSAGE:
        return SUPPORT_MIXED
    if outcome in {OUTCOME_SOURCE_ABSENT, OUTCOME_MISSING_PREMISE, OUTCOME_BROKEN_REFERENCE}:
        return SUPPORT_INSUFFICIENT
    return SUPPORT_UNKNOWN


def verify_bundle_relations(
    bundle: Mapping[str, Any],
    *,
    mode: str = MODE_BUNDLE_ONLY,
    source_text: str | None = None,
    offset_map: Sequence[OffsetMapEntry] = (),
    source_binding_id: str | None = None,
    source_restricted_tlp: bool = False,
    scenario_id: str | None = None,
) -> BundleVerificationReport:
    """Verify every relationship in a STIX 2.1 bundle offline.

    Never mutates *bundle*.  Never includes quote text or source excerpts when
    TLP:RED or *source_restricted_tlp* applies.
    """
    if mode not in _MODE_SET:
        raise ValueError(f"Unknown mode {mode!r}; allowed: {', '.join(VERIFICATION_MODES)}.")
    if not isinstance(bundle, Mapping) or not isinstance(bundle.get("objects"), list):
        raise ValueError("bundle must be a JSON object containing an 'objects' list.")

    raw_objects: list[Any] = bundle["objects"]
    objects_by_id: dict[str, Mapping[str, Any]] = {}
    relationships: list[Mapping[str, Any]] = []
    for obj in raw_objects:
        if not isinstance(obj, Mapping):
            continue
        obj_id = obj.get("id")
        if isinstance(obj_id, str) and obj_id:
            objects_by_id[obj_id] = obj
        if obj.get("type") == "relationship":
            relationships.append(obj)

    red_marking_ids = _collect_red_marking_ids(
        [obj for obj in raw_objects if isinstance(obj, Mapping)]
    )
    bundle_has_red_source = source_restricted_tlp or any(
        _object_is_tlp_red(obj, red_marking_ids)
        for obj in raw_objects
        if isinstance(obj, Mapping) and obj.get("type") == "report"
    )

    source_available = (
        mode in {MODE_BUNDLE_PLUS_SOURCE, MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP}
        and isinstance(source_text, str)
        and bool(source_text)
        and not bundle_has_red_source
    )
    use_offset_map = mode == MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP and bool(offset_map)
    source_sha256 = (
        _sha256_text(source_text)
        if isinstance(source_text, str) and source_text and not bundle_has_red_source
        else None
    )

    # Sort relationships deterministically by ID for order invariance.
    relationships_sorted = sorted(
        relationships,
        key=lambda rel: (
            str(rel.get("id") or ""),
            str(rel.get("source_ref") or ""),
            str(rel.get("relationship_type") or ""),
            str(rel.get("target_ref") or ""),
        ),
    )

    results: list[RelationAuditResult] = []
    for sro in relationships_sorted:
        rel_id = str(sro.get("id") or "<missing-id>")
        source_ref = str(sro.get("source_ref") or "")
        target_ref = str(sro.get("target_ref") or "")
        rel_type = str(sro.get("relationship_type") or "")
        raw_quote = sro.get("x_evidence_text")
        quote = raw_quote.strip() if isinstance(raw_quote, str) and raw_quote.strip() else None
        declared_polarity_raw = sro.get("x_assertion_polarity")
        declared_polarity = (
            declared_polarity_raw.strip().lower()
            if isinstance(declared_polarity_raw, str) and declared_polarity_raw.strip()
            else None
        )
        declared_source_raw = sro.get("x_assertion_source")
        declared_assertion_source = (
            declared_source_raw.strip()
            if isinstance(declared_source_raw, str) and declared_source_raw.strip()
            else None
        )

        source_obj = objects_by_id.get(source_ref)
        target_obj = objects_by_id.get(target_ref)
        missing_refs = tuple(
            ref
            for ref, obj in ((source_ref, source_obj), (target_ref, target_obj))
            if not ref or obj is None
        )
        refs_resolved = len(missing_refs) == 0
        premise_check = _check_premise_dag(sro, objects_by_id)

        tlp_restricted = (
            bundle_has_red_source
            or _object_is_tlp_red(sro, red_marking_ids)
            or (source_obj is not None and _object_is_tlp_red(source_obj, red_marking_ids))
            or (target_obj is not None and _object_is_tlp_red(target_obj, red_marking_ids))
        )

        notes: list[str] = []
        evidence_present = False
        evidence_match_kind: str | None = None
        candidate_locations: tuple[SourceLocation, ...] = ()
        detected_polarity: str | None = None
        polarity_status = "not_checked"
        endpoint_status = "not_checked"
        analyst_status = "pending_human_review"

        if not refs_resolved:
            outcome = OUTCOME_BROKEN_REFERENCE
            notes.append(f"unresolved_refs:{','.join(r or '<empty>' for r in missing_refs)}")
        elif tlp_restricted:
            outcome = OUTCOME_SOURCE_RESTRICTED_TLP
            analyst_status = "blocked_restricted_source"
            notes.append("tlp_red_fail_closed_no_source_excerpt_included")
        elif not premise_check.dag_valid:
            outcome = OUTCOME_MISSING_PREMISE
            if premise_check.missing_premise_ids:
                notes.append(f"missing_premises:{','.join(premise_check.missing_premise_ids)}")
            if premise_check.cycle_detected:
                notes.append("premise_dag_cycle_detected")
        elif not source_available:
            outcome = OUTCOME_SOURCE_ABSENT
            if mode == MODE_BUNDLE_ONLY:
                notes.append("bundle_only_mode_no_source_text")
            else:
                notes.append("source_text_not_provided")
        elif quote is None:
            outcome = OUTCOME_SOURCE_ABSENT
            if rel_type in _STRUCTURAL_REL_TYPES:
                notes.append("structural_relationship_without_inline_quote")
            else:
                notes.append("missing_evidence_quote")
        elif _word_count(quote.replace(QUOTE_JOIN, " ")) < MIN_QUOTE_WORDS:
            outcome = OUTCOME_SOURCE_ABSENT
            notes.append(f"quote_too_short_lt_{MIN_QUOTE_WORDS}_words")
        elif not isinstance(source_text, str) or source_obj is None or target_obj is None:
            outcome = OUTCOME_SOURCE_ABSENT
            notes.append("source_text_or_endpoint_unavailable")
        else:
            match_kind, locs = _locate_quote_candidates(
                quote, source_text, offset_map, use_offset_map
            )
            if match_kind is None or not locs:
                outcome = OUTCOME_SOURCE_ABSENT
                notes.append("quote_not_located_in_source")
            elif len(locs) > 1:
                outcome = OUTCOME_AMBIGUOUS_PASSAGE
                evidence_present = True
                evidence_match_kind = match_kind
                candidate_locations = tuple(locs)
                notes.append(f"ambiguous_multiple_occurrences:{len(locs)}")
            else:
                loc = locs[0]
                evidence_present = True
                evidence_match_kind = match_kind
                candidate_locations = (loc,)
                sentence = _enclosing_sentence(source_text, loc.start, loc.end)
                if use_offset_map and loc.offset_map_recovered:
                    notes.append("offset_map_coordinates_recovered")
                if loc.cell_id is not None:
                    notes.append(f"table_cell_localized:{loc.cell_id}")

                detected_polarity = _detect_quote_polarity(sentence)
                if declared_polarity in {"affirmed", "denied"}:
                    if declared_polarity != detected_polarity:
                        polarity_status = "mismatch"
                        notes.append(
                            f"polarity_mismatch:declared={declared_polarity},"
                            f"detected={detected_polarity}"
                        )
                    else:
                        polarity_status = "consistent"
                else:
                    polarity_status = "not_applicable"

                endpoint_status, ep_notes = _check_endpoint_binding(
                    sro, source_obj, target_obj, sentence, objects_by_id
                )
                notes.extend(ep_notes)

                if polarity_status == "mismatch":
                    outcome = OUTCOME_POLARITY_MISMATCH
                elif endpoint_status in {"swapped", "mismatch"}:
                    outcome = OUTCOME_ENDPOINT_MISMATCH
                elif match_kind == "exact":
                    outcome = OUTCOME_EVIDENCE_FOUND_EXACT
                else:
                    outcome = OUTCOME_EVIDENCE_FOUND_TOLERANT

        mechanical_ok = outcome in {OUTCOME_EVIDENCE_FOUND_EXACT, OUTCOME_EVIDENCE_FOUND_TOLERANT}
        if mechanical_ok:
            notes.append("mechanical_pass_does_not_validate_attribution")

        results.append(
            RelationAuditResult(
                relationship_id=rel_id,
                scenario_id=scenario_id,
                mode=mode,
                source_ref=source_ref,
                target_ref=target_ref,
                relationship_type=rel_type,
                outcome=outcome,
                refs_resolved=refs_resolved,
                missing_refs=missing_refs,
                evidence_present=evidence_present,
                evidence_match_kind=evidence_match_kind,
                candidate_locations=candidate_locations,
                location_count=len(candidate_locations),
                premise_check=premise_check,
                declared_polarity=declared_polarity,
                detected_quote_polarity=detected_polarity,
                polarity_check_status=polarity_status,
                endpoint_check_status=endpoint_status,
                tlp_restricted=tlp_restricted,
                excerpt_redacted=tlp_restricted,
                source_text_included=False,
                source_binding_id=source_binding_id if not tlp_restricted else None,
                declared_assertion_source=declared_assertion_source,
                mechanical_checks_ok=mechanical_ok,
                mechanical_pass_not_analyst_validation=True,
                analyst_validation_status=analyst_status,
                support_label=_mechanical_support_label(outcome),
                evidence_key=_evidence_key_for(
                    rel_id, source_ref, rel_type, target_ref, quote, tlp_restricted
                ),
                notes=tuple(notes),
            )
        )

    outcome_counts = {name: 0 for name in OUTCOMES}
    support_counts = {name: 0 for name in SUPPORT_LABELS}
    for res in results:
        outcome_counts[res.outcome] += 1
        support_counts[res.support_label] += 1

    return BundleVerificationReport(
        schema_version=SCHEMA_VERSION,
        mode=mode,
        bundle_id=str(bundle.get("id")) if bundle.get("id") is not None else None,
        source_sha256=source_sha256,
        source_binding_id=source_binding_id if not bundle_has_red_source else None,
        source_restricted_tlp=bundle_has_red_source,
        source_text_included=False,
        object_count=len(objects_by_id),
        relationship_count=len(results),
        outcome_counts=outcome_counts,
        support_label_counts=support_counts,
        results=tuple(results),
        mechanical_pass_not_analyst_validation=True,
        limitations=DEFAULT_LIMITATIONS,
    )


def compute_inter_reader_agreement(
    reader_a: Sequence[ReaderAnnotation],
    reader_b: Sequence[ReaderAnnotation],
    *,
    scaffold_only: bool = True,
) -> InterReaderAgreement | None:
    """Compute raw agreement rate and Cohen's kappa between two readers."""
    if not reader_a or not reader_b:
        return None
    map_a = {ann.pair_key(): ann for ann in reader_a}
    map_b = {ann.pair_key(): ann for ann in reader_b}
    shared_keys = sorted(set(map_a) & set(map_b))
    if not shared_keys:
        return None

    confusion: dict[str, dict[str, int]] = {
        label_a: {label_b: 0 for label_b in SUPPORT_LABELS}
        for label_a in SUPPORT_LABELS
    }
    agreements = 0
    disagreements: list[str] = []
    for key in shared_keys:
        la = map_a[key].support_label
        lb = map_b[key].support_label
        confusion[la][lb] += 1
        if la == lb:
            agreements += 1
        else:
            disagreements.append(key)

    total = len(shared_keys)
    observed = agreements / total
    expected = sum(
        (sum(confusion[label].values()) / total)
        * (sum(confusion[row][label] for row in SUPPORT_LABELS) / total)
        for label in SUPPORT_LABELS
    )
    kappa = round((observed - expected) / (1.0 - expected), 4) if (1.0 - expected) > 1e-12 else None

    return InterReaderAgreement(
        reader_a_id=reader_a[0].reader_id,
        reader_b_id=reader_b[0].reader_id,
        paired_count=total,
        agreement_count=agreements,
        raw_agreement_rate=round(observed, 4),
        cohens_kappa=kappa,
        confusion_matrix=confusion,
        disagreement_keys=tuple(disagreements),
        scaffold_only=scaffold_only,
    )


def _is_audit_complete(res: RelationAuditResult) -> bool:
    """Return True when a relation audit carries every required provenance field."""
    if not res.relationship_id or not res.outcome or not res.analyst_validation_status:
        return False
    if not res.mechanical_pass_not_analyst_validation:
        return False
    if res.evidence_present and not res.candidate_locations and not res.tlp_restricted:
        return False
    if res.premise_check.declared_premise_ids and (
        res.outcome not in {OUTCOME_BROKEN_REFERENCE, OUTCOME_SOURCE_RESTRICTED_TLP}
        and not res.premise_check.dag_valid
        and res.outcome != OUTCOME_MISSING_PREMISE
    ):
        return False
    return True


def _make_bundle(bundle_id: str, objects: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Construct a minimal STIX 2.1 bundle dictionary."""
    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": list(objects),
    }


def _make_gold(
    scenario_id: str,
    rel_id: str,
    outcome: str,
    support_label: str,
    evidence_present: bool,
    *,
    attribution_source: str | None = None,
    source_binding_id: str | None = None,
    page: int | None = None,
    cell_id: str | None = None,
) -> GoldRelationAnnotation:
    """Helper to construct a GoldRelationAnnotation cleanly."""
    return GoldRelationAnnotation(
        scenario_id=scenario_id,
        relationship_id=rel_id,
        expected_outcome=outcome,
        expected_support_label=support_label,
        expected_evidence_present=evidence_present,
        expected_attribution_source=attribution_source,
        expected_source_binding_id=source_binding_id,
        expected_page=page,
        expected_cell_id=cell_id,
    )


def build_synthetic_scenarios() -> tuple[VerificationScenario, ...]:
    """Build deterministic, RFC 5737/2606-safe synthetic verification scenarios."""
    actor_a = {
        "type": "intrusion-set",
        "spec_version": "2.1",
        "id": "intrusion-set--11111111-1111-4111-8111-111111111101",
        "name": "Group-Alpha",
        "aliases": ["Alpha Spider"],
    }
    actor_b = {
        "type": "intrusion-set",
        "spec_version": "2.1",
        "id": "intrusion-set--11111111-1111-4111-8111-111111111102",
        "name": "Group-Beta",
    }
    malware_loom = {
        "type": "malware",
        "spec_version": "2.1",
        "id": "malware--22222222-2222-4222-8222-222222222201",
        "name": "LoomStealer",
        "is_family": True,
    }
    tool_mock = {
        "type": "tool",
        "spec_version": "2.1",
        "id": "tool--33333333-3333-4333-8333-333333333301",
        "name": "NetProbe-Mock",
    }
    sector_energy = {
        "type": "identity",
        "spec_version": "2.1",
        "id": "identity--44444444-4444-4444-8444-444444444401",
        "name": "Energy Sector",
        "identity_class": "class",
    }
    ipv4_c2 = {
        "type": "ipv4-addr",
        "spec_version": "2.1",
        "id": "ipv4-addr--55555555-5555-4555-8555-555555555501",
        "value": "203.0.113.42",
    }
    domain_c2 = {
        "type": "domain-name",
        "spec_version": "2.1",
        "id": "domain-name--66666666-6666-4666-8666-666666666601",
        "value": "c2.alpha.example",
    }
    tlp_red = {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP_RED_MARKING_ID,
        "definition_type": "tlp",
        "name": "TLP:RED",
        "definition": {"tlp": "red"},
    }
    tlp_amber = {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP_AMBER_MARKING_ID,
        "definition_type": "tlp",
        "name": "TLP:AMBER",
        "definition": {"tlp": "amber"},
    }

    # 1. Exact quote with valid endpoints.
    s1_quote = "Group-Alpha uses LoomStealer to collect credentials from targeted hosts."
    s1_rel_id = "relationship--aaaaaaaa-0001-4000-8000-000000000001"
    s1 = VerificationScenario(
        scenario_id="exact_quote_valid_endpoints",
        description="Verbatim quote present once with valid endpoints and affirmed polarity.",
        bundle=_make_bundle(
            "bundle--14250001-0000-4000-8000-000000000001",
            [
                tlp_amber,
                actor_a,
                malware_loom,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s1_rel_id,
                    "relationship_type": "uses",
                    "source_ref": actor_a["id"],
                    "target_ref": malware_loom["id"],
                    "object_marking_refs": [TLP_AMBER_MARKING_ID],
                    "x_evidence_label": "reported",
                    "x_evidence_text": s1_quote,
                    "x_assertion_polarity": "affirmed",
                    "x_assertion_source": "report",
                },
            ],
        ),
        source_text=f"Executive Summary.\n\n{s1_quote}\n\nMitigations follow.",
        source_binding_id="doc-synth-01",
        gold_annotations=(
            _make_gold(
                "exact_quote_valid_endpoints",
                s1_rel_id,
                OUTCOME_EVIDENCE_FOUND_EXACT,
                SUPPORT_SUPPORTED,
                True,
                attribution_source="report",
                source_binding_id="doc-synth-01",
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation("reader_a", "exact_quote_valid_endpoints", s1_rel_id, SUPPORT_SUPPORTED),
        ),
        reader_b_annotations=(
            ReaderAnnotation("reader_b", "exact_quote_valid_endpoints", s1_rel_id, SUPPORT_SUPPORTED),
        ),
    )

    # 2. Repeated identical quote at two distinct locations (ambiguous).
    s2_quote = "Group-Alpha uses LoomStealer during initial staging operations."
    s2_rel_id = "relationship--aaaaaaaa-0002-4000-8000-000000000002"
    s2_text = f"Overview.\n\n{s2_quote}\n\nAppendix A.\n\n{s2_quote}\n"
    s2 = VerificationScenario(
        scenario_id="repeated_identical_quote",
        description="Identical quote appears at two separate locations in the source.",
        bundle=_make_bundle(
            "bundle--14250002-0000-4000-8000-000000000002",
            [
                actor_a,
                malware_loom,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s2_rel_id,
                    "relationship_type": "uses",
                    "source_ref": actor_a["id"],
                    "target_ref": malware_loom["id"],
                    "x_evidence_label": "reported",
                    "x_evidence_text": s2_quote,
                    "x_assertion_polarity": "affirmed",
                    "x_assertion_source": "report",
                },
            ],
        ),
        source_text=s2_text,
        source_binding_id="doc-synth-02",
        gold_annotations=(
            _make_gold(
                "repeated_identical_quote",
                s2_rel_id,
                OUTCOME_AMBIGUOUS_PASSAGE,
                SUPPORT_MIXED,
                True,
                attribution_source="report",
                source_binding_id="doc-synth-02",
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation("reader_a", "repeated_identical_quote", s2_rel_id, SUPPORT_MIXED),
        ),
        reader_b_annotations=(
            ReaderAnnotation("reader_b", "repeated_identical_quote", s2_rel_id, SUPPORT_SUPPORTED),
        ),
    )

    # 3. Negated relation (denied) vs affirmed quote.
    s3_quote = "Group-Alpha uses LoomStealer to establish persistent beacons."
    s3_rel_id = "relationship--aaaaaaaa-0003-4000-8000-000000000003"
    s3 = VerificationScenario(
        scenario_id="negated_relation_vs_affirmed_quote",
        description="Bundle marks relationship as denied while quoted sentence affirms it.",
        bundle=_make_bundle(
            "bundle--14250003-0000-4000-8000-000000000003",
            [
                actor_a,
                malware_loom,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s3_rel_id,
                    "relationship_type": "uses",
                    "source_ref": actor_a["id"],
                    "target_ref": malware_loom["id"],
                    "x_evidence_label": "reported",
                    "x_evidence_text": s3_quote,
                    "x_assertion_polarity": "denied",
                    "x_assertion_source": "named_third_party",
                },
            ],
        ),
        source_text=f"Findings.\n\n{s3_quote}",
        source_binding_id="doc-synth-03",
        gold_annotations=(
            _make_gold(
                "negated_relation_vs_affirmed_quote",
                s3_rel_id,
                OUTCOME_POLARITY_MISMATCH,
                SUPPORT_CONTRADICTED,
                True,
                attribution_source="named_third_party",
                source_binding_id="doc-synth-03",
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation(
                "reader_a", "negated_relation_vs_affirmed_quote", s3_rel_id, SUPPORT_CONTRADICTED
            ),
        ),
        reader_b_annotations=(
            ReaderAnnotation(
                "reader_b", "negated_relation_vs_affirmed_quote", s3_rel_id, SUPPORT_CONTRADICTED
            ),
        ),
    )

    # 4. Swapped endpoints around asymmetric verb.
    s4_quote = "Group-Alpha uses LoomStealer for credential access."
    s4_rel_id = "relationship--aaaaaaaa-0004-4000-8000-000000000004"
    s4 = VerificationScenario(
        scenario_id="swapped_endpoints",
        description="Relationship reverses source_ref and target_ref relative to quoted verb.",
        bundle=_make_bundle(
            "bundle--14250004-0000-4000-8000-000000000004",
            [
                actor_a,
                malware_loom,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s4_rel_id,
                    "relationship_type": "uses",
                    "source_ref": malware_loom["id"],
                    "target_ref": actor_a["id"],
                    "x_evidence_label": "reported",
                    "x_evidence_text": s4_quote,
                    "x_assertion_polarity": "affirmed",
                    "x_assertion_source": "report",
                },
            ],
        ),
        source_text=s4_quote,
        source_binding_id="doc-synth-04",
        gold_annotations=(
            _make_gold(
                "swapped_endpoints",
                s4_rel_id,
                OUTCOME_ENDPOINT_MISMATCH,
                SUPPORT_CONTRADICTED,
                True,
                attribution_source="report",
                source_binding_id="doc-synth-04",
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation("reader_a", "swapped_endpoints", s4_rel_id, SUPPORT_CONTRADICTED),
        ),
        reader_b_annotations=(
            ReaderAnnotation("reader_b", "swapped_endpoints", s4_rel_id, SUPPORT_CONTRADICTED),
        ),
    )

    # 5. Changed single endpoint (Group-Alpha in bundle vs Group-Beta in source).
    s5_quote = "Group-Beta targets Energy Sector infrastructure during peak demand."
    s5_rel_id = "relationship--aaaaaaaa-0005-4000-8000-000000000005"
    s5 = VerificationScenario(
        scenario_id="changed_single_endpoint",
        description="Bundle replaces Group-Beta with Group-Alpha on target claim.",
        bundle=_make_bundle(
            "bundle--14250005-0000-4000-8000-000000000005",
            [
                actor_a,
                actor_b,
                sector_energy,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s5_rel_id,
                    "relationship_type": "targets",
                    "source_ref": actor_a["id"],
                    "target_ref": sector_energy["id"],
                    "x_evidence_label": "reported",
                    "x_evidence_text": s5_quote,
                    "x_assertion_polarity": "affirmed",
                    "x_assertion_source": "report",
                },
            ],
        ),
        source_text=s5_quote,
        source_binding_id="doc-synth-05",
        gold_annotations=(
            _make_gold(
                "changed_single_endpoint",
                s5_rel_id,
                OUTCOME_ENDPOINT_MISMATCH,
                SUPPORT_CONTRADICTED,
                True,
                attribution_source="report",
                source_binding_id="doc-synth-05",
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation(
                "reader_a", "changed_single_endpoint", s5_rel_id, SUPPORT_CONTRADICTED
            ),
        ),
        reader_b_annotations=(
            ReaderAnnotation(
                "reader_b", "changed_single_endpoint", s5_rel_id, SUPPORT_CONTRADICTED
            ),
        ),
    )

    # 6. Missing inference premise in transitive edge.
    s6_prem_1 = "relationship--bbbbbbbb-0006-4000-8000-000000000001"
    s6_missing = "relationship--bbbbbbbb-0006-4000-8000-000000000099"
    s6_rel_id = "relationship--aaaaaaaa-0006-4000-8000-000000000006"
    s6 = VerificationScenario(
        scenario_id="missing_inference_premise",
        description="Transitive inferred edge cites one missing premise ID.",
        bundle=_make_bundle(
            "bundle--14250006-0000-4000-8000-000000000006",
            [
                actor_a,
                malware_loom,
                tool_mock,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s6_prem_1,
                    "relationship_type": "uses",
                    "source_ref": actor_a["id"],
                    "target_ref": malware_loom["id"],
                    "x_evidence_label": "reported",
                    "x_evidence_text": "Group-Alpha uses LoomStealer in phased intrusions.",
                },
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s6_rel_id,
                    "relationship_type": "uses",
                    "source_ref": actor_a["id"],
                    "target_ref": tool_mock["id"],
                    "x_evidence_label": "inferred",
                    "x_inference_rule": "transitive:uses+uses",
                    "x_inferred_from": [s6_prem_1, s6_missing],
                },
            ],
        ),
        source_text="Group-Alpha uses LoomStealer in phased intrusions.",
        source_binding_id="doc-synth-06",
        gold_annotations=(
            _make_gold(
                "missing_inference_premise",
                s6_prem_1,
                OUTCOME_EVIDENCE_FOUND_EXACT,
                SUPPORT_SUPPORTED,
                True,
                source_binding_id="doc-synth-06",
            ),
            _make_gold(
                "missing_inference_premise",
                s6_rel_id,
                OUTCOME_MISSING_PREMISE,
                SUPPORT_INSUFFICIENT,
                False,
                source_binding_id="doc-synth-06",
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation("reader_a", "missing_inference_premise", s6_rel_id, SUPPORT_INSUFFICIENT),
        ),
        reader_b_annotations=(
            ReaderAnnotation("reader_b", "missing_inference_premise", s6_rel_id, SUPPORT_INSUFFICIENT),
        ),
    )

    # 7. TLP:RED restricted source (fail-closed redaction).
    s7_quote = "RESTRICTED-SECRET-TOKEN Group-Alpha uses LoomStealer internally."
    s7_rel_id = "relationship--aaaaaaaa-0007-4000-8000-000000000007"
    s7 = VerificationScenario(
        scenario_id="tlp_red_restricted_source",
        description="TLP:RED restricted relationship and source; excerpt must never appear.",
        bundle=_make_bundle(
            "bundle--14250007-0000-4000-8000-000000000007",
            [
                tlp_red,
                actor_a,
                malware_loom,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s7_rel_id,
                    "relationship_type": "uses",
                    "source_ref": actor_a["id"],
                    "target_ref": malware_loom["id"],
                    "object_marking_refs": [TLP_RED_MARKING_ID],
                    "x_evidence_label": "reported",
                    "x_evidence_text": s7_quote,
                    "x_assertion_polarity": "affirmed",
                    "x_assertion_source": "report",
                },
            ],
        ),
        source_text=s7_quote,
        source_binding_id="doc-synth-07-red",
        source_restricted_tlp=True,
        gold_annotations=(
            _make_gold(
                "tlp_red_restricted_source",
                s7_rel_id,
                OUTCOME_SOURCE_RESTRICTED_TLP,
                SUPPORT_UNKNOWN,
                False,
                attribution_source="report",
                source_binding_id=None,
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation("reader_a", "tlp_red_restricted_source", s7_rel_id, SUPPORT_UNKNOWN),
        ),
        reader_b_annotations=(
            ReaderAnnotation("reader_b", "tlp_red_restricted_source", s7_rel_id, SUPPORT_UNKNOWN),
        ),
    )

    # 8. Normalized text with offset map recovery (ligature + hyphenated line break).
    s8_norm_prefix = "Page 3. "
    s8_norm_body = "Group-Alpha uses LoomStealer to ex\ufb01ltrate con\u2011\nfidential logs."
    s8_norm_text = s8_norm_prefix + s8_norm_body
    s8_quote = "Group-Alpha uses LoomStealer to exfiltrate confidential logs."
    s8_rel_id = "relationship--aaaaaaaa-0008-4000-8000-000000000008"
    s8_offset_map = (
        OffsetMapEntry(
            norm_start=len(s8_norm_prefix),
            norm_end=len(s8_norm_text),
            orig_start=1200,
            orig_end=1261,
            page=3,
            section="Technical Analysis",
        ),
    )
    s8 = VerificationScenario(
        scenario_id="normalized_text_offset_map_recovery",
        description="PDF ligature/line-break quote recovered via tolerant match and offset map.",
        bundle=_make_bundle(
            "bundle--14250008-0000-4000-8000-000000000008",
            [
                actor_a,
                malware_loom,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s8_rel_id,
                    "relationship_type": "uses",
                    "source_ref": actor_a["id"],
                    "target_ref": malware_loom["id"],
                    "x_evidence_label": "reported",
                    "x_evidence_text": s8_quote,
                    "x_assertion_polarity": "affirmed",
                    "x_assertion_source": "report",
                },
            ],
        ),
        source_text="Unnormalized placeholder without ligature match.",
        normalized_text=s8_norm_text,
        offset_map=s8_offset_map,
        source_binding_id="doc-synth-08",
        gold_annotations=(
            _make_gold(
                "normalized_text_offset_map_recovery",
                s8_rel_id,
                OUTCOME_EVIDENCE_FOUND_TOLERANT,
                SUPPORT_SUPPORTED,
                True,
                attribution_source="report",
                source_binding_id="doc-synth-08",
                page=3,
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation(
                "reader_a", "normalized_text_offset_map_recovery", s8_rel_id, SUPPORT_SUPPORTED
            ),
        ),
        reader_b_annotations=(
            ReaderAnnotation(
                "reader_b", "normalized_text_offset_map_recovery", s8_rel_id, SUPPORT_SUPPORTED
            ),
        ),
    )

    # 9. Broken source_ref / target_ref.
    s9_rel_id = "relationship--aaaaaaaa-0009-4000-8000-000000000009"
    s9 = VerificationScenario(
        scenario_id="broken_source_target_ref",
        description="Relationship target_ref points to an object absent from the bundle.",
        bundle=_make_bundle(
            "bundle--14250009-0000-4000-8000-000000000009",
            [
                actor_a,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s9_rel_id,
                    "relationship_type": "uses",
                    "source_ref": actor_a["id"],
                    "target_ref": "malware--99999999-9999-4999-8999-999999999999",
                    "x_evidence_label": "reported",
                    "x_evidence_text": "Group-Alpha uses MissingMalware in campaign notes.",
                },
            ],
        ),
        source_text="Group-Alpha uses MissingMalware in campaign notes.",
        source_binding_id="doc-synth-09",
        gold_annotations=(
            _make_gold(
                "broken_source_target_ref",
                s9_rel_id,
                OUTCOME_BROKEN_REFERENCE,
                SUPPORT_INSUFFICIENT,
                False,
                source_binding_id="doc-synth-09",
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation("reader_a", "broken_source_target_ref", s9_rel_id, SUPPORT_INSUFFICIENT),
        ),
        reader_b_annotations=(
            ReaderAnnotation("reader_b", "broken_source_target_ref", s9_rel_id, SUPPORT_INSUFFICIENT),
        ),
    )

    # 10. Table-cell localization.
    s10_header = "| Actor | Infrastructure | Role |\n|---|---|---|\n"
    s10_row = "| Group-Alpha | c2.alpha.example | Active C2 endpoint |"
    s10_text = s10_header + s10_row + "\n"
    s10_rel_id = "relationship--aaaaaaaa-0010-4000-8000-000000000010"
    s10_offset_map = (
        OffsetMapEntry(
            norm_start=len(s10_header),
            norm_end=len(s10_header) + len(s10_row),
            orig_start=450,
            orig_end=450 + len(s10_row),
            page=5,
            table_id="table-ioc-1",
            row=2,
            col=2,
            cell_id="table-ioc-1:r2c2",
            section="Indicators of Compromise",
        ),
    )
    s10 = VerificationScenario(
        scenario_id="table_cell_localization",
        description="Evidence quote localized precisely inside a Markdown table cell.",
        bundle=_make_bundle(
            "bundle--14250010-0000-4000-8000-000000000010",
            [
                actor_a,
                domain_c2,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s10_rel_id,
                    "relationship_type": "uses",
                    "source_ref": actor_a["id"],
                    "target_ref": domain_c2["id"],
                    "x_evidence_label": "observed",
                    "x_evidence_text": s10_row,
                    "x_assertion_polarity": "affirmed",
                    "x_assertion_source": "report",
                },
            ],
        ),
        source_text=s10_text,
        normalized_text=s10_text,
        offset_map=s10_offset_map,
        source_binding_id="doc-synth-10",
        gold_annotations=(
            _make_gold(
                "table_cell_localization",
                s10_rel_id,
                OUTCOME_EVIDENCE_FOUND_EXACT,
                SUPPORT_SUPPORTED,
                True,
                attribution_source="report",
                source_binding_id="doc-synth-10",
                page=5,
                cell_id="table-ioc-1:r2c2",
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation("reader_a", "table_cell_localization", s10_rel_id, SUPPORT_SUPPORTED),
        ),
        reader_b_annotations=(
            ReaderAnnotation("reader_b", "table_cell_localization", s10_rel_id, SUPPORT_SUPPORTED),
        ),
    )

    # 11. Duplicate relationship / bundle_only limits demonstration.
    s11_quote = "LoomStealer communicates with 203.0.113.42 over encrypted HTTPS."
    s11_rel_1 = "relationship--aaaaaaaa-0011-4000-8000-000000000011"
    s11_rel_2 = "relationship--aaaaaaaa-0011-4000-8000-000000000012"
    s11 = VerificationScenario(
        scenario_id="bundle_only_limits_and_dedup",
        description="Duplicate SROs carrying the same quote demonstrate dedup and bundle_only limits.",
        bundle=_make_bundle(
            "bundle--14250011-0000-4000-8000-000000000011",
            [
                malware_loom,
                ipv4_c2,
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s11_rel_1,
                    "relationship_type": "communicates-with",
                    "source_ref": malware_loom["id"],
                    "target_ref": ipv4_c2["id"],
                    "x_evidence_label": "observed",
                    "x_evidence_text": s11_quote,
                    "x_assertion_polarity": "affirmed",
                    "x_assertion_source": "report",
                },
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": s11_rel_2,
                    "relationship_type": "communicates-with",
                    "source_ref": malware_loom["id"],
                    "target_ref": ipv4_c2["id"],
                    "x_evidence_label": "observed",
                    "x_evidence_text": s11_quote,
                    "x_assertion_polarity": "affirmed",
                    "x_assertion_source": "report",
                },
            ],
        ),
        source_text=s11_quote,
        source_binding_id="doc-synth-11",
        gold_annotations=(
            _make_gold(
                "bundle_only_limits_and_dedup",
                s11_rel_1,
                OUTCOME_EVIDENCE_FOUND_EXACT,
                SUPPORT_SUPPORTED,
                True,
                attribution_source="report",
                source_binding_id="doc-synth-11",
            ),
            _make_gold(
                "bundle_only_limits_and_dedup",
                s11_rel_2,
                OUTCOME_EVIDENCE_FOUND_EXACT,
                SUPPORT_SUPPORTED,
                True,
                attribution_source="report",
                source_binding_id="doc-synth-11",
            ),
        ),
        reader_a_annotations=(
            ReaderAnnotation(
                "reader_a", "bundle_only_limits_and_dedup", s11_rel_1, SUPPORT_SUPPORTED
            ),
        ),
        reader_b_annotations=(
            ReaderAnnotation(
                "reader_b", "bundle_only_limits_and_dedup", s11_rel_1, SUPPORT_INSUFFICIENT
            ),
        ),
    )

    return (s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11)


def _select_source_for_mode(
    scenario: VerificationScenario,
    mode: str,
) -> tuple[str | None, tuple[OffsetMapEntry, ...]]:
    """Pick the text and offset map appropriate for a given verification mode."""
    if mode == MODE_BUNDLE_ONLY:
        return None, ()
    if mode == MODE_BUNDLE_PLUS_NORMALIZED_OFFSET_MAP:
        if scenario.normalized_text is not None:
            return scenario.normalized_text, scenario.offset_map
        return scenario.source_text, scenario.offset_map
    return scenario.source_text, ()


def _evaluate_mode(
    scenarios: Sequence[VerificationScenario],
    mode: str,
    seed: int,
) -> tuple[ModeMetrics, tuple[BundleVerificationReport, ...]]:
    """Evaluate all scenarios under one verification mode and aggregate metrics."""
    rng = random.Random(seed)  # noqa: S311
    reports: list[BundleVerificationReport] = []
    outcome_counts = {name: 0 for name in OUTCOMES}
    support_counts = {name: 0 for name in SUPPORT_LABELS}
    gold_by_pair: dict[tuple[str, str], GoldRelationAnnotation] = {}

    for scenario in scenarios:
        text, omap = _select_source_for_mode(scenario, mode)
        report = verify_bundle_relations(
            scenario.bundle,
            mode=mode,
            source_text=text,
            offset_map=omap,
            source_binding_id=scenario.source_binding_id,
            source_restricted_tlp=scenario.source_restricted_tlp,
            scenario_id=scenario.scenario_id,
        )
        reports.append(report)
        for ann in scenario.gold_annotations:
            gold_by_pair[(ann.scenario_id, ann.relationship_id)] = ann

    # Deterministic permutation-invariance check on object ordering.
    order_invariant = True
    if scenarios:
        sample = scenarios[0]
        shuffled_objs = list(sample.bundle["objects"])
        rng.shuffle(shuffled_objs)
        s_text, s_omap = _select_source_for_mode(sample, mode)
        alt_report = verify_bundle_relations(
            _make_bundle(str(sample.bundle.get("id") or "bundle--alt"), shuffled_objs),
            mode=mode,
            source_text=s_text,
            offset_map=s_omap,
            source_binding_id=sample.source_binding_id,
            source_restricted_tlp=sample.source_restricted_tlp,
            scenario_id=sample.scenario_id,
        )
        orig_sig = [(r.relationship_id, r.outcome, r.evidence_key) for r in reports[0].results]
        alt_sig = [(r.relationship_id, r.outcome, r.evidence_key) for r in alt_report.results]
        order_invariant = orig_sig == alt_sig

    total_rels = 0
    exact_count = 0
    tolerant_count = 0
    any_present_count = 0
    complete_count = 0
    outcome_checked = 0
    outcome_correct = 0
    attr_checked = 0
    attr_correct = 0
    binding_checked = 0
    binding_correct = 0
    redacted_restricted = 0
    unredacted_leaks = 0

    pred_evidence_keys: set[str] = set()
    gold_evidence_keys: set[str] = set()
    duplicates_collapsed = 0

    for report in reports:
        for res in report.results:
            total_rels += 1
            outcome_counts[res.outcome] += 1
            support_counts[res.support_label] += 1
            if res.evidence_present:
                any_present_count += 1
                if res.evidence_match_kind == "exact":
                    exact_count += 1
                elif res.evidence_match_kind == "tolerant":
                    tolerant_count += 1
                if res.evidence_key in pred_evidence_keys:
                    duplicates_collapsed += 1
                pred_evidence_keys.add(res.evidence_key)
            if _is_audit_complete(res):
                complete_count += 1
            if res.tlp_restricted:
                if res.excerpt_redacted and not res.source_text_included and not res.candidate_locations:
                    redacted_restricted += 1
                else:
                    unredacted_leaks += 1

            gold = gold_by_pair.get((res.scenario_id or "", res.relationship_id))
            if gold is not None:
                outcome_checked += 1
                if res.outcome == gold.expected_outcome:
                    outcome_correct += 1
                if gold.expected_evidence_present:
                    gold_evidence_keys.add(res.evidence_key)
                if gold.expected_attribution_source is not None:
                    attr_checked += 1
                    if res.declared_assertion_source == gold.expected_attribution_source:
                        attr_correct += 1
                if gold.expected_source_binding_id is not None or res.tlp_restricted:
                    binding_checked += 1
                    if res.source_binding_id == gold.expected_source_binding_id:
                        binding_correct += 1

    tp = len(pred_evidence_keys & gold_evidence_keys)
    fp = len(pred_evidence_keys - gold_evidence_keys)
    fn = len(gold_evidence_keys - pred_evidence_keys)
    precision, recall, f1 = _compute_prf(tp, fp, fn)

    metrics = ModeMetrics(
        mode=mode,
        scenario_count=len(scenarios),
        relation_count=total_rels,
        outcome_counts=outcome_counts,
        outcome_accuracy=_safe_rate(outcome_correct, outcome_checked),
        citation_presence_exact_count=exact_count,
        citation_presence_exact_rate=_safe_rate(exact_count, total_rels),
        citation_presence_tolerant_count=tolerant_count,
        citation_presence_tolerant_rate=_safe_rate(tolerant_count, total_rels),
        citation_presence_any_count=any_present_count,
        citation_presence_any_rate=_safe_rate(any_present_count, total_rels),
        dedup_evidence_tp=tp,
        dedup_evidence_fp=fp,
        dedup_evidence_fn=fn,
        dedup_evidence_precision=precision,
        dedup_evidence_recall=recall,
        dedup_evidence_f1=f1,
        dedup_duplicates_collapsed=duplicates_collapsed,
        completeness_count=complete_count,
        completeness_rate=_safe_rate(complete_count, total_rels),
        support_label_counts=support_counts,
        attribution_checked_count=attr_checked,
        attribution_correct_count=attr_correct,
        attribution_accuracy=_safe_rate(attr_correct, attr_checked),
        source_binding_checked_count=binding_checked,
        source_binding_correct_count=binding_correct,
        source_binding_accuracy=_safe_rate(binding_correct, binding_checked),
        redacted_restricted_count=redacted_restricted,
        unredacted_restricted_leaks=unredacted_leaks,
        order_invariant=order_invariant,
    )
    return metrics, tuple(reports)


def evaluate_external_evidence(
    scenarios: Sequence[VerificationScenario] | None = None,
    *,
    modes: Sequence[str] = VERIFICATION_MODES,
    seed: int = DEFAULT_SEED,
    source: str = EVALUATION_SOURCE,
) -> ExternalEvidenceEvalResult:
    """Run the offline external evidence verification harness across modes."""
    if not _is_real_int(seed):
        raise ValueError("seed must be an integer.")
    if not modes:
        raise ValueError("modes must contain at least one verification mode.")
    for mode in modes:
        if mode not in _MODE_SET:
            raise ValueError(f"Unknown mode {mode!r}; allowed: {', '.join(VERIFICATION_MODES)}.")

    chosen = tuple(scenarios) if scenarios is not None else build_synthetic_scenarios()
    mode_metrics: list[ModeMetrics] = []
    reports_by_mode: dict[str, tuple[BundleVerificationReport, ...]] = {}
    for mode in modes:
        metrics, reports = _evaluate_mode(chosen, mode, seed)
        mode_metrics.append(metrics)
        reports_by_mode[mode] = reports

    all_a = [ann for sc in chosen for ann in sc.reader_a_annotations]
    all_b = [ann for sc in chosen for ann in sc.reader_b_annotations]
    agreement = compute_inter_reader_agreement(all_a, all_b, scaffold_only=True)

    return ExternalEvidenceEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        seed=seed,
        modes=tuple(modes),
        mode_metrics=tuple(mode_metrics),
        reports_by_mode=reports_by_mode,
        inter_reader_agreement=agreement,
        mechanical_pass_not_analyst_validation=True,
        limitations=DEFAULT_LIMITATIONS,
    )


def _read_bounded_json(path: Path) -> Any:
    """Read and parse a JSON file enforcing ``MAX_INPUT_BYTES``."""
    if not path.is_file():
        raise ValueError(f"File not found: {path}")
    raw = path.read_bytes()
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"File exceeds {MAX_INPUT_BYTES} byte limit: {path}")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc


def load_bundle_json(path: Path) -> dict[str, Any]:
    """Load and validate a STIX 2.1 bundle JSON file."""
    data = _read_bounded_json(path)
    if not isinstance(data, dict) or not isinstance(data.get("objects"), list):
        raise ValueError(f"STIX bundle must be a JSON object with an 'objects' list: {path}")
    return data


def load_source_text(path: Path) -> str:
    """Read a UTF-8 source text file enforcing ``MAX_INPUT_BYTES``."""
    if not path.is_file():
        raise ValueError(f"Source file not found: {path}")
    raw = path.read_bytes()
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"Source file exceeds {MAX_INPUT_BYTES} byte limit: {path}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Source file must be valid UTF-8: {path}") from exc


def _parse_offset_map_entries(raw: Any, origin: str) -> tuple[OffsetMapEntry, ...]:
    """Parse a JSON list of offset map entries."""
    if not isinstance(raw, list):
        raise ValueError(f"{origin} must be a JSON list of offset map entries.")
    entries: list[OffsetMapEntry] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"{origin}[{idx}] must be an object.")
        try:
            entries.append(
                OffsetMapEntry(
                    norm_start=item["norm_start"],
                    norm_end=item["norm_end"],
                    orig_start=item["orig_start"],
                    orig_end=item["orig_end"],
                    page=item.get("page"),
                    table_id=item.get("table_id"),
                    row=item.get("row"),
                    col=item.get("col"),
                    cell_id=item.get("cell_id"),
                    section=item.get("section"),
                )
            )
        except KeyError as exc:
            raise ValueError(f"{origin}[{idx}] missing required field: {exc}") from exc
    return tuple(entries)


def load_offset_map_json(path: Path) -> tuple[OffsetMapEntry, ...]:
    """Load and validate an offset map JSON file (list or ``{\"entries\": [...]}``)."""
    data = _read_bounded_json(path)
    if isinstance(data, dict) and "entries" in data:
        return _parse_offset_map_entries(data["entries"], f"{path}:entries")
    return _parse_offset_map_entries(data, str(path))


def load_scenarios_input(path: Path) -> tuple[tuple[VerificationScenario, ...], int]:
    """Load a JSON evaluation suite containing one or more verification scenarios."""
    data = _read_bounded_json(path)
    if not isinstance(data, dict):
        raise ValueError("Evaluation suite root must be a JSON object.")
    raw_scenarios = data.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("Evaluation suite must contain a non-empty 'scenarios' list.")
    seed = data.get("seed", DEFAULT_SEED)
    if not _is_real_int(seed):
        raise ValueError("'seed' must be an integer.")

    scenarios: list[VerificationScenario] = []
    for idx, raw in enumerate(raw_scenarios):
        if not isinstance(raw, dict):
            raise ValueError(f"scenarios[{idx}] must be an object.")
        omap = (
            _parse_offset_map_entries(raw["offset_map"], f"scenarios[{idx}].offset_map")
            if raw.get("offset_map") is not None
            else ()
        )
        golds: list[GoldRelationAnnotation] = []
        raw_golds = raw.get("gold_annotations", [])
        if not isinstance(raw_golds, list):
            raise ValueError(f"scenarios[{idx}].gold_annotations must be a list.")
        for g_idx, g_raw in enumerate(raw_golds):
            if not isinstance(g_raw, dict):
                raise ValueError(f"scenarios[{idx}].gold_annotations[{g_idx}] must be an object.")
            try:
                golds.append(
                    GoldRelationAnnotation(
                        scenario_id=str(raw.get("scenario_id") or ""),
                        relationship_id=_require_nonempty_str(
                            g_raw.get("relationship_id"),
                            f"scenarios[{idx}].gold_annotations[{g_idx}].relationship_id",
                        ),
                        expected_outcome=_require_nonempty_str(
                            g_raw.get("expected_outcome"),
                            f"scenarios[{idx}].gold_annotations[{g_idx}].expected_outcome",
                        ),
                        expected_support_label=_require_nonempty_str(
                            g_raw.get("expected_support_label"),
                            f"scenarios[{idx}].gold_annotations[{g_idx}].expected_support_label",
                        ),
                        expected_evidence_present=g_raw["expected_evidence_present"],
                        expected_attribution_source=g_raw.get("expected_attribution_source"),
                        expected_source_binding_id=g_raw.get("expected_source_binding_id"),
                        expected_page=g_raw.get("expected_page"),
                        expected_cell_id=g_raw.get("expected_cell_id"),
                    )
                )
            except KeyError as exc:
                raise ValueError(
                    f"scenarios[{idx}].gold_annotations[{g_idx}] missing field: {exc}"
                ) from exc

        def _parse_readers(
            key: str,
            raw_scenario: Mapping[str, Any] = raw,
            scenario_index: int = idx,
        ) -> tuple[ReaderAnnotation, ...]:
            items = raw_scenario.get(key, [])
            if not isinstance(items, list):
                raise ValueError(f"scenarios[{scenario_index}].{key} must be a list.")
            parsed: list[ReaderAnnotation] = []
            for r_idx, r_raw in enumerate(items):
                if not isinstance(r_raw, dict):
                    raise ValueError(
                        f"scenarios[{scenario_index}].{key}[{r_idx}] must be an object."
                    )
                parsed.append(
                    ReaderAnnotation(
                        reader_id=_require_nonempty_str(
                            r_raw.get("reader_id"),
                            f"scenarios[{scenario_index}].{key}[{r_idx}].reader_id",
                        ),
                        scenario_id=str(raw_scenario.get("scenario_id") or ""),
                        relationship_id=_require_nonempty_str(
                            r_raw.get("relationship_id"),
                            f"scenarios[{scenario_index}].{key}[{r_idx}].relationship_id",
                        ),
                        support_label=_require_nonempty_str(
                            r_raw.get("support_label"),
                            f"scenarios[{scenario_index}].{key}[{r_idx}].support_label",
                        ),
                        note=str(r_raw.get("note") or ""),
                    )
                )
            return tuple(parsed)

        scenarios.append(
            VerificationScenario(
                scenario_id=_require_nonempty_str(
                    raw.get("scenario_id"), f"scenarios[{idx}].scenario_id"
                ),
                description=str(raw.get("description") or f"Scenario {idx + 1}"),
                bundle=raw.get("bundle", {}),
                source_text=raw.get("source_text"),
                normalized_text=raw.get("normalized_text"),
                offset_map=omap,
                source_binding_id=raw.get("source_binding_id"),
                source_restricted_tlp=bool(raw.get("source_restricted_tlp", False)),
                gold_annotations=tuple(golds),
                reader_a_annotations=_parse_readers("reader_a_annotations"),
                reader_b_annotations=_parse_readers("reader_b_annotations"),
            )
        )
    return tuple(scenarios), seed


def _fmt_metric(value: float | None) -> str:
    """Format an optional float metric for Markdown tables."""
    return "n/a" if value is None else f"{value:.4f}"


def render_bundle_report_markdown(report: BundleVerificationReport) -> str:
    """Render a single bundle verification report as Markdown."""
    lines: list[str] = [
        "# Offline STIX Relation Evidence Verification Report (#1425)",
        "",
        f"- **Schema:** `{report.schema_version}`",
        f"- **Mode:** `{report.mode}`",
        f"- **Bundle ID:** `{report.bundle_id or 'none'}`",
        f"- **Objects:** {report.object_count}",
        f"- **Relationships:** {report.relationship_count}",
        f"- **Source SHA-256:** `{report.source_sha256 or 'redacted_or_absent'}`",
        f"- **Source restricted (TLP:RED):** `{report.source_restricted_tlp}`",
        f"- **Source text included:** `{report.source_text_included}`",
        (
            f"- **Mechanical pass != analyst validation:** "
            f"`{report.mechanical_pass_not_analyst_validation}`"
        ),
        "",
        "## Outcome counts",
        "",
        "| Outcome | Count |",
        "|---|---:|",
    ]
    for name in OUTCOMES:
        lines.append(f"| `{name}` | {report.outcome_counts.get(name, 0)} |")

    lines.extend(
        [
            "",
            "## Support label counts (mechanical only)",
            "",
            "| Support label | Count |",
            "|---|---:|",
        ]
    )
    for label in SUPPORT_LABELS:
        lines.append(f"| `{label}` | {report.support_label_counts.get(label, 0)} |")

    lines.extend(
        [
            "",
            "## Per-relationship audit",
            "",
            (
                "| Relationship | Type | Outcome | Refs | Evidence | Locations | "
                "Polarity | Endpoints | Redacted | Support (mech.) | Analyst status |"
            ),
            "|---|---|---|---|---|---:|---|---|---|---|---|",
        ]
    )
    for res in report.results:
        lines.append(
            f"| `{res.relationship_id}` | `{res.relationship_type}` | `{res.outcome}` | "
            f"{'ok' if res.refs_resolved else 'broken'} | "
            f"{res.evidence_match_kind or 'none'} | {res.location_count} | "
            f"{res.polarity_check_status} | {res.endpoint_check_status} | "
            f"{'yes' if res.excerpt_redacted else 'no'} | `{res.support_label}` | "
            f"`{res.analyst_validation_status}` |"
        )

    lines.extend(["", "## Limitations", ""])
    for item in report.limitations:
        lines.append(f"- {item}")

    return "\n".join(lines) + "\n"


def render_eval_markdown(result: ExternalEvidenceEvalResult) -> str:
    """Render the multi-mode external evidence evaluation report as Markdown."""
    lines: list[str] = [
        "# Offline External STIX Relation Evidence Verifier Evaluation (#1425)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Source:** `{result.source}`",
        f"- **Seed:** `{result.seed}`",
        (
            f"- **Mechanical pass != analyst validation:** "
            f"`{result.mechanical_pass_not_analyst_validation}`"
        ),
        "",
        "## Metrics by verification mode",
        "",
        (
            "| Mode | Scenarios | Rels | Exact cit. | Tolerant cit. | Any cit. | "
            "Dedup P | Dedup R | Dedup F1 | Completeness | Attr. acc. | "
            "Binding acc. | Outcome acc. | TLP leaks | Invariant |"
        ),
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for metric in result.mode_metrics:
        lines.append(
            f"| `{metric.mode}` | {metric.scenario_count} | {metric.relation_count} | "
            f"{metric.citation_presence_exact_count} "
            f"({_fmt_metric(metric.citation_presence_exact_rate)}) | "
            f"{metric.citation_presence_tolerant_count} "
            f"({_fmt_metric(metric.citation_presence_tolerant_rate)}) | "
            f"{metric.citation_presence_any_count} "
            f"({_fmt_metric(metric.citation_presence_any_rate)}) | "
            f"{_fmt_metric(metric.dedup_evidence_precision)} | "
            f"{_fmt_metric(metric.dedup_evidence_recall)} | "
            f"{_fmt_metric(metric.dedup_evidence_f1)} | "
            f"{_fmt_metric(metric.completeness_rate)} | "
            f"{_fmt_metric(metric.attribution_accuracy)} | "
            f"{_fmt_metric(metric.source_binding_accuracy)} | "
            f"{_fmt_metric(metric.outcome_accuracy)} | "
            f"{metric.unredacted_restricted_leaks} | "
            f"{'yes' if metric.order_invariant else 'no'} |"
        )

    lines.extend(
        [
            "",
            "## Outcome breakdown by mode",
            "",
            "| Outcome | " + " | ".join(f"`{m.mode}`" for m in result.mode_metrics) + " |",
            "|---|" + "|".join("---:" for _ in result.mode_metrics) + "|",
        ]
    )
    for outcome in OUTCOMES:
        row_vals = " | ".join(str(m.outcome_counts.get(outcome, 0)) for m in result.mode_metrics)
        lines.append(f"| `{outcome}` | {row_vals} |")

    lines.extend(
        [
            "",
            "## Support label counts (mechanical only)",
            "",
            "| Support label | " + " | ".join(f"`{m.mode}`" for m in result.mode_metrics) + " |",
            "|---|" + "|".join("---:" for _ in result.mode_metrics) + "|",
        ]
    )
    for label in SUPPORT_LABELS:
        row_vals = " | ".join(str(m.support_label_counts.get(label, 0)) for m in result.mode_metrics)
        lines.append(f"| `{label}` | {row_vals} |")

    if result.inter_reader_agreement is not None:
        ira = result.inter_reader_agreement
        lines.extend(
            [
                "",
                "## Dual-reader agreement scaffold",
                "",
                f"- **Readers:** `{ira.reader_a_id}` vs `{ira.reader_b_id}`",
                f"- **Scaffold only:** `{ira.scaffold_only}`",
                f"- **Paired items:** {ira.paired_count}",
                f"- **Agreements:** {ira.agreement_count}",
                f"- **Raw agreement rate:** `{_fmt_metric(ira.raw_agreement_rate)}`",
                f"- **Cohen's kappa:** `{_fmt_metric(ira.cohens_kappa)}`",
                f"- **Disagreement keys:** {', '.join(f'`{k}`' for k in ira.disagreement_keys) or 'none'}",
            ]
        )

    lines.extend(["", "## Limitations", ""])
    for item in result.limitations:
        lines.append(f"- {item}")

    return "\n".join(lines) + "\n"
