# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone evaluation harness for document structure and section-aware chunking (#965).

Measures heading detection, bilingual (EN/FR) section taxonomy classification,
section-aware vs continuous fixed-size chunking, downstream hook signals, and
an offline layout-reader comparison scaffold without modifying ``pipeline/*``,
``api/*``, or live defaults:

1. **Heading detection** — detects Markdown ATX/setext headings, HTML
   ``<h1>``–``<h6>`` tags, numbered plain-text headings, uppercase plain-text
   headings, and simulated PDF font-size metadata, maintaining a nested
   ``heading_path`` stack (for example ``("Technical Analysis", "C2 Protocol")``).
2. **Section taxonomy classification** — assigns each section one short type
   from ``summary``, ``narrative``, ``victimology``, ``technical_analysis``,
   ``indicators``, ``detection_remediation``, ``references``, or ``other`` using
   bilingual English/French accent-normalized triggers.
3. **Chunking comparison** — compares a pure-stdlib mirror of the legacy
   continuous fixed-size chunker (``max_chars=3000``, ``overlap=400``) against
   a section-aware chunker that splits at section boundaries before size
   splits, preserves Markdown/pipe table integrity (repeating the header row if
   an oversized table must split between rows), and prepends the report title,
   heading path, and section type to every chunk.
4. **Downstream hooks** — reports reference-section skip savings (``#971``),
   per-chunk IoC role priors (``#958``), and cited-entity priors (``#952``).
5. **Layout-reader scaffold** — compares synthetic ``pdfplumber_baseline`` and
   optional ``docling_structured`` outputs across reading-order inversions,
   wrapped-table-cell reconstruction recall, heading recall, and air-gap /
   dependency trade-offs.

Pure standard library; no real LLM calls or live PDF readers are executed by
this module.
"""
from __future__ import annotations

import html
import json
import math
import random
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-doc-structure-section-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"

DEFAULT_MAX_CHARS = 3000
DEFAULT_OVERLAP = 400
DEFAULT_SEED = 965
MAX_INPUT_BYTES = 50 * 1024 * 1024

SECTION_SUMMARY = "summary"
SECTION_NARRATIVE = "narrative"
SECTION_VICTIMOLOGY = "victimology"
SECTION_TECHNICAL_ANALYSIS = "technical_analysis"
SECTION_INDICATORS = "indicators"
SECTION_DETECTION_REMEDIATION = "detection_remediation"
SECTION_REFERENCES = "references"
SECTION_OTHER = "other"

SECTION_TYPES: tuple[str, ...] = (
    SECTION_SUMMARY,
    SECTION_NARRATIVE,
    SECTION_VICTIMOLOGY,
    SECTION_TECHNICAL_ANALYSIS,
    SECTION_INDICATORS,
    SECTION_DETECTION_REMEDIATION,
    SECTION_REFERENCES,
    SECTION_OTHER,
)
_SECTION_TYPE_SET: frozenset[str] = frozenset(SECTION_TYPES)

SKIP_BY_DEFAULT_SECTIONS: frozenset[str] = frozenset({SECTION_REFERENCES})

HEADING_STYLES: tuple[str, ...] = (
    "markdown_atx",
    "markdown_setext",
    "html",
    "font_metadata",
    "numbered",
    "uppercase",
)

STRATEGY_CONTINUOUS = "continuous_fixed_size"
STRATEGY_SECTION_AWARE = "section_aware"

READER_PDFPLUMBER = "pdfplumber_baseline"
READER_DOCLING = "docling_structured"
LAYOUT_READERS: tuple[str, ...] = (READER_PDFPLUMBER, READER_DOCLING)

IOC_ROLE_SIGNAL_958: dict[str, str] = {
    SECTION_SUMMARY: "contextual",
    SECTION_NARRATIVE: "contextual",
    SECTION_VICTIMOLOGY: "victim_candidate",
    SECTION_TECHNICAL_ANALYSIS: "contextual",
    SECTION_INDICATORS: "malicious_candidate",
    SECTION_DETECTION_REMEDIATION: "defensive_or_example",
    SECTION_REFERENCES: "reference",
    SECTION_OTHER: "unknown",
}

CITED_ENTITY_SIGNAL_952: dict[str, str] = {
    SECTION_SUMMARY: "in_body",
    SECTION_NARRATIVE: "in_body",
    SECTION_VICTIMOLOGY: "in_body",
    SECTION_TECHNICAL_ANALYSIS: "in_body",
    SECTION_INDICATORS: "in_body",
    SECTION_DETECTION_REMEDIATION: "in_body",
    SECTION_REFERENCES: "cited_only_candidate",
    SECTION_OTHER: "unknown",
}

_ATX_RE = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")
_SETEXT_EQ_RE = re.compile(r"^={3,}[ \t]*$")
_SETEXT_DASH_RE = re.compile(r"^-{3,}[ \t]*$")
_HTML_HEADING_RE = re.compile(
    r"^\s*<h([1-6])(?:\s[^>]*)?>(.*?)</h\1>\s*$",
    re.IGNORECASE,
)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_NUMBERED_HEADING_RE = re.compile(
    r"^(\d+(?:\.\d+){0,3})\.?[ \t]+([A-Za-zÀ-ÖØ-öø-ÿ][^\n]{1,90})$"
)
_ROMAN_HEADING_RE = re.compile(
    r"^(I|II|III|IV|V|VI|VII|VIII|IX|X)\.[ \t]+([A-Za-zÀ-ÖØ-öø-ÿ][^\n]{1,90})$"
)
_TABLE_ROW_RE = re.compile(r"^\s*\|.+\|\s*$")
_TABLE_SEP_RE = re.compile(r"^\s*\|[\s:\-|]+\|\s*$")
_NUMBERING_PREFIX_RE = re.compile(
    r"^(?:\d+(?:\.\d+){0,3}\.?|(?:I|II|III|IV|V|VI|VII|VIII|IX|X)\.)[ \t]+"
)
_URL_OR_SCHEME_RE = re.compile(r"(?:https?|hxxps?)://", re.IGNORECASE)
_IPV4_LIKE_RE = re.compile(r"\b\d{1,3}(?:\[\.\]|\.)\d{1,3}(?:\[\.\]|\.)\d{1,3}(?:\[\.\]|\.)\d{1,3}\b")
_TRAILING_REF_DATE_RE = re.compile(r"\b(?:19|20)\d{2}\b")

# Ordered most-specific first; patterns match accent-folded lowercase text.
_SECTION_RULES: tuple[tuple[str, tuple[tuple[str, re.Pattern[str]], ...]], ...] = (
    (
        SECTION_REFERENCES,
        (
            (
                "references",
                re.compile(
                    r"\b(?:references?|bibliograph(?:y|ie)|citations?|sources?|"
                    r"further reading|external links|endnotes|notes et references|liens utiles)\b"
                ),
            ),
            ("appendix_refs", re.compile(r"\b(?:reference appendix|annexe bibliographique)\b")),
        ),
    ),
    (
        SECTION_INDICATORS,
        (
            (
                "iocs",
                re.compile(
                    r"\b(?:iocs?|indicators?(?: of compromise)?|indicateurs?(?: de compromission)?|"
                    r"observables?|artefacts?|artifacts?|hash(?:es)?|empreintes?|"
                    r"network indicators|host indicators|c2 indicators|"
                    r"appendi(?:x|ce).*ioc|ioc.*appendi(?:x|ce)|annexe.*indicateurs?)\b"
                ),
            ),
        ),
    ),
    (
        SECTION_DETECTION_REMEDIATION,
        (
            (
                "detection_remediation",
                re.compile(
                    r"\b(?:detection|detecting|mitigations?|remediations?|remedier|"
                    r"countermeasures?|contre-mesures?|recommendations?|recommandations?|"
                    r"defensive|defense(?!\s+evasion)|hunting|threat hunting|sigma|yara|snort|"
                    r"suricata|hardening|durcissement|response|playbook|mesures de protection)\b"
                ),
            ),
        ),
    ),
    (
        SECTION_VICTIMOLOGY,
        (
            (
                "victimology",
                re.compile(
                    r"\b(?:victimolog(?:y|ie)|victims?|victimes?|targets?|"
                    r"target(?:ed)? (?:sectors?|industries?|regions?|countries|entities|organizations?)|"
                    r"cibles?|secteurs? (?:cibles?|touches?|vises?)|pays (?:cibles?|touches?|vises?)|"
                    r"impacted (?:sectors?|organizations?)|scope of compromise)\b"
                ),
            ),
        ),
    ),
    (
        SECTION_SUMMARY,
        (
            (
                "summary",
                re.compile(
                    r"\b(?:executive summary|summary|key (?:findings|takeaways|points)|"
                    r"overview|tldr|tl;dr|abstract|resume(?: executif)?|synthese|apercu|"
                    r"points cles|contexte general)\b"
                ),
            ),
        ),
    ),
    (
        SECTION_TECHNICAL_ANALYSIS,
        (
            (
                "technical_analysis",
                re.compile(
                    r"\b(?:technical (?:analysis|details?|deep dive|breakdown)|analyse technique|"
                    r"details? techniques?|malware analysis|analyse du malware|c2|"
                    r"command[- ]and[- ]control|commande et controle|persistence|persistance|"
                    r"payload|charge utile|dropper|loader|backdoor|protocol(?:e)?|encryption|"
                    r"chiffrement|exploitation|initial access|lateral movement|deplacement lateral|"
                    r"exfiltration|defense evasion|privilege escalation|commandes?|infrastructure|"
                    r"capabilities|capacites|tt[ps]|mitre|att&ck|kill chain)\b"
                ),
            ),
        ),
    ),
    (
        SECTION_NARRATIVE,
        (
            (
                "narrative",
                re.compile(
                    r"\b(?:attack (?:narrative|chain|flow|overview|sequence)|"
                    r"campaign (?:overview|activity|narrative|timeline)|"
                    r"incident (?:overview|narrative|summary)|threat activity|"
                    r"chronolog(?:y|ie)|timeline|narration|deroulement(?: de l'attaque)?|"
                    r"scenario(?: d'attaque)?|storyline)\b"
                ),
            ),
        ),
    ),
)

_DEPENDENCY_PROFILES: dict[str, dict[str, Any]] = {
    READER_PDFPLUMBER: {
        "installed_in_base_runtime": True,
        "requires_gpu": False,
        "requires_model_weights": False,
        "approx_extra_disk_mb": 0,
        "air_gap_ready": True,
        "notes": (
            "Already used by pipeline/stage1_ingestion.py; pure Python PDF layout extraction "
            "with zero ML weight downloads, but vulnerable to multi-column reading-order "
            "inversions and split wrapped table cells (#983)."
        ),
    },
    READER_DOCLING: {
        "installed_in_base_runtime": False,
        "requires_gpu": False,
        "requires_model_weights": True,
        "approx_extra_disk_mb": 1400,
        "air_gap_ready": False,
        "notes": (
            "Optional structured layout reader requiring PyTorch plus pre-staged layout and "
            "table-former weights; improves multi-column order and wrapped table cell "
            "reconstruction, but air-gapped deployments must mirror weights offline and gate "
            "it as an optional extra."
        ),
    },
}


def _is_real_int(value: Any) -> bool:
    """Return True when value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_real_number(value: Any) -> bool:
    """Return True when value is a finite int/float and not a bool."""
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


def _fold_text(text: str) -> str:
    """Lowercase and strip Unicode accents for bilingual EN/FR matching."""
    decomposed = unicodedata.normalize("NFKD", text)
    ascii_folded = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return re.sub(r"\s+", " ", ascii_folded.lower()).strip()


def _normalize_heading_text(text: str) -> str:
    """Strip numbering prefixes, HTML tags, and surrounding punctuation."""
    cleaned = html.unescape(_HTML_TAG_STRIP_RE.sub("", text)).strip()
    cleaned = _NUMBERING_PREFIX_RE.sub("", cleaned).strip()
    cleaned = re.sub(r"[\s:]+$", "", cleaned).strip()
    return cleaned


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    """Compute precision, recall, and F1 with explicit None for zero denominators."""
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    elif precision == 0.0 or recall == 0.0:
        f1 = 0.0
    else:
        f1 = None
    return precision, recall, f1


def _strip_heading_noise(raw: str) -> bool:
    """Return True when a candidate line looks like an IoC, URL, or table rather than a heading."""
    stripped = raw.strip()
    if not stripped or "|" in stripped:
        return True
    if _URL_OR_SCHEME_RE.search(stripped) or _IPV4_LIKE_RE.search(stripped):
        return True
    return False


def _is_uppercase_heading(line: str) -> bool:
    """Return True when a short plain-text line is an uppercase heading."""
    stripped = line.strip()
    if len(stripped) < 4 or len(stripped) > 80:
        return False
    if _strip_heading_noise(stripped) or stripped.endswith("."):
        return False
    letters = [ch for ch in stripped if ch.isalpha()]
    if len(letters) < 4:
        return False
    # Ignore pure reference codes or years.
    if _TRAILING_REF_DATE_RE.fullmatch(stripped):
        return False
    return all(ch.isupper() for ch in letters)


@dataclass(frozen=True)
class FontSpanMetadata:
    """Simulated PDF font-size metadata attached to a single source line."""

    line_index: int
    font_size_pt: float
    is_bold: bool = False
    body_font_size_pt: float = 10.0

    def __post_init__(self) -> None:
        """Validate line index and finite positive font sizes."""
        if not _is_real_int(self.line_index) or self.line_index < 0:
            raise ValueError("line_index must be an integer >= 0.")
        if not _is_real_number(self.font_size_pt) or self.font_size_pt <= 0:
            raise ValueError("font_size_pt must be a finite number > 0.")
        if not _is_real_number(self.body_font_size_pt) or self.body_font_size_pt <= 0:
            raise ValueError("body_font_size_pt must be a finite number > 0.")
        if not isinstance(self.is_bold, bool):
            raise ValueError("is_bold must be a boolean.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this font span metadata entry to a JSON-safe dictionary."""
        return {
            "line_index": self.line_index,
            "font_size_pt": self.font_size_pt,
            "is_bold": self.is_bold,
            "body_font_size_pt": self.body_font_size_pt,
        }


@dataclass(frozen=True)
class DetectedHeading:
    """A single heading detected in a report with its nested path and section type."""

    line_index: int
    level: int
    text: str
    style: str
    heading_path: tuple[str, ...]
    section_type: str
    matched_trigger: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this detected heading to a JSON-safe dictionary."""
        return {
            "line_index": self.line_index,
            "level": self.level,
            "text": self.text,
            "style": self.style,
            "heading_path": list(self.heading_path),
            "section_type": self.section_type,
            "matched_trigger": self.matched_trigger,
        }


@dataclass(frozen=True)
class SectionSpan:
    """A typed contiguous section slice extracted from a document."""

    section_index: int
    title: str
    heading_path: tuple[str, ...]
    level: int
    section_type: str
    start_line: int
    end_line: int
    text: str
    has_table: bool
    table_blocks: tuple[tuple[int, int], ...]
    is_skipped_by_971: bool
    ioc_role_signal_958: str
    cited_entity_signal_952: str
    matched_trigger: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this section span to a JSON-safe dictionary."""
        return {
            "section_index": self.section_index,
            "title": self.title,
            "heading_path": list(self.heading_path),
            "level": self.level,
            "section_type": self.section_type,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "char_count": len(self.text),
            "has_table": self.has_table,
            "table_blocks": [list(span) for span in self.table_blocks],
            "is_skipped_by_971": self.is_skipped_by_971,
            "ioc_role_signal_958": self.ioc_role_signal_958,
            "cited_entity_signal_952": self.cited_entity_signal_952,
            "matched_trigger": self.matched_trigger,
        }


@dataclass(frozen=True)
class SectionChunk:
    """A chunk produced by either the continuous or section-aware chunker."""

    chunk_id: str
    strategy: str
    report_title: str
    heading_path: tuple[str, ...]
    section_type: str | None
    section_indices: tuple[int, ...]
    text: str
    header_prefix: str
    has_table: bool
    table_split: bool
    cross_section_bleed: bool
    skipped_by_971: bool
    ioc_role_signal_958: str
    cited_entity_signal_952: str

    @property
    def char_count(self) -> int:
        """Return total character length of this chunk including any header prefix."""
        return len(self.text)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this chunk to a JSON-safe dictionary."""
        return {
            "chunk_id": self.chunk_id,
            "strategy": self.strategy,
            "report_title": self.report_title,
            "heading_path": list(self.heading_path),
            "section_type": self.section_type,
            "section_indices": list(self.section_indices),
            "char_count": self.char_count,
            "header_prefix": self.header_prefix,
            "has_table": self.has_table,
            "table_split": self.table_split,
            "cross_section_bleed": self.cross_section_bleed,
            "skipped_by_971": self.skipped_by_971,
            "ioc_role_signal_958": self.ioc_role_signal_958,
            "cited_entity_signal_952": self.cited_entity_signal_952,
        }


@dataclass(frozen=True)
class ExpectedSectionGold:
    """Gold expectation for one heading and its typed section path."""

    line_index: int
    heading_text: str
    heading_path: tuple[str, ...]
    section_type: str

    def __post_init__(self) -> None:
        """Validate gold heading fields and section taxonomy label."""
        if not _is_real_int(self.line_index) or self.line_index < 0:
            raise ValueError("line_index must be an integer >= 0.")
        _require_nonempty_str(self.heading_text, "heading_text")
        if not self.heading_path:
            raise ValueError("heading_path must be non-empty.")
        if self.section_type not in _SECTION_TYPE_SET:
            raise ValueError(
                f"Unknown section_type {self.section_type!r}; allowed: {', '.join(SECTION_TYPES)}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this expected gold section to a JSON-safe dictionary."""
        return {
            "line_index": self.line_index,
            "heading_text": self.heading_text,
            "heading_path": list(self.heading_path),
            "section_type": self.section_type,
        }


@dataclass(frozen=True)
class ExpectedTableGold:
    """Gold expectation for a Markdown/pipe table span inside a document."""

    table_id: str
    header_line: int
    row_lines: tuple[int, ...]

    def __post_init__(self) -> None:
        """Validate table identifier and line indices."""
        _require_nonempty_str(self.table_id, "table_id")
        if not _is_real_int(self.header_line) or self.header_line < 0:
            raise ValueError("header_line must be an integer >= 0.")
        if not self.row_lines:
            raise ValueError("row_lines must contain at least one line index.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this expected table span to a JSON-safe dictionary."""
        return {
            "table_id": self.table_id,
            "header_line": self.header_line,
            "row_lines": list(self.row_lines),
        }


@dataclass(frozen=True)
class LayoutPageFixture:
    """Synthetic page comparison fixture for ``pdfplumber`` vs ``docling``."""

    page_number: int
    reading_order_gold: tuple[str, ...]
    pdfplumber_blocks: tuple[str, ...]
    docling_blocks: tuple[str, ...]
    wrapped_tables_gold: tuple[str, ...]
    pdfplumber_tables: tuple[str, ...]
    docling_tables: tuple[str, ...]
    gold_headings: tuple[str, ...]
    pdfplumber_headings: tuple[str, ...]
    docling_headings: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate positive page number."""
        if not _is_real_int(self.page_number) or self.page_number < 1:
            raise ValueError("page_number must be an integer >= 1.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this layout page fixture to a JSON-safe dictionary."""
        return {
            "page_number": self.page_number,
            "reading_order_gold": list(self.reading_order_gold),
            "pdfplumber_blocks": list(self.pdfplumber_blocks),
            "docling_blocks": list(self.docling_blocks),
            "wrapped_tables_gold": list(self.wrapped_tables_gold),
            "pdfplumber_tables": list(self.pdfplumber_tables),
            "docling_tables": list(self.docling_tables),
            "gold_headings": list(self.gold_headings),
            "pdfplumber_headings": list(self.pdfplumber_headings),
            "docling_headings": list(self.docling_headings),
        }


@dataclass(frozen=True)
class DocumentFixture:
    """One synthetic or replayed threat report for structure evaluation."""

    doc_id: str
    title: str
    language: str
    raw_text: str
    font_metadata: tuple[FontSpanMetadata, ...] = ()
    expected_sections: tuple[ExpectedSectionGold, ...] = ()
    expected_tables: tuple[ExpectedTableGold, ...] = ()
    layout_pages: tuple[LayoutPageFixture, ...] = ()
    split: str = "synthetic"

    def __post_init__(self) -> None:
        """Validate document identifiers and non-empty text."""
        _require_nonempty_str(self.doc_id, "doc_id")
        _require_nonempty_str(self.title, "title")
        _require_nonempty_str(self.language, "language")
        _require_nonempty_str(self.raw_text, "raw_text")
        _require_nonempty_str(self.split, "split")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this document fixture to a JSON-safe dictionary."""
        return {
            "doc_id": self.doc_id,
            "title": self.title,
            "language": self.language,
            "char_count": len(self.raw_text),
            "font_metadata_count": len(self.font_metadata),
            "expected_section_count": len(self.expected_sections),
            "expected_table_count": len(self.expected_tables),
            "layout_page_count": len(self.layout_pages),
            "split": self.split,
        }


@dataclass(frozen=True)
class ClassScore:
    """Precision, recall, and F1 for a single section taxonomy label."""

    section_type: str
    tp: int
    fp: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-class score to a JSON-safe dictionary."""
        return {
            "section_type": self.section_type,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class SectionClassificationMetrics:
    """Micro, macro, and per-class metrics for section taxonomy classification."""

    support: int
    micro_tp: int
    micro_fp: int
    micro_fn: int
    micro_precision: float | None
    micro_recall: float | None
    micro_f1: float | None
    macro_precision: float | None
    macro_recall: float | None
    macro_f1: float | None
    per_class: tuple[ClassScore, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize these section classification metrics to a JSON-safe dictionary."""
        return {
            "support": self.support,
            "micro_tp": self.micro_tp,
            "micro_fp": self.micro_fp,
            "micro_fn": self.micro_fn,
            "micro_precision": self.micro_precision,
            "micro_recall": self.micro_recall,
            "micro_f1": self.micro_f1,
            "macro_precision": self.macro_precision,
            "macro_recall": self.macro_recall,
            "macro_f1": self.macro_f1,
            "per_class": [entry.to_dict() for entry in self.per_class],
        }


@dataclass(frozen=True)
class ChunkerComparisonMetrics:
    """Aggregate chunking quality and downstream hook metrics for one strategy."""

    strategy: str
    chunk_count: int
    emitted_llm_chunks: int
    skipped_reference_chunks: int
    cross_section_bleed_count: int
    cross_section_bleed_rate: float | None
    table_count: int
    table_split_count: int
    table_split_rate: float | None
    heading_path_coverage: float | None
    ioc_role_signal_counts_958: dict[str, int]
    cited_entity_signal_counts_952: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize these chunker comparison metrics to a JSON-safe dictionary."""
        return {
            "strategy": self.strategy,
            "chunk_count": self.chunk_count,
            "emitted_llm_chunks": self.emitted_llm_chunks,
            "skipped_reference_chunks": self.skipped_reference_chunks,
            "cross_section_bleed_count": self.cross_section_bleed_count,
            "cross_section_bleed_rate": self.cross_section_bleed_rate,
            "table_count": self.table_count,
            "table_split_count": self.table_split_count,
            "table_split_rate": self.table_split_rate,
            "heading_path_coverage": self.heading_path_coverage,
            "ioc_role_signal_counts_958": dict(self.ioc_role_signal_counts_958),
            "cited_entity_signal_counts_952": dict(self.cited_entity_signal_counts_952),
        }


@dataclass(frozen=True)
class LayoutReaderMetrics:
    """Offline comparison metrics for one PDF layout reader."""

    reader: str
    page_count: int
    reading_order_inversions: int
    reading_order_pair_count: int
    reading_order_inversion_rate: float | None
    wrapped_table_cells_gold: int
    wrapped_table_cells_reconstructed: int
    wrapped_table_cell_recall: float | None
    headings_gold: int
    headings_found: int
    heading_recall: float | None
    dependency_profile: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize these layout reader metrics to a JSON-safe dictionary."""
        return {
            "reader": self.reader,
            "page_count": self.page_count,
            "reading_order_inversions": self.reading_order_inversions,
            "reading_order_pair_count": self.reading_order_pair_count,
            "reading_order_inversion_rate": self.reading_order_inversion_rate,
            "wrapped_table_cells_gold": self.wrapped_table_cells_gold,
            "wrapped_table_cells_reconstructed": self.wrapped_table_cells_reconstructed,
            "wrapped_table_cell_recall": self.wrapped_table_cell_recall,
            "headings_gold": self.headings_gold,
            "headings_found": self.headings_found,
            "heading_recall": self.heading_recall,
            "dependency_profile": dict(self.dependency_profile),
        }


@dataclass(frozen=True)
class DocumentEvalResult:
    """Per-document evaluation result across headings, sections, and chunkers."""

    doc_id: str
    title: str
    language: str
    split: str
    headings: tuple[DetectedHeading, ...]
    sections: tuple[SectionSpan, ...]
    gold_heading_count: int
    heading_path_matches: int
    heading_path_accuracy: float | None
    section_classification: SectionClassificationMetrics
    continuous_metrics: ChunkerComparisonMetrics
    section_aware_metrics: ChunkerComparisonMetrics
    skipped_reference_savings_rate: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-document evaluation result to a JSON-safe dictionary."""
        return {
            "doc_id": self.doc_id,
            "title": self.title,
            "language": self.language,
            "split": self.split,
            "headings": [h.to_dict() for h in self.headings],
            "sections": [s.to_dict() for s in self.sections],
            "gold_heading_count": self.gold_heading_count,
            "heading_path_matches": self.heading_path_matches,
            "heading_path_accuracy": self.heading_path_accuracy,
            "section_classification": self.section_classification.to_dict(),
            "continuous_metrics": self.continuous_metrics.to_dict(),
            "section_aware_metrics": self.section_aware_metrics.to_dict(),
            "skipped_reference_savings_rate": self.skipped_reference_savings_rate,
        }


@dataclass(frozen=True)
class DocStructureEvalResult:
    """Top-level evaluation result across documents, chunkers, and layout readers."""

    schema_version: str
    source: str
    real_llm_executed: bool
    real_pdf_reader_executed: bool
    seed: int
    max_chars: int
    overlap: int
    documents: tuple[DocumentEvalResult, ...]
    gold_heading_count: int
    heading_path_matches: int
    heading_path_accuracy: float | None
    section_classification: SectionClassificationMetrics
    continuous_aggregate: ChunkerComparisonMetrics
    section_aware_aggregate: ChunkerComparisonMetrics
    skipped_reference_savings_rate: float | None
    layout_comparison: tuple[LayoutReaderMetrics, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "real_pdf_reader_executed": self.real_pdf_reader_executed,
            "seed": self.seed,
            "max_chars": self.max_chars,
            "overlap": self.overlap,
            "gold_heading_count": self.gold_heading_count,
            "heading_path_matches": self.heading_path_matches,
            "heading_path_accuracy": self.heading_path_accuracy,
            "section_classification": self.section_classification.to_dict(),
            "continuous_aggregate": self.continuous_aggregate.to_dict(),
            "section_aware_aggregate": self.section_aware_aggregate.to_dict(),
            "skipped_reference_savings_rate": self.skipped_reference_savings_rate,
            "layout_comparison": [entry.to_dict() for entry in self.layout_comparison],
            "documents": [doc.to_dict() for doc in self.documents],
            "limitations": list(self.limitations),
        }


def classify_section_type(heading_text: str) -> tuple[str, str | None]:
    """Classify a heading into the short #965 section taxonomy.

    Uses accent-folded bilingual English/French trigger rules ordered from most
    specific (references, indicators, detection/remediation, victimology) to
    general (summary, technical analysis, narrative), falling back to ``other``.
    """
    folded = _fold_text(_normalize_heading_text(heading_text))
    if not folded:
        return SECTION_OTHER, None
    for section_type, rules in _SECTION_RULES:
        for trigger_name, pattern in rules:
            if pattern.search(folded):
                return section_type, trigger_name
    return SECTION_OTHER, None


def _update_heading_stack(stack: list[tuple[int, str]], level: int, text: str) -> tuple[str, ...]:
    """Pop entries at or below ``level`` and append ``(level, text)``."""
    while stack and stack[-1][0] >= level:
        stack.pop()
    stack.append((level, text))
    return tuple(item[1] for item in stack)


def _level_from_font(meta: FontSpanMetadata) -> int | None:
    """Infer heading level (1–3) from simulated PDF font size metadata."""
    ratio = meta.font_size_pt / meta.body_font_size_pt
    if ratio >= 1.5:
        return 1
    if ratio >= 1.28:
        return 2
    if ratio >= 1.15 or (meta.is_bold and ratio >= 1.05):
        return 3
    return None


def detect_headings(
    text: str,
    font_metadata: Sequence[FontSpanMetadata] = (),
) -> tuple[DetectedHeading, ...]:
    """Detect headings and build nested heading paths across supported formats.

    Supports Markdown ATX, Markdown setext, HTML ``<h1>``–``<h6>``, simulated
    font-size metadata, numbered plain-text headings, and uppercase plain-text
    headings. Lines inside Markdown/pipe tables are never treated as headings.
    """
    lines = text.splitlines()
    font_by_line = {entry.line_index: entry for entry in font_metadata}
    headings: list[DetectedHeading] = []
    stack: list[tuple[int, str]] = []
    consumed_lines: set[int] = set()
    in_code_fence = False

    for idx, raw_line in enumerate(lines):
        if idx in consumed_lines:
            continue
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            continue
        if in_code_fence or not stripped:
            continue

        # 1. Markdown ATX
        atx_match = _ATX_RE.match(stripped)
        if atx_match:
            level = len(atx_match.group(1))
            title = _normalize_heading_text(atx_match.group(2))
            if title:
                path = _update_heading_stack(stack, level, title)
                sec_type, trigger = classify_section_type(title)
                headings.append(
                    DetectedHeading(idx, level, title, "markdown_atx", path, sec_type, trigger)
                )
            continue

        # 2. Markdown setext (lookahead one line)
        if (
            idx + 1 < len(lines)
            and not _strip_heading_noise(stripped)
            and len(stripped) <= 100
        ):
            next_stripped = lines[idx + 1].strip()
            if _SETEXT_EQ_RE.match(next_stripped) or _SETEXT_DASH_RE.match(next_stripped):
                level = 1 if next_stripped.startswith("=") else 2
                title = _normalize_heading_text(stripped)
                if title:
                    path = _update_heading_stack(stack, level, title)
                    sec_type, trigger = classify_section_type(title)
                    headings.append(
                        DetectedHeading(
                            idx, level, title, "markdown_setext", path, sec_type, trigger
                        )
                    )
                    consumed_lines.add(idx + 1)
                continue

        # 3. HTML <h1>-<h6>
        html_match = _HTML_HEADING_RE.match(stripped)
        if html_match:
            level = int(html_match.group(1))
            title = _normalize_heading_text(html_match.group(2))
            if title:
                path = _update_heading_stack(stack, level, title)
                sec_type, trigger = classify_section_type(title)
                headings.append(
                    DetectedHeading(idx, level, title, "html", path, sec_type, trigger)
                )
            continue

        # Ignore table rows before font/plain-text heuristics.
        if _TABLE_ROW_RE.match(stripped):
            continue

        # 4. Simulated PDF font metadata
        font_meta = font_by_line.get(idx)
        if font_meta is not None:
            font_level = _level_from_font(font_meta)
            if font_level is not None and not _strip_heading_noise(stripped):
                title = _normalize_heading_text(stripped)
                if title:
                    path = _update_heading_stack(stack, font_level, title)
                    sec_type, trigger = classify_section_type(title)
                    headings.append(
                        DetectedHeading(
                            idx, font_level, title, "font_metadata", path, sec_type, trigger
                        )
                    )
                    continue

        # 5. Numbered plain-text headings (1., 1.2, 2.3.1, or Roman numerals)
        num_match = _NUMBERED_HEADING_RE.match(stripped)
        if num_match and not _strip_heading_noise(stripped) and not stripped.endswith("."):
            depth = num_match.group(1).count(".") + 1
            level = min(6, depth)
            title = _normalize_heading_text(num_match.group(2))
            # Avoid treating normal numbered sentences (many words or trailing punctuation) as headings.
            if title and len(title.split()) <= 10 and not title.endswith((".", ";", ",")):
                path = _update_heading_stack(stack, level, title)
                sec_type, trigger = classify_section_type(title)
                headings.append(
                    DetectedHeading(idx, level, title, "numbered", path, sec_type, trigger)
                )
                continue

        roman_match = _ROMAN_HEADING_RE.match(stripped)
        if roman_match and not _strip_heading_noise(stripped) and not stripped.endswith("."):
            title = _normalize_heading_text(roman_match.group(2))
            if title and len(title.split()) <= 10 and not title.endswith((".", ";", ",")):
                path = _update_heading_stack(stack, 1, title)
                sec_type, trigger = classify_section_type(title)
                headings.append(
                    DetectedHeading(idx, 1, title, "numbered", path, sec_type, trigger)
                )
                continue

        # 6. Uppercase plain-text headings
        if _is_uppercase_heading(stripped):
            title = _normalize_heading_text(stripped)
            if title:
                path = _update_heading_stack(stack, 1, title)
                sec_type, trigger = classify_section_type(title)
                headings.append(
                    DetectedHeading(idx, 1, title, "uppercase", path, sec_type, trigger)
                )

    return tuple(headings)


def _find_table_blocks(lines: Sequence[str], start_line: int, end_line: int) -> tuple[tuple[int, int], ...]:
    """Identify contiguous Markdown/pipe table line spans within ``[start_line, end_line]``."""
    blocks: list[tuple[int, int]] = []
    idx = start_line
    while idx <= end_line:
        if _TABLE_ROW_RE.match(lines[idx]):
            block_start = idx
            while idx <= end_line and _TABLE_ROW_RE.match(lines[idx]):
                idx += 1
            block_end = idx - 1
            if block_end - block_start + 1 >= 2:
                blocks.append((block_start, block_end))
        else:
            idx += 1
    return tuple(blocks)


def segment_into_sections(
    doc: DocumentFixture,
) -> tuple[tuple[DetectedHeading, ...], tuple[SectionSpan, ...]]:
    """Detect headings and partition a document into typed ``SectionSpan`` blocks."""
    lines = doc.raw_text.splitlines()
    headings = detect_headings(doc.raw_text, doc.font_metadata)
    sections: list[SectionSpan] = []

    if not headings:
        table_blocks = _find_table_blocks(lines, 0, max(0, len(lines) - 1))
        sections.append(
            SectionSpan(
                section_index=0,
                title=doc.title,
                heading_path=(doc.title,),
                level=1,
                section_type=SECTION_OTHER,
                start_line=0,
                end_line=max(0, len(lines) - 1),
                text=doc.raw_text,
                has_table=bool(table_blocks),
                table_blocks=table_blocks,
                is_skipped_by_971=False,
                ioc_role_signal_958=IOC_ROLE_SIGNAL_958[SECTION_OTHER],
                cited_entity_signal_952=CITED_ENTITY_SIGNAL_952[SECTION_OTHER],
                matched_trigger=None,
            )
        )
        return headings, tuple(sections)

    # Preserve any preamble lines preceding the first heading.
    if headings[0].line_index > 0:
        preamble_end = headings[0].line_index - 1
        preamble_text = "\n".join(lines[0 : preamble_end + 1]).strip()
        if preamble_text:
            pre_tables = _find_table_blocks(lines, 0, preamble_end)
            sections.append(
                SectionSpan(
                    section_index=len(sections),
                    title="Preamble",
                    heading_path=("Preamble",),
                    level=1,
                    section_type=SECTION_OTHER,
                    start_line=0,
                    end_line=preamble_end,
                    text=preamble_text,
                    has_table=bool(pre_tables),
                    table_blocks=pre_tables,
                    is_skipped_by_971=False,
                    ioc_role_signal_958=IOC_ROLE_SIGNAL_958[SECTION_OTHER],
                    cited_entity_signal_952=CITED_ENTITY_SIGNAL_952[SECTION_OTHER],
                    matched_trigger=None,
                )
            )

    for h_idx, heading in enumerate(headings):
        start_line = heading.line_index
        end_line = (
            headings[h_idx + 1].line_index - 1
            if h_idx + 1 < len(headings)
            else len(lines) - 1
        )
        # Skip trailing setext underline when it's directly beneath the heading line.
        body_lines = lines[start_line : end_line + 1]
        section_text = "\n".join(body_lines).strip()
        table_blocks = _find_table_blocks(lines, start_line, end_line)
        sec_type = heading.section_type
        # A heading-only parent container inherits skip only when its own type is references.
        is_skipped = sec_type in SKIP_BY_DEFAULT_SECTIONS
        sections.append(
            SectionSpan(
                section_index=len(sections),
                title=heading.text,
                heading_path=heading.heading_path,
                level=heading.level,
                section_type=sec_type,
                start_line=start_line,
                end_line=end_line,
                text=section_text,
                has_table=bool(table_blocks),
                table_blocks=table_blocks,
                is_skipped_by_971=is_skipped,
                ioc_role_signal_958=IOC_ROLE_SIGNAL_958[sec_type],
                cited_entity_signal_952=CITED_ENTITY_SIGNAL_952[sec_type],
                matched_trigger=heading.matched_trigger,
            )
        )

    return headings, tuple(sections)


def _slice_at_spaces(unit: str, max_chars: int) -> list[str]:
    """Slice an oversized unit at a space boundary in the second half of the window."""
    pieces: list[str] = []
    idx = 0
    while len(unit) - idx > max_chars:
        cut = unit.rfind(" ", idx + max_chars // 2, idx + max_chars)
        end = cut if cut > idx else idx + max_chars
        pieces.append(unit[idx:end])
        idx = end
    pieces.append(unit[idx:])
    return pieces


def _cut_continuous(text: str, max_chars: int) -> tuple[list[str], str, list[str] | None]:
    """Mirror ``pipeline.stage1_ingestion._cut`` without importing heavy Stage 1 deps."""
    if text.count("\n\n") >= 3:
        units = text.split("\n\n")
        separator = "\n\n"
    elif text.count("\n") >= 3:
        units = text.split("\n")
        separator = "\n"
    else:
        raw = [text[i : i + max_chars] for i in range(0, len(text), max_chars)]
        return raw, "", None

    chunks: list[str] = []
    joins: list[str] = []
    current: list[str] = []
    current_len = 0

    for unit in units:
        unit = unit.strip()
        if not unit:
            continue
        if len(unit) > max_chars:
            if current:
                chunks.append(separator.join(current))
                joins.append(separator)
                current = []
                current_len = 0
            for k, piece in enumerate(_slice_at_spaces(unit, max_chars)):
                chunks.append(piece)
                joins.append(separator if k == 0 else "")
            current = []
            current_len = 0
            continue

        sep_len = len(separator) if current else 0
        if current_len + sep_len + len(unit) > max_chars and current:
            chunks.append(separator.join(current))
            joins.append(separator)
            current = [unit]
            current_len = len(unit)
        else:
            current.append(unit)
            current_len += sep_len + len(unit)

    if current:
        chunks.append(separator.join(current))
        joins.append(separator)

    return chunks, separator, joins


def _apply_overlap(
    chunks: list[str],
    overlap: int,
    separator: str = "\n\n",
    joins: list[str] | None = None,
) -> list[str]:
    """Mirror ``pipeline.stage1_ingestion._apply_overlap``."""
    if overlap <= 0 or len(chunks) <= 1:
        return chunks

    result = [chunks[0]]
    for idx in range(1, len(chunks)):
        tail = chunks[idx - 1][-overlap:]
        nl = tail.find("\n")
        if nl >= 0:
            tail = tail[nl + 1 :]
        join = joins[idx] if joins is not None else separator
        result.append((tail + join + chunks[idx]) if tail else chunks[idx])
    return result


def chunk_continuous(
    text: str,
    max_chars: int = DEFAULT_MAX_CHARS,
    overlap: int = DEFAULT_OVERLAP,
) -> list[str]:
    """Split text continuously using the legacy Stage 1 chunking algorithm."""
    if not _is_real_int(max_chars) or max_chars < 1:
        raise ValueError("max_chars must be an integer >= 1.")
    if not _is_real_int(overlap) or overlap < 0:
        raise ValueError("overlap must be an integer >= 0.")
    bodies, separator, joins = _cut_continuous(text, max_chars)
    return _apply_overlap(bodies, overlap, separator=separator, joins=joins)


def _format_chunk_header(title: str, heading_path: tuple[str, ...], section_type: str) -> str:
    """Build the metadata prefix prepended to every section-aware chunk."""
    path_str = " > ".join(heading_path)
    return f"Report: {title} | Section: {path_str} [{section_type}]"


def _split_section_into_units(section_text: str) -> list[tuple[str, bool]]:
    """Partition section text into ordered ``(unit_text, is_table)`` blocks."""
    lines = section_text.splitlines()
    units: list[tuple[str, bool]] = []
    para_buf: list[str] = []
    idx = 0

    def _flush_para() -> None:
        if para_buf:
            block = "\n".join(para_buf).strip()
            if block:
                units.append((block, False))
            para_buf.clear()

    while idx < len(lines):
        line = lines[idx]
        if _TABLE_ROW_RE.match(line):
            _flush_para()
            table_lines: list[str] = []
            while idx < len(lines) and _TABLE_ROW_RE.match(lines[idx]):
                table_lines.append(lines[idx])
                idx += 1
            if len(table_lines) >= 2:
                units.append(("\n".join(table_lines), True))
            else:
                para_buf.extend(table_lines)
        elif not line.strip():
            _flush_para()
            idx += 1
        else:
            para_buf.append(line)
            idx += 1

    _flush_para()
    return units


def _split_oversized_table(table_text: str, body_budget: int) -> list[str]:
    """Split an oversized table strictly on row boundaries, repeating the header."""
    rows = table_text.splitlines()
    if len(rows) <= 2:
        return [table_text]
    header_rows = rows[:2] if _TABLE_SEP_RE.match(rows[1]) else rows[:1]
    data_rows = rows[len(header_rows) :]
    header_block = "\n".join(header_rows)

    pieces: list[str] = []
    current_rows: list[str] = []
    current_len = len(header_block)

    for row in data_rows:
        added = 1 + len(row)
        if current_rows and current_len + added > body_budget:
            pieces.append("\n".join([header_block, *current_rows]))
            current_rows = [row]
            current_len = len(header_block) + added
        else:
            current_rows.append(row)
            current_len += added

    if current_rows:
        pieces.append("\n".join([header_block, *current_rows]))
    return pieces


def _pack_section_units(
    units: Sequence[tuple[str, bool]],
    body_budget: int,
) -> list[tuple[str, bool, bool]]:
    """Pack prose and atomic/row-split table blocks into section-bounded chunks."""
    raw_pieces: list[tuple[str, bool, bool]] = []  # (body, has_table, table_split)
    buf: list[str] = []
    buf_len = 0
    buf_has_table = False

    def _flush() -> None:
        nonlocal buf_len, buf_has_table
        if buf:
            raw_pieces.append(("\n\n".join(buf), buf_has_table, False))
            buf.clear()
            buf_len = 0
            buf_has_table = False

    for unit_text, is_table in units:
        if is_table:
            if len(unit_text) <= body_budget:
                sep = 2 if buf else 0
                if buf and buf_len + sep + len(unit_text) > body_budget:
                    _flush()
                buf.append(unit_text)
                buf_len += (2 if len(buf) > 1 else 0) + len(unit_text)
                buf_has_table = True
            else:
                _flush()
                table_parts = _split_oversized_table(unit_text, body_budget)
                is_split = len(table_parts) > 1
                for part in table_parts:
                    raw_pieces.append((part, True, is_split))
            continue

        if len(unit_text) > body_budget:
            _flush()
            for piece in _slice_at_spaces(unit_text, body_budget):
                raw_pieces.append((piece.strip(), False, False))
            continue

        sep = 2 if buf else 0
        if buf and buf_len + sep + len(unit_text) > body_budget:
            _flush()
        buf.append(unit_text)
        buf_len += (2 if len(buf) > 1 else 0) + len(unit_text)

    _flush()
    return raw_pieces


def chunk_section_aware(
    doc: DocumentFixture,
    sections: Sequence[SectionSpan],
    max_chars: int = DEFAULT_MAX_CHARS,
    overlap: int = DEFAULT_OVERLAP,
) -> list[SectionChunk]:
    """Chunk a document strictly along section boundaries with table preservation.

    Prepends ``Report: <title> | Section: <path> [<type>]`` to every emitted
    chunk. Tables that fit within the section's character budget are kept intact
    as atomic units; oversized tables split strictly on row boundaries with the
    header rows repeated on every continuation chunk.
    """
    if not _is_real_int(max_chars) or max_chars < 1:
        raise ValueError("max_chars must be an integer >= 1.")
    if not _is_real_int(overlap) or overlap < 0:
        raise ValueError("overlap must be an integer >= 0.")

    out: list[SectionChunk] = []
    for section in sections:
        header_prefix = _format_chunk_header(doc.title, section.heading_path, section.section_type)
        # Keep at least 120 chars for body even if a caller passes a tiny max_chars.
        body_budget = max(120, max_chars - len(header_prefix) - 2)
        units = _split_section_into_units(section.text)
        if not units:
            continue

        raw_pieces = _pack_section_units(units, body_budget)

        for p_idx, (body_text, has_table, table_split) in enumerate(raw_pieces):
            # Apply intra-section overlap only for prose continuation chunks, never inside tables.
            prefix_overlap = ""
            if overlap > 0 and p_idx > 0 and not has_table and not raw_pieces[p_idx - 1][1]:
                prev_tail = raw_pieces[p_idx - 1][0][-min(overlap, body_budget // 3) :]
                nl = prev_tail.find("\n")
                if nl >= 0:
                    prev_tail = prev_tail[nl + 1 :]
                prefix_overlap = prev_tail.strip()
            combined_body = f"{prefix_overlap}\n\n{body_text}" if prefix_overlap else body_text
            full_text = f"{header_prefix}\n\n{combined_body}"
            out.append(
                SectionChunk(
                    chunk_id=f"{doc.doc_id}:s{section.section_index}:c{p_idx}",
                    strategy=STRATEGY_SECTION_AWARE,
                    report_title=doc.title,
                    heading_path=section.heading_path,
                    section_type=section.section_type,
                    section_indices=(section.section_index,),
                    text=full_text,
                    header_prefix=header_prefix,
                    has_table=has_table,
                    table_split=table_split,
                    cross_section_bleed=False,
                    skipped_by_971=section.is_skipped_by_971,
                    ioc_role_signal_958=section.ioc_role_signal_958,
                    cited_entity_signal_952=section.cited_entity_signal_952,
                )
            )

    return out


def _map_lines_to_sections(sections: Sequence[SectionSpan]) -> dict[int, int]:
    """Map every source line index to its owning ``section_index``."""
    mapping: dict[int, int] = {}
    for sec in sections:
        for line_idx in range(sec.start_line, sec.end_line + 1):
            mapping[line_idx] = sec.section_index
    return mapping


def _find_chunk_section_indices(
    chunk_text: str,
    source_lines: Sequence[str],
    line_to_section: Mapping[int, int],
) -> tuple[int, ...]:
    """Return sorted distinct section indices represented by non-empty lines in ``chunk_text``."""
    line_lookup: dict[str, list[int]] = {}
    for idx, line in enumerate(source_lines):
        norm = line.strip()
        if len(norm) >= 12:
            line_lookup.setdefault(norm, []).append(idx)

    found: set[int] = set()
    for raw in chunk_text.splitlines():
        norm = raw.strip()
        if len(norm) < 12:
            continue
        indices = line_lookup.get(norm)
        if not indices:
            continue
        sec_idx = line_to_section.get(indices[0])
        if sec_idx is not None:
            found.add(sec_idx)
    return tuple(sorted(found))


def _is_table_split_across_chunks(
    table: ExpectedTableGold,
    source_lines: Sequence[str],
    chunk_texts: Sequence[str],
) -> bool:
    """Return True if a table's header and data rows do not all appear in a single chunk."""
    target_indices = (table.header_line, *table.row_lines)
    required_lines = [
        source_lines[idx].strip()
        for idx in target_indices
        if 0 <= idx < len(source_lines) and source_lines[idx].strip()
    ]
    if not required_lines:
        return False
    for text in chunk_texts:
        if all(req in text for req in required_lines):
            return False
    return True


def _summarize_chunk_metrics(
    strategy: str,
    chunks: Sequence[SectionChunk],
    expected_tables: Sequence[ExpectedTableGold],
    source_lines: Sequence[str],
) -> ChunkerComparisonMetrics:
    """Compute bleed, table-split, coverage, and downstream signal counts for one strategy."""
    chunk_count = len(chunks)
    skipped_refs = sum(1 for c in chunks if c.skipped_by_971)
    emitted = chunk_count - skipped_refs
    bleed_count = sum(1 for c in chunks if c.cross_section_bleed)
    with_path = sum(1 for c in chunks if c.heading_path)
    chunk_texts = [c.text for c in chunks]

    table_count = len(expected_tables)
    table_splits = sum(
        1 for tbl in expected_tables if _is_table_split_across_chunks(tbl, source_lines, chunk_texts)
    )

    role_counts: dict[str, int] = {}
    cited_counts: dict[str, int] = {}
    for chunk in chunks:
        role_counts[chunk.ioc_role_signal_958] = role_counts.get(chunk.ioc_role_signal_958, 0) + 1
        cited_counts[chunk.cited_entity_signal_952] = (
            cited_counts.get(chunk.cited_entity_signal_952, 0) + 1
        )

    return ChunkerComparisonMetrics(
        strategy=strategy,
        chunk_count=chunk_count,
        emitted_llm_chunks=emitted,
        skipped_reference_chunks=skipped_refs,
        cross_section_bleed_count=bleed_count,
        cross_section_bleed_rate=round(bleed_count / chunk_count, 4) if chunk_count > 0 else None,
        table_count=table_count,
        table_split_count=table_splits,
        table_split_rate=round(table_splits / table_count, 4) if table_count > 0 else None,
        heading_path_coverage=round(with_path / chunk_count, 4) if chunk_count > 0 else None,
        ioc_role_signal_counts_958=dict(sorted(role_counts.items())),
        cited_entity_signal_counts_952=dict(sorted(cited_counts.items())),
    )


def evaluate_chunking_strategies(
    doc: DocumentFixture,
    sections: Sequence[SectionSpan],
    max_chars: int = DEFAULT_MAX_CHARS,
    overlap: int = DEFAULT_OVERLAP,
) -> tuple[list[SectionChunk], list[SectionChunk], ChunkerComparisonMetrics, ChunkerComparisonMetrics]:
    """Run and score continuous vs section-aware chunking on one document."""
    source_lines = doc.raw_text.splitlines()
    line_to_section = _map_lines_to_sections(sections)
    sec_by_idx = {s.section_index: s for s in sections}

    cont_texts = chunk_continuous(doc.raw_text, max_chars=max_chars, overlap=overlap)
    cont_chunks: list[SectionChunk] = []
    for idx, text in enumerate(cont_texts):
        sec_indices = _find_chunk_section_indices(text, source_lines, line_to_section)
        has_bleed = len(sec_indices) >= 2
        has_table = any(bool(_TABLE_ROW_RE.match(ln)) for ln in text.splitlines())
        cont_chunks.append(
            SectionChunk(
                chunk_id=f"{doc.doc_id}:cont:c{idx}",
                strategy=STRATEGY_CONTINUOUS,
                report_title=doc.title,
                heading_path=(),
                section_type=None,
                section_indices=sec_indices,
                text=text,
                header_prefix="",
                has_table=has_table,
                table_split=False,
                cross_section_bleed=has_bleed,
                skipped_by_971=False,
                ioc_role_signal_958="unassigned",
                cited_entity_signal_952="unassigned",
            )
        )

    sec_chunks = chunk_section_aware(doc, sections, max_chars=max_chars, overlap=overlap)
    del sec_by_idx

    cont_metrics = _summarize_chunk_metrics(
        STRATEGY_CONTINUOUS, cont_chunks, doc.expected_tables, source_lines
    )
    sec_metrics = _summarize_chunk_metrics(
        STRATEGY_SECTION_AWARE, sec_chunks, doc.expected_tables, source_lines
    )
    return cont_chunks, sec_chunks, cont_metrics, sec_metrics


def _score_section_classification(
    gold_labels: Sequence[str],
    pred_labels: Sequence[str],
) -> SectionClassificationMetrics:
    """Compute per-class, micro, and macro P/R/F1 across ``SECTION_TYPES``."""
    per_class: list[ClassScore] = []
    micro_tp = 0
    micro_fp = 0
    micro_fn = 0
    macro_p_vals: list[float] = []
    macro_r_vals: list[float] = []
    macro_f1_vals: list[float] = []

    for label in SECTION_TYPES:
        tp = sum(1 for g, p in zip(gold_labels, pred_labels, strict=True) if g == label and p == label)
        fp = sum(1 for g, p in zip(gold_labels, pred_labels, strict=True) if g != label and p == label)
        fn = sum(1 for g, p in zip(gold_labels, pred_labels, strict=True) if g == label and p != label)
        micro_tp += tp
        micro_fp += fp
        micro_fn += fn
        prec, rec, f1 = _compute_prf(tp, fp, fn)
        per_class.append(ClassScore(label, tp, fp, fn, prec, rec, f1))
        if (tp + fp + fn) > 0:
            if prec is not None:
                macro_p_vals.append(prec)
            if rec is not None:
                macro_r_vals.append(rec)
            if f1 is not None:
                macro_f1_vals.append(f1)

    m_prec, m_rec, m_f1 = _compute_prf(micro_tp, micro_fp, micro_fn)
    macro_p = round(sum(macro_p_vals) / len(macro_p_vals), 4) if macro_p_vals else None
    macro_r = round(sum(macro_r_vals) / len(macro_r_vals), 4) if macro_r_vals else None
    macro_f1 = round(sum(macro_f1_vals) / len(macro_f1_vals), 4) if macro_f1_vals else None

    return SectionClassificationMetrics(
        support=len(gold_labels),
        micro_tp=micro_tp,
        micro_fp=micro_fp,
        micro_fn=micro_fn,
        micro_precision=m_prec,
        micro_recall=m_rec,
        micro_f1=m_f1,
        macro_precision=macro_p,
        macro_recall=macro_r,
        macro_f1=macro_f1,
        per_class=tuple(per_class),
    )


def _count_order_inversions(gold_order: Sequence[str], observed_order: Sequence[str]) -> tuple[int, int]:
    """Count discordant pairs (inversions) and total comparable pairs."""
    gold_rank = {item: idx for idx, item in enumerate(gold_order)}
    ranks = [gold_rank[item] for item in observed_order if item in gold_rank]
    inversions = 0
    pair_count = 0
    for i in range(len(ranks)):
        for j in range(i + 1, len(ranks)):
            pair_count += 1
            if ranks[i] > ranks[j]:
                inversions += 1
    return inversions, pair_count


def _norm_cell(text: str) -> str:
    """Normalize whitespace and casing for wrapped table cell comparisons."""
    return re.sub(r"\s+", " ", text.strip().lower())


def evaluate_layout_readers(docs: Sequence[DocumentFixture]) -> tuple[LayoutReaderMetrics, ...]:
    """Compare synthetic ``pdfplumber_baseline`` vs ``docling_structured`` layout metrics."""
    results: list[LayoutReaderMetrics] = []
    for reader in LAYOUT_READERS:
        pages = 0
        total_inv = 0
        total_pairs = 0
        cells_gold = 0
        cells_hit = 0
        headings_gold = 0
        headings_hit = 0

        for doc in docs:
            for page in doc.layout_pages:
                pages += 1
                obs_blocks = (
                    page.pdfplumber_blocks if reader == READER_PDFPLUMBER else page.docling_blocks
                )
                inv, pairs = _count_order_inversions(page.reading_order_gold, obs_blocks)
                total_inv += inv
                total_pairs += pairs

                gold_cells = {_norm_cell(c) for c in page.wrapped_tables_gold if _norm_cell(c)}
                obs_cells_raw = (
                    page.pdfplumber_tables if reader == READER_PDFPLUMBER else page.docling_tables
                )
                obs_cells = {_norm_cell(c) for c in obs_cells_raw if _norm_cell(c)}
                cells_gold += len(gold_cells)
                cells_hit += len(gold_cells & obs_cells)

                gold_h = {_norm_cell(h) for h in page.gold_headings if _norm_cell(h)}
                obs_h_raw = (
                    page.pdfplumber_headings
                    if reader == READER_PDFPLUMBER
                    else page.docling_headings
                )
                obs_h = {_norm_cell(h) for h in obs_h_raw if _norm_cell(h)}
                headings_gold += len(gold_h)
                headings_hit += len(gold_h & obs_h)

        results.append(
            LayoutReaderMetrics(
                reader=reader,
                page_count=pages,
                reading_order_inversions=total_inv,
                reading_order_pair_count=total_pairs,
                reading_order_inversion_rate=(
                    round(total_inv / total_pairs, 4) if total_pairs > 0 else None
                ),
                wrapped_table_cells_gold=cells_gold,
                wrapped_table_cells_reconstructed=cells_hit,
                wrapped_table_cell_recall=(
                    round(cells_hit / cells_gold, 4) if cells_gold > 0 else None
                ),
                headings_gold=headings_gold,
                headings_found=headings_hit,
                heading_recall=(
                    round(headings_hit / headings_gold, 4) if headings_gold > 0 else None
                ),
                dependency_profile=_DEPENDENCY_PROFILES[reader],
            )
        )
    return tuple(results)


def evaluate_documents(
    docs: Sequence[DocumentFixture],
    *,
    max_chars: int = DEFAULT_MAX_CHARS,
    overlap: int = DEFAULT_OVERLAP,
    seed: int = DEFAULT_SEED,
    source: str = EVALUATION_SOURCE,
) -> DocStructureEvalResult:
    """Evaluate heading detection, section taxonomy, chunking, and layout readers."""
    if not docs:
        raise ValueError("docs must contain at least one DocumentFixture.")
    if not _is_real_int(max_chars) or max_chars < 1:
        raise ValueError("max_chars must be an integer >= 1.")
    if not _is_real_int(overlap) or overlap < 0:
        raise ValueError("overlap must be an integer >= 0.")
    if overlap >= max_chars:
        raise ValueError("overlap must be strictly smaller than max_chars.")
    if not _is_real_int(seed):
        raise ValueError("seed must be an integer.")

    doc_results: list[DocumentEvalResult] = []
    all_gold_labels: list[str] = []
    all_pred_labels: list[str] = []
    total_gold_headings = 0
    total_path_matches = 0

    all_cont_chunks = 0
    all_cont_emitted = 0
    all_cont_skipped = 0
    all_cont_bleed = 0
    all_cont_tables = 0
    all_cont_splits = 0
    all_cont_with_path = 0
    all_cont_roles: dict[str, int] = {}
    all_cont_cited: dict[str, int] = {}

    all_sec_chunks = 0
    all_sec_emitted = 0
    all_sec_skipped = 0
    all_sec_bleed = 0
    all_sec_tables = 0
    all_sec_splits = 0
    all_sec_with_path = 0
    all_sec_roles: dict[str, int] = {}
    all_sec_cited: dict[str, int] = {}

    for doc in docs:
        headings, sections = segment_into_sections(doc)
        detected_by_line = {h.line_index: h for h in headings}

        doc_gold_labels: list[str] = []
        doc_pred_labels: list[str] = []
        path_matches = 0

        for gold in doc.expected_sections:
            detected = detected_by_line.get(gold.line_index)
            doc_gold_labels.append(gold.section_type)
            if detected is not None:
                doc_pred_labels.append(detected.section_type)
                norm_gold_path = tuple(_fold_text(p) for p in gold.heading_path)
                norm_det_path = tuple(_fold_text(p) for p in detected.heading_path)
                if norm_gold_path == norm_det_path:
                    path_matches += 1
            else:
                doc_pred_labels.append(SECTION_OTHER)

        all_gold_labels.extend(doc_gold_labels)
        all_pred_labels.extend(doc_pred_labels)
        total_gold_headings += len(doc.expected_sections)
        total_path_matches += path_matches

        sec_cls = _score_section_classification(doc_gold_labels, doc_pred_labels)
        cont_chunks, sec_chunks, cont_m, sec_m = evaluate_chunking_strategies(
            doc, sections, max_chars=max_chars, overlap=overlap
        )
        _ = (cont_chunks, sec_chunks)

        savings = (
            round(sec_m.skipped_reference_chunks / sec_m.chunk_count, 4)
            if sec_m.chunk_count > 0
            else None
        )

        doc_results.append(
            DocumentEvalResult(
                doc_id=doc.doc_id,
                title=doc.title,
                language=doc.language,
                split=doc.split,
                headings=headings,
                sections=sections,
                gold_heading_count=len(doc.expected_sections),
                heading_path_matches=path_matches,
                heading_path_accuracy=(
                    round(path_matches / len(doc.expected_sections), 4)
                    if doc.expected_sections
                    else None
                ),
                section_classification=sec_cls,
                continuous_metrics=cont_m,
                section_aware_metrics=sec_m,
                skipped_reference_savings_rate=savings,
            )
        )

        all_cont_chunks += cont_m.chunk_count
        all_cont_emitted += cont_m.emitted_llm_chunks
        all_cont_skipped += cont_m.skipped_reference_chunks
        all_cont_bleed += cont_m.cross_section_bleed_count
        all_cont_tables += cont_m.table_count
        all_cont_splits += cont_m.table_split_count
        all_cont_with_path += int(round((cont_m.heading_path_coverage or 0.0) * cont_m.chunk_count))
        for k, v in cont_m.ioc_role_signal_counts_958.items():
            all_cont_roles[k] = all_cont_roles.get(k, 0) + v
        for k, v in cont_m.cited_entity_signal_counts_952.items():
            all_cont_cited[k] = all_cont_cited.get(k, 0) + v

        all_sec_chunks += sec_m.chunk_count
        all_sec_emitted += sec_m.emitted_llm_chunks
        all_sec_skipped += sec_m.skipped_reference_chunks
        all_sec_bleed += sec_m.cross_section_bleed_count
        all_sec_tables += sec_m.table_count
        all_sec_splits += sec_m.table_split_count
        all_sec_with_path += int(round((sec_m.heading_path_coverage or 0.0) * sec_m.chunk_count))
        for k, v in sec_m.ioc_role_signal_counts_958.items():
            all_sec_roles[k] = all_sec_roles.get(k, 0) + v
        for k, v in sec_m.cited_entity_signal_counts_952.items():
            all_sec_cited[k] = all_sec_cited.get(k, 0) + v

    cont_agg = ChunkerComparisonMetrics(
        strategy=STRATEGY_CONTINUOUS,
        chunk_count=all_cont_chunks,
        emitted_llm_chunks=all_cont_emitted,
        skipped_reference_chunks=all_cont_skipped,
        cross_section_bleed_count=all_cont_bleed,
        cross_section_bleed_rate=(
            round(all_cont_bleed / all_cont_chunks, 4) if all_cont_chunks > 0 else None
        ),
        table_count=all_cont_tables,
        table_split_count=all_cont_splits,
        table_split_rate=(
            round(all_cont_splits / all_cont_tables, 4) if all_cont_tables > 0 else None
        ),
        heading_path_coverage=(
            round(all_cont_with_path / all_cont_chunks, 4) if all_cont_chunks > 0 else None
        ),
        ioc_role_signal_counts_958=dict(sorted(all_cont_roles.items())),
        cited_entity_signal_counts_952=dict(sorted(all_cont_cited.items())),
    )
    sec_agg = ChunkerComparisonMetrics(
        strategy=STRATEGY_SECTION_AWARE,
        chunk_count=all_sec_chunks,
        emitted_llm_chunks=all_sec_emitted,
        skipped_reference_chunks=all_sec_skipped,
        cross_section_bleed_count=all_sec_bleed,
        cross_section_bleed_rate=(
            round(all_sec_bleed / all_sec_chunks, 4) if all_sec_chunks > 0 else None
        ),
        table_count=all_sec_tables,
        table_split_count=all_sec_splits,
        table_split_rate=(
            round(all_sec_splits / all_sec_tables, 4) if all_sec_tables > 0 else None
        ),
        heading_path_coverage=(
            round(all_sec_with_path / all_sec_chunks, 4) if all_sec_chunks > 0 else None
        ),
        ioc_role_signal_counts_958=dict(sorted(all_sec_roles.items())),
        cited_entity_signal_counts_952=dict(sorted(all_sec_cited.items())),
    )

    overall_savings = (
        round(all_sec_skipped / all_sec_chunks, 4) if all_sec_chunks > 0 else None
    )
    layout_comparison = evaluate_layout_readers(docs)

    return DocStructureEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=False,
        real_pdf_reader_executed=False,
        seed=seed,
        max_chars=max_chars,
        overlap=overlap,
        documents=tuple(doc_results),
        gold_heading_count=total_gold_headings,
        heading_path_matches=total_path_matches,
        heading_path_accuracy=(
            round(total_path_matches / total_gold_headings, 4)
            if total_gold_headings > 0
            else None
        ),
        section_classification=_score_section_classification(all_gold_labels, all_pred_labels),
        continuous_aggregate=cont_agg,
        section_aware_aggregate=sec_agg,
        skipped_reference_savings_rate=overall_savings,
        layout_comparison=layout_comparison,
        limitations=(
            "Synthetic offline fixtures only; no real LLM calls or live PDF readers were executed.",
            "docling_structured metrics come from synthetic comparison fixtures, not a live Docling run.",
            "Live chunking and ingestion in pipeline/stage1_ingestion.py and pipeline/orchestrator.py are unchanged.",
            "Replay on real AnnoCTR dev and archived internal PDFs remains pending (#983).",
        ),
    )


def build_synthetic_fixtures(seed: int = DEFAULT_SEED) -> tuple[DocumentFixture, ...]:
    """Build deterministic offline EN/FR threat-report fixtures using RFC 5737/2606 values."""
    rng = random.Random(seed)  # noqa: S311
    octets = [rng.randint(10, 220) for _ in range(8)]

    # 1. English Markdown ATX + setext report with nested sections & tables
    en_md_lines = [
        "Operation Amber Heron",
        "=====================",
        "",
        "## Executive Summary",
        "",
        "This advisory documents a multi-stage intrusion attributed to the synthetic group Cobalt Gull. "
        "Analysts observed staged loaders, encrypted beaconing, and targeted credential collection across "
        "regional logistics networks during the autumn campaign.",
        "",
        "## Attack Narrative",
        "",
        "Initial access began with spear-phishing emails carrying archive attachments masquerading as "
        "invoice statements. Victims who opened the attachment triggered a signed loader script that "
        "retrieved a second-stage DLL from staging infrastructure within ninety seconds.",
        "",
        "After initial check-in, operators enumerated domain trusts, deployed legitimate remote "
        "administration utilities, and staged encrypted archives prior to off-hours transfer.",
        "",
        "## Victimology",
        "",
        "Observed targets spanned maritime freight operators, cold-chain distributors, and customs "
        "brokerages across Western Europe and North America. Victim host names were observed solely "
        "inside the narrative context and should be separated from attacker infrastructure.",
        "",
        "## Technical Analysis",
        "",
        "The implant uses modular plugins loaded directly into memory to minimize disk artifacts. "
        "Configuration blocks are XOR-encoded with a per-campaign key.",
        "",
        "### C2 Protocol",
        "",
        "Beacons send compact JSON envelopes over HTTPS every 180 seconds with deterministic jitter. "
        "Each envelope includes a host token, process integrity level, and queued task identifier.",
        "",
        "### Persistence",
        "",
        "The loader registers a per-user scheduled task invoking a disguised launcher every morning "
        "at logon and drops a fallback registry run key when administrative privileges are absent.",
        "",
        "## Indicators of Compromise",
        "",
        "| Type | Value | Role | Note |",
        "|---|---|---|---|",
        f"| ipv4 | 192.0.2.{octets[0]} | malicious | Primary C2 relay node |",
        f"| ipv4 | 198.51.100.{octets[1]} | malicious | Secondary failover listener |",
        f"| ipv4 | 203.0.113.{octets[2]} | malicious | Staging server for second stage |",
        "| domain | relay-alpha.example | malicious | HTTPS beacon endpoint |",
        "| domain | staging-beta.example | malicious | Payload delivery host |",
        "| url | https://relay-alpha.example/api/v2/poll | malicious | Task polling URI |",
        "| sha256 | 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef | malicious | Loader DLL hash |",
        "| sha256 | fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 | malicious | Config blob hash |",
        "",
        "## Detection and Remediation",
        "",
        "Alert on newly created per-user scheduled tasks executing binaries from user-writable paths. "
        "Block outbound egress to the listed relay addresses, rotate compromised service credentials, "
        "and audit remote administration tooling across staging subnets.",
        "",
        "| Control | Priority | Action |",
        "|---|---|---|",
        "| Egress filtering | High | Block listed RFC 5737 test C2 addresses |",
        "| Credential hygiene | High | Reset privileged tokens after containment |",
        "| Telemetry | Medium | Monitor scheduled task creation events |",
        "",
        "## References",
        "",
        "1. Synthetic CERT Advisory SYN-2026-01, Amber Heron overview, https://cert-ref.example/syn-2026-01",
        "2. Partner Telemetry Bulletin TB-44, Logistics intrusion notes, https://partner-ref.example/tb-44",
        "3. Open Threat Framework Mapping Reference, https://framework-ref.example/techniques",
    ]
    en_md_lines_padded = list(en_md_lines)
    # Pad narrative slightly so the default 3000-char continuous chunker bleeds across sections
    # and splits the IoC table, while section-aware chunking keeps every table intact.
    extra_narrative = (
        "Operators maintained strict operational tempo across three consecutive business days. "
        "During day one they validated local firewall egress rules and enumerated browser profiles. "
        "During day two they transferred compressed configuration bundles to a staging share. "
        "During day three they conducted quiet verification checks before rotating staging domains. "
    ) * 5
    en_md_lines_padded.insert(12, extra_narrative)
    en_md_lines_padded.insert(13, "")
    # Add short technical detail padding so en_md_ioc_table straddles the 3000-char boundary.
    persistence_idx = next(i for i, ln in enumerate(en_md_lines_padded) if ln.startswith("### Persistence"))
    en_md_lines_padded.insert(
        persistence_idx + 3,
        "Additional registry checks confirm the fallback value targets the current user hive and "
        "avoids writing elevated system paths. " * 2,
    )
    en_md_lines_padded.insert(persistence_idx + 4, "")
    en_md_text = "\n".join(en_md_lines_padded)

    def _find_line(lines: Sequence[str], prefix: str) -> int:
        return next(i for i, ln in enumerate(lines) if ln.strip().startswith(prefix))

    en_t1 = _find_line(en_md_lines_padded, "| Type |")
    en_t2 = _find_line(en_md_lines_padded, "| Control |")

    en_md_doc = DocumentFixture(
        doc_id="en_markdown_apt_report",
        title="Operation Amber Heron",
        language="en",
        raw_text=en_md_text,
        expected_sections=(
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "Operation Amber Heron"),
                "Operation Amber Heron",
                ("Operation Amber Heron",),
                SECTION_OTHER,
            ),
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "## Executive Summary"),
                "Executive Summary",
                ("Operation Amber Heron", "Executive Summary"),
                SECTION_SUMMARY,
            ),
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "## Attack Narrative"),
                "Attack Narrative",
                ("Operation Amber Heron", "Attack Narrative"),
                SECTION_NARRATIVE,
            ),
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "## Victimology"),
                "Victimology",
                ("Operation Amber Heron", "Victimology"),
                SECTION_VICTIMOLOGY,
            ),
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "## Technical Analysis"),
                "Technical Analysis",
                ("Operation Amber Heron", "Technical Analysis"),
                SECTION_TECHNICAL_ANALYSIS,
            ),
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "### C2 Protocol"),
                "C2 Protocol",
                ("Operation Amber Heron", "Technical Analysis", "C2 Protocol"),
                SECTION_TECHNICAL_ANALYSIS,
            ),
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "### Persistence"),
                "Persistence",
                ("Operation Amber Heron", "Technical Analysis", "Persistence"),
                SECTION_TECHNICAL_ANALYSIS,
            ),
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "## Indicators of Compromise"),
                "Indicators of Compromise",
                ("Operation Amber Heron", "Indicators of Compromise"),
                SECTION_INDICATORS,
            ),
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "## Detection and Remediation"),
                "Detection and Remediation",
                ("Operation Amber Heron", "Detection and Remediation"),
                SECTION_DETECTION_REMEDIATION,
            ),
            ExpectedSectionGold(
                _find_line(en_md_lines_padded, "## References"),
                "References",
                ("Operation Amber Heron", "References"),
                SECTION_REFERENCES,
            ),
        ),
        expected_tables=(
            ExpectedTableGold("en_md_ioc_table", en_t1, tuple(range(en_t1 + 2, en_t1 + 10))),
            ExpectedTableGold("en_md_controls_table", en_t2, tuple(range(en_t2 + 2, en_t2 + 5))),
        ),
        layout_pages=(
            LayoutPageFixture(
                page_number=1,
                reading_order_gold=(
                    "Executive Summary paragraph",
                    "Attack Narrative left column",
                    "Victimology callout box",
                    "Technical Analysis body",
                ),
                pdfplumber_blocks=(
                    "Executive Summary paragraph",
                    "Victimology callout box",
                    "Attack Narrative left column",
                    "Technical Analysis body",
                ),
                docling_blocks=(
                    "Executive Summary paragraph",
                    "Attack Narrative left column",
                    "Victimology callout box",
                    "Technical Analysis body",
                ),
                wrapped_tables_gold=(
                    "192.0.2.10 primary c2 relay node",
                    "relay-alpha.example https beacon endpoint",
                    "staging-beta.example payload delivery host",
                ),
                pdfplumber_tables=(
                    "192.0.2.10 primary",
                    "relay-alpha.example https beacon endpoint",
                    "staging-beta.example payload",
                ),
                docling_tables=(
                    "192.0.2.10 primary c2 relay node",
                    "relay-alpha.example https beacon endpoint",
                    "staging-beta.example payload delivery host",
                ),
                gold_headings=("Executive Summary", "Attack Narrative", "Victimology", "Technical Analysis"),
                pdfplumber_headings=("Executive Summary", "Technical Analysis"),
                docling_headings=("Executive Summary", "Attack Narrative", "Victimology", "Technical Analysis"),
            ),
        ),
    )

    # 2. French numbered + uppercase advisory
    fr_padding = (
        "Les opérateurs ont procédé par étapes successives afin de limiter la visibilité sur les journaux "
        "système et les sondes réseau. Les connexions sortantes utilisaient des fenêtres horaires régulières "
        "avec des requêtes HTTPS imitant des mises à jour logicielles légitimes. "
    ) * 5
    fr_lines = [
        "1. Résumé exécutif",
        "",
        "Ce bulletin décrit une campagne d'intrusion attribuée au groupe fictif Faucon Ardoise. "
        "Les analystes ont observé un chargeur modulaire ciblant des opérateurs industriels francophones.",
        "",
        "2. Analyse technique",
        "",
        fr_padding,
        "",
        "2.1 Protocole C2",
        "",
        "Le composant réseau transmet des balises chiffrées vers des relais distants sur le port 443 "
        "à intervalles réguliers. Chaque réponse déclenche un module mémoire dédié.",
        "",
        "3. Victimologie",
        "",
        "Les secteurs touchés comprennent l'énergie, le transport ferroviaire et la sous-traitance mécanique. "
        "Les entités victimes citées dans ce rapport ne constituent pas des indicateurs malveillants.",
        "",
        "4. Indicateurs de compromission",
        "",
        "| Type | Valeur | Description |",
        "|---|---|---|",
        f"| ipv4 | 192.0.2.{octets[3]} | Relais principal C2 |",
        f"| ipv4 | 198.51.100.{octets[4]} | Serveur de rebond secondaire |",
        "| domain | portail-fictif.example | Domaine de commande |",
        "| domain | depot-maj.example | Hébergement de charge utile |",
        "",
        "5. Détection et remédiation",
        "",
        "Déployer des règles de surveillance sur les tâches planifiées inhabituelles, bloquer les adresses "
        "de test listées ci-dessus et révoquer les jetons d'authentification exposés.",
        "",
        "RÉFÉRENCES",
        "",
        "- Bulletin interne CERT-SYN-2026-09, https://cert-fr.example/syn-2026-09",
        "- Fiche technique partenaire FT-12, https://partenaire.example/ft-12",
    ]
    fr_text = "\n".join(fr_lines)
    fr_t1 = _find_line(fr_lines, "| Type |")

    fr_doc = DocumentFixture(
        doc_id="fr_numbered_advisory",
        title="Campagne Faucon Ardoise",
        language="fr",
        raw_text=fr_text,
        expected_sections=(
            ExpectedSectionGold(
                _find_line(fr_lines, "1. Résumé exécutif"),
                "Résumé exécutif",
                ("Résumé exécutif",),
                SECTION_SUMMARY,
            ),
            ExpectedSectionGold(
                _find_line(fr_lines, "2. Analyse technique"),
                "Analyse technique",
                ("Analyse technique",),
                SECTION_TECHNICAL_ANALYSIS,
            ),
            ExpectedSectionGold(
                _find_line(fr_lines, "2.1 Protocole C2"),
                "Protocole C2",
                ("Analyse technique", "Protocole C2"),
                SECTION_TECHNICAL_ANALYSIS,
            ),
            ExpectedSectionGold(
                _find_line(fr_lines, "3. Victimologie"),
                "Victimologie",
                ("Victimologie",),
                SECTION_VICTIMOLOGY,
            ),
            ExpectedSectionGold(
                _find_line(fr_lines, "4. Indicateurs de compromission"),
                "Indicateurs de compromission",
                ("Indicateurs de compromission",),
                SECTION_INDICATORS,
            ),
            ExpectedSectionGold(
                _find_line(fr_lines, "5. Détection et remédiation"),
                "Détection et remédiation",
                ("Détection et remédiation",),
                SECTION_DETECTION_REMEDIATION,
            ),
            ExpectedSectionGold(
                _find_line(fr_lines, "RÉFÉRENCES"),
                "RÉFÉRENCES",
                ("RÉFÉRENCES",),
                SECTION_REFERENCES,
            ),
        ),
        expected_tables=(
            ExpectedTableGold("fr_ioc_table", fr_t1, tuple(range(fr_t1 + 2, fr_t1 + 6))),
        ),
        layout_pages=(
            LayoutPageFixture(
                page_number=2,
                reading_order_gold=(
                    "Analyse technique intro",
                    "Protocole C2 subsection",
                    "Victimologie sidebar",
                    "Indicateurs table",
                ),
                pdfplumber_blocks=(
                    "Analyse technique intro",
                    "Indicateurs table",
                    "Victimologie sidebar",
                    "Protocole C2 subsection",
                ),
                docling_blocks=(
                    "Analyse technique intro",
                    "Protocole C2 subsection",
                    "Victimologie sidebar",
                    "Indicateurs table",
                ),
                wrapped_tables_gold=(
                    "192.0.2.15 relais principal c2",
                    "portail-fictif.example domaine de commande",
                    "depot-maj.example hebergement de charge utile",
                ),
                pdfplumber_tables=(
                    "192.0.2.15 relais",
                    "portail-fictif.example domaine",
                    "depot-maj.example hebergement de charge utile",
                ),
                docling_tables=(
                    "192.0.2.15 relais principal c2",
                    "portail-fictif.example domaine de commande",
                    "depot-maj.example hebergement de charge utile",
                ),
                gold_headings=("Analyse technique", "Protocole C2", "Victimologie", "Indicateurs de compromission"),
                pdfplumber_headings=("Analyse technique", "Indicateurs de compromission"),
                docling_headings=("Analyse technique", "Protocole C2", "Victimologie", "Indicateurs de compromission"),
            ),
        ),
    )

    # 3. English HTML-tagged capture report
    html_lines = [
        "<h1>Silver Finch Intrusion Note</h1>",
        "",
        "<h2>Overview</h2>",
        "",
        "This synthetic HTML capture summarizes credential-relay activity attributed to Silver Finch. "
        "The intrusion relied on valid remote access accounts and short-lived reverse proxy tunnels.",
        "",
        "<h2>Campaign Timeline</h2>",
        "",
        "Activity began on 12 October with reconnaissance queries against public identity endpoints. "
        "Within forty-eight hours, operators authenticated via compromised tokens and exported mail metadata.",
        "",
        "<h2>Technical Details</h2>",
        "",
        "The proxy binary reads an embedded JSON profile specifying upstream relay addresses and TLS "
        "pinning parameters before opening outbound multiplexed streams.",
        "",
        "<h3>Payload Delivery</h3>",
        "",
        "Payloads were served exclusively over ephemeral endpoints configured to reject scanner user agents.",
        "",
        "<h2>Appendix: Indicators</h2>",
        "",
        "| Type | Value | Context |",
        "|---|---|---|",
        f"| ipv4 | 203.0.113.{octets[5]} | Reverse proxy listener |",
        "| domain | finch-relay.example | Multiplexed tunnel host |",
        "| domain | finch-drop.example | Ephemeral payload endpoint |",
        "",
        "<h2>Mitigations</h2>",
        "",
        "Enforce phishing-resistant multi-factor authentication and revoke stale refresh tokens. "
        "Review proxy egress logs for repeated long-lived TLS sessions to unknown domains.",
        "",
        "<h2>Bibliography</h2>",
        "",
        "Silver Finch Notes v1, https://html-ref.example/silver-finch",
    ]
    html_text = "\n".join(html_lines)
    html_t1 = _find_line(html_lines, "| Type |")

    html_doc = DocumentFixture(
        doc_id="en_html_capture_report",
        title="Silver Finch Intrusion Note",
        language="en",
        raw_text=html_text,
        expected_sections=(
            ExpectedSectionGold(
                _find_line(html_lines, "<h1>Silver Finch Intrusion Note</h1>"),
                "Silver Finch Intrusion Note",
                ("Silver Finch Intrusion Note",),
                SECTION_OTHER,
            ),
            ExpectedSectionGold(
                _find_line(html_lines, "<h2>Overview</h2>"),
                "Overview",
                ("Silver Finch Intrusion Note", "Overview"),
                SECTION_SUMMARY,
            ),
            ExpectedSectionGold(
                _find_line(html_lines, "<h2>Campaign Timeline</h2>"),
                "Campaign Timeline",
                ("Silver Finch Intrusion Note", "Campaign Timeline"),
                SECTION_NARRATIVE,
            ),
            ExpectedSectionGold(
                _find_line(html_lines, "<h2>Technical Details</h2>"),
                "Technical Details",
                ("Silver Finch Intrusion Note", "Technical Details"),
                SECTION_TECHNICAL_ANALYSIS,
            ),
            ExpectedSectionGold(
                _find_line(html_lines, "<h3>Payload Delivery</h3>"),
                "Payload Delivery",
                ("Silver Finch Intrusion Note", "Technical Details", "Payload Delivery"),
                SECTION_TECHNICAL_ANALYSIS,
            ),
            ExpectedSectionGold(
                _find_line(html_lines, "<h2>Appendix: Indicators</h2>"),
                "Appendix: Indicators",
                ("Silver Finch Intrusion Note", "Appendix: Indicators"),
                SECTION_INDICATORS,
            ),
            ExpectedSectionGold(
                _find_line(html_lines, "<h2>Mitigations</h2>"),
                "Mitigations",
                ("Silver Finch Intrusion Note", "Mitigations"),
                SECTION_DETECTION_REMEDIATION,
            ),
            ExpectedSectionGold(
                _find_line(html_lines, "<h2>Bibliography</h2>"),
                "Bibliography",
                ("Silver Finch Intrusion Note", "Bibliography"),
                SECTION_REFERENCES,
            ),
        ),
        expected_tables=(
            ExpectedTableGold("html_ioc_table", html_t1, tuple(range(html_t1 + 2, html_t1 + 5))),
        ),
    )

    # 4. Simulated PDF font-size metadata report
    font_lines = [
        "Quarterly Threat Brief: Quiet Osprey",
        "",
        "Executive Summary",
        "",
        "Quiet Osprey targeted engineering firms using trojanized build utilities delivered through "
        "compromised mirror packages.",
        "",
        "Targeted Sectors",
        "",
        "Impacted industries include aerospace suppliers, semiconductor tooling vendors, and maritime "
        "control integrators.",
        "",
        "Technical Analysis",
        "",
        "The modified build plugin invokes a detached child process that establishes encrypted egress.",
        "",
        "Defense Evasion",
        "",
        "Strings are decrypted lazily on the stack and cleared immediately after socket initialization.",
        "",
        "Indicators",
        "",
        f"Observed staging host: 192.0.2.{octets[6]} and mirror-edge.example",
        "",
        "References",
        "",
        "Internal Archive Ref-404, https://archive-ref.example/404",
    ]
    font_text = "\n".join(font_lines)
    font_meta = (
        FontSpanMetadata(_find_line(font_lines, "Quarterly Threat Brief"), 16.0, is_bold=True, body_font_size_pt=10.0),
        FontSpanMetadata(_find_line(font_lines, "Executive Summary"), 13.0, is_bold=True, body_font_size_pt=10.0),
        FontSpanMetadata(_find_line(font_lines, "Targeted Sectors"), 13.0, is_bold=True, body_font_size_pt=10.0),
        FontSpanMetadata(_find_line(font_lines, "Technical Analysis"), 13.0, is_bold=True, body_font_size_pt=10.0),
        FontSpanMetadata(_find_line(font_lines, "Defense Evasion"), 11.5, is_bold=True, body_font_size_pt=10.0),
        FontSpanMetadata(_find_line(font_lines, "Indicators"), 13.0, is_bold=True, body_font_size_pt=10.0),
        FontSpanMetadata(_find_line(font_lines, "References"), 13.0, is_bold=True, body_font_size_pt=10.0),
    )

    font_doc = DocumentFixture(
        doc_id="en_pdf_font_metadata_report",
        title="Quarterly Threat Brief: Quiet Osprey",
        language="en",
        raw_text=font_text,
        font_metadata=font_meta,
        expected_sections=(
            ExpectedSectionGold(
                _find_line(font_lines, "Quarterly Threat Brief"),
                "Quarterly Threat Brief: Quiet Osprey",
                ("Quarterly Threat Brief: Quiet Osprey",),
                SECTION_OTHER,
            ),
            ExpectedSectionGold(
                _find_line(font_lines, "Executive Summary"),
                "Executive Summary",
                ("Quarterly Threat Brief: Quiet Osprey", "Executive Summary"),
                SECTION_SUMMARY,
            ),
            ExpectedSectionGold(
                _find_line(font_lines, "Targeted Sectors"),
                "Targeted Sectors",
                ("Quarterly Threat Brief: Quiet Osprey", "Targeted Sectors"),
                SECTION_VICTIMOLOGY,
            ),
            ExpectedSectionGold(
                _find_line(font_lines, "Technical Analysis"),
                "Technical Analysis",
                ("Quarterly Threat Brief: Quiet Osprey", "Technical Analysis"),
                SECTION_TECHNICAL_ANALYSIS,
            ),
            ExpectedSectionGold(
                _find_line(font_lines, "Defense Evasion"),
                "Defense Evasion",
                ("Quarterly Threat Brief: Quiet Osprey", "Technical Analysis", "Defense Evasion"),
                SECTION_TECHNICAL_ANALYSIS,
            ),
            ExpectedSectionGold(
                _find_line(font_lines, "Indicators"),
                "Indicators",
                ("Quarterly Threat Brief: Quiet Osprey", "Indicators"),
                SECTION_INDICATORS,
            ),
            ExpectedSectionGold(
                _find_line(font_lines, "References"),
                "References",
                ("Quarterly Threat Brief: Quiet Osprey", "References"),
                SECTION_REFERENCES,
            ),
        ),
        layout_pages=(
            LayoutPageFixture(
                page_number=1,
                reading_order_gold=(
                    "Title banner",
                    "Executive Summary",
                    "Targeted Sectors",
                    "Technical Analysis",
                ),
                pdfplumber_blocks=(
                    "Title banner",
                    "Executive Summary",
                    "Targeted Sectors",
                    "Technical Analysis",
                ),
                docling_blocks=(
                    "Title banner",
                    "Executive Summary",
                    "Targeted Sectors",
                    "Technical Analysis",
                ),
                wrapped_tables_gold=("192.0.2.20 mirror-edge.example",),
                pdfplumber_tables=("192.0.2.20 mirror-edge.example",),
                docling_tables=("192.0.2.20 mirror-edge.example",),
                gold_headings=("Executive Summary", "Targeted Sectors", "Technical Analysis", "Defense Evasion"),
                pdfplumber_headings=("Executive Summary", "Technical Analysis"),
                docling_headings=("Executive Summary", "Targeted Sectors", "Technical Analysis", "Defense Evasion"),
            ),
        ),
    )

    return (en_md_doc, fr_doc, html_doc, font_doc)


def load_input_json(path: Path) -> tuple[tuple[DocumentFixture, ...], dict[str, Any]]:
    """Load and validate an offline JSON document fixture payload."""
    if not path.is_file():
        raise ValueError(f"Input file not found: {path}")
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} byte limit.")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON input in {path}: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Input JSON root must be an object.")
    raw_docs = payload.get("documents")
    if not isinstance(raw_docs, list) or not raw_docs:
        raise ValueError("Input JSON must contain a non-empty 'documents' list.")

    options: dict[str, Any] = {}
    for key in ("seed", "max_chars", "overlap"):
        if key in payload:
            if not _is_real_int(payload[key]):
                raise ValueError(f"'{key}' must be an integer.")
            options[key] = payload[key]

    docs: list[DocumentFixture] = []
    for idx, item in enumerate(raw_docs):
        if not isinstance(item, dict):
            raise ValueError(f"documents[{idx}] must be an object.")
        font_raw = item.get("font_metadata", [])
        if not isinstance(font_raw, list):
            raise ValueError(f"documents[{idx}].font_metadata must be a list.")
        font_meta = tuple(
            FontSpanMetadata(
                line_index=entry["line_index"],
                font_size_pt=entry["font_size_pt"],
                is_bold=entry.get("is_bold", False),
                body_font_size_pt=entry.get("body_font_size_pt", 10.0),
            )
            for entry in font_raw
        )

        exp_sec_raw = item.get("expected_sections", [])
        if not isinstance(exp_sec_raw, list):
            raise ValueError(f"documents[{idx}].expected_sections must be a list.")
        expected_sections = tuple(
            ExpectedSectionGold(
                line_index=entry["line_index"],
                heading_text=entry["heading_text"],
                heading_path=tuple(entry["heading_path"]),
                section_type=entry["section_type"],
            )
            for entry in exp_sec_raw
        )

        exp_tbl_raw = item.get("expected_tables", [])
        if not isinstance(exp_tbl_raw, list):
            raise ValueError(f"documents[{idx}].expected_tables must be a list.")
        expected_tables = tuple(
            ExpectedTableGold(
                table_id=entry["table_id"],
                header_line=entry["header_line"],
                row_lines=tuple(entry["row_lines"]),
            )
            for entry in exp_tbl_raw
        )

        pages_raw = item.get("layout_pages", [])
        if not isinstance(pages_raw, list):
            raise ValueError(f"documents[{idx}].layout_pages must be a list.")
        layout_pages = tuple(
            LayoutPageFixture(
                page_number=entry["page_number"],
                reading_order_gold=tuple(entry["reading_order_gold"]),
                pdfplumber_blocks=tuple(entry["pdfplumber_blocks"]),
                docling_blocks=tuple(entry["docling_blocks"]),
                wrapped_tables_gold=tuple(entry["wrapped_tables_gold"]),
                pdfplumber_tables=tuple(entry["pdfplumber_tables"]),
                docling_tables=tuple(entry["docling_tables"]),
                gold_headings=tuple(entry["gold_headings"]),
                pdfplumber_headings=tuple(entry["pdfplumber_headings"]),
                docling_headings=tuple(entry["docling_headings"]),
            )
            for entry in pages_raw
        )

        docs.append(
            DocumentFixture(
                doc_id=_require_nonempty_str(item.get("doc_id"), f"documents[{idx}].doc_id"),
                title=_require_nonempty_str(item.get("title"), f"documents[{idx}].title"),
                language=item.get("language", "en"),
                raw_text=_require_nonempty_str(item.get("raw_text"), f"documents[{idx}].raw_text"),
                font_metadata=font_meta,
                expected_sections=expected_sections,
                expected_tables=expected_tables,
                layout_pages=layout_pages,
                split=item.get("split", "replay"),
            )
        )

    return tuple(docs), options


def _fmt_metric(value: float | None) -> str:
    """Format an optional metric value cleanly for Markdown tables."""
    return "n/a" if value is None else f"{value:.4f}"


def render_markdown_report(result: DocStructureEvalResult) -> str:
    """Render a concise Markdown summary report of the #965 evaluation."""
    cont = result.continuous_aggregate
    sec = result.section_aware_aggregate
    cls = result.section_classification

    lines: list[str] = [
        "# Document Structure and Section-Aware Chunking Evaluation (#965)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Source:** `{result.source}`",
        f"- **Real LLM executed:** `{result.real_llm_executed}`",
        f"- **Real PDF reader executed:** `{result.real_pdf_reader_executed}`",
        f"- **Seed:** `{result.seed}`",
        f"- **Chunk config:** `max_chars={result.max_chars}`, `overlap={result.overlap}`",
        "",
        "## Heading path and section classification",
        "",
        (
            f"- **Heading-path accuracy:** `{result.heading_path_matches}/{result.gold_heading_count}` "
            f"(`{_fmt_metric(result.heading_path_accuracy)}`)"
        ),
        (
            f"- **Section micro P/R/F1:** `{_fmt_metric(cls.micro_precision)}` / "
            f"`{_fmt_metric(cls.micro_recall)}` / `{_fmt_metric(cls.micro_f1)}` (support={cls.support})"
        ),
        (
            f"- **Section macro P/R/F1:** `{_fmt_metric(cls.macro_precision)}` / "
            f"`{_fmt_metric(cls.macro_recall)}` / `{_fmt_metric(cls.macro_f1)}`"
        ),
        "",
        "| Section type | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for entry in cls.per_class:
        lines.append(
            f"| `{entry.section_type}` | {entry.tp} | {entry.fp} | {entry.fn} | "
            f"{_fmt_metric(entry.precision)} | {_fmt_metric(entry.recall)} | {_fmt_metric(entry.f1)} |"
        )

    role_json = json.dumps(sec.ioc_role_signal_counts_958, sort_keys=True)
    cited_json = json.dumps(sec.cited_entity_signal_counts_952, sort_keys=True)
    lines.extend(
        [
            "",
            "## Chunking comparison",
            "",
            (
                "| Strategy | Chunks | Emitted LLM | Skipped Refs (#971) | Bleed Chunks | "
                "Bleed Rate | Tables | Split Tables | Table Split Rate | Heading Path Coverage |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            (
                f"| `{cont.strategy}` | {cont.chunk_count} | {cont.emitted_llm_chunks} | "
                f"{cont.skipped_reference_chunks} | {cont.cross_section_bleed_count} | "
                f"{_fmt_metric(cont.cross_section_bleed_rate)} | {cont.table_count} | "
                f"{cont.table_split_count} | {_fmt_metric(cont.table_split_rate)} | "
                f"{_fmt_metric(cont.heading_path_coverage)} |"
            ),
            (
                f"| `{sec.strategy}` | {sec.chunk_count} | {sec.emitted_llm_chunks} | "
                f"{sec.skipped_reference_chunks} | {sec.cross_section_bleed_count} | "
                f"{_fmt_metric(sec.cross_section_bleed_rate)} | {sec.table_count} | "
                f"{sec.table_split_count} | {_fmt_metric(sec.table_split_rate)} | "
                f"{_fmt_metric(sec.heading_path_coverage)} |"
            ),
            "",
            f"- **Skipped-reference call savings (#971 hook):** `{_fmt_metric(result.skipped_reference_savings_rate)}`",
            f"- **Section-aware IoC role signals (#958):** `{role_json}`",
            f"- **Section-aware cited-entity signals (#952):** `{cited_json}`",
            "",
            "## Layout-reader comparison scaffold",
            "",
            (
                "| Reader | Pages | Order Inversions | Pairs | Inversion Rate | "
                "Wrapped Cell Recall | Heading Recall | Base Runtime | Air-Gap Ready |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---|---|",
        ]
    )
    for lr in result.layout_comparison:
        prof = lr.dependency_profile
        lines.append(
            f"| `{lr.reader}` | {lr.page_count} | {lr.reading_order_inversions} | "
            f"{lr.reading_order_pair_count} | {_fmt_metric(lr.reading_order_inversion_rate)} | "
            f"{_fmt_metric(lr.wrapped_table_cell_recall)} | {_fmt_metric(lr.heading_recall)} | "
            f"{'yes' if prof['installed_in_base_runtime'] else 'no'} | "
            f"{'yes' if prof['air_gap_ready'] else 'no'} |"
        )

    lines.extend(
        [
            "",
            "## Per-document summary",
            "",
            (
                "| Document | Lang | Gold Headings | Path Acc | Cont. Chunks | Cont. Bleed | "
                "Cont. Splits | Sec. Chunks | Sec. Skipped | Sec. Bleed | Sec. Splits |"
            ),
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for doc in result.documents:
        lines.append(
            f"| `{doc.doc_id}` | `{doc.language}` | {doc.gold_heading_count} | "
            f"{_fmt_metric(doc.heading_path_accuracy)} | {doc.continuous_metrics.chunk_count} | "
            f"{doc.continuous_metrics.cross_section_bleed_count} | {doc.continuous_metrics.table_split_count} | "
            f"{doc.section_aware_metrics.chunk_count} | {doc.section_aware_metrics.skipped_reference_chunks} | "
            f"{doc.section_aware_metrics.cross_section_bleed_count} | {doc.section_aware_metrics.table_split_count} |"
        )

    lines.extend(["", "## Limitations", ""])
    for item in result.limitations:
        lines.append(f"- {item}")

    return "\n".join(lines) + "\n"
