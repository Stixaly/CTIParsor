# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for GHSA advisories without CVEs (#1401).

Evaluates deterministic extraction, validation, provenance tracking, section
classification, explicit GHSA/CVE linking, enrichment-boundary gating, and
STIX 2.1 ``vulnerability`` candidate determinism without touching
``pipeline/*``, ``api/*``, ``frontend/``, or live defaults.

Design invariants:

- **Strict GHSA identifier syntax.** Matches only valid 3-group base-20 GitHub
  Security Advisory identifiers
  (``GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}``),
  normalizes case-insensitively to canonical uppercase, and preserves the exact
  written form, ``[start, end)`` span, and surrounding quote. Truncated,
  invalid-alphabet, overlong, and word-glued tokens are rejected.
- **Exact advisory hostname validation.** URLs (including defanged ``hxxp`` /
  ``hxxps`` and ``[.]`` forms) are parsed via :func:`urllib.parse.urlsplit`
  with exact hostname equality against ``github.com`` and ``api.github.com``.
  Lookalike or path-spoofed hosts are never accepted as advisory references.
- **Zero fabrication and zero network calls.** Pure standard library. Never
  invents a CVE identifier or NVD URL for a GHSA-only advisory, and never
  includes an advisory URL unless a validated URL appeared in the source text.
- **#1143 / Stage 2f enrichment boundary.** Every GHSA-only advisory is
  explicitly blocked from entering CVE enrichment
  (``send_to_cve_enrichment=False``); only valid CVE identifiers pass the gate.
- **Bibliography vs. report vulnerability.** Advisories cited solely in a
  reference or bibliography section are retained with
  ``section_role="bibliography"`` and ``emitted_as_report_vulnerability=False``.
- **Conservative explicit GHSA/CVE linking.** Links a GHSA and a CVE only when
  explicitly bound inside the same clause without contradiction. Adjacent
  distinct advisories stay separate, and contradictory mappings are kept
  separate and flagged for review.
- **Deterministic STIX 2.1 candidate IDs.** Computes OpenCTI-compatible UUIDv5
  ``vulnerability--...`` IDs (matching ``pipeline/stix_ids.py``) and checks
  exact ID stability across a second export pass and shuffled scenario order.
"""
from __future__ import annotations

import json
import random
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "ctiparsor-ghsa-advisory-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 1401
DEFAULT_REFERENCE_YEAR = 2026
MAX_INPUT_BYTES = 50 * 1024 * 1024

ARM_CVE_ONLY_BASELINE = "cve_only_baseline"
ARM_GHSA_AWARE = "ghsa_aware_eval"

ID_TYPE_GHSA = "ghsa"
ID_TYPE_CVE = "cve"

SOURCE_PROSE = "prose"
SOURCE_URL = "url"

SECTION_BODY = "body"
SECTION_BIBLIOGRAPHY = "bibliography"

LINK_EXPLICIT = "explicit_link"
LINK_AMBIGUOUS_ADJACENT = "ambiguous_adjacent"
LINK_CONTRADICTORY = "contradictory_mapping"

ADAPTER_GHSA_HOST_SET = frozenset({"github.com", "api.github.com"})
OASIS_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
FIRST_CVE_YEAR = 1999

_QUOTE_MAX = 300
_GHSA_BODY = "[23456789cfghjmpqrvwx]{4}"
_GHSA_PATTERN = re.compile(
    rf"GHSA-{_GHSA_BODY}-{_GHSA_BODY}-{_GHSA_BODY}",
    re.ASCII | re.IGNORECASE,
)
_GHSA_EXACT_PATTERN = re.compile(
    rf"^GHSA-{_GHSA_BODY}-{_GHSA_BODY}-{_GHSA_BODY}$",
    re.ASCII | re.IGNORECASE,
)

# Dash and zero-width variants mirrored from pipeline/stage2_extraction.py.
_CVE_DASH = "\\-\u2010-\u2015\u2212\ufe63\uff0d\u00ad"
_CVE_ZW = "\u200b\u200c\u200d\u2060\ufeff"
_CVE_PATTERN = re.compile(
    rf"CVE[{_CVE_ZW}]*[{_CVE_DASH}][{_CVE_ZW}]*[0-9]{{4}}"
    rf"[{_CVE_ZW}]*[{_CVE_DASH}][{_CVE_ZW}]*[0-9]{{4,12}}",
    re.IGNORECASE,
)
_CVE_ZW_PATTERN = re.compile(f"[{_CVE_ZW}]")
_CVE_DASH_PATTERN = re.compile(f"[{_CVE_DASH}]")

# Matches HTTP(S) and defanged hxxp(s) URLs in report text.
_URL_CANDIDATE_PATTERN = re.compile(
    r"(?:hxxps?|https?)://(?:(?:\[\.\]|\(\.\))|[^\s<>\"'`)\]])+",
    re.IGNORECASE,
)
_TRAILING_URL_PUNCT = ".,;:!?)]}'\""

_QUOTE_BREAK_PATTERN = re.compile(r"(?<=[.!?]) |\n")
_SENTENCE_SPLIT_PATTERN = re.compile(r"(?<=[.!?])\s+|\n+")
_CLAUSE_SPLIT_PATTERN = re.compile(
    r"\s*;\s*|\s+\|\s+|,?\s+(?:and\s+separately|et\s+s[eé]par[eé]ment)\s+|"
    r",\s+(?:while|whereas|separately|meanwhile|tandis\s+que|alors\s+que|"
    r"en\s+parall[eè]le)\s+",
    re.IGNORECASE,
)

_REPO_SEGMENT_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")

# Explicit non-binding / negation cues that prevent treating two IDs as a link.
_NEGATION_OR_DISPUTE_PATTERN = re.compile(
    r"\b(?:not|unrelated\s+to|distinct\s+from|separate\s+from|"
    r"erroneously\s+linked\s+to|incorrectly\s+mapped\s+to|"
    r"does\s+not\s+correspond\s+to|different\s+from|"
    r"ne\s+correspond\s+pas\s+[aà]|distinct\s+de|"
    r"sans\s+lien\s+avec|erron[eé]ment\s+associ[eé])\b",
    re.IGNORECASE,
)
_NON_BINDING_CONJUNCTION_PATTERN = re.compile(
    r"\b(?:separately|as\s+well\s+as|and\s+also|in\s+addition|"
    r"alongside|another|different|distinct|"
    r"s[eé]par[eé]ment|et\s+[eé]galement|ainsi\s+que|un\s+autre)\b",
    re.IGNORECASE,
)
_EXPLICIT_BINDING_VERBS_PATTERN = re.compile(
    r"(?:\b(?:tracked\s+as|assigned(?:\s+as)?|also\s+known\s+as|aka|"
    r"alias\s+(?:of|for)|mapped\s+to|corresponds\s+to|published\s+as|"
    r"same\s+vulnerability\s+as|linked\s+to|paired\s+with|"
    r"suivi\s+sous|identifi[eé]\s+sous|associ[eé]\s+[aà]|"
    r"correspond\s+[aà]|publi[eé]\s+sous|m[eê]me\s+vuln[eé]rabilit[eé]\s+que|"
    r"r[eé]f[eé]renc[eé]\s+sous|alias\s+de)\b|=)",
    re.IGNORECASE,
)
_ADJACENT_PAIR_PATTERN_TEMPLATE = (
    r"{first}\s*(?:\(\s*{second}\s*\)|\[\s*{second}\s*\]|/\s*{second}|:\s*{second}|=\s*{second})"
)

_BIBLIOGRAPHY_HEADINGS = frozenset({
    "references",
    "bibliography",
    "notes",
    "sources",
    "further reading",
    "external links",
    "citations",
    "appendix: references",
    "références",
    "bibliographie",
    "liens externes",
    "annexe : références",
    "annexe: références",
})
_MARKDOWN_HEADING_PREFIX = re.compile(r"^\s*#{1,6}\s*")
_NUMBERED_HEADING_PREFIX = re.compile(r"^\s*\d+(?:\.\d+)*\.?\s+")
_FOOTNOTE_LINE_PATTERN = re.compile(r"^\s*\[\d+\]\s+")
_BODY_HEADING_KEYWORDS = frozenset({
    "summary",
    "overview",
    "impact",
    "findings",
    "technical details",
    "analysis",
    "remediation",
    "mitigation",
    "recommendations",
    "timeline",
    "résumé",
    "analyse",
    "détails techniques",
    "remédiation",
    "recommandations",
    "chronologie",
})


@dataclass(frozen=True)
class ParsedAdvisoryUrl:
    """Validated GitHub Security Advisory URL parsed with ``urlsplit``."""

    ghsa_id: str
    canonical_url: str
    original_url: str
    hostname: str
    defanged: bool
    span_start: int
    span_end: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the parsed advisory URL to a JSON-friendly dictionary."""
        return {
            "ghsa_id": self.ghsa_id,
            "canonical_url": self.canonical_url,
            "original_url": self.original_url,
            "hostname": self.hostname,
            "defanged": self.defanged,
            "span": [self.span_start, self.span_end],
        }


@dataclass(frozen=True)
class AdvisoryMention:
    """Single advisory identifier occurrence extracted with full provenance."""

    canonical_id: str
    id_type: str
    written_form: str
    span_start: int
    span_end: int
    quote: str
    source_kind: str
    section_role: str
    advisory_url: str | None
    original_url: str | None
    defanged: bool
    occurrence_index: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the mention to a JSON-friendly dictionary."""
        return {
            "canonical_id": self.canonical_id,
            "id_type": self.id_type,
            "written_form": self.written_form,
            "span": [self.span_start, self.span_end],
            "quote": self.quote,
            "source_kind": self.source_kind,
            "section_role": self.section_role,
            "advisory_url": self.advisory_url,
            "original_url": self.original_url,
            "defanged": self.defanged,
            "occurrence_index": self.occurrence_index,
        }


@dataclass(frozen=True)
class AdvisoryPairLink:
    """Assessment of a co-occurring GHSA and CVE identifier pair."""

    ghsa_id: str
    cve_id: str
    status: str
    evidence_quote: str
    clause_span: tuple[int, int]
    needs_review: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the link assessment to a JSON-friendly dictionary."""
        return {
            "ghsa_id": self.ghsa_id,
            "cve_id": self.cve_id,
            "status": self.status,
            "evidence_quote": self.evidence_quote,
            "clause_span": [self.clause_span[0], self.clause_span[1]],
            "needs_review": self.needs_review,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class EnrichmentGateDecision:
    """Boundary decision keeping GHSA-only items out of CVE enrichment (#1143)."""

    canonical_id: str
    id_type: str
    send_to_cve_enrichment: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the enrichment gate decision to a JSON-friendly dictionary."""
        return {
            "canonical_id": self.canonical_id,
            "id_type": self.id_type,
            "send_to_cve_enrichment": self.send_to_cve_enrichment,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class StixVulnerabilityCandidate:
    """Deterministic offline STIX 2.1 ``vulnerability`` candidate object."""

    stix_id: str
    name: str
    canonical_key: str
    advisory_type: str
    section_role: str
    emitted_as_report_vulnerability: bool
    external_references: tuple[dict[str, str], ...]
    source_quotes: tuple[str, ...]
    written_forms: tuple[str, ...]
    needs_review: bool
    review_reason: str | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the STIX candidate to a JSON-friendly dictionary."""
        return {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": self.stix_id,
            "name": self.name,
            "canonical_key": self.canonical_key,
            "advisory_type": self.advisory_type,
            "section_role": self.section_role,
            "emitted_as_report_vulnerability": self.emitted_as_report_vulnerability,
            "external_references": [dict(ref) for ref in self.external_references],
            "source_quotes": list(self.source_quotes),
            "written_forms": list(self.written_forms),
            "needs_review": self.needs_review,
            "review_reason": self.review_reason,
        }


@dataclass(frozen=True)
class ScenarioExpectation:
    """Gold expectations for a single offline evaluation scenario."""

    expected_ghsa_ids: tuple[str, ...] = ()
    expected_cve_ids: tuple[str, ...] = ()
    expected_rejected_tokens: tuple[str, ...] = ()
    expected_explicit_links: tuple[tuple[str, str], ...] = ()
    expected_ambiguous_pairs: tuple[tuple[str, str], ...] = ()
    expected_contradictory_pairs: tuple[tuple[str, str], ...] = ()
    expected_bibliography_only_ids: tuple[str, ...] = ()
    expected_report_vulnerability_ids: tuple[str, ...] = ()
    expected_cve_enrichment_ids: tuple[str, ...] = ()
    expected_url_sources: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scenario expectations to a JSON-friendly dictionary."""
        return {
            "expected_ghsa_ids": list(self.expected_ghsa_ids),
            "expected_cve_ids": list(self.expected_cve_ids),
            "expected_rejected_tokens": list(self.expected_rejected_tokens),
            "expected_explicit_links": [list(p) for p in self.expected_explicit_links],
            "expected_ambiguous_pairs": [list(p) for p in self.expected_ambiguous_pairs],
            "expected_contradictory_pairs": [list(p) for p in self.expected_contradictory_pairs],
            "expected_bibliography_only_ids": list(self.expected_bibliography_only_ids),
            "expected_report_vulnerability_ids": list(self.expected_report_vulnerability_ids),
            "expected_cve_enrichment_ids": list(self.expected_cve_enrichment_ids),
            "expected_url_sources": [list(p) for p in self.expected_url_sources],
        }


@dataclass(frozen=True)
class EvalScenario:
    """Single synthetic or replayed advisory evaluation scenario."""

    scenario_id: str
    category: str
    title: str
    text: str
    language: str
    expectations: ScenarioExpectation

    def to_dict(self) -> dict[str, Any]:
        """Serialize the evaluation scenario to a JSON-friendly dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "title": self.title,
            "text": self.text,
            "language": self.language,
            "expectations": self.expectations.to_dict(),
        }


@dataclass(frozen=True)
class ScenarioResult:
    """Detailed outcome of evaluating a single scenario."""

    scenario_id: str
    category: str
    title: str
    language: str
    mentions: tuple[AdvisoryMention, ...]
    parsed_urls: tuple[ParsedAdvisoryUrl, ...]
    rejected_urls: tuple[str, ...]
    links: tuple[AdvisoryPairLink, ...]
    enrichment_decisions: tuple[EnrichmentGateDecision, ...]
    stix_candidates: tuple[StixVulnerabilityCandidate, ...]
    baseline_cve_ids: tuple[str, ...]
    second_export_ids_match: bool
    extracted_ghsa_ids: tuple[str, ...]
    extracted_cve_ids: tuple[str, ...]
    report_vulnerability_ids: tuple[str, ...]
    bibliography_only_ids: tuple[str, ...]
    false_positive_rejected_tokens: tuple[str, ...]
    improper_merges: int
    fabricated_cves: int
    fabricated_nvd_links: int
    ghsa_sent_to_cve_enrichment: int
    invariants_ok: bool
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scenario result to a JSON-friendly dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "title": self.title,
            "language": self.language,
            "extracted_ghsa_ids": list(self.extracted_ghsa_ids),
            "extracted_cve_ids": list(self.extracted_cve_ids),
            "baseline_cve_ids": list(self.baseline_cve_ids),
            "report_vulnerability_ids": list(self.report_vulnerability_ids),
            "bibliography_only_ids": list(self.bibliography_only_ids),
            "parsed_urls": [u.to_dict() for u in self.parsed_urls],
            "rejected_urls": list(self.rejected_urls),
            "mentions": [m.to_dict() for m in self.mentions],
            "links": [lnk.to_dict() for lnk in self.links],
            "enrichment_decisions": [d.to_dict() for d in self.enrichment_decisions],
            "stix_candidates": [c.to_dict() for c in self.stix_candidates],
            "second_export_ids_match": self.second_export_ids_match,
            "false_positive_rejected_tokens": list(self.false_positive_rejected_tokens),
            "improper_merges": self.improper_merges,
            "fabricated_cves": self.fabricated_cves,
            "fabricated_nvd_links": self.fabricated_nvd_links,
            "ghsa_sent_to_cve_enrichment": self.ghsa_sent_to_cve_enrichment,
            "invariants_ok": self.invariants_ok,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class EvalMetrics:
    """Aggregate evaluation metrics across all evaluated scenarios."""

    identifier_precision: float
    identifier_recall: float
    identifier_f1: float
    ghsa_precision: float
    ghsa_recall: float
    ghsa_f1: float
    cve_precision: float
    cve_recall: float
    cve_f1: float
    baseline_identifier_precision: float
    baseline_identifier_recall: float
    baseline_identifier_f1: float
    total_mentions: int
    unique_identifiers: int
    duplicate_mentions: int
    duplicate_rate: float
    rejected_invalid_tokens: int
    false_positive_invalid_tokens: int
    url_host_validation_rejections: int
    improper_cve_ghsa_merge_count: int
    fabricated_cve_count: int
    fabricated_nvd_link_count: int
    ghsa_sent_to_cve_enrichment_count: int
    cve_baseline_expected: int
    cve_baseline_preserved: int
    cve_baseline_preservation_rate: float
    explicit_links_expected: int
    explicit_links_found: int
    explicit_link_accuracy: float
    ambiguous_expected: int
    ambiguous_kept_separate: int
    contradictory_expected: int
    contradictory_flagged_for_review: int
    bibliography_only_expected: int
    bibliography_only_separated: int
    stix_second_export_matches: int
    stix_second_export_total: int
    stix_id_stability_rate: float
    all_invariants_ok: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize the aggregate metrics to a JSON-friendly dictionary."""
        return {
            "identifier_precision": self.identifier_precision,
            "identifier_recall": self.identifier_recall,
            "identifier_f1": self.identifier_f1,
            "ghsa_precision": self.ghsa_precision,
            "ghsa_recall": self.ghsa_recall,
            "ghsa_f1": self.ghsa_f1,
            "cve_precision": self.cve_precision,
            "cve_recall": self.cve_recall,
            "cve_f1": self.cve_f1,
            "baseline_identifier_precision": self.baseline_identifier_precision,
            "baseline_identifier_recall": self.baseline_identifier_recall,
            "baseline_identifier_f1": self.baseline_identifier_f1,
            "total_mentions": self.total_mentions,
            "unique_identifiers": self.unique_identifiers,
            "duplicate_mentions": self.duplicate_mentions,
            "duplicate_rate": self.duplicate_rate,
            "rejected_invalid_tokens": self.rejected_invalid_tokens,
            "false_positive_invalid_tokens": self.false_positive_invalid_tokens,
            "url_host_validation_rejections": self.url_host_validation_rejections,
            "improper_cve_ghsa_merge_count": self.improper_cve_ghsa_merge_count,
            "fabricated_cve_count": self.fabricated_cve_count,
            "fabricated_nvd_link_count": self.fabricated_nvd_link_count,
            "ghsa_sent_to_cve_enrichment_count": self.ghsa_sent_to_cve_enrichment_count,
            "cve_baseline_expected": self.cve_baseline_expected,
            "cve_baseline_preserved": self.cve_baseline_preserved,
            "cve_baseline_preservation_rate": self.cve_baseline_preservation_rate,
            "explicit_links_expected": self.explicit_links_expected,
            "explicit_links_found": self.explicit_links_found,
            "explicit_link_accuracy": self.explicit_link_accuracy,
            "ambiguous_expected": self.ambiguous_expected,
            "ambiguous_kept_separate": self.ambiguous_kept_separate,
            "contradictory_expected": self.contradictory_expected,
            "contradictory_flagged_for_review": self.contradictory_flagged_for_review,
            "bibliography_only_expected": self.bibliography_only_expected,
            "bibliography_only_separated": self.bibliography_only_separated,
            "stix_second_export_matches": self.stix_second_export_matches,
            "stix_second_export_total": self.stix_second_export_total,
            "stix_id_stability_rate": self.stix_id_stability_rate,
            "all_invariants_ok": self.all_invariants_ok,
        }


@dataclass(frozen=True)
class EvaluationReport:
    """Complete offline evaluation report for issue #1401."""

    schema_version: str
    source: str
    seed: int
    reference_year: int
    network_calls_made: int
    real_llm_executed: bool
    scenario_count: int
    metrics: EvalMetrics
    order_stability_ok: bool
    baseline_comparison: dict[str, Any]
    scenarios: tuple[ScenarioResult, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-friendly dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "seed": self.seed,
            "reference_year": self.reference_year,
            "network_calls_made": self.network_calls_made,
            "real_llm_executed": self.real_llm_executed,
            "scenario_count": self.scenario_count,
            "order_stability_ok": self.order_stability_ok,
            "metrics": self.metrics.to_dict(),
            "baseline_comparison": dict(self.baseline_comparison),
            "scenarios": [s.to_dict() for s in self.scenarios],
        }


def is_valid_ghsa_id(value: str) -> bool:
    """Return ``True`` when ``value`` strictly matches GHSA base-20 syntax."""
    if not isinstance(value, str):
        return False
    return _GHSA_EXACT_PATTERN.match(value.strip()) is not None


def is_possible_cve_year(cve_id: str, reference_year: int = DEFAULT_REFERENCE_YEAR) -> bool:
    """Return ``True`` when a canonical CVE ID carries a plausible year (#1661)."""
    if len(cve_id) < 9 or not cve_id[4:8].isdigit():
        return False
    year = int(cve_id[4:8])
    return FIRST_CVE_YEAR <= year <= reference_year + 1


def deterministic_vulnerability_stix_id(name: str) -> str:
    """Compute an OpenCTI-compatible deterministic STIX 2.1 Vulnerability ID.

    Reproduces ``pipeline.stix_ids.named_object_id('vulnerability', name)``
    using pure standard library canonical JSON and UUIDv5 under OASIS namespace.
    """
    normalized = name.lower().strip()
    canonical_json = json.dumps(
        {"name": normalized},
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=True,
    )
    return f"vulnerability--{uuid.uuid5(OASIS_NAMESPACE, canonical_json)}"


def _is_glued_token(text: str, start: int, end: int) -> bool:
    """Check whether a matched identifier is glued to adjacent word/ID chars."""
    if start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"):
        return True
    if end < len(text) and (text[end].isalnum() or text[end] == "_"):
        return True
    if end + 1 < len(text) and text[end] == "-" and text[end + 1].isalnum():
        return True
    return False


def _is_glued_cve_token(text: str, start: int, end: int) -> bool:
    """Check whether a matched CVE identifier is glued to word or digit chars."""
    if start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"):
        return True
    if end < len(text) and (text[end].isalnum() or text[end] == "_"):
        return True
    return False


def _extract_quote(text: str, start: int, end: int) -> str:
    """Extract a bounded, whitespace-normalized sentence or line holding a span."""
    left = 0
    for match in _QUOTE_BREAK_PATTERN.finditer(text, 0, start):
        left = match.end()
    right = len(text)
    after = _QUOTE_BREAK_PATTERN.search(text, end)
    if after is not None:
        right = after.start()
    budget = max(0, _QUOTE_MAX - (end - start))
    before = budget // 2
    lo = max(left, start - before)
    hi = min(right, end + budget - before, lo + _QUOTE_MAX)
    return " ".join(text[lo:hi].split())


def _refang_url_candidate(raw_url: str) -> tuple[str, bool]:
    """Return a refanged URL copy for parsing only, plus whether it was defanged."""
    defanged = False
    candidate = raw_url
    lower_candidate = candidate.lower()
    if lower_candidate.startswith("hxxps://"):
        candidate = "https://" + candidate[8:]
        defanged = True
    elif lower_candidate.startswith("hxxp://"):
        candidate = "http://" + candidate[7:]
        defanged = True
    if "[.]" in candidate:
        candidate = candidate.replace("[.]", ".")
        defanged = True
    if "(.)" in candidate:
        candidate = candidate.replace("(.)", ".")
        defanged = True
    return candidate, defanged


def parse_github_advisory_url(
    raw_url: str,
    span_start: int = 0,
    span_end: int | None = None,
) -> ParsedAdvisoryUrl | None:
    """Validate and parse a GitHub Security Advisory URL using exact host checks.

    Uses :func:`urllib.parse.urlsplit` and exact hostname equality against
    ``github.com`` and ``api.github.com``. Never uses substring hostname checks.
    """
    if not isinstance(raw_url, str) or not raw_url:
        return None
    trimmed = raw_url.rstrip(_TRAILING_URL_PUNCT)
    if not trimmed:
        return None
    resolved_end = span_start + len(trimmed) if span_end is None else span_end

    candidate, defanged = _refang_url_candidate(trimmed)
    parts = urlsplit(candidate)
    if parts.scheme.lower() not in {"http", "https"}:
        return None

    hostname = (parts.hostname or "").lower().rstrip(".")
    if hostname not in ADAPTER_GHSA_HOST_SET:
        return None

    segments = [seg for seg in parts.path.split("/") if seg]
    ghsa_id: str | None = None
    canonical_path: str | None = None

    if hostname == "github.com":
        # /advisories/GHSA-...
        if len(segments) == 2 and segments[0].lower() == "advisories":
            if is_valid_ghsa_id(segments[1]):
                ghsa_id = segments[1].upper()
                canonical_path = f"/advisories/{ghsa_id}"
        # /<owner>/<repo>/security/advisories/GHSA-...
        elif (
            len(segments) == 5
            and segments[2].lower() == "security"
            and segments[3].lower() == "advisories"
            and _REPO_SEGMENT_PATTERN.match(segments[0]) is not None
            and _REPO_SEGMENT_PATTERN.match(segments[1]) is not None
        ):
            if is_valid_ghsa_id(segments[4]):
                ghsa_id = segments[4].upper()
                canonical_path = f"/{segments[0]}/{segments[1]}/security/advisories/{ghsa_id}"
    elif hostname == "api.github.com":
        # /advisories/GHSA-...
        if len(segments) == 2 and segments[0].lower() == "advisories":
            if is_valid_ghsa_id(segments[1]):
                ghsa_id = segments[1].upper()
                canonical_path = f"/advisories/{ghsa_id}"
        # /repos/<owner>/<repo>/security-advisories/GHSA-...
        elif (
            len(segments) == 5
            and segments[0].lower() == "repos"
            and segments[3].lower() == "security-advisories"
            and _REPO_SEGMENT_PATTERN.match(segments[1]) is not None
            and _REPO_SEGMENT_PATTERN.match(segments[2]) is not None
        ):
            if is_valid_ghsa_id(segments[4]):
                ghsa_id = segments[4].upper()
                canonical_path = f"/repos/{segments[1]}/{segments[2]}/security-advisories/{ghsa_id}"

    if ghsa_id is None or canonical_path is None:
        return None

    return ParsedAdvisoryUrl(
        ghsa_id=ghsa_id,
        canonical_url=f"https://{hostname}{canonical_path}",
        original_url=trimmed,
        hostname=hostname,
        defanged=defanged,
        span_start=span_start,
        span_end=resolved_end,
    )


def _classify_line_sections(text: str) -> list[tuple[int, int, str]]:
    """Map character ranges of ``text`` lines to ``body`` or ``bibliography``."""
    ranges: list[tuple[int, int, str]] = []
    current_role = SECTION_BODY
    offset = 0
    for raw_line in text.splitlines(keepends=True):
        line_start = offset
        line_end = offset + len(raw_line)
        offset = line_end

        stripped = raw_line.strip()
        if stripped:
            no_md = _MARKDOWN_HEADING_PREFIX.sub("", stripped)
            no_num = _NUMBERED_HEADING_PREFIX.sub("", no_md)
            heading_key = no_num.rstrip(":.").strip().lower()
            is_markdown_heading = stripped.startswith("#")
            is_short_label = len(stripped) <= 48 and stripped.endswith(":")
            if heading_key in _BIBLIOGRAPHY_HEADINGS and (
                is_markdown_heading or is_short_label or stripped.lower() == heading_key
            ):
                current_role = SECTION_BIBLIOGRAPHY
            elif current_role == SECTION_BIBLIOGRAPHY and is_markdown_heading and (
                heading_key in _BODY_HEADING_KEYWORDS or heading_key not in _BIBLIOGRAPHY_HEADINGS
            ):
                current_role = SECTION_BODY
            elif current_role == SECTION_BIBLIOGRAPHY and heading_key in _BODY_HEADING_KEYWORDS:
                current_role = SECTION_BODY

        line_role = current_role
        if current_role == SECTION_BIBLIOGRAPHY or _FOOTNOTE_LINE_PATTERN.match(raw_line):
            line_role = SECTION_BIBLIOGRAPHY
        ranges.append((line_start, line_end, line_role))
    if not ranges and text:
        ranges.append((0, len(text), SECTION_BODY))
    return ranges


def _section_for_offset(line_sections: Sequence[tuple[int, int, str]], pos: int) -> str:
    """Return the section role covering character offset ``pos``."""
    for start, end, role in line_sections:
        if start <= pos < end:
            return role
    return SECTION_BODY


def _span_overlaps(span_start: int, span_end: int, occupied: Sequence[tuple[int, int]]) -> bool:
    """Return ``True`` when ``[span_start, span_end)`` overlaps any occupied span."""
    return any(not (span_end <= occ_start or span_start >= occ_end) for occ_start, occ_end in occupied)


def _extract_advisory_urls(text: str) -> tuple[list[ParsedAdvisoryUrl], list[str], list[tuple[int, int]]]:
    """Scan ``text`` for validated GitHub advisory URLs and reject spoofed ones."""
    parsed_urls: list[ParsedAdvisoryUrl] = []
    rejected_urls: list[str] = []
    occupied_spans: list[tuple[int, int]] = []

    for match in _URL_CANDIDATE_PATTERN.finditer(text):
        raw_token = match.group(0).rstrip(_TRAILING_URL_PUNCT)
        if not raw_token:
            continue
        start = match.start()
        end = start + len(raw_token)
        parsed = parse_github_advisory_url(raw_token, span_start=start, span_end=end)
        if parsed is not None:
            parsed_urls.append(parsed)
            occupied_spans.append((start, end))
        else:
            # Record rejected URLs when they carry a GHSA-like string or try to spoof a GitHub path.
            candidate, _ = _refang_url_candidate(raw_token)
            url_parts = urlsplit(candidate)
            hostname = (url_parts.hostname or "").lower().rstrip(".")
            if "ghsa-" in raw_token.lower() or (
                hostname not in ADAPTER_GHSA_HOST_SET and "advisories" in url_parts.path.lower()
            ):
                rejected_urls.append(raw_token)
                occupied_spans.append((start, end))
    return parsed_urls, rejected_urls, occupied_spans


def extract_cves_baseline(
    text: str,
    reference_year: int = DEFAULT_REFERENCE_YEAR,
) -> list[str]:
    """Replicate the CVE-only extraction baseline from ``pipeline/stage2_extraction.py``."""
    seen: set[str] = set()
    ordered: list[str] = []
    for match in _CVE_PATTERN.finditer(text):
        if _is_glued_cve_token(text, match.start(), match.end()):
            continue
        normalized = _CVE_ZW_PATTERN.sub("", match.group(0))
        normalized = _CVE_DASH_PATTERN.sub("-", normalized).upper()
        if not is_possible_cve_year(normalized, reference_year=reference_year):
            continue
        if normalized not in seen:
            seen.add(normalized)
            ordered.append(normalized)
    return ordered


def extract_advisory_mentions(
    text: str,
    reference_year: int = DEFAULT_REFERENCE_YEAR,
) -> tuple[list[AdvisoryMention], list[ParsedAdvisoryUrl], list[str]]:
    """Extract all valid GHSA and CVE mentions with spans, quotes, and provenance."""
    line_sections = _classify_line_sections(text)
    parsed_urls, rejected_urls, occupied_url_spans = _extract_advisory_urls(text)
    raw_items: list[tuple[int, int, str, str, str, str, str | None, str | None, bool]] = []

    for parsed in parsed_urls:
        raw_items.append((
            parsed.span_start,
            parsed.span_end,
            parsed.ghsa_id,
            ID_TYPE_GHSA,
            parsed.original_url,
            SOURCE_URL,
            parsed.canonical_url,
            parsed.original_url,
            parsed.defanged,
        ))

    for match in _GHSA_PATTERN.finditer(text):
        start, end = match.span()
        if _span_overlaps(start, end, occupied_url_spans):
            continue
        if _is_glued_token(text, start, end):
            continue
        written = match.group(0)
        canonical = written.upper()
        raw_items.append((start, end, canonical, ID_TYPE_GHSA, written, SOURCE_PROSE, None, None, False))

    for match in _CVE_PATTERN.finditer(text):
        start, end = match.span()
        if _span_overlaps(start, end, occupied_url_spans):
            continue
        if _is_glued_cve_token(text, start, end):
            continue
        written = match.group(0)
        canonical = _CVE_DASH_PATTERN.sub("-", _CVE_ZW_PATTERN.sub("", written)).upper()
        if not is_possible_cve_year(canonical, reference_year=reference_year):
            continue
        raw_items.append((start, end, canonical, ID_TYPE_CVE, written, SOURCE_PROSE, None, None, False))

    raw_items.sort(key=lambda item: (item[0], item[1], item[2]))

    mentions: list[AdvisoryMention] = []
    for idx, item in enumerate(raw_items):
        start, end, canonical, id_type, written, source_kind, adv_url, orig_url, defanged = item
        mentions.append(
            AdvisoryMention(
                canonical_id=canonical,
                id_type=id_type,
                written_form=written,
                span_start=start,
                span_end=end,
                quote=_extract_quote(text, start, end),
                source_kind=source_kind,
                section_role=_section_for_offset(line_sections, start),
                advisory_url=adv_url,
                original_url=orig_url,
                defanged=defanged,
                occurrence_index=idx,
            )
        )
    return mentions, parsed_urls, rejected_urls


def _is_explicit_pair_binding(clause: str, ghsa_id: str, cve_id: str) -> bool:
    """Return ``True`` when ``clause`` explicitly binds ``ghsa_id`` and ``cve_id``."""
    esc_g = re.escape(ghsa_id)
    esc_c = re.escape(cve_id)
    # Compact parenthetical, bracketed, slash, colon, or equals pairing.
    if re.search(
        _ADJACENT_PAIR_PATTERN_TEMPLATE.format(first=esc_g, second=esc_c),
        clause,
        re.IGNORECASE,
    ) or re.search(
        _ADJACENT_PAIR_PATTERN_TEMPLATE.format(first=esc_c, second=esc_g),
        clause,
        re.IGNORECASE,
    ):
        return True
    if _EXPLICIT_BINDING_VERBS_PATTERN.search(clause):
        return True
    return False


def _split_clauses_with_spans(text: str) -> list[tuple[int, int, str]]:
    """Split ``text`` into sentence-level clauses while preserving character spans."""
    clauses: list[tuple[int, int, str]] = []
    sent_start = 0
    for sep in _SENTENCE_SPLIT_PATTERN.finditer(text):
        _append_subclauses(text, sent_start, sep.start(), clauses)
        sent_start = sep.end()
    _append_subclauses(text, sent_start, len(text), clauses)
    return clauses


def _append_subclauses(text: str, start: int, end: int, out: list[tuple[int, int, str]]) -> None:
    """Split a sentence slice ``text[start:end]`` on clause boundaries."""
    segment = text[start:end]
    if not segment.strip():
        return
    sub_start = 0
    for sep in _CLAUSE_SPLIT_PATTERN.finditer(segment):
        piece = segment[sub_start:sep.start()]
        if piece.strip():
            out.append((start + sub_start, start + sep.start(), " ".join(piece.split())))
        sub_start = sep.end()
    tail = segment[sub_start:]
    if tail.strip():
        out.append((start + sub_start, end, " ".join(tail.split())))


def analyze_advisory_links(
    text: str,
    mentions: Sequence[AdvisoryMention],
) -> list[AdvisoryPairLink]:
    """Classify GHSA/CVE co-occurrences as explicit, ambiguous, or contradictory.

    Never cross-links distinct adjacent advisories, and flags conflicting
    mappings (one GHSA mapped to multiple CVEs, one CVE mapped to multiple
    GHSAs, or negated bindings) for human review instead of merging them.
    """
    candidates: list[AdvisoryPairLink] = []
    seen_explicit: set[tuple[str, str]] = set()
    seen_ambiguous: set[tuple[str, str]] = set()
    seen_disputed: set[tuple[str, str]] = set()

    # Clause-level inspection.
    for c_start, c_end, clause_text in _split_clauses_with_spans(text):
        clause_mentions = [
            m for m in mentions if c_start <= m.span_start and m.span_end <= c_end
        ]
        ghsas = sorted({m.canonical_id for m in clause_mentions if m.id_type == ID_TYPE_GHSA})
        cves = sorted({m.canonical_id for m in clause_mentions if m.id_type == ID_TYPE_CVE})
        if not ghsas or not cves:
            continue

        if _NEGATION_OR_DISPUTE_PATTERN.search(clause_text):
            for gid in ghsas:
                for cid in cves:
                    key = (gid, cid)
                    if key not in seen_disputed:
                        seen_disputed.add(key)
                        candidates.append(
                            AdvisoryPairLink(
                                ghsa_id=gid,
                                cve_id=cid,
                                status=LINK_CONTRADICTORY,
                                evidence_quote=clause_text[:_QUOTE_MAX],
                                clause_span=(c_start, c_end),
                                needs_review=True,
                                reason="explicit_negation_or_dispute_cue",
                            )
                        )
            continue

        if len(ghsas) == 1 and len(cves) == 1:
            gid, cid = ghsas[0], cves[0]
            if (
                not _NON_BINDING_CONJUNCTION_PATTERN.search(clause_text)
                and _is_explicit_pair_binding(clause_text, gid, cid)
            ):
                key = (gid, cid)
                if key not in seen_explicit:
                    seen_explicit.add(key)
                    candidates.append(
                        AdvisoryPairLink(
                            ghsa_id=gid,
                            cve_id=cid,
                            status=LINK_EXPLICIT,
                            evidence_quote=clause_text[:_QUOTE_MAX],
                            clause_span=(c_start, c_end),
                            needs_review=False,
                            reason="explicit_same_clause_binding",
                        )
                    )
            else:
                key = (gid, cid)
                if key not in seen_ambiguous:
                    seen_ambiguous.add(key)
                    candidates.append(
                        AdvisoryPairLink(
                            ghsa_id=gid,
                            cve_id=cid,
                            status=LINK_AMBIGUOUS_ADJACENT,
                            evidence_quote=clause_text[:_QUOTE_MAX],
                            clause_span=(c_start, c_end),
                            needs_review=True,
                            reason="same_clause_without_explicit_binding",
                        )
                    )
        else:
            # Multiple GHSAs or CVEs inside the same clause: refuse blanket cross-linking.
            for gid in ghsas:
                for cid in cves:
                    key = (gid, cid)
                    if key not in seen_ambiguous:
                        seen_ambiguous.add(key)
                        candidates.append(
                            AdvisoryPairLink(
                                ghsa_id=gid,
                                cve_id=cid,
                                status=LINK_AMBIGUOUS_ADJACENT,
                                evidence_quote=clause_text[:_QUOTE_MAX],
                                clause_span=(c_start, c_end),
                                needs_review=True,
                                reason="multi_advisory_clause_kept_separate",
                            )
                        )

    # Sentence-level adjacent distinct advisories split by clause markers.
    s_start = 0
    sentence_spans: list[tuple[int, int]] = []
    for sep in _SENTENCE_SPLIT_PATTERN.finditer(text):
        sentence_spans.append((s_start, sep.start()))
        s_start = sep.end()
    sentence_spans.append((s_start, len(text)))

    for sent_lo, sent_hi in sentence_spans:
        sent_mentions = [m for m in mentions if sent_lo <= m.span_start and m.span_end <= sent_hi]
        ghsas = sorted({m.canonical_id for m in sent_mentions if m.id_type == ID_TYPE_GHSA})
        cves = sorted({m.canonical_id for m in sent_mentions if m.id_type == ID_TYPE_CVE})
        if not ghsas or not cves:
            continue
        sent_quote = " ".join(text[sent_lo:sent_hi].split())[:_QUOTE_MAX]
        for gid in ghsas:
            for cid in cves:
                key = (gid, cid)
                if key in seen_explicit or key in seen_disputed or key in seen_ambiguous:
                    continue
                seen_ambiguous.add(key)
                candidates.append(
                    AdvisoryPairLink(
                        ghsa_id=gid,
                        cve_id=cid,
                        status=LINK_AMBIGUOUS_ADJACENT,
                        evidence_quote=sent_quote,
                        clause_span=(sent_lo, sent_hi),
                        needs_review=True,
                        reason="adjacent_distinct_clause_kept_separate",
                    )
                )

    # Detect conflicting 1-to-many / many-to-1 explicit mappings across the report.
    ghsa_to_cves: dict[str, set[str]] = {}
    cve_to_ghsas: dict[str, set[str]] = {}
    for link in candidates:
        if link.status == LINK_EXPLICIT:
            ghsa_to_cves.setdefault(link.ghsa_id, set()).add(link.cve_id)
            cve_to_ghsas.setdefault(link.cve_id, set()).add(link.ghsa_id)

    resolved: list[AdvisoryPairLink] = []
    for link in candidates:
        if link.status == LINK_EXPLICIT and (
            len(ghsa_to_cves.get(link.ghsa_id, ())) > 1
            or len(cve_to_ghsas.get(link.cve_id, ())) > 1
            or (link.ghsa_id, link.cve_id) in seen_disputed
        ):
            resolved.append(
                AdvisoryPairLink(
                    ghsa_id=link.ghsa_id,
                    cve_id=link.cve_id,
                    status=LINK_CONTRADICTORY,
                    evidence_quote=link.evidence_quote,
                    clause_span=link.clause_span,
                    needs_review=True,
                    reason="conflicting_multi_target_mapping",
                )
            )
        else:
            resolved.append(link)

    resolved.sort(key=lambda lnk: (lnk.ghsa_id, lnk.cve_id, lnk.status))
    return resolved


def gate_cve_enrichment(mentions: Sequence[AdvisoryMention]) -> list[EnrichmentGateDecision]:
    """Enforce the #1143 boundary: never send GHSA-only advisories to CVE enrichment."""
    seen: dict[str, str] = {}
    for mention in mentions:
        seen.setdefault(mention.canonical_id, mention.id_type)

    decisions: list[EnrichmentGateDecision] = []
    for canonical_id in sorted(seen):
        id_type = seen[canonical_id]
        if id_type == ID_TYPE_CVE:
            decisions.append(
                EnrichmentGateDecision(
                    canonical_id=canonical_id,
                    id_type=ID_TYPE_CVE,
                    send_to_cve_enrichment=True,
                    reason="valid_cve_eligible_for_stage2f_enrichment",
                )
            )
        else:
            decisions.append(
                EnrichmentGateDecision(
                    canonical_id=canonical_id,
                    id_type=ID_TYPE_GHSA,
                    send_to_cve_enrichment=False,
                    reason="ghsa_only_excluded_from_cve_enrichment_1143",
                )
            )
    return decisions


def build_stix_vulnerability_candidates(
    mentions: Sequence[AdvisoryMention],
    links: Sequence[AdvisoryPairLink],
) -> list[StixVulnerabilityCandidate]:
    """Build deterministic offline STIX 2.1 ``vulnerability`` candidates.

    Explicit, non-contradictory 1-to-1 GHSA/CVE pairs are represented under the
    CVE's canonical Vulnerability object carrying both external references.
    GHSA-only advisories never receive a fabricated CVE ID or NVD link.
    """
    by_id: dict[str, list[AdvisoryMention]] = {}
    for mention in mentions:
        by_id.setdefault(mention.canonical_id, []).append(mention)

    explicit_ghsa_to_cve: dict[str, str] = {}
    review_flags: dict[str, str] = {}
    for link in links:
        if link.status == LINK_EXPLICIT:
            explicit_ghsa_to_cve[link.ghsa_id] = link.cve_id
        elif link.status == LINK_CONTRADICTORY:
            review_flags[link.ghsa_id] = link.reason
            review_flags[link.cve_id] = link.reason

    def _effective_section(group: Sequence[AdvisoryMention]) -> str:
        return SECTION_BODY if any(m.section_role == SECTION_BODY for m in group) else SECTION_BIBLIOGRAPHY

    def _ghsa_refs(ghsa_id: str, group: Sequence[AdvisoryMention]) -> list[dict[str, str]]:
        urls = sorted({m.advisory_url for m in group if m.advisory_url})
        if not urls:
            return [{"source_name": "ghsa", "external_id": ghsa_id}]
        return [
            {"source_name": "ghsa", "external_id": ghsa_id, "url": url}
            for url in urls
        ]

    candidates: list[StixVulnerabilityCandidate] = []
    consumed_ghsas: set[str] = set()

    # Emit CVE baseline and explicitly linked CVE+GHSA objects first.
    for canonical_id in sorted(by_id):
        group = by_id[canonical_id]
        if group[0].id_type != ID_TYPE_CVE:
            continue
        linked_ghsas = sorted(
            gid for gid, cid in explicit_ghsa_to_cve.items() if cid == canonical_id and gid in by_id
        )
        combined_mentions = list(group)
        ext_refs: list[dict[str, str]] = [
            {
                "source_name": "cve",
                "external_id": canonical_id,
                "url": f"https://nvd.nist.gov/vuln/detail/{canonical_id}",
            }
        ]
        for gid in linked_ghsas:
            consumed_ghsas.add(gid)
            combined_mentions.extend(by_id[gid])
            ext_refs.extend(_ghsa_refs(gid, by_id[gid]))

        section_role = _effective_section(combined_mentions)
        advisory_type = "linked_ghsa_cve" if linked_ghsas else ID_TYPE_CVE
        reason = review_flags.get(canonical_id)
        candidates.append(
            StixVulnerabilityCandidate(
                stix_id=deterministic_vulnerability_stix_id(canonical_id),
                name=canonical_id,
                canonical_key=canonical_id.lower(),
                advisory_type=advisory_type,
                section_role=section_role,
                emitted_as_report_vulnerability=(section_role == SECTION_BODY),
                external_references=tuple(ext_refs),
                source_quotes=tuple(sorted({m.quote for m in combined_mentions})),
                written_forms=tuple(sorted({m.written_form for m in combined_mentions})),
                needs_review=reason is not None,
                review_reason=reason,
            )
        )

    # Emit remaining unlinked GHSA-only advisories without any CVE or NVD URL.
    for canonical_id in sorted(by_id):
        group = by_id[canonical_id]
        if group[0].id_type != ID_TYPE_GHSA or canonical_id in consumed_ghsas:
            continue
        section_role = _effective_section(group)
        reason = review_flags.get(canonical_id)
        candidates.append(
            StixVulnerabilityCandidate(
                stix_id=deterministic_vulnerability_stix_id(canonical_id),
                name=canonical_id,
                canonical_key=canonical_id.lower(),
                advisory_type=ID_TYPE_GHSA,
                section_role=section_role,
                emitted_as_report_vulnerability=(section_role == SECTION_BODY),
                external_references=tuple(_ghsa_refs(canonical_id, group)),
                source_quotes=tuple(sorted({m.quote for m in group})),
                written_forms=tuple(sorted({m.written_form for m in group})),
                needs_review=reason is not None,
                review_reason=reason,
            )
        )

    candidates.sort(key=lambda cand: (cand.stix_id, cand.name))
    return candidates


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    """Compute precision, recall, and F1 rounded to 4 decimal places."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 1.0
    return round(precision, 4), round(recall, 4), round(f1, 4)


def _ratio(numerator: int, denominator: int) -> float:
    """Compute a safe ratio rounded to 4 decimal places (1.0 when denominator is 0)."""
    return round(numerator / denominator, 4) if denominator > 0 else 1.0


def _evaluate_single_scenario(
    scenario: EvalScenario,
    reference_year: int = DEFAULT_REFERENCE_YEAR,
) -> ScenarioResult:
    """Run all offline checks for a single evaluation scenario."""
    mentions, parsed_urls, rejected_urls = extract_advisory_mentions(
        scenario.text,
        reference_year=reference_year,
    )
    baseline_cves = extract_cves_baseline(scenario.text, reference_year=reference_year)
    links = analyze_advisory_links(scenario.text, mentions)
    enrichment_decisions = gate_cve_enrichment(mentions)

    export_one = build_stix_vulnerability_candidates(mentions, links)
    # Second export pass from reversed mention/link inputs checks order invariance and ID stability.
    export_two = build_stix_vulnerability_candidates(list(reversed(mentions)), list(reversed(links)))
    second_export_ids_match = [c.stix_id for c in export_one] == [c.stix_id for c in export_two]

    extracted_ghsa_ids = tuple(sorted({m.canonical_id for m in mentions if m.id_type == ID_TYPE_GHSA}))
    extracted_cve_ids = tuple(sorted({m.canonical_id for m in mentions if m.id_type == ID_TYPE_CVE}))
    report_vuln_ids = tuple(
        sorted(c.name for c in export_one if c.emitted_as_report_vulnerability)
    )
    bibliography_only_ids = tuple(
        sorted(c.name for c in export_one if not c.emitted_as_report_vulnerability)
    )

    # Check whether any forbidden/truncated/invalid token leaked into extracted IDs.
    all_extracted = set(extracted_ghsa_ids) | set(extracted_cve_ids)
    all_written_upper = {m.written_form.upper() for m in mentions}
    fp_rejected = tuple(
        sorted(
            tok for tok in scenario.expectations.expected_rejected_tokens
            if tok.upper() in all_extracted or tok.upper() in all_written_upper
        )
    )

    # Count zero-fabrication and boundary violations.
    expected_cves = set(scenario.expectations.expected_cve_ids)
    fabricated_cves = sum(1 for cid in extracted_cve_ids if cid not in expected_cves)
    fabricated_nvd_links = 0
    for cand in export_one:
        if cand.advisory_type == ID_TYPE_GHSA:
            for ref in cand.external_references:
                ref_url = ref.get("url", "")
                if ref.get("source_name") == "cve":
                    fabricated_nvd_links += 1
                elif ref_url:
                    parsed_ref = urlsplit(ref_url)
                    if (parsed_ref.hostname or "").lower() == "nvd.nist.gov":
                        fabricated_nvd_links += 1

    ghsa_sent_to_cve_enrichment = sum(
        1 for d in enrichment_decisions if d.id_type == ID_TYPE_GHSA and d.send_to_cve_enrichment
    )

    # Improper merges: any ambiguous or contradictory pair merged into a single linked SDO.
    linked_pairs_in_stix: set[tuple[str, str]] = set()
    for cand in export_one:
        if cand.advisory_type == "linked_ghsa_cve":
            for ref in cand.external_references:
                if ref.get("source_name") == "ghsa":
                    linked_pairs_in_stix.add((ref["external_id"], cand.name))
    forbidden_merge_pairs = set(scenario.expectations.expected_ambiguous_pairs) | set(
        scenario.expectations.expected_contradictory_pairs
    )
    improper_merges = sum(1 for pair in linked_pairs_in_stix if pair in forbidden_merge_pairs)

    notes: list[str] = []
    if fp_rejected:
        notes.append(f"invalid_tokens_matched={list(fp_rejected)}")
    if not second_export_ids_match:
        notes.append("stix_second_export_id_mismatch")
    if fabricated_cves:
        notes.append(f"fabricated_cves={fabricated_cves}")
    if fabricated_nvd_links:
        notes.append(f"fabricated_nvd_links={fabricated_nvd_links}")
    if ghsa_sent_to_cve_enrichment:
        notes.append(f"ghsa_sent_to_cve_enrichment={ghsa_sent_to_cve_enrichment}")
    if improper_merges:
        notes.append(f"improper_merges={improper_merges}")

    # Verify expected URL sources were faithfully preserved (and spoofed ones rejected).
    actual_url_pairs = {(u.ghsa_id, u.canonical_url) for u in parsed_urls}
    expected_url_pairs = set(scenario.expectations.expected_url_sources)
    if expected_url_pairs and not expected_url_pairs.issubset(actual_url_pairs):
        missing_urls = sorted(expected_url_pairs - actual_url_pairs)
        notes.append(f"missing_expected_urls={missing_urls}")

    invariants_ok = (
        not fp_rejected
        and second_export_ids_match
        and fabricated_cves == 0
        and fabricated_nvd_links == 0
        and ghsa_sent_to_cve_enrichment == 0
        and improper_merges == 0
        and expected_url_pairs.issubset(actual_url_pairs)
    )

    return ScenarioResult(
        scenario_id=scenario.scenario_id,
        category=scenario.category,
        title=scenario.title,
        language=scenario.language,
        mentions=tuple(mentions),
        parsed_urls=tuple(parsed_urls),
        rejected_urls=tuple(rejected_urls),
        links=tuple(links),
        enrichment_decisions=tuple(enrichment_decisions),
        stix_candidates=tuple(export_one),
        baseline_cve_ids=tuple(baseline_cves),
        second_export_ids_match=second_export_ids_match,
        extracted_ghsa_ids=extracted_ghsa_ids,
        extracted_cve_ids=extracted_cve_ids,
        report_vulnerability_ids=report_vuln_ids,
        bibliography_only_ids=bibliography_only_ids,
        false_positive_rejected_tokens=fp_rejected,
        improper_merges=improper_merges,
        fabricated_cves=fabricated_cves,
        fabricated_nvd_links=fabricated_nvd_links,
        ghsa_sent_to_cve_enrichment=ghsa_sent_to_cve_enrichment,
        invariants_ok=invariants_ok,
        notes=tuple(notes),
    )


def build_synthetic_scenarios() -> list[EvalScenario]:
    """Return the deterministic bilingual synthetic offline scenario suite (#1401).

    Every GHSA identifier uses strictly valid 3-group base-20 syntax
    (alphabet ``23456789cfghjmpqrvwx``) and synthetic example repository names.
    """
    return [
        EvalScenario(
            scenario_id="ghsa_only_prose_en",
            category="ghsa_only",
            title="GHSA-only advisory in English prose (mixed case)",
            text=(
                "During triage, analysts identified exploitation of "
                "ghsa-2345-6789-cfgh in the internal parser component. "
                "No CVE identifier has been assigned yet."
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=("GHSA-2345-6789-CFGH",),
                expected_cve_ids=(),
                expected_report_vulnerability_ids=("GHSA-2345-6789-CFGH",),
                expected_cve_enrichment_ids=(),
            ),
        ),
        EvalScenario(
            scenario_id="ghsa_only_prose_fr",
            category="ghsa_only",
            title="GHSA-only advisory in French prose",
            text=(
                "L'équipe a observé l'exploitation de l'avis GHSA-3456-789c-fghj "
                "sur la passerelle de test. Aucun numéro CVE n'est publié à ce jour."
            ),
            language="fr",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=("GHSA-3456-789C-FGHJ",),
                expected_cve_ids=(),
                expected_report_vulnerability_ids=("GHSA-3456-789C-FGHJ",),
                expected_cve_enrichment_ids=(),
            ),
        ),
        EvalScenario(
            scenario_id="ghsa_standard_urls",
            category="url_parsing",
            title="Standard GitHub global, repository, and API advisory URLs",
            text=(
                "Affected components reference "
                "https://github.com/example-org/example-lib/security/advisories/GHSA-4567-89cf-ghjm, "
                "the global database entry https://github.com/advisories/GHSA-5678-9cfg-hjmp, "
                "and API mirror https://api.github.com/advisories/GHSA-6789-cfgh-jmpq."
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=(
                    "GHSA-4567-89CF-GHJM",
                    "GHSA-5678-9CFG-HJMP",
                    "GHSA-6789-CFGH-JMPQ",
                ),
                expected_report_vulnerability_ids=(
                    "GHSA-4567-89CF-GHJM",
                    "GHSA-5678-9CFG-HJMP",
                    "GHSA-6789-CFGH-JMPQ",
                ),
                expected_url_sources=(
                    (
                        "GHSA-4567-89CF-GHJM",
                        "https://github.com/example-org/example-lib/security/advisories/GHSA-4567-89CF-GHJM",
                    ),
                    (
                        "GHSA-5678-9CFG-HJMP",
                        "https://github.com/advisories/GHSA-5678-9CFG-HJMP",
                    ),
                    (
                        "GHSA-6789-CFGH-JMPQ",
                        "https://api.github.com/advisories/GHSA-6789-CFGH-JMPQ",
                    ),
                ),
            ),
        ),
        EvalScenario(
            scenario_id="ghsa_defanged_url",
            category="url_parsing",
            title="Defanged GitHub advisory URL preserved faithfully",
            text=(
                "Remediation guidance is published at "
                "hxxps://github[.]com/example-org/widget/security/advisories/GHSA-789c-fghj-mpqr "
                "for affected deployments."
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=("GHSA-789C-FGHJ-MPQR",),
                expected_report_vulnerability_ids=("GHSA-789C-FGHJ-MPQR",),
                expected_url_sources=(
                    (
                        "GHSA-789C-FGHJ-MPQR",
                        "https://github.com/example-org/widget/security/advisories/GHSA-789C-FGHJ-MPQR",
                    ),
                ),
            ),
        ),
        EvalScenario(
            scenario_id="ghsa_lookalike_urls_rejected",
            category="hostname_validation",
            title="Lookalike and path-spoofed URLs rejected by exact hostname check",
            text=(
                "Do not trust spoofed links such as "
                "https://github.com.evil.example/advisories/GHSA-89cf-ghjm-pqrv, "
                "https://evil.example/github.com/advisories/GHSA-9cfg-hjm2-qrvx, "
                "or https://notgithub.com/advisories/GHSA-cfg2-hjmp-qrv3."
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=(),
                expected_cve_ids=(),
                expected_rejected_tokens=(
                    "GHSA-89CF-GHJM-PQRV",
                    "GHSA-9CFG-HJM2-QRVX",
                    "GHSA-CFG2-HJMP-QRV3",
                ),
            ),
        ),
        EvalScenario(
            scenario_id="ghsa_truncated_and_invalid_ids",
            category="strict_syntax",
            title="Truncated, invalid-alphabet, overlong, and glued tokens rejected",
            text=(
                "Invalid tokens must be ignored: GHSA-2345-6789-cfg, GHSA-2345-6789, "
                "GHSA-234-6789-cfgh, GHSA-0000-1111-abcd, GHSA-aaaa-bbbb-cccc, "
                "GHSA-2345-6789-cfgh-jmpr, GHSA-2345-6789-cfghx, and XGHSA-2345-6789-cfgh. "
                "Only the valid identifier GHSA-cfgh-jmpq-rvwx should be extracted."
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=("GHSA-CFGH-JMPQ-RVWX",),
                expected_rejected_tokens=(
                    "GHSA-2345-6789-cfg",
                    "GHSA-2345-6789",
                    "GHSA-234-6789-cfgh",
                    "GHSA-0000-1111-abcd",
                    "GHSA-aaaa-bbbb-cccc",
                    "GHSA-2345-6789-cfgh-jmpr",
                    "GHSA-2345-6789-cfghx",
                    "XGHSA-2345-6789-cfgh",
                ),
                expected_report_vulnerability_ids=("GHSA-CFGH-JMPQ-RVWX",),
            ),
        ),
        EvalScenario(
            scenario_id="ghsa_duplicate_repeated",
            category="deduplication",
            title="Repeated GHSA mentions collapse to one deterministic candidate",
            text=(
                "The report tracks GHSA-fghj-mpqr-vwx2 in the summary. "
                "Later, analysts re-cite ghsa-fghj-mpqr-vwx2 from logs and link "
                "https://github.com/advisories/GHSA-fghj-mpqr-vwx2 for patch details."
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=("GHSA-FGHJ-MPQR-VWX2",),
                expected_report_vulnerability_ids=("GHSA-FGHJ-MPQR-VWX2",),
                expected_url_sources=(
                    (
                        "GHSA-FGHJ-MPQR-VWX2",
                        "https://github.com/advisories/GHSA-FGHJ-MPQR-VWX2",
                    ),
                ),
            ),
        ),
        EvalScenario(
            scenario_id="ghsa_cve_explicit_pair",
            category="explicit_linking",
            title="Explicitly bound GHSA and CVE pairs in English and French",
            text=(
                "Attackers abused GHSA-ghjm-pqrv-wx23 (CVE-2024-50001) on the edge proxy. "
                "Un second correctif couvre GHSA-hjmp-qrvx-w234 qui est suivi sous CVE-2024-50002."
            ),
            language="fr",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=("GHSA-GHJM-PQRV-WX23", "GHSA-HJMP-QRVX-W234"),
                expected_cve_ids=("CVE-2024-50001", "CVE-2024-50002"),
                expected_explicit_links=(
                    ("GHSA-GHJM-PQRV-WX23", "CVE-2024-50001"),
                    ("GHSA-HJMP-QRVX-W234", "CVE-2024-50002"),
                ),
                expected_report_vulnerability_ids=("CVE-2024-50001", "CVE-2024-50002"),
                expected_cve_enrichment_ids=("CVE-2024-50001", "CVE-2024-50002"),
            ),
        ),
        EvalScenario(
            scenario_id="adjacent_distinct_advisories",
            category="no_cross_linking",
            title="Two adjacent distinct advisories remain strictly separate",
            text=(
                "We patched GHSA-jmpq-rvwx-2345, and separately reviewed CVE-2024-50010 "
                "during the same maintenance window."
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=("GHSA-JMPQ-RVWX-2345",),
                expected_cve_ids=("CVE-2024-50010",),
                expected_ambiguous_pairs=(("GHSA-JMPQ-RVWX-2345", "CVE-2024-50010"),),
                expected_report_vulnerability_ids=("CVE-2024-50010", "GHSA-JMPQ-RVWX-2345"),
                expected_cve_enrichment_ids=("CVE-2024-50010",),
            ),
        ),
        EvalScenario(
            scenario_id="contradictory_mapping",
            category="contradiction_review",
            title="Contradictory GHSA-to-CVE mapping is flagged and not merged",
            text=(
                "Section A states that GHSA-mpqr-vwx2-3456 is tracked as CVE-2024-50020. "
                "Section B asserts that GHSA-mpqr-vwx2-3456 is tracked as CVE-2024-50021."
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=("GHSA-MPQR-VWX2-3456",),
                expected_cve_ids=("CVE-2024-50020", "CVE-2024-50021"),
                expected_contradictory_pairs=(
                    ("GHSA-MPQR-VWX2-3456", "CVE-2024-50020"),
                    ("GHSA-MPQR-VWX2-3456", "CVE-2024-50021"),
                ),
                expected_report_vulnerability_ids=(
                    "CVE-2024-50020",
                    "CVE-2024-50021",
                    "GHSA-MPQR-VWX2-3456",
                ),
                expected_cve_enrichment_ids=("CVE-2024-50020", "CVE-2024-50021"),
            ),
        ),
        EvalScenario(
            scenario_id="bibliography_only_citation",
            category="section_separation",
            title="Bibliography-only GHSA citation separated from report vulnerability",
            text=(
                "## Findings\n"
                "The intrusion exploited CVE-2024-50030 on an exposed gateway.\n\n"
                "## References\n"
                "[1] Example Vendor, published July 2024, "
                "https://github.com/example-org/example-app/security/advisories/GHSA-pqrv-wx23-4567.\n"
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=("GHSA-PQRV-WX23-4567",),
                expected_cve_ids=("CVE-2024-50030",),
                expected_bibliography_only_ids=("GHSA-PQRV-WX23-4567",),
                expected_report_vulnerability_ids=("CVE-2024-50030",),
                expected_cve_enrichment_ids=("CVE-2024-50030",),
                expected_url_sources=(
                    (
                        "GHSA-PQRV-WX23-4567",
                        "https://github.com/example-org/example-app/security/advisories/GHSA-PQRV-WX23-4567",
                    ),
                ),
            ),
        ),
        EvalScenario(
            scenario_id="cve_only_baseline",
            category="baseline_preservation",
            title="CVE-only baseline with unicode dash, zero-width char, and placeholders",
            text=(
                "Legacy alerts referenced CVE\u200b\u20132024-50040 and CVE-2024-50041. "
                "Template placeholders CVE-0000-1234 and CVE-9999-9999 must be discarded."
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=(),
                expected_cve_ids=("CVE-2024-50040", "CVE-2024-50041"),
                expected_rejected_tokens=("CVE-0000-1234", "CVE-9999-9999"),
                expected_report_vulnerability_ids=("CVE-2024-50040", "CVE-2024-50041"),
                expected_cve_enrichment_ids=("CVE-2024-50040", "CVE-2024-50041"),
            ),
        ),
        EvalScenario(
            scenario_id="stix_second_export_stability",
            category="determinism",
            title="Mixed report verifies deterministic STIX 2.1 ID stability across exports",
            text=(
                "## Impact\n"
                "Primary exploitation used GHSA-qrvx-w234-5678 and separately "
                "GHSA-rvwx-2345-6789 (CVE-2024-50050).\n\n"
                "## References\n"
                "[1] https://github.com/example-org/example-sdk/security/advisories/GHSA-vwx2-3456-789c\n"
            ),
            language="en",
            expectations=ScenarioExpectation(
                expected_ghsa_ids=(
                    "GHSA-QRVX-W234-5678",
                    "GHSA-RVWX-2345-6789",
                    "GHSA-VWX2-3456-789C",
                ),
                expected_cve_ids=("CVE-2024-50050",),
                expected_explicit_links=(("GHSA-RVWX-2345-6789", "CVE-2024-50050"),),
                expected_bibliography_only_ids=("GHSA-VWX2-3456-789C",),
                expected_report_vulnerability_ids=("CVE-2024-50050", "GHSA-QRVX-W234-5678"),
                expected_cve_enrichment_ids=("CVE-2024-50050",),
                expected_url_sources=(
                    (
                        "GHSA-VWX2-3456-789C",
                        "https://github.com/example-org/example-sdk/security/advisories/GHSA-VWX2-3456-789C",
                    ),
                ),
            ),
        ),
    ]


def _parse_str_tuple(raw: Any, field_name: str) -> tuple[str, ...]:
    """Validate and coerce a JSON sequence into a tuple of strings."""
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"{field_name} must be a list of strings")
    return tuple(raw)


def _parse_pair_tuple(raw: Any, field_name: str) -> tuple[tuple[str, str], ...]:
    """Validate and coerce a JSON sequence of 2-string pairs."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError(f"{field_name} must be a list of [first, second] string pairs")
    pairs: list[tuple[str, str]] = []
    for item in raw:
        if (
            not isinstance(item, list)
            or len(item) != 2
            or not isinstance(item[0], str)
            or not isinstance(item[1], str)
        ):
            raise ValueError(f"{field_name} entries must be [string, string] pairs")
        pairs.append((item[0], item[1]))
    return tuple(pairs)


def load_ghsa_eval_input(path: Path) -> tuple[list[EvalScenario], int, int]:
    """Load and validate an offline JSON scenario replay file.

    Returns ``(scenarios, seed, reference_year)`` or raises ``ValueError``.
    """
    if not path.exists() or not path.is_file():
        raise ValueError(f"input file does not exist: {path}")
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds maximum size ({MAX_INPUT_BYTES} bytes): {path}")

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON input in {path}: {exc}") from exc

    if not isinstance(payload, Mapping):
        raise ValueError("input root must be a JSON object")

    raw_seed = payload.get("seed", DEFAULT_SEED)
    if not isinstance(raw_seed, int) or isinstance(raw_seed, bool):
        raise ValueError("seed must be an integer")

    raw_year = payload.get("reference_year", DEFAULT_REFERENCE_YEAR)
    if not isinstance(raw_year, int) or isinstance(raw_year, bool) or raw_year < FIRST_CVE_YEAR:
        raise ValueError(f"reference_year must be an integer >= {FIRST_CVE_YEAR}")

    raw_scenarios = payload.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("scenarios must be a non-empty list")

    scenarios: list[EvalScenario] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw_scenarios):
        if not isinstance(entry, Mapping):
            raise ValueError(f"scenarios[{idx}] must be an object")
        scenario_id = entry.get("scenario_id")
        text = entry.get("text")
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            raise ValueError(f"scenarios[{idx}].scenario_id must be a non-empty string")
        if scenario_id in seen_ids:
            raise ValueError(f"duplicate scenario_id: {scenario_id}")
        seen_ids.add(scenario_id)
        if not isinstance(text, str):
            raise ValueError(f"scenarios[{idx}].text must be a string")

        category = entry.get("category", "custom")
        title = entry.get("title", scenario_id)
        language = entry.get("language", "en")
        if not isinstance(category, str) or not isinstance(title, str) or not isinstance(language, str):
            raise ValueError(f"scenarios[{idx}] category/title/language must be strings")

        raw_exp = entry.get("expectations", {})
        if not isinstance(raw_exp, Mapping):
            raise ValueError(f"scenarios[{idx}].expectations must be an object")

        expectations = ScenarioExpectation(
            expected_ghsa_ids=_parse_str_tuple(raw_exp.get("expected_ghsa_ids"), "expected_ghsa_ids"),
            expected_cve_ids=_parse_str_tuple(raw_exp.get("expected_cve_ids"), "expected_cve_ids"),
            expected_rejected_tokens=_parse_str_tuple(
                raw_exp.get("expected_rejected_tokens"), "expected_rejected_tokens"
            ),
            expected_explicit_links=_parse_pair_tuple(
                raw_exp.get("expected_explicit_links"), "expected_explicit_links"
            ),
            expected_ambiguous_pairs=_parse_pair_tuple(
                raw_exp.get("expected_ambiguous_pairs"), "expected_ambiguous_pairs"
            ),
            expected_contradictory_pairs=_parse_pair_tuple(
                raw_exp.get("expected_contradictory_pairs"), "expected_contradictory_pairs"
            ),
            expected_bibliography_only_ids=_parse_str_tuple(
                raw_exp.get("expected_bibliography_only_ids"), "expected_bibliography_only_ids"
            ),
            expected_report_vulnerability_ids=_parse_str_tuple(
                raw_exp.get("expected_report_vulnerability_ids"), "expected_report_vulnerability_ids"
            ),
            expected_cve_enrichment_ids=_parse_str_tuple(
                raw_exp.get("expected_cve_enrichment_ids"), "expected_cve_enrichment_ids"
            ),
            expected_url_sources=_parse_pair_tuple(
                raw_exp.get("expected_url_sources"), "expected_url_sources"
            ),
        )
        scenarios.append(
            EvalScenario(
                scenario_id=scenario_id,
                category=category,
                title=title,
                text=text,
                language=language,
                expectations=expectations,
            )
        )
    return scenarios, raw_seed, raw_year


def evaluate_ghsa_advisories(
    scenarios: Sequence[EvalScenario],
    *,
    seed: int = DEFAULT_SEED,
    reference_year: int = DEFAULT_REFERENCE_YEAR,
    source: str = EVALUATION_SOURCE,
) -> EvaluationReport:
    """Evaluate all scenarios offline and compute aggregate metrics and invariants."""
    if not scenarios:
        raise ValueError("scenarios must not be empty")

    results = [_evaluate_single_scenario(s, reference_year=reference_year) for s in scenarios]

    # Check permutation stability across a deterministic shuffle of scenario ordering.
    rng = random.Random(seed)  # noqa: S311
    shuffled = list(scenarios)
    rng.shuffle(shuffled)
    shuffled_results = {
        r.scenario_id: [c.stix_id for c in r.stix_candidates]
        for r in (_evaluate_single_scenario(s, reference_year=reference_year) for s in shuffled)
    }
    order_stability_ok = all(
        shuffled_results[r.scenario_id] == [c.stix_id for c in r.stix_candidates]
        for r in results
    )

    ghsa_tp = ghsa_fp = ghsa_fn = 0
    cve_tp = cve_fp = cve_fn = 0
    base_tp = base_fp = base_fn = 0
    total_mentions = 0
    unique_ids = 0
    rejected_invalid_tokens = 0
    fp_invalid_tokens = 0
    url_rejections = 0
    improper_merges = 0
    fabricated_cves = 0
    fabricated_nvd_links = 0
    ghsa_sent_to_enrichment = 0
    explicit_expected = explicit_found = 0
    ambiguous_expected = ambiguous_kept = 0
    contradictory_expected = contradictory_flagged = 0
    bib_expected = bib_separated = 0
    second_export_matches = 0
    cve_baseline_expected = cve_baseline_preserved = 0

    for scenario, result in zip(scenarios, results, strict=True):
        exp = scenario.expectations
        exp_ghsa = set(exp.expected_ghsa_ids)
        act_ghsa = set(result.extracted_ghsa_ids)
        ghsa_tp += len(exp_ghsa & act_ghsa)
        ghsa_fp += len(act_ghsa - exp_ghsa)
        ghsa_fn += len(exp_ghsa - act_ghsa)

        exp_cve = set(exp.expected_cve_ids)
        act_cve = set(result.extracted_cve_ids)
        cve_tp += len(exp_cve & act_cve)
        cve_fp += len(act_cve - exp_cve)
        cve_fn += len(exp_cve - act_cve)

        # Baseline CVE-only arm misses every GHSA-only advisory.
        exp_all = exp_ghsa | exp_cve
        act_base = set(result.baseline_cve_ids)
        base_tp += len(exp_all & act_base)
        base_fp += len(act_base - exp_all)
        base_fn += len(exp_all - act_base)

        cve_baseline_expected += len(exp_cve)
        cve_baseline_preserved += len(exp_cve & act_cve & act_base)

        total_mentions += len(result.mentions)
        unique_ids += len(act_ghsa) + len(act_cve)
        rejected_invalid_tokens += len(exp.expected_rejected_tokens)
        fp_invalid_tokens += len(result.false_positive_rejected_tokens)
        url_rejections += len(result.rejected_urls)
        improper_merges += result.improper_merges
        fabricated_cves += result.fabricated_cves
        fabricated_nvd_links += result.fabricated_nvd_links
        ghsa_sent_to_enrichment += result.ghsa_sent_to_cve_enrichment

        exp_links = set(exp.expected_explicit_links)
        act_links = {(lnk.ghsa_id, lnk.cve_id) for lnk in result.links if lnk.status == LINK_EXPLICIT}
        explicit_expected += len(exp_links)
        explicit_found += len(exp_links & act_links)

        exp_amb = set(exp.expected_ambiguous_pairs)
        act_amb = {
            (lnk.ghsa_id, lnk.cve_id)
            for lnk in result.links
            if lnk.status == LINK_AMBIGUOUS_ADJACENT and lnk.needs_review
        }
        ambiguous_expected += len(exp_amb)
        ambiguous_kept += len(exp_amb & act_amb)

        exp_contra = set(exp.expected_contradictory_pairs)
        act_contra = {
            (lnk.ghsa_id, lnk.cve_id)
            for lnk in result.links
            if lnk.status == LINK_CONTRADICTORY and lnk.needs_review
        }
        contradictory_expected += len(exp_contra)
        contradictory_flagged += len(exp_contra & act_contra)

        exp_bib = set(exp.expected_bibliography_only_ids)
        act_bib = set(result.bibliography_only_ids)
        bib_expected += len(exp_bib)
        bib_separated += len(exp_bib & act_bib)

        if result.second_export_ids_match:
            second_export_matches += 1

    id_p, id_r, id_f1 = _prf(ghsa_tp + cve_tp, ghsa_fp + cve_fp, ghsa_fn + cve_fn)
    g_p, g_r, g_f1 = _prf(ghsa_tp, ghsa_fp, ghsa_fn)
    c_p, c_r, c_f1 = _prf(cve_tp, cve_fp, cve_fn)
    b_p, b_r, b_f1 = _prf(base_tp, base_fp, base_fn)

    duplicate_mentions = max(0, total_mentions - unique_ids)
    all_invariants_ok = (
        order_stability_ok
        and all(r.invariants_ok for r in results)
        and fabricated_cves == 0
        and fabricated_nvd_links == 0
        and ghsa_sent_to_enrichment == 0
        and improper_merges == 0
        and fp_invalid_tokens == 0
    )

    metrics = EvalMetrics(
        identifier_precision=id_p,
        identifier_recall=id_r,
        identifier_f1=id_f1,
        ghsa_precision=g_p,
        ghsa_recall=g_r,
        ghsa_f1=g_f1,
        cve_precision=c_p,
        cve_recall=c_r,
        cve_f1=c_f1,
        baseline_identifier_precision=b_p,
        baseline_identifier_recall=b_r,
        baseline_identifier_f1=b_f1,
        total_mentions=total_mentions,
        unique_identifiers=unique_ids,
        duplicate_mentions=duplicate_mentions,
        duplicate_rate=_ratio(duplicate_mentions, total_mentions) if total_mentions > 0 else 0.0,
        rejected_invalid_tokens=rejected_invalid_tokens,
        false_positive_invalid_tokens=fp_invalid_tokens,
        url_host_validation_rejections=url_rejections,
        improper_cve_ghsa_merge_count=improper_merges,
        fabricated_cve_count=fabricated_cves,
        fabricated_nvd_link_count=fabricated_nvd_links,
        ghsa_sent_to_cve_enrichment_count=ghsa_sent_to_enrichment,
        cve_baseline_expected=cve_baseline_expected,
        cve_baseline_preserved=cve_baseline_preserved,
        cve_baseline_preservation_rate=_ratio(cve_baseline_preserved, cve_baseline_expected),
        explicit_links_expected=explicit_expected,
        explicit_links_found=explicit_found,
        explicit_link_accuracy=_ratio(explicit_found, explicit_expected),
        ambiguous_expected=ambiguous_expected,
        ambiguous_kept_separate=ambiguous_kept,
        contradictory_expected=contradictory_expected,
        contradictory_flagged_for_review=contradictory_flagged,
        bibliography_only_expected=bib_expected,
        bibliography_only_separated=bib_separated,
        stix_second_export_matches=second_export_matches,
        stix_second_export_total=len(results),
        stix_id_stability_rate=_ratio(second_export_matches, len(results)),
        all_invariants_ok=all_invariants_ok,
    )

    baseline_comparison = {
        "arms": [ARM_CVE_ONLY_BASELINE, ARM_GHSA_AWARE],
        ARM_CVE_ONLY_BASELINE: {
            "identifier_precision": b_p,
            "identifier_recall": b_r,
            "identifier_f1": b_f1,
            "ghsa_identifiers_detected": 0,
        },
        ARM_GHSA_AWARE: {
            "identifier_precision": id_p,
            "identifier_recall": id_r,
            "identifier_f1": id_f1,
            "ghsa_identifiers_detected": ghsa_tp,
        },
        "recall_gain": round(id_r - b_r, 4),
        "f1_gain": round(id_f1 - b_f1, 4),
    }

    return EvaluationReport(
        schema_version=SCHEMA_VERSION,
        source=source,
        seed=seed,
        reference_year=reference_year,
        network_calls_made=0,
        real_llm_executed=False,
        scenario_count=len(results),
        metrics=metrics,
        order_stability_ok=order_stability_ok,
        baseline_comparison=baseline_comparison,
        scenarios=tuple(results),
    )


def render_markdown_report(report: EvaluationReport) -> str:
    """Render an evaluation report as a concise Markdown summary."""
    m = report.metrics
    lines = [
        "# GHSA Advisory Evaluation Report (#1401)",
        "",
        f"- Schema: `{report.schema_version}`",
        f"- Source: `{report.source}`",
        f"- Seed: `{report.seed}` | Reference year: `{report.reference_year}`",
        (
            f"- Scenarios: `{report.scenario_count}` | "
            f"Network calls: `{report.network_calls_made}` | Real LLM: `{report.real_llm_executed}`"
        ),
        f"- All invariants OK: `{m.all_invariants_ok}` | Order stability OK: `{report.order_stability_ok}`",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        (
            "| Identifier Precision / Recall / F1 | "
            f"{m.identifier_precision:.4f} / {m.identifier_recall:.4f} / {m.identifier_f1:.4f} |"
        ),
        f"| GHSA Precision / Recall / F1 | {m.ghsa_precision:.4f} / {m.ghsa_recall:.4f} / {m.ghsa_f1:.4f} |",
        f"| CVE Precision / Recall / F1 | {m.cve_precision:.4f} / {m.cve_recall:.4f} / {m.cve_f1:.4f} |",
        (
            "| Baseline (CVE-only) Precision / Recall / F1 | "
            f"{m.baseline_identifier_precision:.4f} / {m.baseline_identifier_recall:.4f} / "
            f"{m.baseline_identifier_f1:.4f} |"
        ),
        f"| Duplicate Rate | {m.duplicate_rate:.4f} ({m.duplicate_mentions}/{m.total_mentions}) |",
        f"| Improper CVE/GHSA Merges | {m.improper_cve_ghsa_merge_count} |",
        f"| Fabricated CVEs | {m.fabricated_cve_count} |",
        f"| Fabricated NVD Links | {m.fabricated_nvd_link_count} |",
        f"| GHSA Sent to CVE Enrichment (#1143) | {m.ghsa_sent_to_cve_enrichment_count} |",
        f"| Invalid Tokens False Positives | {m.false_positive_invalid_tokens}/{m.rejected_invalid_tokens} |",
        f"| Spoofed URL Host Rejections | {m.url_host_validation_rejections} |",
        (
            "| CVE Baseline Preservation | "
            f"{m.cve_baseline_preservation_rate:.4f} "
            f"({m.cve_baseline_preserved}/{m.cve_baseline_expected}) |"
        ),
        (
            "| Explicit GHSA/CVE Link Accuracy | "
            f"{m.explicit_link_accuracy:.4f} "
            f"({m.explicit_links_found}/{m.explicit_links_expected}) |"
        ),
        f"| Ambiguous Adjacent Kept Separate | {m.ambiguous_kept_separate}/{m.ambiguous_expected} |",
        f"| Contradictory Flagged for Review | {m.contradictory_flagged_for_review}/{m.contradictory_expected} |",
        f"| Bibliography-Only Separated | {m.bibliography_only_separated}/{m.bibliography_only_expected} |",
        (
            "| STIX 2.1 Second-Export ID Stability | "
            f"{m.stix_id_stability_rate:.4f} "
            f"({m.stix_second_export_matches}/{m.stix_second_export_total}) |"
        ),
        "",
        "## Scenarios",
        "",
        "| Scenario | Category | GHSA | CVE | Report Vulns | Bib Only | Invariants |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- |",
    ]
    for s in report.scenarios:
        lines.append(
            f"| `{s.scenario_id}` | `{s.category}` | {len(s.extracted_ghsa_ids)} | "
            f"{len(s.extracted_cve_ids)} | {len(s.report_vulnerability_ids)} | "
            f"{len(s.bibliography_only_ids)} | {'OK' if s.invariants_ok else 'FAIL'} |"
        )
    lines.append("")
    return "\n".join(lines)
