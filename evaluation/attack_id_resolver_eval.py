# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic bare ATT&CK group and software ID resolver harness (#1395).

This module is pure stdlib and operates completely offline on either:

* the bundled synthetic offline catalog and fixture suite returned by
  :func:`build_default_offline_catalog` and
  :func:`build_synthetic_attack_id_fixtures` (``real_llm_executed=False``), or
* an archived JSON payload loaded by :func:`load_attack_id_input`.

Design invariants:

* **Explicit ATT&CK context required.**  Bare ``G####`` and ``S####`` tokens
  resolve only when backed by an ATT&CK table column header, an explicit
  ATT&CK label/prose context on the same line, or an official
  ``attack.mitre.org`` URL (checked with :func:`urllib.parse.urlsplit` exact
  hostname matching).
* **Offline catalog snapshot only.**  No network requests are performed.
  When the local index is marked unavailable, IDs abstain with
  ``index_unavailable``.
* **Provenance separation.**  Each resolved record keeps the exact written
  ``cited_id`` (with character offsets and verbatim quote) separate from the
  catalog-resolved ``catalog_name``, ``catalog_type``, and ``catalog_version``.
* **Merge without silent overwrite.**  Resolved IDs merge with matching named
  mentions (including aliases) without duplicating entities.  When a paired
  named mention contradicts the catalog entry, ``contradiction_flagged=True``
  is recorded and neither name is silently overwritten.
* **Zero relations emitted from bare IDs.**  Every record and entity produced
  from bare ID resolution alone keeps ``emitted_relations == ()``.
* **ADR-0142 / #977 actor typing.**  Recognized ATT&CK groups map to
  ``intrusion-set``; unknown groups stay ``threat-actor``.
* **No custom top-level exception classes.**  Validation errors raise stdlib
  ``ValueError``.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "ctiparsor-attack-id-resolver-eval/1"
EVALUATOR_VERSION = "attack_id_resolver_eval/1.0"
DEFAULT_CATALOG_VERSION = "attack-offline-snapshot-v19.2-synthetic"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-attack-id-resolver-v1"
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_ARCHIVE = "archived_input"

MAX_INPUT_BYTES = 20 * 1024 * 1024
OFFICIAL_ATTACK_HOST = "attack.mitre.org"

CONTEXT_TABLE_HEADER = "table_header"
CONTEXT_EXPLICIT_LABEL = "explicit_label"
CONTEXT_OFFICIAL_URL = "official_url"
CONTEXT_NONE = "none"

ABSTAIN_UNKNOWN_ID = "unknown_id"
ABSTAIN_DEPRECATED_ID = "deprecated_id"
ABSTAIN_REVOKED_ID = "revoked_id"
ABSTAIN_AMBIGUOUS_ID = "ambiguous_id"
ABSTAIN_NO_ATTACK_CONTEXT = "no_attack_context"
ABSTAIN_EMBEDDED_IN_TOKEN = "embedded_in_token"  # noqa: S105 — abstention reason label, not a credential
ABSTAIN_INDEX_UNAVAILABLE = "index_unavailable"
ABSTENTION_REASONS: tuple[str, ...] = (
    ABSTAIN_UNKNOWN_ID,
    ABSTAIN_DEPRECATED_ID,
    ABSTAIN_REVOKED_ID,
    ABSTAIN_AMBIGUOUS_ID,
    ABSTAIN_NO_ATTACK_CONTEXT,
    ABSTAIN_EMBEDDED_IN_TOKEN,
    ABSTAIN_INDEX_UNAVAILABLE,
)

STATUS_ACTIVE = "active"
STATUS_DEPRECATED = "deprecated"
STATUS_REVOKED = "revoked"
STATUS_AMBIGUOUS = "ambiguous"
VALID_CATALOG_STATUSES: frozenset[str] = frozenset(
    {STATUS_ACTIVE, STATUS_DEPRECATED, STATUS_REVOKED, STATUS_AMBIGUOUS}
)

VALID_CATALOG_ENTITY_TYPES: frozenset[str] = frozenset({"group", "malware", "tool"})
GROUP_MENTION_TYPES: frozenset[str] = frozenset(
    {"group", "threat-actor", "threat_actor", "intrusion-set", "intrusion_set"}
)

STIX_INTRUSION_SET = "intrusion-set"
STIX_THREAT_ACTOR = "threat-actor"
STIX_MALWARE = "malware"
STIX_TOOL = "tool"

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Offline evaluation harness only: no live LLM calls or pipeline runs are executed (real_llm_executed=False).",
    "Uses an offline local catalog snapshot with zero network calls; results do not query live MITRE ATT&CK endpoints.",
    "Synthetic fixtures validate context gating, abstention reasons, merging, contradiction flags, and typing rules; "
    "they do not measure real-world corpus recall or precision.",
    "No live Stage 2 or Stage 4 pipeline defaults are modified by this harness.",
)

_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
_ID_TOKEN_RE = re.compile(r"([GS]\d{4})", re.IGNORECASE)
_OFFICIAL_PATH_RE = re.compile(r"^/(groups|software)/([GS]\d{4})/?$", re.IGNORECASE)
_TABLE_HEADER_RE = re.compile(
    r"\b(?:mitre\s+)?att&ck(?:\s+(?:group|software|id|identifier))?\b|\bmitre\s+(?:group|software|id)\b",
    re.IGNORECASE,
)
_EXPLICIT_LABEL_RE = re.compile(
    r"\b(?:mitre\s+att&ck|att&ck(?:\s+(?:group|software|id|identifier|entry|malware|tool))?"
    r"|mitre\s+(?:group|software|id))\b",
    re.IGNORECASE,
)
_TABLE_SEPARATOR_CELL_RE = re.compile(r"^:?-{2,}:?$")
_URL_TRAILING_PUNCT = ".,;:"


def _norm_id(value: str) -> str:
    """Normalize an ATT&CK group or software ID to uppercase."""
    return value.strip().upper()


def _norm_name(value: str) -> str:
    """Normalize an entity or alias name for case-insensitive matching."""
    return " ".join(value.strip().lower().split())


def _safe_rate(numerator: int, denominator: int) -> float | None:
    """Return ``numerator / denominator`` rounded to 4 decimals, or ``None`` if empty."""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


def _format_rate(value: float | None, numerator: int, denominator: int) -> str:
    """Format a metric ratio for Markdown tables with explicit denominators."""
    if value is None or denominator <= 0:
        return "not_measurable (0/0)"
    return f"{value:.4f} ({numerator}/{denominator})"


def _line_spans(text: str) -> list[tuple[int, int, str]]:
    """Return ``(start, end, line_text)`` tuples without trailing line breaks."""
    spans: list[tuple[int, int, str]] = []
    pos = 0
    for raw_line in text.splitlines(keepends=True):
        stripped_end = pos + len(raw_line.rstrip("\r\n"))
        spans.append((pos, stripped_end, text[pos:stripped_end]))
        pos += len(raw_line)
    if text == "" or text.endswith(("\n", "\r")):
        return spans
    return spans


def _split_pipe_cells(line_start: int, line_text: str) -> list[tuple[int, int, str]]:
    """Split a Markdown pipe-table row into ``(start, end, stripped_cell)`` spans."""
    cells: list[tuple[int, int, str]] = []
    parts = line_text.split("|")
    first_idx = 1 if line_text.lstrip().startswith("|") else 0
    last_idx = len(parts) - 1 if line_text.rstrip().endswith("|") else len(parts)

    cursor = line_start
    for idx, part in enumerate(parts):
        part_start = cursor
        part_end = cursor + len(part)
        cursor = part_end + 1
        if idx < first_idx or idx >= last_idx:
            continue
        left_ws = len(part) - len(part.lstrip())
        right_ws = len(part) - len(part.rstrip())
        c_start = part_start + left_ws
        c_end = part_end - right_ws if right_ws < len(part) else c_start
        cells.append((c_start, c_end, part.strip()))
    return cells


def _is_separator_row(cells: Sequence[tuple[int, int, str]]) -> bool:
    """Return True when every cell in a pipe-table row is a Markdown separator."""
    return bool(cells) and all(_TABLE_SEPARATOR_CELL_RE.match(cell) for _, _, cell in cells if cell)


def _is_id_consistent_with_type(normalized_id: str, entity_type: str) -> bool:
    """Return True when a ``G####``/``S####`` prefix matches the catalog entry type."""
    if normalized_id.startswith("G"):
        return entity_type == "group"
    if normalized_id.startswith("S"):
        return entity_type in {"malware", "tool"}
    return False


def _is_embedded_in_token(text: str, start: int, end: int) -> tuple[bool, str]:
    """Check whether ``text[start:end]`` sits inside a larger alphanumeric/underscore token."""
    left_alnum = start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_")
    right_alnum = end < len(text) and (text[end].isalnum() or text[end] == "_")
    if not (left_alnum or right_alnum):
        return False, ""
    tok_start = start
    while tok_start > 0 and (text[tok_start - 1].isalnum() or text[tok_start - 1] == "_"):
        tok_start -= 1
    tok_end = end
    while tok_end < len(text) and (text[tok_end].isalnum() or text[tok_end] == "_"):
        tok_end += 1
    return True, text[tok_start:tok_end]


@dataclass(frozen=True)
class AttackCatalogEntry:
    """Offline MITRE ATT&CK catalog snapshot entry for a group or software ID."""

    attack_id: str
    name: str
    entity_type: str
    aliases: tuple[str, ...] = ()
    status: str = STATUS_ACTIVE
    catalog_version: str = DEFAULT_CATALOG_VERSION
    revoked_by: str | None = None
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this catalog entry to a JSON-safe dictionary."""
        return {
            "attack_id": self.attack_id,
            "name": self.name,
            "entity_type": self.entity_type,
            "aliases": list(self.aliases),
            "status": self.status,
            "catalog_version": self.catalog_version,
            "revoked_by": self.revoked_by,
            "description": self.description,
        }


@dataclass(frozen=True)
class NamedMention:
    """Pre-extracted named entity mention supplied alongside source text."""

    name: str
    entity_type: str
    start: int | None = None
    end: int | None = None
    quote: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this named mention to a JSON-safe dictionary."""
        return {
            "name": self.name,
            "entity_type": self.entity_type,
            "start": self.start,
            "end": self.end,
            "quote": self.quote,
        }


@dataclass(frozen=True)
class IdCandidate:
    """Candidate ATT&CK group/software ID span detected in source text."""

    cited_id: str
    normalized_id: str
    start: int
    end: int
    quote: str
    context_kind: str
    context_detail: str
    embedded_in_token: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ID candidate to a JSON-safe dictionary."""
        return {
            "cited_id": self.cited_id,
            "normalized_id": self.normalized_id,
            "start": self.start,
            "end": self.end,
            "quote": self.quote,
            "context_kind": self.context_kind,
            "context_detail": self.context_detail,
            "embedded_in_token": self.embedded_in_token,
        }


@dataclass(frozen=True)
class ResolvedIdRecord:
    """Resolution or abstention outcome for a single cited ATT&CK ID span."""

    cited_id: str
    normalized_id: str
    start: int
    end: int
    quote: str
    context_kind: str
    context_detail: str
    resolved: bool
    abstention_reason: str | None
    catalog_name: str | None
    catalog_type: str | None
    catalog_version: str | None
    merged_with_mention: str | None
    contradiction_flagged: bool
    contradiction_reason: str | None
    emitted_relations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ID resolution record to a JSON-safe dictionary."""
        return {
            "cited_id": self.cited_id,
            "normalized_id": self.normalized_id,
            "start": self.start,
            "end": self.end,
            "quote": self.quote,
            "context_kind": self.context_kind,
            "context_detail": self.context_detail,
            "resolved": self.resolved,
            "abstention_reason": self.abstention_reason,
            "catalog_name": self.catalog_name,
            "catalog_type": self.catalog_type,
            "catalog_version": self.catalog_version,
            "merged_with_mention": self.merged_with_mention,
            "contradiction_flagged": self.contradiction_flagged,
            "contradiction_reason": self.contradiction_reason,
            "emitted_relations": list(self.emitted_relations),
        }


@dataclass(frozen=True)
class ResolvedEntity:
    """Deduplicated entity record after merging named mentions and resolved IDs."""

    entity_key: str
    name: str
    stix_type: str
    cited_ids: tuple[str, ...]
    source_mentions: tuple[str, ...]
    catalog_name: str | None
    catalog_version: str | None
    contradiction_flagged: bool
    contradiction_details: tuple[str, ...]
    emitted_relations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this resolved entity to a JSON-safe dictionary."""
        return {
            "entity_key": self.entity_key,
            "name": self.name,
            "stix_type": self.stix_type,
            "cited_ids": list(self.cited_ids),
            "source_mentions": list(self.source_mentions),
            "catalog_name": self.catalog_name,
            "catalog_version": self.catalog_version,
            "contradiction_flagged": self.contradiction_flagged,
            "contradiction_details": list(self.contradiction_details),
            "emitted_relations": list(self.emitted_relations),
        }


@dataclass(frozen=True)
class ExpectedOutcome:
    """Gold annotations used to score a single evaluation case."""

    expected_resolved_ids: tuple[str, ...] = ()
    expected_abstentions: tuple[tuple[str, str], ...] = ()
    expected_types: tuple[tuple[str, str], ...] = ()
    expected_contradiction_ids: tuple[str, ...] = ()
    expected_merged_ids: tuple[str, ...] = ()
    hardware_or_product_codes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize expected gold annotations to a JSON-safe dictionary."""
        return {
            "expected_resolved_ids": list(self.expected_resolved_ids),
            "expected_abstentions": {k: v for k, v in self.expected_abstentions},
            "expected_types": {k: v for k, v in self.expected_types},
            "expected_contradiction_ids": list(self.expected_contradiction_ids),
            "expected_merged_ids": list(self.expected_merged_ids),
            "hardware_or_product_codes": list(self.hardware_or_product_codes),
        }


@dataclass(frozen=True)
class AttackIdCase:
    """Single offline evaluation case for bare ATT&CK ID resolution."""

    case_id: str
    description: str
    source_text: str
    named_mentions: tuple[NamedMention, ...] = ()
    index_available: bool = True
    expected: ExpectedOutcome | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this evaluation case to a JSON-safe dictionary."""
        return {
            "case_id": self.case_id,
            "description": self.description,
            "source_text": self.source_text,
            "named_mentions": [m.to_dict() for m in self.named_mentions],
            "index_available": self.index_available,
            "expected": self.expected.to_dict() if self.expected is not None else None,
        }


@dataclass(frozen=True)
class CaseEvaluation:
    """Complete resolver outputs and per-case scoring counts."""

    case_id: str
    description: str
    index_available: bool
    candidates: tuple[IdCandidate, ...]
    resolutions: tuple[ResolvedIdRecord, ...]
    entities: tuple[ResolvedEntity, ...]
    emitted_relations: tuple[str, ...]
    tp_bare_ids: int
    fp_bare_ids: int
    fn_bare_ids: int
    type_errors: int
    type_checks: int
    hardware_code_fps: int
    hardware_code_total: int
    abstention_mismatches: tuple[str, ...]
    contradictions_flagged: int
    merges_performed: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-case evaluation to a JSON-safe dictionary."""
        return {
            "case_id": self.case_id,
            "description": self.description,
            "index_available": self.index_available,
            "candidates": [c.to_dict() for c in self.candidates],
            "resolutions": [r.to_dict() for r in self.resolutions],
            "entities": [e.to_dict() for e in self.entities],
            "emitted_relations": list(self.emitted_relations),
            "tp_bare_ids": self.tp_bare_ids,
            "fp_bare_ids": self.fp_bare_ids,
            "fn_bare_ids": self.fn_bare_ids,
            "type_errors": self.type_errors,
            "type_checks": self.type_checks,
            "hardware_code_fps": self.hardware_code_fps,
            "hardware_code_total": self.hardware_code_total,
            "abstention_mismatches": list(self.abstention_mismatches),
            "contradictions_flagged": self.contradictions_flagged,
            "merges_performed": self.merges_performed,
        }


@dataclass(frozen=True)
class AggregateMetrics:
    """Aggregate precision, recall, error-rate, and abstention metrics."""

    bare_id_precision: float | None
    bare_id_tp: int
    bare_id_predicted: int
    bare_id_recall: float | None
    bare_id_gold: int
    type_error_rate: float | None
    type_errors: int
    type_checks: int
    hardware_fp_rate: float | None
    hardware_fps: int
    hardware_code_total: int
    contradictions_flagged: int
    merges_performed: int
    emitted_relations_count: int
    abstention_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize aggregate metrics to a JSON-safe dictionary."""
        return {
            "bare_id_precision": self.bare_id_precision,
            "bare_id_tp": self.bare_id_tp,
            "bare_id_predicted": self.bare_id_predicted,
            "bare_id_recall": self.bare_id_recall,
            "bare_id_gold": self.bare_id_gold,
            "type_error_rate": self.type_error_rate,
            "type_errors": self.type_errors,
            "type_checks": self.type_checks,
            "hardware_fp_rate": self.hardware_fp_rate,
            "hardware_fps": self.hardware_fps,
            "hardware_code_total": self.hardware_code_total,
            "contradictions_flagged": self.contradictions_flagged,
            "merges_performed": self.merges_performed,
            "emitted_relations_count": self.emitted_relations_count,
            "abstention_counts": dict(self.abstention_counts),
        }


@dataclass(frozen=True)
class AttackIdEvalReport:
    """Top-level evaluation report produced by the bare ATT&CK ID harness."""

    schema_version: str
    evaluator_version: str
    source: str
    dataset_version: str
    catalog_version: str
    real_llm_executed: bool
    total_cases: int
    metrics: AggregateMetrics
    case_evaluations: tuple[CaseEvaluation, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this evaluation report to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "source": self.source,
            "dataset_version": self.dataset_version,
            "catalog_version": self.catalog_version,
            "real_llm_executed": self.real_llm_executed,
            "total_cases": self.total_cases,
            "metrics": self.metrics.to_dict(),
            "case_evaluations": [ce.to_dict() for ce in self.case_evaluations],
            "limitations": list(self.limitations),
        }


def build_default_offline_catalog(
    catalog_version: str = DEFAULT_CATALOG_VERSION,
) -> dict[str, AttackCatalogEntry]:
    """Return the bundled offline synthetic ATT&CK group/software catalog snapshot."""
    entries = (
        AttackCatalogEntry(
            attack_id="G0007",
            name="APT28",
            entity_type="group",
            aliases=("Fancy Bear", "Sofacy", "Pawn Storm"),
            status=STATUS_ACTIVE,
            catalog_version=catalog_version,
            description="Synthetic offline snapshot entry for ATT&CK group G0007.",
        ),
        AttackCatalogEntry(
            attack_id="G0016",
            name="APT29",
            entity_type="group",
            aliases=("Cozy Bear", "Midnight Blizzard"),
            status=STATUS_ACTIVE,
            catalog_version=catalog_version,
            description="Synthetic offline snapshot entry for ATT&CK group G0016.",
        ),
        AttackCatalogEntry(
            attack_id="G0046",
            name="FIN7",
            entity_type="group",
            aliases=("Carbanak Group",),
            status=STATUS_ACTIVE,
            catalog_version=catalog_version,
            description="Synthetic offline snapshot entry for ATT&CK group G0046.",
        ),
        AttackCatalogEntry(
            attack_id="G0088",
            name="TEMP.Deprecated",
            entity_type="group",
            status=STATUS_DEPRECATED,
            catalog_version=catalog_version,
            description="Synthetic deprecated group entry.",
        ),
        AttackCatalogEntry(
            attack_id="G0099",
            name="LegacyAliasGroup",
            entity_type="group",
            status=STATUS_REVOKED,
            revoked_by="G0016",
            catalog_version=catalog_version,
            description="Synthetic revoked group entry superseded by G0016.",
        ),
        AttackCatalogEntry(
            attack_id="G0111",
            name="AmbiguousCluster",
            entity_type="group",
            status=STATUS_AMBIGUOUS,
            catalog_version=catalog_version,
            description="Synthetic ambiguous group entry.",
        ),
        AttackCatalogEntry(
            attack_id="S0002",
            name="Mimikatz",
            entity_type="tool",
            aliases=("sekurlsa",),
            status=STATUS_ACTIVE,
            catalog_version=catalog_version,
            description="Synthetic offline snapshot entry for ATT&CK software S0002.",
        ),
        AttackCatalogEntry(
            attack_id="S0154",
            name="Cobalt Strike",
            entity_type="malware",
            aliases=("Beacon",),
            status=STATUS_ACTIVE,
            catalog_version=catalog_version,
            description="Synthetic offline snapshot entry for ATT&CK software S0154.",
        ),
        AttackCatalogEntry(
            attack_id="S0222",
            name="LegacyDropper",
            entity_type="malware",
            status=STATUS_DEPRECATED,
            catalog_version=catalog_version,
            description="Synthetic deprecated software entry.",
        ),
        AttackCatalogEntry(
            attack_id="S0333",
            name="RevokedLoader",
            entity_type="malware",
            status=STATUS_REVOKED,
            revoked_by="S0154",
            catalog_version=catalog_version,
            description="Synthetic revoked software entry superseded by S0154.",
        ),
        AttackCatalogEntry(
            attack_id="S0444",
            name="AmbiguousUtil",
            entity_type="tool",
            status=STATUS_AMBIGUOUS,
            catalog_version=catalog_version,
            description="Synthetic ambiguous software entry.",
        ),
    )
    return {entry.attack_id: entry for entry in entries}


def actor_stix_type(
    name: str,
    *,
    catalog: Mapping[str, AttackCatalogEntry] | None,
    index_available: bool = True,
    resolved_id: str | None = None,
) -> str:
    """Map an actor/group mention to ``intrusion-set`` or ``threat-actor`` per ADR-0142.

    Recognized active ATT&CK groups in the offline catalog snapshot map to
    ``intrusion-set``.  Unknown groups or mentions evaluated while the index is
    unavailable stay ``threat-actor``.
    """
    if not index_available or not catalog:
        return STIX_THREAT_ACTOR

    if resolved_id is not None:
        entry = catalog.get(_norm_id(resolved_id))
        if entry is not None and entry.status == STATUS_ACTIVE and entry.entity_type == "group":
            return STIX_INTRUSION_SET

    norm = _norm_name(name)
    if norm:
        for entry in catalog.values():
            if entry.status != STATUS_ACTIVE or entry.entity_type != "group":
                continue
            names = {_norm_name(entry.name), *(_norm_name(a) for a in entry.aliases)}
            if norm in names:
                return STIX_INTRUSION_SET

    return STIX_THREAT_ACTOR


def _parse_official_attack_url(raw_url: str) -> tuple[str, int, int, str] | None:
    """Return ``(normalized_url, id_rel_start, id_rel_end, id_text)`` for official ATT&CK URLs."""
    cleaned = raw_url.rstrip(_URL_TRAILING_PUNCT)
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    if (parsed.hostname or "").lower() != OFFICIAL_ATTACK_HOST:
        return None
    match = _OFFICIAL_PATH_RE.match(parsed.path)
    if match is None:
        return None
    section = match.group(1).lower()
    raw_id = match.group(2)
    upper_id = raw_id.upper()
    if section == "groups" and not upper_id.startswith("G"):
        return None
    if section == "software" and not upper_id.startswith("S"):
        return None

    rel_path_start = cleaned.find(parsed.path)
    if rel_path_start < 0:
        return None
    id_rel_start = rel_path_start + match.start(2)
    id_rel_end = rel_path_start + match.end(2)
    return cleaned, id_rel_start, id_rel_end, raw_id


def extract_attack_id_candidates(source_text: str) -> tuple[IdCandidate, ...]:
    """Extract bare ``G####``/``S####`` candidates with deterministic context labels."""
    if not source_text:
        return ()

    candidates: list[IdCandidate] = []
    official_url_spans: list[tuple[int, int]] = []
    untrusted_url_spans: list[tuple[int, int]] = []

    lines = _line_spans(source_text)

    def _quote_for_pos(pos: int) -> str:
        """Return the line containing ``pos`` as the verbatim quote span."""
        for l_start, l_end, l_text in lines:
            if l_start <= pos <= l_end:
                return l_text
        return ""

    # Pass 1: classify all URLs using exact parsed host matching.
    for url_match in _URL_RE.finditer(source_text):
        u_start = url_match.start()
        raw_url = url_match.group(0).rstrip(_URL_TRAILING_PUNCT)
        u_end = u_start + len(raw_url)
        official = _parse_official_attack_url(raw_url)
        if official is not None:
            cleaned_url, rel_start, rel_end, raw_id = official
            abs_start = u_start + rel_start
            abs_end = u_start + rel_end
            candidates.append(
                IdCandidate(
                    cited_id=raw_id,
                    normalized_id=_norm_id(raw_id),
                    start=abs_start,
                    end=abs_end,
                    quote=_quote_for_pos(abs_start),
                    context_kind=CONTEXT_OFFICIAL_URL,
                    context_detail=cleaned_url,
                    embedded_in_token=False,
                )
            )
            official_url_spans.append((u_start, u_end))
        else:
            untrusted_url_spans.append((u_start, u_end))

    def _in_spans(start: int, end: int, spans: Sequence[tuple[int, int]]) -> bool:
        """Return True when ``[start, end)`` overlaps any span in ``spans``."""
        return any(start < sp_end and end > sp_start for sp_start, sp_end in spans)

    # Pass 2: walk line-by-line tracking Markdown pipe-table ATT&CK header columns.
    active_header_cols: dict[int, str] | None = None
    for l_start, _l_end, l_text in lines:
        is_pipe_row = "|" in l_text and l_text.strip() != ""
        table_cells: list[tuple[int, int, str]] = []
        if is_pipe_row:
            table_cells = _split_pipe_cells(l_start, l_text)
            if _is_separator_row(table_cells):
                continue
            if active_header_cols is None:
                header_cols: dict[int, str] = {}
                for col_idx, (_, _, cell_text) in enumerate(table_cells):
                    if _TABLE_HEADER_RE.search(cell_text):
                        header_cols[col_idx] = cell_text
                if header_cols:
                    active_header_cols = header_cols
                    continue
        else:
            active_header_cols = None

        line_has_label = bool(_EXPLICIT_LABEL_RE.search(l_text))
        for match in _ID_TOKEN_RE.finditer(l_text):
            raw_id = match.group(1)
            abs_start = l_start + match.start(1)
            abs_end = l_start + match.end(1)
            if _in_spans(abs_start, abs_end, official_url_spans):
                continue

            embedded, full_token = _is_embedded_in_token(source_text, abs_start, abs_end)
            if embedded:
                candidates.append(
                    IdCandidate(
                        cited_id=raw_id,
                        normalized_id=_norm_id(raw_id),
                        start=abs_start,
                        end=abs_end,
                        quote=l_text,
                        context_kind=CONTEXT_NONE,
                        context_detail=f"embedded_in:{full_token}",
                        embedded_in_token=True,
                    )
                )
                continue

            if _in_spans(abs_start, abs_end, untrusted_url_spans):
                candidates.append(
                    IdCandidate(
                        cited_id=raw_id,
                        normalized_id=_norm_id(raw_id),
                        start=abs_start,
                        end=abs_end,
                        quote=l_text,
                        context_kind=CONTEXT_NONE,
                        context_detail="untrusted_url_host",
                        embedded_in_token=False,
                    )
                )
                continue

            context_kind = CONTEXT_NONE
            context_detail = "missing_attack_context"
            if is_pipe_row and active_header_cols is not None:
                for col_idx, (c_start, c_end, cell_text) in enumerate(table_cells):
                    if c_start <= abs_start and abs_end <= c_end:
                        if col_idx in active_header_cols:
                            context_kind = CONTEXT_TABLE_HEADER
                            context_detail = f"column:{active_header_cols[col_idx]}"
                        elif _EXPLICIT_LABEL_RE.search(cell_text):
                            context_kind = CONTEXT_EXPLICIT_LABEL
                            context_detail = "table_cell_label"
                        break
            elif line_has_label:
                label_match = _EXPLICIT_LABEL_RE.search(l_text)
                context_kind = CONTEXT_EXPLICIT_LABEL
                context_detail = f"label:{label_match.group(0)}" if label_match else "explicit_label"

            candidates.append(
                IdCandidate(
                    cited_id=raw_id,
                    normalized_id=_norm_id(raw_id),
                    start=abs_start,
                    end=abs_end,
                    quote=l_text,
                    context_kind=context_kind,
                    context_detail=context_detail,
                    embedded_in_token=False,
                )
            )

    candidates.sort(key=lambda c: (c.start, c.end, c.normalized_id))
    return tuple(candidates)


def _catalog_names(entry: AttackCatalogEntry) -> set[str]:
    """Return all normalized canonical names and aliases for a catalog entry."""
    return {_norm_name(entry.name), *(_norm_name(a) for a in entry.aliases)}


def _is_compatible_family(mention_type: str, catalog_type: str) -> bool:
    """Return True when a mention type and catalog STIX type belong to the same family."""
    m_type = mention_type.strip().lower().replace("_", "-")
    if catalog_type == STIX_INTRUSION_SET:
        return m_type in {"group", STIX_THREAT_ACTOR, STIX_INTRUSION_SET}
    if catalog_type in {STIX_MALWARE, STIX_TOOL}:
        return m_type in {STIX_MALWARE, STIX_TOOL, "software"}
    return False


def _mention_on_same_line(mention: NamedMention, candidate: IdCandidate) -> bool:
    """Return True when ``mention`` appears on the same line/quote as ``candidate``."""
    if mention.quote and candidate.quote:
        if _norm_name(mention.quote) == _norm_name(candidate.quote):
            return True
    if candidate.quote and _norm_name(mention.name) in _norm_name(candidate.quote):
        return True
    return False


def _canonical_stix_type(
    mention: NamedMention,
    *,
    catalog: Mapping[str, AttackCatalogEntry] | None,
    index_available: bool,
) -> str:
    """Determine the canonical STIX type for a named mention per ADR-0142."""
    m_type = mention.entity_type.strip().lower().replace("_", "-")
    if m_type in {"group", STIX_THREAT_ACTOR, STIX_INTRUSION_SET}:
        return actor_stix_type(mention.name, catalog=catalog, index_available=index_available)
    if m_type == STIX_MALWARE:
        return STIX_MALWARE
    if m_type == STIX_TOOL:
        return STIX_TOOL
    return m_type or STIX_THREAT_ACTOR


def resolve_case(
    case: AttackIdCase,
    catalog: Mapping[str, AttackCatalogEntry],
) -> CaseEvaluation:
    """Run deterministic bare ATT&CK ID resolution and scoring on a single case."""
    candidates = extract_attack_id_candidates(case.source_text)
    resolutions: list[ResolvedIdRecord] = []

    # Mutable entity accumulators keyed by entity_key.
    entity_order: list[str] = []
    entity_data: dict[str, dict[str, Any]] = {}

    def _register_entity(
        entity_key: str,
        *,
        name: str,
        stix_type: str,
        catalog_name: str | None = None,
        catalog_version: str | None = None,
    ) -> dict[str, Any]:
        """Create or fetch an entity accumulator without duplicating entries."""
        if entity_key not in entity_data:
            entity_order.append(entity_key)
            entity_data[entity_key] = {
                "entity_key": entity_key,
                "name": name,
                "stix_type": stix_type,
                "cited_ids": [],
                "source_mentions": [],
                "catalog_name": catalog_name,
                "catalog_version": catalog_version,
                "contradiction_flagged": False,
                "contradiction_details": [],
            }
        return entity_data[entity_key]

    # Seed entities from pre-extracted named mentions (deduplicated by normalized name + family).
    mention_entity_key: list[str] = []
    for mention in case.named_mentions:
        stix_type = _canonical_stix_type(
            mention,
            catalog=catalog,
            index_available=case.index_available,
        )
        m_norm = _norm_name(mention.name)
        key = f"mention:{m_norm}"
        if stix_type == STIX_INTRUSION_SET and case.index_available:
            for cat_item in catalog.values():
                if (
                    cat_item.status == STATUS_ACTIVE
                    and cat_item.entity_type == "group"
                    and m_norm in _catalog_names(cat_item)
                ):
                    key = f"catalog:{cat_item.attack_id}"
                    break
        elif stix_type in {STIX_MALWARE, STIX_TOOL} and case.index_available:
            for cat_item in catalog.values():
                if (
                    cat_item.status == STATUS_ACTIVE
                    and cat_item.entity_type == stix_type
                    and m_norm in _catalog_names(cat_item)
                ):
                    key = f"catalog:{cat_item.attack_id}"
                    break
        ent = _register_entity(key, name=mention.name, stix_type=stix_type)
        if mention.name not in ent["source_mentions"]:
            ent["source_mentions"].append(mention.name)
        mention_entity_key.append(key)

    contradictions_flagged = 0
    merges_performed = 0

    for cand in candidates:
        if cand.embedded_in_token:
            resolutions.append(
                ResolvedIdRecord(
                    cited_id=cand.cited_id,
                    normalized_id=cand.normalized_id,
                    start=cand.start,
                    end=cand.end,
                    quote=cand.quote,
                    context_kind=cand.context_kind,
                    context_detail=cand.context_detail,
                    resolved=False,
                    abstention_reason=ABSTAIN_EMBEDDED_IN_TOKEN,
                    catalog_name=None,
                    catalog_type=None,
                    catalog_version=None,
                    merged_with_mention=None,
                    contradiction_flagged=False,
                    contradiction_reason=None,
                    emitted_relations=(),
                )
            )
            continue

        if cand.context_kind == CONTEXT_NONE:
            resolutions.append(
                ResolvedIdRecord(
                    cited_id=cand.cited_id,
                    normalized_id=cand.normalized_id,
                    start=cand.start,
                    end=cand.end,
                    quote=cand.quote,
                    context_kind=cand.context_kind,
                    context_detail=cand.context_detail,
                    resolved=False,
                    abstention_reason=ABSTAIN_NO_ATTACK_CONTEXT,
                    catalog_name=None,
                    catalog_type=None,
                    catalog_version=None,
                    merged_with_mention=None,
                    contradiction_flagged=False,
                    contradiction_reason=None,
                    emitted_relations=(),
                )
            )
            continue

        if not case.index_available:
            resolutions.append(
                ResolvedIdRecord(
                    cited_id=cand.cited_id,
                    normalized_id=cand.normalized_id,
                    start=cand.start,
                    end=cand.end,
                    quote=cand.quote,
                    context_kind=cand.context_kind,
                    context_detail=cand.context_detail,
                    resolved=False,
                    abstention_reason=ABSTAIN_INDEX_UNAVAILABLE,
                    catalog_name=None,
                    catalog_type=None,
                    catalog_version=None,
                    merged_with_mention=None,
                    contradiction_flagged=False,
                    contradiction_reason=None,
                    emitted_relations=(),
                )
            )
            continue

        entry = catalog.get(cand.normalized_id)
        if entry is None:
            resolutions.append(
                ResolvedIdRecord(
                    cited_id=cand.cited_id,
                    normalized_id=cand.normalized_id,
                    start=cand.start,
                    end=cand.end,
                    quote=cand.quote,
                    context_kind=cand.context_kind,
                    context_detail=cand.context_detail,
                    resolved=False,
                    abstention_reason=ABSTAIN_UNKNOWN_ID,
                    catalog_name=None,
                    catalog_type=None,
                    catalog_version=None,
                    merged_with_mention=None,
                    contradiction_flagged=False,
                    contradiction_reason=None,
                    emitted_relations=(),
                )
            )
            continue

        if entry.status == STATUS_DEPRECATED:
            resolutions.append(
                ResolvedIdRecord(
                    cited_id=cand.cited_id,
                    normalized_id=cand.normalized_id,
                    start=cand.start,
                    end=cand.end,
                    quote=cand.quote,
                    context_kind=cand.context_kind,
                    context_detail=cand.context_detail,
                    resolved=False,
                    abstention_reason=ABSTAIN_DEPRECATED_ID,
                    catalog_name=None,
                    catalog_type=None,
                    catalog_version=entry.catalog_version,
                    merged_with_mention=None,
                    contradiction_flagged=False,
                    contradiction_reason=None,
                    emitted_relations=(),
                )
            )
            continue

        if entry.status == STATUS_REVOKED:
            resolutions.append(
                ResolvedIdRecord(
                    cited_id=cand.cited_id,
                    normalized_id=cand.normalized_id,
                    start=cand.start,
                    end=cand.end,
                    quote=cand.quote,
                    context_kind=cand.context_kind,
                    context_detail=cand.context_detail,
                    resolved=False,
                    abstention_reason=ABSTAIN_REVOKED_ID,
                    catalog_name=None,
                    catalog_type=None,
                    catalog_version=entry.catalog_version,
                    merged_with_mention=None,
                    contradiction_flagged=False,
                    contradiction_reason=None,
                    emitted_relations=(),
                )
            )
            continue

        if entry.status == STATUS_AMBIGUOUS or not _is_id_consistent_with_type(entry.attack_id, entry.entity_type):
            resolutions.append(
                ResolvedIdRecord(
                    cited_id=cand.cited_id,
                    normalized_id=cand.normalized_id,
                    start=cand.start,
                    end=cand.end,
                    quote=cand.quote,
                    context_kind=cand.context_kind,
                    context_detail=cand.context_detail,
                    resolved=False,
                    abstention_reason=ABSTAIN_AMBIGUOUS_ID,
                    catalog_name=None,
                    catalog_type=None,
                    catalog_version=entry.catalog_version,
                    merged_with_mention=None,
                    contradiction_flagged=False,
                    contradiction_reason=None,
                    emitted_relations=(),
                )
            )
            continue

        catalog_type = STIX_INTRUSION_SET if entry.entity_type == "group" else entry.entity_type
        known_names = _catalog_names(entry)

        merged_mention: str | None = None
        contradiction_flagged = False
        contradiction_reason: str | None = None

        # Check matching named mentions first (same catalog name or alias).
        for idx, mention in enumerate(case.named_mentions):
            if _is_compatible_family(mention.entity_type, catalog_type) and _norm_name(mention.name) in known_names:
                merged_mention = mention.name
                ent = entity_data[mention_entity_key[idx]]
                ent["stix_type"] = catalog_type
                ent["catalog_name"] = entry.name
                ent["catalog_version"] = entry.catalog_version
                if cand.cited_id not in ent["cited_ids"]:
                    ent["cited_ids"].append(cand.cited_id)
                merges_performed += 1
                break

        # If not matched, check for paired contradicting mentions on the same line/quote.
        if merged_mention is None:
            for idx, mention in enumerate(case.named_mentions):
                if (
                    _is_compatible_family(mention.entity_type, catalog_type)
                    and _mention_on_same_line(mention, cand)
                    and _norm_name(mention.name) not in known_names
                ):
                    contradiction_flagged = True
                    contradiction_reason = (
                        f"mention {mention.name!r} conflicts with catalog name "
                        f"{entry.name!r} for {cand.normalized_id}"
                    )
                    contradictions_flagged += 1
                    m_ent = entity_data[mention_entity_key[idx]]
                    m_ent["contradiction_flagged"] = True
                    if contradiction_reason not in m_ent["contradiction_details"]:
                        m_ent["contradiction_details"].append(contradiction_reason)
                    break

            id_ent = _register_entity(
                f"catalog:{entry.attack_id}",
                name=entry.name,
                stix_type=catalog_type,
                catalog_name=entry.name,
                catalog_version=entry.catalog_version,
            )
            id_ent["catalog_name"] = entry.name
            id_ent["catalog_version"] = entry.catalog_version
            if cand.cited_id not in id_ent["cited_ids"]:
                id_ent["cited_ids"].append(cand.cited_id)
            if contradiction_flagged and contradiction_reason is not None:
                id_ent["contradiction_flagged"] = True
                if contradiction_reason not in id_ent["contradiction_details"]:
                    id_ent["contradiction_details"].append(contradiction_reason)

        resolutions.append(
            ResolvedIdRecord(
                cited_id=cand.cited_id,
                normalized_id=cand.normalized_id,
                start=cand.start,
                end=cand.end,
                quote=cand.quote,
                context_kind=cand.context_kind,
                context_detail=cand.context_detail,
                resolved=True,
                abstention_reason=None,
                catalog_name=entry.name,
                catalog_type=catalog_type,
                catalog_version=entry.catalog_version,
                merged_with_mention=merged_mention,
                contradiction_flagged=contradiction_flagged,
                contradiction_reason=contradiction_reason,
                emitted_relations=(),
            )
        )

    entities = tuple(
        ResolvedEntity(
            entity_key=entity_data[k]["entity_key"],
            name=entity_data[k]["name"],
            stix_type=entity_data[k]["stix_type"],
            cited_ids=tuple(entity_data[k]["cited_ids"]),
            source_mentions=tuple(entity_data[k]["source_mentions"]),
            catalog_name=entity_data[k]["catalog_name"],
            catalog_version=entity_data[k]["catalog_version"],
            contradiction_flagged=entity_data[k]["contradiction_flagged"],
            contradiction_details=tuple(entity_data[k]["contradiction_details"]),
            emitted_relations=(),
        )
        for k in entity_order
    )

    tp_bare = 0
    fp_bare = 0
    fn_bare = 0
    type_errors = 0
    type_checks = 0
    hw_fps = 0
    hw_total = 0
    abstention_mismatches: list[str] = []

    if case.expected is not None:
        exp = case.expected
        gold_resolved = {_norm_id(item) for item in exp.expected_resolved_ids}
        pred_resolved = {r.normalized_id for r in resolutions if r.resolved}
        tp_bare = len(pred_resolved & gold_resolved)
        fp_bare = len(pred_resolved - gold_resolved)
        fn_bare = len(gold_resolved - pred_resolved)

        abstentions_by_id: dict[str, set[str]] = {}
        for r in resolutions:
            if not r.resolved and r.abstention_reason is not None:
                abstentions_by_id.setdefault(r.normalized_id, set()).add(r.abstention_reason)
        for exp_id, exp_reason in exp.expected_abstentions:
            norm_exp_id = _norm_id(exp_id)
            actual_reasons = abstentions_by_id.get(norm_exp_id, set())
            if exp_reason not in actual_reasons:
                abstention_mismatches.append(
                    f"{norm_exp_id}: expected {exp_reason}, got {sorted(actual_reasons)}"
                )

        res_type_by_id = {r.normalized_id: r.catalog_type for r in resolutions if r.resolved}
        ent_type_by_name = {_norm_name(e.name): e.stix_type for e in entities}
        for key, expected_type in exp.expected_types:
            norm_key_id = _norm_id(key)
            actual_type: str | None = None
            if norm_key_id in res_type_by_id:
                actual_type = res_type_by_id[norm_key_id]
            else:
                actual_type = ent_type_by_name.get(_norm_name(key))
            type_checks += 1
            if actual_type != expected_type:
                type_errors += 1

        for hw_code in exp.hardware_or_product_codes:
            hw_total += 1
            if _norm_id(hw_code) in pred_resolved:
                hw_fps += 1

    return CaseEvaluation(
        case_id=case.case_id,
        description=case.description,
        index_available=case.index_available,
        candidates=candidates,
        resolutions=tuple(resolutions),
        entities=entities,
        emitted_relations=(),
        tp_bare_ids=tp_bare,
        fp_bare_ids=fp_bare,
        fn_bare_ids=fn_bare,
        type_errors=type_errors,
        type_checks=type_checks,
        hardware_code_fps=hw_fps,
        hardware_code_total=hw_total,
        abstention_mismatches=tuple(abstention_mismatches),
        contradictions_flagged=contradictions_flagged,
        merges_performed=merges_performed,
    )


def build_synthetic_attack_id_fixtures() -> tuple[AttackIdCase, ...]:
    """Return offline synthetic cases covering all bare ATT&CK ID resolution paths."""
    return (
        AttackIdCase(
            case_id="id-01-table-header-bare",
            description="Bare G0007 and S0002 resolved from an ATT&CK ID table column without relations.",
            source_text=(
                "| ATT&CK ID | Analyst Note |\n"
                "| --- | --- |\n"
                "| G0007 | Observed during initial triage |\n"
                "| S0002 | Referenced in appendix table |\n"
            ),
            expected=ExpectedOutcome(
                expected_resolved_ids=("G0007", "S0002"),
                expected_types=(("G0007", STIX_INTRUSION_SET), ("S0002", STIX_TOOL)),
            ),
        ),
        AttackIdCase(
            case_id="id-02-id-name-merge",
            description="Bare ATT&CK ID merges with matching alias mention without duplicating entities.",
            source_text="ATT&CK group Fancy Bear (G0007) was mentioned in the briefing.",
            named_mentions=(NamedMention(name="Fancy Bear", entity_type="group"),),
            expected=ExpectedOutcome(
                expected_resolved_ids=("G0007",),
                expected_types=(("G0007", STIX_INTRUSION_SET),),
                expected_merged_ids=("G0007",),
            ),
        ),
        AttackIdCase(
            case_id="id-03-name-id-contradiction",
            description="Paired APT29 mention contradicts catalog entry for G0007 (APT28).",
            source_text="ATT&CK group APT29 (G0007) targeted financial services.",
            named_mentions=(NamedMention(name="APT29", entity_type="group"),),
            expected=ExpectedOutcome(
                expected_resolved_ids=("G0007",),
                expected_types=(("G0007", STIX_INTRUSION_SET),),
                expected_contradiction_ids=("G0007",),
            ),
        ),
        AttackIdCase(
            case_id="id-04-official-attack-url",
            description="Official attack.mitre.org URLs authorize bare group and software IDs.",
            source_text=(
                "Reference entries: https://attack.mitre.org/groups/G0016/ "
                "and https://attack.mitre.org/software/S0154/"
            ),
            expected=ExpectedOutcome(
                expected_resolved_ids=("G0016", "S0154"),
                expected_types=(("G0016", STIX_INTRUSION_SET), ("S0154", STIX_MALWARE)),
            ),
        ),
        AttackIdCase(
            case_id="id-05-spoofed-url-rejected",
            description="Spoofed hostnames containing attack.mitre.org are rejected.",
            source_text=(
                "MITRE ATT&CK copy at https://evil.example/attack.mitre.org/groups/G0007 "
                "and https://attack.mitre.org.evil.example/software/S0002"
            ),
            expected=ExpectedOutcome(
                expected_abstentions=(
                    ("G0007", ABSTAIN_NO_ATTACK_CONTEXT),
                    ("S0002", ABSTAIN_NO_ATTACK_CONTEXT),
                ),
            ),
        ),
        AttackIdCase(
            case_id="id-06-hardware-code-no-context",
            description="Ordinary hardware/product codes S0002 and G0007 without ATT&CK context abstain.",
            source_text="Replaced power module S0002 and gateway chassis G0007 in rack 4.",
            expected=ExpectedOutcome(
                expected_abstentions=(
                    ("G0007", ABSTAIN_NO_ATTACK_CONTEXT),
                    ("S0002", ABSTAIN_NO_ATTACK_CONTEXT),
                ),
                hardware_or_product_codes=("S0002", "G0007"),
            ),
        ),
        AttackIdCase(
            case_id="id-07-embedded-in-token",
            description="IDs embedded inside longer alphanumeric tokens abstain even with ATT&CK prose.",
            source_text="ATT&CK software package PKG0007X and token abS0002cd are not bare IDs.",
            expected=ExpectedOutcome(
                expected_abstentions=(
                    ("G0007", ABSTAIN_EMBEDDED_IN_TOKEN),
                    ("S0002", ABSTAIN_EMBEDDED_IN_TOKEN),
                ),
            ),
        ),
        AttackIdCase(
            case_id="id-08-unknown-id",
            description="ID absent from the offline catalog snapshot abstains as unknown_id.",
            source_text="ATT&CK group G9999 was listed in an unverified appendix.",
            expected=ExpectedOutcome(
                expected_abstentions=(("G9999", ABSTAIN_UNKNOWN_ID),),
            ),
        ),
        AttackIdCase(
            case_id="id-09-deprecated-id",
            description="Deprecated group and software IDs abstain as deprecated_id.",
            source_text="ATT&CK group G0088 and ATT&CK software S0222 appear in legacy records.",
            expected=ExpectedOutcome(
                expected_abstentions=(
                    ("G0088", ABSTAIN_DEPRECATED_ID),
                    ("S0222", ABSTAIN_DEPRECATED_ID),
                ),
            ),
        ),
        AttackIdCase(
            case_id="id-10-revoked-id",
            description="Revoked group and software IDs abstain as revoked_id.",
            source_text="ATT&CK group G0099 and ATT&CK software S0333 were mapped in prior notes.",
            expected=ExpectedOutcome(
                expected_abstentions=(
                    ("G0099", ABSTAIN_REVOKED_ID),
                    ("S0333", ABSTAIN_REVOKED_ID),
                ),
            ),
        ),
        AttackIdCase(
            case_id="id-11-ambiguous-id",
            description="Ambiguous catalog entries abstain as ambiguous_id.",
            source_text="ATT&CK group G0111 and ATT&CK software S0444 remain ambiguous.",
            expected=ExpectedOutcome(
                expected_abstentions=(
                    ("G0111", ABSTAIN_AMBIGUOUS_ID),
                    ("S0444", ABSTAIN_AMBIGUOUS_ID),
                ),
            ),
        ),
        AttackIdCase(
            case_id="id-12-unknown-group-threat-actor",
            description="Recognized group FIN7 maps to intrusion-set while unknown group stays threat-actor.",
            source_text=(
                "The report tracks RedCedar Collective alongside FIN7 (MITRE ATT&CK group G0046)."
            ),
            named_mentions=(
                NamedMention(name="RedCedar Collective", entity_type="threat-actor"),
                NamedMention(name="FIN7", entity_type="group"),
            ),
            expected=ExpectedOutcome(
                expected_resolved_ids=("G0046",),
                expected_types=(
                    ("G0046", STIX_INTRUSION_SET),
                    ("RedCedar Collective", STIX_THREAT_ACTOR),
                ),
                expected_merged_ids=("G0046",),
            ),
        ),
        AttackIdCase(
            case_id="id-13-index-unavailable",
            description="When the offline catalog index is unavailable, IDs abstain as index_unavailable.",
            source_text="MITRE ATT&CK group G0007 and software S0002.",
            index_available=False,
            expected=ExpectedOutcome(
                expected_abstentions=(
                    ("G0007", ABSTAIN_INDEX_UNAVAILABLE),
                    ("S0002", ABSTAIN_INDEX_UNAVAILABLE),
                ),
            ),
        ),
    )


def _parse_catalog_entry(raw: Any, default_version: str) -> AttackCatalogEntry:
    """Validate and construct an :class:`AttackCatalogEntry` from JSON data."""
    if not isinstance(raw, Mapping):
        raise ValueError("each catalog entry must be a JSON object")
    attack_id = _norm_id(str(raw.get("attack_id", "")))
    if not re.fullmatch(r"[GS]\d{4}", attack_id):
        raise ValueError(f"invalid catalog attack_id {attack_id!r}; expected G#### or S####")
    name = str(raw.get("name", "")).strip()
    if not name:
        raise ValueError(f"catalog entry {attack_id} is missing a non-empty name")
    entity_type = str(raw.get("entity_type", "")).strip().lower()
    if entity_type not in VALID_CATALOG_ENTITY_TYPES:
        raise ValueError(
            f"invalid catalog entity_type {entity_type!r}; expected one of {sorted(VALID_CATALOG_ENTITY_TYPES)}"
        )
    status = str(raw.get("status", STATUS_ACTIVE)).strip().lower()
    if status not in VALID_CATALOG_STATUSES:
        raise ValueError(
            f"invalid catalog status {status!r}; expected one of {sorted(VALID_CATALOG_STATUSES)}"
        )
    raw_aliases = raw.get("aliases", ())
    if not isinstance(raw_aliases, Sequence) or isinstance(raw_aliases, (str, bytes)):
        raise ValueError(f"catalog entry {attack_id} aliases must be a list of strings")
    aliases = tuple(str(a).strip() for a in raw_aliases if str(a).strip())
    revoked_by_val = raw.get("revoked_by")
    revoked_by = _norm_id(str(revoked_by_val)) if revoked_by_val else None
    version = str(raw.get("catalog_version", default_version)).strip() or default_version
    return AttackCatalogEntry(
        attack_id=attack_id,
        name=name,
        entity_type=entity_type,
        aliases=aliases,
        status=status,
        catalog_version=version,
        revoked_by=revoked_by,
        description=str(raw.get("description", "")),
    )


def _parse_mention(raw: Any, case_id: str) -> NamedMention:
    """Validate and construct a :class:`NamedMention` from JSON data."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"case {case_id}: named_mentions entries must be JSON objects")
    name = str(raw.get("name", "")).strip()
    entity_type = str(raw.get("entity_type", "")).strip()
    if not name or not entity_type:
        raise ValueError(f"case {case_id}: each named mention requires non-empty name and entity_type")
    start_val = raw.get("start")
    end_val = raw.get("end")
    start = int(start_val) if isinstance(start_val, int) and not isinstance(start_val, bool) else None
    end = int(end_val) if isinstance(end_val, int) and not isinstance(end_val, bool) else None
    return NamedMention(
        name=name,
        entity_type=entity_type,
        start=start,
        end=end,
        quote=str(raw.get("quote", "")),
    )


def _parse_expected(raw: Any, case_id: str) -> ExpectedOutcome:
    """Validate and construct an :class:`ExpectedOutcome` from JSON data."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"case {case_id}: expected must be a JSON object or null")

    def _str_tuple(field: str) -> tuple[str, ...]:
        val = raw.get(field, ())
        if not isinstance(val, Sequence) or isinstance(val, (str, bytes)):
            raise ValueError(f"case {case_id}: expected.{field} must be a list of strings")
        return tuple(str(item).strip() for item in val if str(item).strip())

    def _str_pairs(field: str) -> tuple[tuple[str, str], ...]:
        val = raw.get(field, {})
        if not isinstance(val, Mapping):
            raise ValueError(f"case {case_id}: expected.{field} must be a JSON object")
        return tuple((str(k).strip(), str(v).strip()) for k, v in val.items())

    return ExpectedOutcome(
        expected_resolved_ids=_str_tuple("expected_resolved_ids"),
        expected_abstentions=_str_pairs("expected_abstentions"),
        expected_types=_str_pairs("expected_types"),
        expected_contradiction_ids=_str_tuple("expected_contradiction_ids"),
        expected_merged_ids=_str_tuple("expected_merged_ids"),
        hardware_or_product_codes=_str_tuple("hardware_or_product_codes"),
    )


def load_attack_id_input(
    path: str | Path,
) -> tuple[tuple[AttackIdCase, ...], dict[str, AttackCatalogEntry], str, str, bool]:
    """Load and validate an archived JSON payload for offline evaluation.

    Returns ``(cases, catalog, dataset_version, catalog_version, real_llm_executed)``.
    Raises ``OSError``, ``json.JSONDecodeError``, or ``ValueError`` on invalid input.
    """
    file_path = Path(path)
    size = file_path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds MAX_INPUT_BYTES ({size} > {MAX_INPUT_BYTES})")
    raw_text = file_path.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    if not isinstance(payload, Mapping):
        raise ValueError("input JSON root must be an object")

    dataset_version = str(payload.get("dataset_version", "archived-dataset")).strip() or "archived-dataset"
    catalog_version = str(payload.get("catalog_version", DEFAULT_CATALOG_VERSION)).strip() or DEFAULT_CATALOG_VERSION
    real_llm_executed = payload.get("real_llm_executed", False)
    if not isinstance(real_llm_executed, bool):
        raise ValueError("real_llm_executed must be a boolean")

    if "catalog" in payload and payload["catalog"] is not None:
        raw_catalog = payload["catalog"]
        if not isinstance(raw_catalog, list):
            raise ValueError("catalog must be a list of catalog entry objects")
        catalog = {}
        for raw_entry in raw_catalog:
            entry = _parse_catalog_entry(raw_entry, catalog_version)
            catalog[entry.attack_id] = entry
    else:
        catalog = build_default_offline_catalog(catalog_version)

    raw_cases = payload.get("cases")
    if not isinstance(raw_cases, list):
        raise ValueError("cases must be a list of evaluation case objects")

    cases: list[AttackIdCase] = []
    for raw_case in raw_cases:
        if not isinstance(raw_case, Mapping):
            raise ValueError("each case must be a JSON object")
        case_id = str(raw_case.get("case_id", "")).strip()
        if not case_id:
            raise ValueError("each case requires a non-empty case_id")
        source_text = raw_case.get("source_text")
        if not isinstance(source_text, str):
            raise ValueError(f"case {case_id}: source_text must be a string")
        raw_mentions = raw_case.get("named_mentions", [])
        if not isinstance(raw_mentions, list):
            raise ValueError(f"case {case_id}: named_mentions must be a list")
        mentions = tuple(_parse_mention(m, case_id) for m in raw_mentions)
        index_available = raw_case.get("index_available", True)
        if not isinstance(index_available, bool):
            raise ValueError(f"case {case_id}: index_available must be a boolean")
        expected_raw = raw_case.get("expected")
        expected = _parse_expected(expected_raw, case_id) if expected_raw is not None else None
        cases.append(
            AttackIdCase(
                case_id=case_id,
                description=str(raw_case.get("description", "")),
                source_text=source_text,
                named_mentions=mentions,
                index_available=index_available,
                expected=expected,
            )
        )

    return tuple(cases), catalog, dataset_version, catalog_version, real_llm_executed


def evaluate_attack_id_resolver(
    input_path: str | Path | None = None,
    *,
    catalog: Mapping[str, AttackCatalogEntry] | None = None,
) -> AttackIdEvalReport:
    """Evaluate the deterministic bare ATT&CK ID resolver offline.

    Defaults to the bundled synthetic fixtures (``real_llm_executed=False``).
    When ``input_path`` is supplied, loads cases (and optionally an offline
    catalog snapshot) from that JSON file.
    """
    if input_path is not None:
        cases, loaded_catalog, dataset_version, catalog_version, real_llm_executed = load_attack_id_input(
            input_path
        )
        active_catalog = dict(catalog) if catalog is not None else loaded_catalog
        source = EVALUATION_SOURCE_ARCHIVE
    else:
        cases = build_synthetic_attack_id_fixtures()
        active_catalog = dict(catalog) if catalog is not None else build_default_offline_catalog()
        dataset_version = DEFAULT_SYNTHETIC_DATASET_VERSION
        catalog_version = (
            next(iter(active_catalog.values())).catalog_version if active_catalog else DEFAULT_CATALOG_VERSION
        )
        real_llm_executed = False
        source = EVALUATION_SOURCE_SYNTHETIC

    case_evals = tuple(resolve_case(case, active_catalog) for case in cases)

    total_tp = sum(ce.tp_bare_ids for ce in case_evals)
    total_fp = sum(ce.fp_bare_ids for ce in case_evals)
    total_fn = sum(ce.fn_bare_ids for ce in case_evals)
    total_type_errors = sum(ce.type_errors for ce in case_evals)
    total_type_checks = sum(ce.type_checks for ce in case_evals)
    total_hw_fps = sum(ce.hardware_code_fps for ce in case_evals)
    total_hw = sum(ce.hardware_code_total for ce in case_evals)
    total_contradictions = sum(ce.contradictions_flagged for ce in case_evals)
    total_merges = sum(ce.merges_performed for ce in case_evals)
    total_relations = sum(len(ce.emitted_relations) for ce in case_evals)

    abstention_counter: Counter[str] = Counter()
    for ce in case_evals:
        for res in ce.resolutions:
            if not res.resolved and res.abstention_reason is not None:
                abstention_counter[res.abstention_reason] += 1
    abstention_counts = {reason: int(abstention_counter.get(reason, 0)) for reason in ABSTENTION_REASONS}

    metrics = AggregateMetrics(
        bare_id_precision=_safe_rate(total_tp, total_tp + total_fp),
        bare_id_tp=total_tp,
        bare_id_predicted=total_tp + total_fp,
        bare_id_recall=_safe_rate(total_tp, total_tp + total_fn),
        bare_id_gold=total_tp + total_fn,
        type_error_rate=_safe_rate(total_type_errors, total_type_checks),
        type_errors=total_type_errors,
        type_checks=total_type_checks,
        hardware_fp_rate=_safe_rate(total_hw_fps, total_hw),
        hardware_fps=total_hw_fps,
        hardware_code_total=total_hw,
        contradictions_flagged=total_contradictions,
        merges_performed=total_merges,
        emitted_relations_count=total_relations,
        abstention_counts=abstention_counts,
    )

    return AttackIdEvalReport(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        source=source,
        dataset_version=dataset_version,
        catalog_version=catalog_version,
        real_llm_executed=real_llm_executed,
        total_cases=len(case_evals),
        metrics=metrics,
        case_evaluations=case_evals,
        limitations=DEFAULT_LIMITATIONS,
    )


def render_markdown_report(report: AttackIdEvalReport) -> str:
    """Render an :class:`AttackIdEvalReport` as a deterministic Markdown summary."""
    m = report.metrics
    lines = [
        "# Bare ATT&CK Group and Software ID Resolver Report (#1395)",
        "",
        f"- `source`: `{report.source}`",
        f"- `dataset_version`: `{report.dataset_version}`",
        f"- `catalog_version`: `{report.catalog_version}`",
        f"- `real_llm_executed`: `{str(report.real_llm_executed).lower()}`",
        f"- Total cases: `{report.total_cases}`",
        "",
        "## Aggregate metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Bare ID precision | {_format_rate(m.bare_id_precision, m.bare_id_tp, m.bare_id_predicted)} |",
        f"| Bare ID recall | {_format_rate(m.bare_id_recall, m.bare_id_tp, m.bare_id_gold)} |",
        f"| Type-error rate | {_format_rate(m.type_error_rate, m.type_errors, m.type_checks)} |",
        (
            f"| Hardware/product code FP rate | "
            f"{_format_rate(m.hardware_fp_rate, m.hardware_fps, m.hardware_code_total)} |"
        ),
        f"| Named-mention merges | {m.merges_performed} |",
        f"| Name/ID contradictions flagged | {m.contradictions_flagged} |",
        f"| Relations emitted from bare IDs | {m.emitted_relations_count} |",
        "",
        "## Abstention breakdown",
        "",
        "| Abstention reason | Count |",
        "|---|---:|",
    ]
    for reason in ABSTENTION_REASONS:
        lines.append(f"| `{reason}` | {m.abstention_counts.get(reason, 0)} |")

    lines.extend(
        [
            "",
            "## Case summary",
            "",
            "| Case | Resolved | Abstained | Entities | Contradictions | Merges | Relations |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for ce in report.case_evaluations:
        resolved_count = sum(1 for r in ce.resolutions if r.resolved)
        abstained_count = sum(1 for r in ce.resolutions if not r.resolved)
        lines.append(
            f"| `{ce.case_id}` | {resolved_count} | {abstained_count} "
            f"| {len(ce.entities)} | {ce.contradictions_flagged} "
            f"| {ce.merges_performed} | {len(ce.emitted_relations)} |"
        )

    lines.extend(
        [
            "",
            "## Limitations",
            "",
        ]
    )
    for note in report.limitations:
        lines.append(f"- {note}")

    return "\n".join(lines) + "\n"
