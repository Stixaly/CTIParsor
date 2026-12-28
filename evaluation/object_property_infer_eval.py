# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for ``object_property_infer`` (#1380).

Evaluates the three architectural options for ADR-0139's currently unwired
closed-question LLM inferer parameter (``object_property_infer`` on
``pipeline.stage4_stix_mapping.build_stix_bundle``) without modifying
``pipeline/*``, ``api/*``, or production defaults:

1. ``lexicon_only`` — current effective runtime default when
   ``object_property_infer=None``: deterministic phrase matching on mention
   sentences only (0 LLM calls, 0 tokens).
2. ``wire_llm_default_off_mock`` — models wiring the closed LLM question behind
   an opt-in flag (default off), enforcing exact verbatim quote and span
   verification, STIX 2.1 vocabulary validation, STIX-type compatibility
   (``#1255``), explicit separation of concordant vs competing values, and
   ``#1398`` analyst-override/rejection persistence across rebuilds.
3. ``retire_dead_parameter`` — models removing the unused parameter while
   keeping the deterministic lexicon-only contract with traceable, analyst-
   editable properties and persistent ``#1398`` overrides/rejections.

Evaluated governed properties (5 core properties tracked by ``#1380``):

- ``threat_actor_types`` (open vocab, ``threat-actor`` only)
- ``primary_motivation`` (open vocab + producer extensions, scalar,
  ``threat-actor`` and ``intrusion-set``)
- ``sophistication`` (open vocab, scalar, ``threat-actor`` only)
- ``malware_types`` (open vocab, ``malware`` only)
- ``goals`` (free text, ``threat-actor`` and ``intrusion-set``)

Pure standard library; no real LLM calls are executed by this module.
"""
from __future__ import annotations

import ast
import json
import random
import re
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-object-property-infer-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 1380
MIN_QUOTE_WORDS = 3
MAX_INPUT_BYTES = 20 * 1024 * 1024

DEFAULT_TOKENS_PER_ENTITY_PROMPT = 220
DEFAULT_TOKENS_PER_SENTENCE_IN = 35
DEFAULT_TOKENS_PER_CANDIDATE_OUT = 42
DEFAULT_TOKENS_BASE_OUT = 18

# ADR-0139 point 9 precision threshold and #1380 decision rubric thresholds.
PRECISION_MIN = 0.80
RETIRE_PRECISION_CEILING = 0.60
MIN_NET_VALID_ADDITIONS = 1
MAX_CONFLICT_RATE = 0.25

ARM_LEXICON_ONLY = "lexicon_only"
ARM_WIRE_LLM_DEFAULT_OFF_MOCK = "wire_llm_default_off_mock"
ARM_RETIRE_DEAD_PARAMETER = "retire_dead_parameter"
ARMS: tuple[str, ...] = (
    ARM_LEXICON_ONLY,
    ARM_WIRE_LLM_DEFAULT_OFF_MOCK,
    ARM_RETIRE_DEAD_PARAMETER,
)

SOURCE_LEXICON = "lexicon"
SOURCE_LLM_INFERRED = "llm_inferred"
SOURCE_ANALYST_OVERRIDE = "analyst_override"
SOURCE_ANALYST_REJECTED = "analyst_rejected"
VALUE_SOURCES: tuple[str, ...] = (
    SOURCE_LEXICON,
    SOURCE_LLM_INFERRED,
    SOURCE_ANALYST_OVERRIDE,
    SOURCE_ANALYST_REJECTED,
)
_VALUE_SOURCE_SET: frozenset[str] = frozenset(VALUE_SOURCES)

EVALUATED_PROPERTIES: tuple[str, ...] = (
    "threat_actor_types",
    "primary_motivation",
    "sophistication",
    "malware_types",
    "goals",
)
_EVALUATED_PROPERTY_SET: frozenset[str] = frozenset(EVALUATED_PROPERTIES)

SCALAR_PROPERTIES: frozenset[str] = frozenset(
    {"primary_motivation", "sophistication"}
)

STIX_TYPES: tuple[str, ...] = ("threat-actor", "intrusion-set", "malware")
_STIX_TYPE_SET: frozenset[str] = frozenset(STIX_TYPES)

# Aligned with models/schemas.py PROPERTIES_BY_STIX_TYPE (#1255).
ALLOWED_PROPERTIES_BY_TYPE: dict[str, frozenset[str]] = {
    "threat-actor": frozenset(
        {"threat_actor_types", "primary_motivation", "sophistication", "goals"}
    ),
    "intrusion-set": frozenset({"primary_motivation", "goals"}),
    "malware": frozenset({"malware_types"}),
}

# Aligned with models/schemas.py PROPERTY_VOCAB + STIX_OV_EXTENSIONS (ADR-0139).
PROPERTY_VOCAB: dict[str, frozenset[str] | None] = {
    "threat_actor_types": frozenset(
        {
            "activist",
            "competitor",
            "crime-syndicate",
            "criminal",
            "hacker",
            "insider-accidental",
            "insider-disgruntled",
            "nation-state",
            "sensationalist",
            "spy",
            "terrorist",
            "unknown",
        }
    ),
    "primary_motivation": frozenset(
        {
            "accidental",
            "coercion",
            "dominance",
            "espionage",
            "financial-gain",
            "ideology",
            "notoriety",
            "organizational-gain",
            "personal-gain",
            "personal-satisfaction",
            "revenge",
            "unpredictable",
        }
    ),
    "sophistication": frozenset(
        {
            "none",
            "minimal",
            "intermediate",
            "advanced",
            "expert",
            "innovator",
            "strategic",
        }
    ),
    "malware_types": frozenset(
        {
            "adware",
            "backdoor",
            "bot",
            "bootkit",
            "ddos",
            "downloader",
            "dropper",
            "exploit-kit",
            "keylogger",
            "ransomware",
            "remote-access-trojan",
            "resource-exploitation",
            "rogue-security-software",
            "rootkit",
            "screen-capture",
            "spyware",
            "trojan",
            "unknown",
            "virus",
            "webshell",
            "wiper",
            "worm",
        }
    ),
    "goals": None,  # Free text in STIX 2.1 (no open vocabulary).
}

# Deterministic lexicon patterns aligned with pipeline/object_properties.py.
_LEXICON_RULES: dict[str, tuple[tuple[re.Pattern[str], str], ...]] = {
    "malware_types": (
        (re.compile(r"ransomware", re.IGNORECASE), "ransomware"),
        (
            re.compile(r"remote[- ]access trojan|\brat\b", re.IGNORECASE),
            "remote-access-trojan",
        ),
        (re.compile(r"backdoor", re.IGNORECASE), "backdoor"),
        (re.compile(r"\btrojan\b", re.IGNORECASE), "trojan"),
        (re.compile(r"\bworm\b", re.IGNORECASE), "worm"),
        (re.compile(r"\bbotnet\b|\bbot\b", re.IGNORECASE), "bot"),
        (re.compile(r"rootkit", re.IGNORECASE), "rootkit"),
        (re.compile(r"keylogg", re.IGNORECASE), "keylogger"),
        (re.compile(r"spyware", re.IGNORECASE), "spyware"),
        (re.compile(r"downloader", re.IGNORECASE), "downloader"),
        (re.compile(r"\bdropper\b", re.IGNORECASE), "dropper"),
        (re.compile(r"webshell|web shell", re.IGNORECASE), "webshell"),
        (re.compile(r"\bwipe[rs]?\b|wiperware", re.IGNORECASE), "wiper"),
    ),
    "threat_actor_types": (
        (
            re.compile(
                r"nation[- ]state|state[- ]sponsored|government[- ]backed",
                re.IGNORECASE,
            ),
            "nation-state",
        ),
        (re.compile(r"crime syndicate|crime group", re.IGNORECASE), "crime-syndicate"),
        (re.compile(r"cybercriminals?|\bcriminal\b", re.IGNORECASE), "criminal"),
        (re.compile(r"hacktivis|activis", re.IGNORECASE), "activist"),
        (re.compile(r"\bspy\b|espionage group", re.IGNORECASE), "spy"),
        (re.compile(r"\binsider\b", re.IGNORECASE), "insider-accidental"),
        (re.compile(r"\bhacker\b", re.IGNORECASE), "hacker"),
    ),
    "primary_motivation": (
        (
            re.compile(
                r"financially motivated|financial gain|for (?:financial )?profit"
                r"|monetary gain|lucrative",
                re.IGNORECASE,
            ),
            "financial-gain",
        ),
        (
            re.compile(r"espionage|spying on behalf", re.IGNORECASE),
            "espionage",
        ),
        (
            re.compile(r"hacktivism|ideological|ideology", re.IGNORECASE),
            "ideology",
        ),
        (re.compile(r"notoriety|fame|publicity", re.IGNORECASE), "notoriety"),
        (re.compile(r"\brevenge\b", re.IGNORECASE), "revenge"),
        (re.compile(r"coercion|blackmail", re.IGNORECASE), "coercion"),
    ),
    "sophistication": (
        (re.compile(r"\bexpert\b", re.IGNORECASE), "expert"),
        (
            re.compile(r"\binnovator\b|novel techniques", re.IGNORECASE),
            "innovator",
        ),
        (
            re.compile(r"\badvanced\b|\belite\b|highly capable", re.IGNORECASE),
            "advanced",
        ),
        (re.compile(r"\bstrategic\b", re.IGNORECASE), "strategic"),
        (re.compile(r"\bintermediate\b", re.IGNORECASE), "intermediate"),
        (
            re.compile(r"\bminimal\b|unsophisticated|low skill", re.IGNORECASE),
            "minimal",
        ),
    ),
    # No deterministic lexicon rules for goals in pipeline/object_properties.py.
    "goals": (),
}

DECISION_KEEP_OFF_UNTIL_ANNOTATED_EVAL = "keep_off_until_annotated_eval"
DECISION_WIRE_BEHIND_FLAG = "wire_behind_flag"
DECISION_RETIRE_PARAMETER = "retire_parameter"

DISPOSITION_EMITTED = "emitted"
DISPOSITION_CONCORDANT_LEXICON_WON = "concordant_lexicon_won"
DISPOSITION_COMPETING_KEPT_LEXICON = "competing_kept_lexicon"
DISPOSITION_COMPETING_ADDED = "competing_added"
DISPOSITION_SUPPRESSED_REJECTED = "suppressed_analyst_rejected"
DISPOSITION_OVERRIDE_APPLIED = "override_applied"
DISPOSITION_REJECTED_UNLOCATABLE = "rejected_unlocatable_quote"
DISPOSITION_REJECTED_SHORT = "rejected_short_quote"
DISPOSITION_REJECTED_OUT_OF_VOCAB = "rejected_out_of_vocab"
DISPOSITION_REJECTED_DISALLOWED_TYPE = "rejected_disallowed_type"


def _is_real_int(value: Any) -> bool:
    """Return True when value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _require_nonempty_str(value: Any, field_name: str) -> str:
    """Validate and return a non-empty stripped string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _normalize_whitespace(text: str) -> str:
    """Collapse internal whitespace runs to single spaces and strip ends."""
    return " ".join(text.split())


def _word_count(text: str) -> int:
    """Return the count of word tokens in text."""
    return len(re.findall(r"\w+", text))


def locate_verbatim_span(quote: str, report_text: str) -> tuple[int, int] | None:
    """Locate a quote verbatim in report_text and return its [start, end) span.

    Attempts exact character match first, then a whitespace-normalized match
    mapped back to original character offsets. Returns None when unlocatable.
    """
    stripped = quote.strip()
    if not stripped or not report_text:
        return None
    idx = report_text.find(stripped)
    if idx >= 0:
        return (idx, idx + len(stripped))
    tokens = stripped.split()
    if not tokens:
        return None
    pattern = r"\s+".join(re.escape(tok) for tok in tokens)
    match = re.search(pattern, report_text)
    if match is not None:
        return (match.start(), match.end())
    return None


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    """Compute precision, recall, and F1 with None for zero denominators."""
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    denom = (2 * tp) + fp + fn
    f1 = round((2 * tp) / denom, 4) if denom > 0 else None
    return precision, recall, f1


def _canonical_value(prop: str, value: str) -> str:
    """Normalize a property value for deterministic comparison."""
    cleaned = _normalize_whitespace(value)
    if prop == "goals":
        return cleaned.lower()
    return cleaned


@dataclass(frozen=True)
class MockLlmCandidate:
    """One simulated closed-question answer candidate with its cited quote."""

    property_name: str
    value: str
    quote: str

    def __post_init__(self) -> None:
        """Validate candidate property name, value, and quote types."""
        if self.property_name not in _EVALUATED_PROPERTY_SET:
            raise ValueError(
                f"Unknown property_name {self.property_name!r}; "
                f"allowed: {', '.join(EVALUATED_PROPERTIES)}."
            )
        _require_nonempty_str(self.value, "value")
        if not isinstance(self.quote, str):
            raise ValueError("quote must be a string.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this mock LLM candidate to a JSON-safe dictionary."""
        return {
            "property_name": self.property_name,
            "value": self.value,
            "quote": self.quote,
        }


@dataclass(frozen=True)
class AnalystDecision:
    """Pre-existing analyst override or rejection persisted across rebuilds (#1398)."""

    property_name: str
    value: str
    action: str
    note: str = ""

    def __post_init__(self) -> None:
        """Validate analyst decision property, value, and action."""
        if self.property_name not in _EVALUATED_PROPERTY_SET:
            raise ValueError(
                f"Unknown property_name {self.property_name!r}; "
                f"allowed: {', '.join(EVALUATED_PROPERTIES)}."
            )
        _require_nonempty_str(self.value, "value")
        if self.action not in (SOURCE_ANALYST_OVERRIDE, SOURCE_ANALYST_REJECTED):
            raise ValueError(
                f"action must be {SOURCE_ANALYST_OVERRIDE!r} or "
                f"{SOURCE_ANALYST_REJECTED!r}, got {self.action!r}."
            )
        if not isinstance(self.note, str):
            raise ValueError("note must be a string.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this analyst decision to a JSON-safe dictionary."""
        return {
            "property_name": self.property_name,
            "value": self.value,
            "action": self.action,
            "note": self.note,
        }


@dataclass(frozen=True)
class PropertyEntityFixture:
    """One STIX object fixture with mention sentences, gold values, and mocks."""

    object_id: str
    object_name: str
    stix_type: str
    mention_sentences: tuple[str, ...]
    gold_values: Mapping[str, tuple[str, ...]]
    mock_llm_candidates: tuple[MockLlmCandidate, ...] = ()
    analyst_decisions: tuple[AnalystDecision, ...] = ()

    def __post_init__(self) -> None:
        """Validate entity identifiers, STIX type, mentions, and gold map."""
        _require_nonempty_str(self.object_id, "object_id")
        _require_nonempty_str(self.object_name, "object_name")
        if self.stix_type not in _STIX_TYPE_SET:
            raise ValueError(
                f"Unknown stix_type {self.stix_type!r}; allowed: {', '.join(STIX_TYPES)}."
            )
        if not self.mention_sentences:
            raise ValueError("mention_sentences must contain at least one sentence.")
        for sentence in self.mention_sentences:
            _require_nonempty_str(sentence, "mention_sentences[]")
        for prop, vals in self.gold_values.items():
            if prop not in _EVALUATED_PROPERTY_SET:
                raise ValueError(f"Unknown gold property {prop!r}.")
            for val in vals:
                _require_nonempty_str(val, f"gold_values[{prop}][]")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this entity fixture to a JSON-safe dictionary."""
        return {
            "object_id": self.object_id,
            "object_name": self.object_name,
            "stix_type": self.stix_type,
            "mention_sentences": list(self.mention_sentences),
            "gold_values": {k: list(v) for k, v in sorted(self.gold_values.items())},
            "mock_llm_candidates": [c.to_dict() for c in self.mock_llm_candidates],
            "analyst_decisions": [d.to_dict() for d in self.analyst_decisions],
        }


@dataclass(frozen=True)
class PropertyReportFixture:
    """One synthetic or annotated threat report for property inference evaluation."""

    report_id: str
    description: str
    report_text: str
    entities: tuple[PropertyEntityFixture, ...]
    split: str = "synthetic"

    def __post_init__(self) -> None:
        """Validate report metadata, text, and non-empty entity sequence."""
        _require_nonempty_str(self.report_id, "report_id")
        _require_nonempty_str(self.description, "description")
        _require_nonempty_str(self.report_text, "report_text")
        _require_nonempty_str(self.split, "split")
        if not self.entities:
            raise ValueError("entities must contain at least one PropertyEntityFixture.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this report fixture to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "description": self.description,
            "split": self.split,
            "entity_count": len(self.entities),
            "entities": [e.to_dict() for e in self.entities],
        }


@dataclass(frozen=True)
class ProvenanceRecord:
    """Traceable provenance entry for one candidate, emitted, or suppressed value."""

    report_id: str
    arm: str
    object_id: str
    object_name: str
    stix_type: str
    property_name: str
    value: str
    source: str
    disposition: str
    quote: str
    span_start: int | None
    span_end: int | None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this provenance record to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "arm": self.arm,
            "object_id": self.object_id,
            "object_name": self.object_name,
            "stix_type": self.stix_type,
            "property_name": self.property_name,
            "value": self.value,
            "source": self.source,
            "disposition": self.disposition,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "note": self.note,
        }


@dataclass(frozen=True)
class ConflictRecord:
    """Competing value pair where lexicon and mock LLM disagree on a property."""

    report_id: str
    object_id: str
    object_name: str
    stix_type: str
    property_name: str
    lexicon_value: str
    llm_value: str
    resolution: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this competing-value conflict record to a dictionary."""
        return {
            "report_id": self.report_id,
            "object_id": self.object_id,
            "object_name": self.object_name,
            "stix_type": self.stix_type,
            "property_name": self.property_name,
            "lexicon_value": self.lexicon_value,
            "llm_value": self.llm_value,
            "resolution": self.resolution,
        }


@dataclass(frozen=True)
class PropertyMetricSummary:
    """Per-property accuracy, provenance, conflict, and cost metrics for one arm."""

    property_name: str
    tp: int
    fp: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None
    gross_valid_additions_beyond_lexicon: int
    new_fp_beyond_lexicon: int
    net_valid_additions_beyond_lexicon: int
    unsupported_quote_rejections: int
    out_of_vocab_rejections: int
    disallowed_type_rejections: int
    concordant_count: int
    competing_conflict_count: int
    analyst_suppressed_count: int
    analyst_override_count: int
    estimated_calls: int
    estimated_input_tokens: int
    estimated_output_tokens: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-property metric summary to a dictionary."""
        return {
            "property_name": self.property_name,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "gross_valid_additions_beyond_lexicon": self.gross_valid_additions_beyond_lexicon,
            "new_fp_beyond_lexicon": self.new_fp_beyond_lexicon,
            "net_valid_additions_beyond_lexicon": self.net_valid_additions_beyond_lexicon,
            "unsupported_quote_rejections": self.unsupported_quote_rejections,
            "out_of_vocab_rejections": self.out_of_vocab_rejections,
            "disallowed_type_rejections": self.disallowed_type_rejections,
            "concordant_count": self.concordant_count,
            "competing_conflict_count": self.competing_conflict_count,
            "analyst_suppressed_count": self.analyst_suppressed_count,
            "analyst_override_count": self.analyst_override_count,
            "estimated_calls": self.estimated_calls,
            "estimated_input_tokens": self.estimated_input_tokens,
            "estimated_output_tokens": self.estimated_output_tokens,
        }


@dataclass(frozen=True)
class RebuildPersistenceCheck:
    """Verification of analyst override and rejection persistence across rebuild (#1398)."""

    arm: str
    analyst_rejected_total: int
    analyst_rejected_unique_suppressed: int
    analyst_rejection_block_events: int
    rejected_reappeared_count: int
    analyst_override_total: int
    analyst_override_preserved: int
    overrides_lost_count: int
    lexicon_values_total: int
    lexicon_values_with_span: int
    reappearance_free: bool
    overrides_preserved: bool
    lexicon_editable_and_traceable: bool
    all_ok: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this rebuild persistence verification record to a dictionary."""
        return {
            "arm": self.arm,
            "analyst_rejected_total": self.analyst_rejected_total,
            "analyst_rejected_unique_suppressed": self.analyst_rejected_unique_suppressed,
            "analyst_rejection_block_events": self.analyst_rejection_block_events,
            "rejected_reappeared_count": self.rejected_reappeared_count,
            "analyst_override_total": self.analyst_override_total,
            "analyst_override_preserved": self.analyst_override_preserved,
            "overrides_lost_count": self.overrides_lost_count,
            "lexicon_values_total": self.lexicon_values_total,
            "lexicon_values_with_span": self.lexicon_values_with_span,
            "reappearance_free": self.reappearance_free,
            "overrides_preserved": self.overrides_preserved,
            "lexicon_editable_and_traceable": self.lexicon_editable_and_traceable,
            "all_ok": self.all_ok,
        }


@dataclass(frozen=True)
class ArmEvaluationResult:
    """Complete evaluation outcome for one architectural option arm."""

    arm: str
    description: str
    total_tp: int
    total_fp: int
    total_fn: int
    micro_precision: float | None
    micro_recall: float | None
    micro_f1: float | None
    net_valid_additions_beyond_lexicon: int
    unsupported_quote_rejections: int
    out_of_vocab_rejections: int
    disallowed_type_rejections: int
    concordant_count: int
    competing_conflict_count: int
    estimated_calls: int
    estimated_input_tokens: int
    estimated_output_tokens: int
    estimated_total_tokens: int
    per_property: tuple[PropertyMetricSummary, ...]
    rebuild_check: RebuildPersistenceCheck
    conflicts: tuple[ConflictRecord, ...]
    provenance: tuple[ProvenanceRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this arm evaluation result to a JSON-safe dictionary."""
        return {
            "arm": self.arm,
            "description": self.description,
            "total_tp": self.total_tp,
            "total_fp": self.total_fp,
            "total_fn": self.total_fn,
            "micro_precision": self.micro_precision,
            "micro_recall": self.micro_recall,
            "micro_f1": self.micro_f1,
            "net_valid_additions_beyond_lexicon": self.net_valid_additions_beyond_lexicon,
            "unsupported_quote_rejections": self.unsupported_quote_rejections,
            "out_of_vocab_rejections": self.out_of_vocab_rejections,
            "disallowed_type_rejections": self.disallowed_type_rejections,
            "concordant_count": self.concordant_count,
            "competing_conflict_count": self.competing_conflict_count,
            "estimated_calls": self.estimated_calls,
            "estimated_input_tokens": self.estimated_input_tokens,
            "estimated_output_tokens": self.estimated_output_tokens,
            "estimated_total_tokens": self.estimated_total_tokens,
            "per_property": [p.to_dict() for p in self.per_property],
            "rebuild_check": self.rebuild_check.to_dict(),
            "conflicts": [c.to_dict() for c in self.conflicts],
            "provenance_count": len(self.provenance),
            "provenance": [r.to_dict() for r in self.provenance],
        }


@dataclass(frozen=True)
class StaticWiringAudit:
    """Read-only AST audit of ``object_property_infer`` wiring across the repo."""

    scanned_dirs: tuple[str, ...]
    definition_sites: tuple[str, ...]
    production_call_sites: tuple[str, ...]
    internal_forwarding_sites: tuple[str, ...]
    test_call_sites: tuple[str, ...]
    is_wired_in_production: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this static wiring audit summary to a dictionary."""
        return {
            "scanned_dirs": list(self.scanned_dirs),
            "definition_sites": list(self.definition_sites),
            "production_call_sites": list(self.production_call_sites),
            "internal_forwarding_sites": list(self.internal_forwarding_sites),
            "test_call_sites": list(self.test_call_sites),
            "is_wired_in_production": self.is_wired_in_production,
        }


@dataclass(frozen=True)
class DecisionRecommendation:
    """Rubric-based recommendation and explicit threshold evaluations."""

    recommendation: str
    rationale: str
    is_annotated_eval: bool
    real_llm_executed: bool
    precision_gate_met: bool
    net_gain_gate_met: bool
    conflict_gate_met: bool
    rebuild_persistence_gate_met: bool
    measured_wire_precision: float | None
    measured_net_additions: int
    measured_conflict_rate: float | None
    hypothetical_annotated_verdict: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this decision rubric recommendation to a dictionary."""
        return {
            "recommendation": self.recommendation,
            "rationale": self.rationale,
            "is_annotated_eval": self.is_annotated_eval,
            "real_llm_executed": self.real_llm_executed,
            "precision_gate_met": self.precision_gate_met,
            "net_gain_gate_met": self.net_gain_gate_met,
            "conflict_gate_met": self.conflict_gate_met,
            "rebuild_persistence_gate_met": self.rebuild_persistence_gate_met,
            "measured_wire_precision": self.measured_wire_precision,
            "measured_net_additions": self.measured_net_additions,
            "measured_conflict_rate": self.measured_conflict_rate,
            "hypothetical_annotated_verdict": self.hypothetical_annotated_verdict,
        }


@dataclass(frozen=True)
class ObjectPropertyInferEvalResult:
    """Top-level result returned by ``evaluate_object_property_infer``."""

    schema_version: str
    source: str
    seed: int
    real_llm_executed: bool
    is_annotated_eval: bool
    report_count: int
    entity_count: int
    evaluated_properties: tuple[str, ...]
    arms: tuple[ArmEvaluationResult, ...]
    wiring_audit: StaticWiringAudit
    decision: DecisionRecommendation
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation result to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "seed": self.seed,
            "real_llm_executed": self.real_llm_executed,
            "is_annotated_eval": self.is_annotated_eval,
            "report_count": self.report_count,
            "entity_count": self.entity_count,
            "evaluated_properties": list(self.evaluated_properties),
            "arms": [a.to_dict() for a in self.arms],
            "wiring_audit": self.wiring_audit.to_dict(),
            "decision": self.decision.to_dict(),
            "limitations": list(self.limitations),
        }


def inspect_wiring_static(repo_root: Path | None = None) -> StaticWiringAudit:
    """Inspect ``pipeline/``, ``api/``, and ``tests/`` via AST for wiring status.

    Reports definition sites accepting ``object_property_infer``, production
    keyword call sites passing ``object_property_infer=...``, internal
    forwarding sites (e.g. ``property_infer=object_property_infer``), and
    informational test call sites without importing any project module.
    """
    if repo_root is None:
        return StaticWiringAudit(
            scanned_dirs=(),
            definition_sites=(),
            production_call_sites=(),
            internal_forwarding_sites=(),
            test_call_sites=(),
            is_wired_in_production=False,
        )

    scanned: list[str] = []
    definitions: list[str] = []
    prod_calls: list[str] = []
    internal_fwd: list[str] = []
    test_calls: list[str] = []

    def _scan_dir(rel_name: str, is_test: bool) -> None:
        target = repo_root / rel_name
        if not target.is_dir():
            return
        scanned.append(rel_name)
        for py_path in sorted(target.rglob("*.py")):
            if "opencti_snort" in py_path.parts or "__pycache__" in py_path.parts:
                continue
            try:
                source_text = py_path.read_text(encoding="utf-8")
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = ast.parse(source_text, filename=str(py_path))
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue
            rel = py_path.relative_to(repo_root).as_posix()
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    all_args = (
                        list(node.args.posonlyargs)
                        + list(node.args.args)
                        + list(node.args.kwonlyargs)
                    )
                    if any(a.arg == "object_property_infer" for a in all_args):
                        definitions.append(f"{rel}:{node.lineno}:{node.name}")
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "object_property_infer":
                            loc = f"{rel}:{node.lineno}"
                            if is_test:
                                test_calls.append(loc)
                            else:
                                prod_calls.append(loc)
                        elif (
                            not is_test
                            and isinstance(kw.value, ast.Name)
                            and kw.value.id == "object_property_infer"
                        ):
                            internal_fwd.append(
                                f"{rel}:{node.lineno}:{kw.arg}={kw.value.id}"
                            )

    _scan_dir("pipeline", is_test=False)
    _scan_dir("api", is_test=False)
    _scan_dir("tests", is_test=True)

    return StaticWiringAudit(
        scanned_dirs=tuple(scanned),
        definition_sites=tuple(sorted(definitions)),
        production_call_sites=tuple(sorted(prod_calls)),
        internal_forwarding_sites=tuple(sorted(internal_fwd)),
        test_call_sites=tuple(sorted(test_calls)),
        is_wired_in_production=bool(prod_calls),
    )


def _match_lexicon(
    entity: PropertyEntityFixture,
    report_text: str,
) -> dict[str, list[tuple[str, str, int, int]]]:
    """Run deterministic lexicon matching on an entity's mention sentences.

    Returns ``{property_name: [(value, quote, span_start, span_end), ...]}``,
    restricted to properties allowed by ``entity.stix_type`` (#1255) and only
    keeping matches whose mention sentence locates verbatim with >= 3 words.
    """
    allowed = ALLOWED_PROPERTIES_BY_TYPE.get(entity.stix_type, frozenset())
    found: dict[str, list[tuple[str, str, int, int]]] = {}
    for prop in EVALUATED_PROPERTIES:
        if prop not in allowed:
            continue
        seen_vals: set[str] = set()
        for rx, value in _LEXICON_RULES.get(prop, ()):
            if value in seen_vals:
                continue
            for sentence in entity.mention_sentences:
                if rx.search(sentence):
                    if _word_count(sentence) < MIN_QUOTE_WORDS:
                        continue
                    span = locate_verbatim_span(sentence, report_text)
                    if span is None:
                        continue
                    seen_vals.add(value)
                    found.setdefault(prop, []).append((value, sentence, span[0], span[1]))
                    break
    return found


def _evaluate_arm(
    arm: str,
    reports: Sequence[PropertyReportFixture],
    lexicon_baseline_tps: Mapping[str, int] | None = None,
    lexicon_baseline_fps: Mapping[str, int] | None = None,
) -> ArmEvaluationResult:
    """Evaluate one arm across all reports with full provenance and rebuild checks."""
    descriptions = {
        ARM_LEXICON_ONLY: (
            "Current effective default (object_property_infer=None): deterministic "
            "lexicon on mention sentences only."
        ),
        ARM_WIRE_LLM_DEFAULT_OFF_MOCK: (
            "Opt-in closed LLM question (default off, mock offline answers) with "
            "verbatim quote/span verification, vocab & #1255 type guards, and "
            "conflict tracking."
        ),
        ARM_RETIRE_DEAD_PARAMETER: (
            "Retire unused object_property_infer parameter; keep lexicon-only "
            "contract with traceable, analyst-editable values and #1398 persistence."
        ),
    }

    use_llm = arm == ARM_WIRE_LLM_DEFAULT_OFF_MOCK

    provenance: list[ProvenanceRecord] = []
    conflicts: list[ConflictRecord] = []

    tp_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    fp_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    fn_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    unsupported_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    oov_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    disallowed_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    concordant_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    conflict_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    suppressed_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    override_by_prop = {p: 0 for p in EVALUATED_PROPERTIES}
    calls_total = 0
    in_tokens_total = 0
    out_tokens_total = 0

    analyst_rejected_total = 0
    analyst_rejected_unique_suppressed = 0
    analyst_rejection_block_events = 0
    rejected_reappeared = 0
    analyst_override_total = 0
    analyst_override_preserved = 0
    overrides_lost = 0
    lexicon_values_total = 0
    lexicon_values_with_span = 0

    for report in reports:
        for entity in report.entities:
            allowed_props = ALLOWED_PROPERTIES_BY_TYPE[entity.stix_type]
            rejected_map: dict[tuple[str, str], AnalystDecision] = {}
            suppressed_keys_here: set[tuple[str, str]] = set()
            override_list: list[AnalystDecision] = []
            for decision in entity.analyst_decisions:
                key = (decision.property_name, _canonical_value(decision.property_name, decision.value))
                if decision.action == SOURCE_ANALYST_REJECTED:
                    rejected_map[key] = decision
                    analyst_rejected_total += 1
                else:
                    override_list.append(decision)
                    analyst_override_total += 1

            emitted: dict[str, dict[str, ProvenanceRecord]] = {}
            lex_hits = _match_lexicon(entity, report.report_text)

            # Step 1: Deterministic lexicon (active in all 3 arms).
            # Scalar properties emit at most the first non-rejected match,
            # mirroring pipeline/object_properties.py:apply_to_object.
            lex_emitted_canonical: dict[str, list[str]] = {}
            for prop, hits in lex_hits.items():
                for val, quote, start, end in hits:
                    lexicon_values_total += 1
                    lexicon_values_with_span += 1
                    cval = _canonical_value(prop, val)
                    if (prop, cval) in rejected_map:
                        suppressed_by_prop[prop] += 1
                        analyst_rejection_block_events += 1
                        suppressed_keys_here.add((prop, cval))
                        provenance.append(
                            ProvenanceRecord(
                                report_id=report.report_id,
                                arm=arm,
                                object_id=entity.object_id,
                                object_name=entity.object_name,
                                stix_type=entity.stix_type,
                                property_name=prop,
                                value=val,
                                source=SOURCE_LEXICON,
                                disposition=DISPOSITION_SUPPRESSED_REJECTED,
                                quote=quote,
                                span_start=start,
                                span_end=end,
                                note=rejected_map[(prop, cval)].note,
                            )
                        )
                        continue
                    if prop in SCALAR_PROPERTIES and lex_emitted_canonical.get(prop):
                        continue
                    rec = ProvenanceRecord(
                        report_id=report.report_id,
                        arm=arm,
                        object_id=entity.object_id,
                        object_name=entity.object_name,
                        stix_type=entity.stix_type,
                        property_name=prop,
                        value=val,
                        source=SOURCE_LEXICON,
                        disposition=DISPOSITION_EMITTED,
                        quote=quote,
                        span_start=start,
                        span_end=end,
                    )
                    emitted.setdefault(prop, {})[cval] = rec
                    lex_emitted_canonical.setdefault(prop, []).append(val)
                    provenance.append(rec)

            # Step 2: Closed LLM question (mock offline, wire_llm_default_off_mock only).
            if use_llm and entity.mention_sentences:
                calls_total += 1
                in_tokens_total += DEFAULT_TOKENS_PER_ENTITY_PROMPT + (
                    DEFAULT_TOKENS_PER_SENTENCE_IN * len(entity.mention_sentences)
                )
                out_tokens_total += DEFAULT_TOKENS_BASE_OUT + (
                    DEFAULT_TOKENS_PER_CANDIDATE_OUT * len(entity.mock_llm_candidates)
                )
                for cand in entity.mock_llm_candidates:
                    prop = cand.property_name
                    raw_val = cand.value.strip()
                    cval = _canonical_value(prop, raw_val)

                    if prop not in allowed_props:
                        disallowed_by_prop[prop] += 1
                        provenance.append(
                            ProvenanceRecord(
                                report_id=report.report_id,
                                arm=arm,
                                object_id=entity.object_id,
                                object_name=entity.object_name,
                                stix_type=entity.stix_type,
                                property_name=prop,
                                value=raw_val,
                                source=SOURCE_LLM_INFERRED,
                                disposition=DISPOSITION_REJECTED_DISALLOWED_TYPE,
                                quote=cand.quote,
                                span_start=None,
                                span_end=None,
                                note=f"Property {prop} disallowed on {entity.stix_type} (#1255).",
                            )
                        )
                        continue

                    vocab = PROPERTY_VOCAB.get(prop)
                    if vocab is not None and raw_val not in vocab:
                        oov_by_prop[prop] += 1
                        provenance.append(
                            ProvenanceRecord(
                                report_id=report.report_id,
                                arm=arm,
                                object_id=entity.object_id,
                                object_name=entity.object_name,
                                stix_type=entity.stix_type,
                                property_name=prop,
                                value=raw_val,
                                source=SOURCE_LLM_INFERRED,
                                disposition=DISPOSITION_REJECTED_OUT_OF_VOCAB,
                                quote=cand.quote,
                                span_start=None,
                                span_end=None,
                                note="Value outside STIX 2.1 open vocabulary + ADR-0139 extensions.",
                            )
                        )
                        continue

                    if _word_count(cand.quote) < MIN_QUOTE_WORDS:
                        unsupported_by_prop[prop] += 1
                        provenance.append(
                            ProvenanceRecord(
                                report_id=report.report_id,
                                arm=arm,
                                object_id=entity.object_id,
                                object_name=entity.object_name,
                                stix_type=entity.stix_type,
                                property_name=prop,
                                value=raw_val,
                                source=SOURCE_LLM_INFERRED,
                                disposition=DISPOSITION_REJECTED_SHORT,
                                quote=cand.quote,
                                span_start=None,
                                span_end=None,
                                note=f"Citation has fewer than {MIN_QUOTE_WORDS} words.",
                            )
                        )
                        continue

                    span = locate_verbatim_span(cand.quote, report.report_text)
                    if span is None:
                        unsupported_by_prop[prop] += 1
                        provenance.append(
                            ProvenanceRecord(
                                report_id=report.report_id,
                                arm=arm,
                                object_id=entity.object_id,
                                object_name=entity.object_name,
                                stix_type=entity.stix_type,
                                property_name=prop,
                                value=raw_val,
                                source=SOURCE_LLM_INFERRED,
                                disposition=DISPOSITION_REJECTED_UNLOCATABLE,
                                quote=cand.quote,
                                span_start=None,
                                span_end=None,
                                note="Citation not locatable verbatim in report_text.",
                            )
                        )
                        continue

                    if (prop, cval) in rejected_map:
                        suppressed_by_prop[prop] += 1
                        analyst_rejection_block_events += 1
                        suppressed_keys_here.add((prop, cval))
                        provenance.append(
                            ProvenanceRecord(
                                report_id=report.report_id,
                                arm=arm,
                                object_id=entity.object_id,
                                object_name=entity.object_name,
                                stix_type=entity.stix_type,
                                property_name=prop,
                                value=raw_val,
                                source=SOURCE_LLM_INFERRED,
                                disposition=DISPOSITION_SUPPRESSED_REJECTED,
                                quote=cand.quote,
                                span_start=span[0],
                                span_end=span[1],
                                note=rejected_map[(prop, cval)].note,
                            )
                        )
                        continue

                    existing_prop = emitted.get(prop, {})
                    if cval in existing_prop:
                        if existing_prop[cval].source == SOURCE_LEXICON:
                            concordant_by_prop[prop] += 1
                            provenance.append(
                                ProvenanceRecord(
                                    report_id=report.report_id,
                                    arm=arm,
                                    object_id=entity.object_id,
                                    object_name=entity.object_name,
                                    stix_type=entity.stix_type,
                                    property_name=prop,
                                    value=raw_val,
                                    source=SOURCE_LLM_INFERRED,
                                    disposition=DISPOSITION_CONCORDANT_LEXICON_WON,
                                    quote=cand.quote,
                                    span_start=span[0],
                                    span_end=span[1],
                                    note="Matches deterministic lexicon value; lexicon provenance kept.",
                                )
                            )
                        continue

                    # Competing value on a scalar property where lexicon already emitted one.
                    lex_vals = lex_emitted_canonical.get(prop, [])
                    if prop in SCALAR_PROPERTIES and lex_vals and cval not in {
                        _canonical_value(prop, v) for v in lex_vals
                    }:
                        conflict_by_prop[prop] += 1
                        conflicts.append(
                            ConflictRecord(
                                report_id=report.report_id,
                                object_id=entity.object_id,
                                object_name=entity.object_name,
                                stix_type=entity.stix_type,
                                property_name=prop,
                                lexicon_value=lex_vals[0],
                                llm_value=raw_val,
                                resolution="lexicon_wins_scalar_conflict",
                            )
                        )
                        provenance.append(
                            ProvenanceRecord(
                                report_id=report.report_id,
                                arm=arm,
                                object_id=entity.object_id,
                                object_name=entity.object_name,
                                stix_type=entity.stix_type,
                                property_name=prop,
                                value=raw_val,
                                source=SOURCE_LLM_INFERRED,
                                disposition=DISPOSITION_COMPETING_KEPT_LEXICON,
                                quote=cand.quote,
                                span_start=span[0],
                                span_end=span[1],
                                note=f"Competes with lexicon value {lex_vals[0]!r}.",
                            )
                        )
                        continue

                    rec = ProvenanceRecord(
                        report_id=report.report_id,
                        arm=arm,
                        object_id=entity.object_id,
                        object_name=entity.object_name,
                        stix_type=entity.stix_type,
                        property_name=prop,
                        value=raw_val,
                        source=SOURCE_LLM_INFERRED,
                        disposition=DISPOSITION_EMITTED,
                        quote=cand.quote,
                        span_start=span[0],
                        span_end=span[1],
                    )
                    emitted.setdefault(prop, {})[cval] = rec
                    provenance.append(rec)

            # Step 3: Analyst overrides persist across rebuilds (#1398).
            for ov in override_list:
                prop = ov.property_name
                cval = _canonical_value(prop, ov.value)
                override_by_prop[prop] += 1
                if prop in SCALAR_PROPERTIES:
                    emitted[prop] = {}
                rec = ProvenanceRecord(
                    report_id=report.report_id,
                    arm=arm,
                    object_id=entity.object_id,
                    object_name=entity.object_name,
                    stix_type=entity.stix_type,
                    property_name=prop,
                    value=ov.value,
                    source=SOURCE_ANALYST_OVERRIDE,
                    disposition=DISPOSITION_OVERRIDE_APPLIED,
                    quote=ov.note or "analyst_override",
                    span_start=None,
                    span_end=None,
                    note=ov.note,
                )
                emitted.setdefault(prop, {})[cval] = rec
                provenance.append(rec)

            # Step 4: Verify #1398 rebuild invariants on final emitted map.
            analyst_rejected_unique_suppressed += len(suppressed_keys_here)
            for (r_prop, r_cval) in rejected_map:
                if r_cval in emitted.get(r_prop, {}):
                    rejected_reappeared += 1
            for ov in override_list:
                ov_cval = _canonical_value(ov.property_name, ov.value)
                if ov_cval in emitted.get(ov.property_name, {}):
                    analyst_override_preserved += 1
                else:
                    overrides_lost += 1

            # Step 5: Score emitted values against gold.
            for prop in EVALUATED_PROPERTIES:
                gold_set = {
                    _canonical_value(prop, v) for v in entity.gold_values.get(prop, ())
                }
                pred_set = set(emitted.get(prop, {}).keys())
                tp_by_prop[prop] += len(pred_set & gold_set)
                fp_by_prop[prop] += len(pred_set - gold_set)
                fn_by_prop[prop] += len(gold_set - pred_set)

    per_property: list[PropertyMetricSummary] = []
    entity_count = sum(len(r.entities) for r in reports)
    for prop in EVALUATED_PROPERTIES:
        tp = tp_by_prop[prop]
        fp = fp_by_prop[prop]
        fn = fn_by_prop[prop]
        prec, rec_score, f1 = _compute_prf(tp, fp, fn)
        base_tp = lexicon_baseline_tps[prop] if lexicon_baseline_tps is not None else tp
        base_fp = lexicon_baseline_fps[prop] if lexicon_baseline_fps is not None else fp
        gross_add = tp - base_tp
        new_fp = fp - base_fp
        net_add = gross_add - new_fp
        prop_calls = entity_count if use_llm else 0
        prop_in = (in_tokens_total // len(EVALUATED_PROPERTIES)) if use_llm else 0
        prop_out = (out_tokens_total // len(EVALUATED_PROPERTIES)) if use_llm else 0
        per_property.append(
            PropertyMetricSummary(
                property_name=prop,
                tp=tp,
                fp=fp,
                fn=fn,
                precision=prec,
                recall=rec_score,
                f1=f1,
                gross_valid_additions_beyond_lexicon=gross_add,
                new_fp_beyond_lexicon=new_fp,
                net_valid_additions_beyond_lexicon=net_add,
                unsupported_quote_rejections=unsupported_by_prop[prop],
                out_of_vocab_rejections=oov_by_prop[prop],
                disallowed_type_rejections=disallowed_by_prop[prop],
                concordant_count=concordant_by_prop[prop],
                competing_conflict_count=conflict_by_prop[prop],
                analyst_suppressed_count=suppressed_by_prop[prop],
                analyst_override_count=override_by_prop[prop],
                estimated_calls=prop_calls,
                estimated_input_tokens=prop_in,
                estimated_output_tokens=prop_out,
            )
        )

    total_tp = sum(tp_by_prop.values())
    total_fp = sum(fp_by_prop.values())
    total_fn = sum(fn_by_prop.values())
    micro_p, micro_r, micro_f1 = _compute_prf(total_tp, total_fp, total_fn)

    reappearance_free = rejected_reappeared == 0
    overrides_preserved = overrides_lost == 0
    lexicon_ok = lexicon_values_with_span == lexicon_values_total
    rebuild_check = RebuildPersistenceCheck(
        arm=arm,
        analyst_rejected_total=analyst_rejected_total,
        analyst_rejected_unique_suppressed=analyst_rejected_unique_suppressed,
        analyst_rejection_block_events=analyst_rejection_block_events,
        rejected_reappeared_count=rejected_reappeared,
        analyst_override_total=analyst_override_total,
        analyst_override_preserved=analyst_override_preserved,
        overrides_lost_count=overrides_lost,
        lexicon_values_total=lexicon_values_total,
        lexicon_values_with_span=lexicon_values_with_span,
        reappearance_free=reappearance_free,
        overrides_preserved=overrides_preserved,
        lexicon_editable_and_traceable=lexicon_ok,
        all_ok=(reappearance_free and overrides_preserved and lexicon_ok),
    )

    net_total = sum(p.net_valid_additions_beyond_lexicon for p in per_property)
    return ArmEvaluationResult(
        arm=arm,
        description=descriptions[arm],
        total_tp=total_tp,
        total_fp=total_fp,
        total_fn=total_fn,
        micro_precision=micro_p,
        micro_recall=micro_r,
        micro_f1=micro_f1,
        net_valid_additions_beyond_lexicon=net_total,
        unsupported_quote_rejections=sum(unsupported_by_prop.values()),
        out_of_vocab_rejections=sum(oov_by_prop.values()),
        disallowed_type_rejections=sum(disallowed_by_prop.values()),
        concordant_count=sum(concordant_by_prop.values()),
        competing_conflict_count=sum(conflict_by_prop.values()),
        estimated_calls=calls_total,
        estimated_input_tokens=in_tokens_total,
        estimated_output_tokens=out_tokens_total,
        estimated_total_tokens=in_tokens_total + out_tokens_total,
        per_property=tuple(per_property),
        rebuild_check=rebuild_check,
        conflicts=tuple(conflicts),
        provenance=tuple(provenance),
    )


def _decide_recommendation(
    wire_arm: ArmEvaluationResult,
    *,
    is_annotated_eval: bool,
    real_llm_executed: bool,
) -> DecisionRecommendation:
    """Apply the explicit decision rubric to select a recommendation."""
    wire_prec = wire_arm.micro_precision
    net_add = wire_arm.net_valid_additions_beyond_lexicon
    emitted_count = wire_arm.total_tp + wire_arm.total_fp
    conflict_rate = (
        round(wire_arm.competing_conflict_count / emitted_count, 4)
        if emitted_count > 0
        else None
    )

    prec_ok = wire_prec is not None and wire_prec >= PRECISION_MIN
    gain_ok = net_add >= MIN_NET_VALID_ADDITIONS
    conflict_ok = conflict_rate is None or conflict_rate <= MAX_CONFLICT_RATE
    rebuild_ok = wire_arm.rebuild_check.all_ok

    if prec_ok and gain_ok and conflict_ok and rebuild_ok:
        hypothetical = DECISION_WIRE_BEHIND_FLAG
    elif net_add <= 0 or (wire_prec is not None and wire_prec < RETIRE_PRECISION_CEILING):
        hypothetical = DECISION_RETIRE_PARAMETER
    else:
        hypothetical = DECISION_KEEP_OFF_UNTIL_ANNOTATED_EVAL

    if not is_annotated_eval or not real_llm_executed:
        recommendation = DECISION_KEEP_OFF_UNTIL_ANNOTATED_EVAL
        rationale = (
            "Synthetic offline mock only (no #933 annotated gold and no live LLM "
            "execution): per ADR-0139 amendment ('no measure, no default'), keep "
            "object_property_infer unwired/off in production until measured on "
            "annotated reports. Hypothetical verdict if these numbers came from "
            f"annotated eval: {hypothetical}."
        )
    else:
        recommendation = hypothetical
        if recommendation == DECISION_WIRE_BEHIND_FLAG:
            rationale = (
                f"Annotated eval met all gates: precision={wire_prec:.4f} >= "
                f"{PRECISION_MIN:.2f}, net_valid_additions={net_add} >= "
                f"{MIN_NET_VALID_ADDITIONS}, conflict_rate={conflict_rate}, "
                "rebuild persistence OK. Wire behind an opt-in flag (default off)."
            )
        elif recommendation == DECISION_RETIRE_PARAMETER:
            rationale = (
                f"Annotated eval failed value/precision bar (precision={wire_prec}, "
                f"net_valid_additions={net_add}): retire the unused parameter and "
                "keep the editable lexicon-only contract."
            )
        else:
            rationale = (
                f"Annotated eval inconclusive (precision={wire_prec}, "
                f"net_valid_additions={net_add}, conflict_rate={conflict_rate}, "
                f"rebuild_ok={rebuild_ok}): keep off pending further evaluation."
            )

    return DecisionRecommendation(
        recommendation=recommendation,
        rationale=rationale,
        is_annotated_eval=is_annotated_eval,
        real_llm_executed=real_llm_executed,
        precision_gate_met=prec_ok,
        net_gain_gate_met=gain_ok,
        conflict_gate_met=conflict_ok,
        rebuild_persistence_gate_met=rebuild_ok,
        measured_wire_precision=wire_prec,
        measured_net_additions=net_add,
        measured_conflict_rate=conflict_rate,
        hypothetical_annotated_verdict=hypothetical,
    )


def build_synthetic_fixtures(seed: int = DEFAULT_SEED) -> tuple[PropertyReportFixture, ...]:
    """Build deterministic synthetic offline reports covering #1380 edge cases."""
    r1_s1 = (
        "Cobalt Lynx is a nation-state espionage group operating across regional energy grids."
    )
    r1_s2 = (
        "Analysts assess Cobalt Lynx demonstrates tradecraft far above routine opportunistic crews "
        "and tailored multi-stage tooling."
    )
    r1_s3 = (
        "Cobalt Lynx aims to maintain long-term access to industrial telemetry networks "
        "and collect sensitive grid topology diagrams."
    )
    r1_s4 = (
        "Reporting also notes an unverified rumor that the group sought immediate revenue "
        "from stolen access sold to affiliates."
    )
    r1 = PropertyReportFixture(
        report_id="synth_actor_basic",
        description=(
            "Threat actor with lexicon hits, concordant LLM type, competing motivation "
            "conflict, paraphrased sophistication, and two goals."
        ),
        report_text=" ".join((r1_s1, r1_s2, r1_s3, r1_s4)),
        entities=(
            PropertyEntityFixture(
                object_id="threat-actor--11111111-1111-4111-8111-111111111111",
                object_name="Cobalt Lynx",
                stix_type="threat-actor",
                mention_sentences=(r1_s1, r1_s2, r1_s3, r1_s4),
                gold_values={
                    "threat_actor_types": ("nation-state",),
                    "primary_motivation": ("espionage",),
                    "sophistication": ("advanced",),
                    "goals": (
                        "maintain long-term access to industrial telemetry networks",
                        "collect sensitive grid topology diagrams",
                    ),
                },
                mock_llm_candidates=(
                    # Concordant with lexicon.
                    MockLlmCandidate("threat_actor_types", "nation-state", r1_s1),
                    # Competing scalar value vs lexicon ("espionage").
                    MockLlmCandidate("primary_motivation", "financial-gain", r1_s4),
                    # Valid paraphrased addition beyond lexicon.
                    MockLlmCandidate("sophistication", "advanced", r1_s2),
                    # Valid free-text goals beyond lexicon (lexicon has no goals rules).
                    MockLlmCandidate(
                        "goals",
                        "maintain long-term access to industrial telemetry networks",
                        r1_s3,
                    ),
                    MockLlmCandidate(
                        "goals",
                        "collect sensitive grid topology diagrams",
                        r1_s3,
                    ),
                ),
            ),
        ),
    )

    r2_s1 = "Slate Fox is a financially motivated cybercriminal crew targeting payment portals."
    r2_s2 = "Slate Fox seeks to harvest payment card data during seasonal retail spikes."
    r2 = PropertyReportFixture(
        report_id="synth_actor_rejections",
        description=(
            "Threat actor exercising fabricated quote, short quote, and out-of-vocab "
            "rejection counters alongside one valid goal."
        ),
        report_text=" ".join((r2_s1, r2_s2)),
        entities=(
            PropertyEntityFixture(
                object_id="threat-actor--22222222-2222-4222-8222-222222222222",
                object_name="Slate Fox",
                stix_type="threat-actor",
                mention_sentences=(r2_s1, r2_s2),
                gold_values={
                    "threat_actor_types": ("criminal",),
                    "primary_motivation": ("financial-gain",),
                    "goals": ("harvest payment card data",),
                },
                mock_llm_candidates=(
                    MockLlmCandidate("goals", "harvest payment card data", r2_s2),
                    # Fabricated quote not in report_text.
                    MockLlmCandidate(
                        "sophistication",
                        "expert",
                        "Slate Fox employs zero-day kernel exploits written in assembly.",
                    ),
                    # Too-short quote (< 3 words).
                    MockLlmCandidate("threat_actor_types", "spy", "Slate Fox"),
                    # Out-of-vocabulary value.
                    MockLlmCandidate("threat_actor_types", "mercenary-apt", r2_s1),
                ),
            ),
        ),
    )

    r3_s1 = (
        "Amber Kite is an intrusion set assessed to prioritize espionage against "
        "aerospace suppliers."
    )
    r3_s2 = "The group works to acquire propulsion design specifications from engineering hosts."
    r3 = PropertyReportFixture(
        report_id="synth_intrusion_set_1255",
        description=(
            "Intrusion set enforcing #1255 type restrictions: threat_actor_types and "
            "sophistication must be rejected while primary_motivation and goals succeed."
        ),
        report_text=" ".join((r3_s1, r3_s2)),
        entities=(
            PropertyEntityFixture(
                object_id="intrusion-set--33333333-3333-4333-8333-333333333333",
                object_name="Amber Kite",
                stix_type="intrusion-set",
                mention_sentences=(r3_s1, r3_s2),
                gold_values={
                    "primary_motivation": ("espionage",),
                    "goals": ("acquire propulsion design specifications",),
                },
                mock_llm_candidates=(
                    MockLlmCandidate(
                        "goals", "acquire propulsion design specifications", r3_s2
                    ),
                    # Disallowed on intrusion-set per #1255.
                    MockLlmCandidate("threat_actor_types", "nation-state", r3_s1),
                    MockLlmCandidate("sophistication", "advanced", r3_s1),
                ),
            ),
        ),
    )

    r4_s1 = (
        "Velvet Heron is a ransomware payload deployed against municipal file servers."
    )
    r4_s2 = (
        "Velvet Heron also provides covert interactive command execution over an encrypted "
        "reverse channel."
    )
    r4_s3 = "Quartz Viper is a trojan distributed via malspam archives."
    r4 = PropertyReportFixture(
        report_id="synth_malware_coverage",
        description=(
            "Malware objects combining lexicon hits, paraphrased LLM backdoor addition, "
            "and a concordant trojan entry."
        ),
        report_text=" ".join((r4_s1, r4_s2, r4_s3)),
        entities=(
            PropertyEntityFixture(
                object_id="malware--44444444-4444-4444-8444-444444444444",
                object_name="Velvet Heron",
                stix_type="malware",
                mention_sentences=(r4_s1, r4_s2),
                gold_values={"malware_types": ("ransomware", "backdoor")},
                mock_llm_candidates=(
                    MockLlmCandidate("malware_types", "ransomware", r4_s1),
                    MockLlmCandidate("malware_types", "backdoor", r4_s2),
                ),
            ),
            PropertyEntityFixture(
                object_id="malware--55555555-5555-4555-8555-555555555555",
                object_name="Quartz Viper",
                stix_type="malware",
                mention_sentences=(r4_s3,),
                gold_values={"malware_types": ("trojan",)},
                mock_llm_candidates=(
                    MockLlmCandidate("malware_types", "trojan", r4_s3),
                ),
            ),
        ),
    )

    r5_s1 = (
        "Ash Jackal was described in an older press blurb as a hacktivist collective "
        "seeking notoriety."
    )
    r5_s2 = "Current telemetry confirms Ash Jackal operates as a structured intrusion team."
    r5 = PropertyReportFixture(
        report_id="synth_analyst_rebuild_1398",
        description=(
            "Rebuild persistence fixture (#1398): rejected lexicon/LLM value must stay "
            "suppressed while analyst override persists across all three arms."
        ),
        report_text=" ".join((r5_s1, r5_s2)),
        entities=(
            PropertyEntityFixture(
                object_id="threat-actor--66666666-6666-4666-8666-666666666666",
                object_name="Ash Jackal",
                stix_type="threat-actor",
                mention_sentences=(r5_s1, r5_s2),
                gold_values={
                    "primary_motivation": ("financial-gain",),
                    "goals": ("disrupt regional logistics hubs",),
                },
                mock_llm_candidates=(
                    # Previously rejected by analyst -> must NOT reappear on rebuild.
                    MockLlmCandidate("threat_actor_types", "activist", r5_s1),
                    MockLlmCandidate("primary_motivation", "notoriety", r5_s1),
                    MockLlmCandidate(
                        "goals", "disrupt regional logistics hubs", r5_s2
                    ),
                ),
                analyst_decisions=(
                    AnalystDecision(
                        property_name="threat_actor_types",
                        value="activist",
                        action=SOURCE_ANALYST_REJECTED,
                        note="Outdated press characterization contradicted by telemetry.",
                    ),
                    AnalystDecision(
                        property_name="primary_motivation",
                        value="financial-gain",
                        action=SOURCE_ANALYST_OVERRIDE,
                        note="Analyst-verified ransom demand correspondence.",
                    ),
                ),
            ),
        ),
    )

    r6_s1 = "Researchers observed Rusty Owl during a routine incident triage window."
    r6_s2 = "No attribution, motivation, or sophistication details were stated in the note."
    r6 = PropertyReportFixture(
        report_id="synth_unspecified_abstention",
        description="Abstention fixture where neither lexicon nor LLM should invent values.",
        report_text=" ".join((r6_s1, r6_s2)),
        entities=(
            PropertyEntityFixture(
                object_id="threat-actor--77777777-7777-4777-8777-777777777777",
                object_name="Rusty Owl",
                stix_type="threat-actor",
                mention_sentences=(r6_s1, r6_s2),
                gold_values={},
                mock_llm_candidates=(),
            ),
        ),
    )

    reports = [r1, r2, r3, r4, r5, r6]
    rng = random.Random(seed)  # noqa: S311
    rng.shuffle(reports)
    return tuple(reports)


def evaluate_object_property_infer(
    fixtures: Sequence[PropertyReportFixture] | None = None,
    *,
    seed: int = DEFAULT_SEED,
    source: str = EVALUATION_SOURCE,
    is_annotated_eval: bool = False,
    real_llm_executed: bool = False,
    repo_root: Path | None = None,
) -> ObjectPropertyInferEvalResult:
    """Run all three arms, verify #1398 rebuild persistence, and apply the rubric."""
    if not _is_real_int(seed):
        raise ValueError("seed must be an integer.")
    reports = tuple(fixtures) if fixtures is not None else build_synthetic_fixtures(seed=seed)
    if not reports:
        raise ValueError("fixtures must contain at least one PropertyReportFixture.")

    # Compute deterministic lexicon baseline first for net-addition deltas.
    lex_arm_initial = _evaluate_arm(ARM_LEXICON_ONLY, reports)
    base_tps = {p.property_name: p.tp for p in lex_arm_initial.per_property}
    base_fps = {p.property_name: p.fp for p in lex_arm_initial.per_property}

    arm_results: list[ArmEvaluationResult] = []
    for arm in ARMS:
        if arm == ARM_LEXICON_ONLY:
            arm_results.append(lex_arm_initial)
        else:
            arm_results.append(
                _evaluate_arm(
                    arm,
                    reports,
                    lexicon_baseline_tps=base_tps,
                    lexicon_baseline_fps=base_fps,
                )
            )

    wire_arm = next(a for a in arm_results if a.arm == ARM_WIRE_LLM_DEFAULT_OFF_MOCK)
    wiring_audit = inspect_wiring_static(repo_root=repo_root)
    decision = _decide_recommendation(
        wire_arm,
        is_annotated_eval=is_annotated_eval,
        real_llm_executed=real_llm_executed,
    )

    limitations = (
        "Synthetic offline fixtures only unless --input supplies #933 annotated data "
        "(real_llm_executed="
        f"{real_llm_executed}).",
        "Token counts are deterministic per-entity estimates, not provider telemetry.",
        "Live pipeline/* and api/* files are unmodified; production wiring stays off.",
        "Analyst override/rejection persistence is modeled as a contract check (#1398).",
    )

    return ObjectPropertyInferEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        seed=seed,
        real_llm_executed=real_llm_executed,
        is_annotated_eval=is_annotated_eval,
        report_count=len(reports),
        entity_count=sum(len(r.entities) for r in reports),
        evaluated_properties=EVALUATED_PROPERTIES,
        arms=tuple(arm_results),
        wiring_audit=wiring_audit,
        decision=decision,
        limitations=limitations,
    )


def load_eval_input(
    path: Path,
) -> tuple[tuple[PropertyReportFixture, ...], bool, bool, int | None]:
    """Load and validate an external JSON evaluation input payload."""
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
    raw_reports = payload.get("reports")
    if not isinstance(raw_reports, list) or not raw_reports:
        raise ValueError("Input JSON must contain a non-empty 'reports' list.")

    is_annotated = payload.get("is_annotated_eval", False)
    real_llm = payload.get("real_llm_executed", False)
    if not isinstance(is_annotated, bool):
        raise ValueError("'is_annotated_eval' must be a boolean.")
    if not isinstance(real_llm, bool):
        raise ValueError("'real_llm_executed' must be a boolean.")

    file_seed = payload.get("seed")
    if file_seed is not None and not _is_real_int(file_seed):
        raise ValueError("'seed' must be an integer when provided.")

    reports: list[PropertyReportFixture] = []
    for r_idx, raw_rep in enumerate(raw_reports):
        if not isinstance(raw_rep, dict):
            raise ValueError(f"reports[{r_idx}] must be an object.")
        raw_entities = raw_rep.get("entities")
        if not isinstance(raw_entities, list) or not raw_entities:
            raise ValueError(f"reports[{r_idx}].entities must be a non-empty list.")
        entities: list[PropertyEntityFixture] = []
        for e_idx, raw_ent in enumerate(raw_entities):
            if not isinstance(raw_ent, dict):
                raise ValueError(f"reports[{r_idx}].entities[{e_idx}] must be an object.")
            raw_mentions = raw_ent.get("mention_sentences")
            if not isinstance(raw_mentions, list) or not raw_mentions:
                raise ValueError(
                    f"reports[{r_idx}].entities[{e_idx}].mention_sentences must be a non-empty list."
                )
            raw_gold = raw_ent.get("gold_values", {})
            if not isinstance(raw_gold, dict):
                raise ValueError(
                    f"reports[{r_idx}].entities[{e_idx}].gold_values must be an object."
                )
            gold_map: dict[str, tuple[str, ...]] = {}
            for prop, vals in raw_gold.items():
                if not isinstance(vals, list):
                    raise ValueError(
                        f"reports[{r_idx}].entities[{e_idx}].gold_values[{prop!r}] must be a list."
                    )
                gold_map[prop] = tuple(vals)
            raw_cands = raw_ent.get("mock_llm_candidates", [])
            if not isinstance(raw_cands, list):
                raise ValueError(
                    f"reports[{r_idx}].entities[{e_idx}].mock_llm_candidates must be a list."
                )
            cands: list[MockLlmCandidate] = []
            for c_idx, c_raw in enumerate(raw_cands):
                if not isinstance(c_raw, dict):
                    raise ValueError(
                        f"reports[{r_idx}].entities[{e_idx}].mock_llm_candidates[{c_idx}] "
                        "must be an object."
                    )
                cands.append(
                    MockLlmCandidate(
                        property_name=c_raw.get("property_name", ""),
                        value=c_raw.get("value", ""),
                        quote=c_raw.get("quote", ""),
                    )
                )
            raw_decs = raw_ent.get("analyst_decisions", [])
            if not isinstance(raw_decs, list):
                raise ValueError(
                    f"reports[{r_idx}].entities[{e_idx}].analyst_decisions must be a list."
                )
            decs: list[AnalystDecision] = []
            for d_idx, d_raw in enumerate(raw_decs):
                if not isinstance(d_raw, dict):
                    raise ValueError(
                        f"reports[{r_idx}].entities[{e_idx}].analyst_decisions[{d_idx}] "
                        "must be an object."
                    )
                decs.append(
                    AnalystDecision(
                        property_name=d_raw.get("property_name", ""),
                        value=d_raw.get("value", ""),
                        action=d_raw.get("action", ""),
                        note=d_raw.get("note", ""),
                    )
                )
            entities.append(
                PropertyEntityFixture(
                    object_id=_require_nonempty_str(
                        raw_ent.get("object_id"),
                        f"reports[{r_idx}].entities[{e_idx}].object_id",
                    ),
                    object_name=_require_nonempty_str(
                        raw_ent.get("object_name"),
                        f"reports[{r_idx}].entities[{e_idx}].object_name",
                    ),
                    stix_type=_require_nonempty_str(
                        raw_ent.get("stix_type"),
                        f"reports[{r_idx}].entities[{e_idx}].stix_type",
                    ),
                    mention_sentences=tuple(raw_mentions),
                    gold_values=gold_map,
                    mock_llm_candidates=tuple(cands),
                    analyst_decisions=tuple(decs),
                )
            )
        reports.append(
            PropertyReportFixture(
                report_id=_require_nonempty_str(
                    raw_rep.get("report_id"), f"reports[{r_idx}].report_id"
                ),
                description=raw_rep.get("description", f"Report {r_idx + 1}"),
                report_text=_require_nonempty_str(
                    raw_rep.get("report_text"), f"reports[{r_idx}].report_text"
                ),
                entities=tuple(entities),
                split=raw_rep.get("split", "replay"),
            )
        )

    return tuple(reports), is_annotated, real_llm, file_seed


def _fmt_metric(value: float | None) -> str:
    """Format an optional metric value cleanly for Markdown tables."""
    return "n/a" if value is None else f"{value:.4f}"


def render_markdown_report(result: ObjectPropertyInferEvalResult) -> str:
    """Render an evaluation result as a concise Markdown summary report."""
    lines: list[str] = [
        "# Object Property Infer Evaluation Report (#1380)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Source:** `{result.source}`",
        f"- **Seed:** `{result.seed}`",
        f"- **Real LLM executed:** `{result.real_llm_executed}`",
        f"- **Annotated eval:** `{result.is_annotated_eval}`",
        f"- **Reports / Entities:** `{result.report_count}` / `{result.entity_count}`",
        f"- **Recommendation:** `{result.decision.recommendation}`",
        f"- **Hypothetical annotated verdict:** `{result.decision.hypothetical_annotated_verdict}`",
        "",
        "## Option comparison",
        "",
        (
            "| Arm | TP | FP | FN | Precision | Recall | F1 | Net additions | "
            "Unsupported quotes | OOV | Type #1255 | Concordant | Conflicts | "
            "Calls | Tokens | Rebuild OK |"
        ),
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for arm in result.arms:
        lines.append(
            f"| `{arm.arm}` | {arm.total_tp} | {arm.total_fp} | {arm.total_fn} | "
            f"{_fmt_metric(arm.micro_precision)} | {_fmt_metric(arm.micro_recall)} | "
            f"{_fmt_metric(arm.micro_f1)} | {arm.net_valid_additions_beyond_lexicon} | "
            f"{arm.unsupported_quote_rejections} | {arm.out_of_vocab_rejections} | "
            f"{arm.disallowed_type_rejections} | {arm.concordant_count} | "
            f"{arm.competing_conflict_count} | {arm.estimated_calls} | "
            f"{arm.estimated_total_tokens} | "
            f"{'yes' if arm.rebuild_check.all_ok else 'no'} |"
        )

    wire_arm = next(a for a in result.arms if a.arm == ARM_WIRE_LLM_DEFAULT_OFF_MOCK)
    lines.extend(
        [
            "",
            "## Per-property metrics (`wire_llm_default_off_mock`)",
            "",
            (
                "| Property | TP | FP | FN | Precision | Recall | F1 | "
                "Net add | Unsupported | OOV | Type #1255 | Concordant | "
                "Conflicts | Suppressed | Overrides |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for pm in wire_arm.per_property:
        lines.append(
            f"| `{pm.property_name}` | {pm.tp} | {pm.fp} | {pm.fn} | "
            f"{_fmt_metric(pm.precision)} | {_fmt_metric(pm.recall)} | "
            f"{_fmt_metric(pm.f1)} | {pm.net_valid_additions_beyond_lexicon} | "
            f"{pm.unsupported_quote_rejections} | {pm.out_of_vocab_rejections} | "
            f"{pm.disallowed_type_rejections} | {pm.concordant_count} | "
            f"{pm.competing_conflict_count} | {pm.analyst_suppressed_count} | "
            f"{pm.analyst_override_count} |"
        )

    lines.extend(
        [
            "",
            "## Static wiring audit (`object_property_infer`)",
            "",
            f"- **Wired in production:** `{result.wiring_audit.is_wired_in_production}`",
            f"- **Definitions:** `{len(result.wiring_audit.definition_sites)}` "
            + (
                f"({', '.join(f'`{s}`' for s in result.wiring_audit.definition_sites)})"
                if result.wiring_audit.definition_sites
                else ""
            ),
            f"- **Production call sites:** `{len(result.wiring_audit.production_call_sites)}`",
            f"- **Internal forwarding:** `{len(result.wiring_audit.internal_forwarding_sites)}` "
            + (
                f"({', '.join(f'`{s}`' for s in result.wiring_audit.internal_forwarding_sites)})"
                if result.wiring_audit.internal_forwarding_sites
                else ""
            ),
            f"- **Test call sites:** `{len(result.wiring_audit.test_call_sites)}`",
            "",
            "## Rebuild persistence (#1398 boundary)",
            "",
            (
                "| Arm | Rejected suppressed | Block events | Reappeared | "
                "Overrides preserved | Lost | Lexicon traceable | All OK |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---|",
        ]
    )
    for arm in result.arms:
        rc = arm.rebuild_check
        lines.append(
            f"| `{arm.arm}` | {rc.analyst_rejected_unique_suppressed}/{rc.analyst_rejected_total} | "
            f"{rc.analyst_rejection_block_events} | "
            f"{rc.rejected_reappeared_count} | "
            f"{rc.analyst_override_preserved}/{rc.analyst_override_total} | "
            f"{rc.overrides_lost_count} | "
            f"{rc.lexicon_values_with_span}/{rc.lexicon_values_total} | "
            f"{'yes' if rc.all_ok else 'no'} |"
        )

    lines.extend(
        [
            "",
            "## Decision rubric",
            "",
            f"- **Recommendation:** `{result.decision.recommendation}`",
            f"- **Rationale:** {result.decision.rationale}",
            f"- **Precision >= {PRECISION_MIN:.2f}:** `{result.decision.precision_gate_met}`",
            f"- **Net valid additions >= {MIN_NET_VALID_ADDITIONS}:** "
            f"`{result.decision.net_gain_gate_met}`",
            f"- **Conflict rate <= {MAX_CONFLICT_RATE:.2f}:** "
            f"`{result.decision.conflict_gate_met}`",
            f"- **Rebuild persistence OK:** `{result.decision.rebuild_persistence_gate_met}`",
            "",
            "## Limitations",
            "",
        ]
    )
    for lim in result.limitations:
        lines.append(f"- {lim}")

    return "\n".join(lines) + "\n"
