# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone evaluation harness for cross-citation entity-type verification (#1383).

Compares four controlled strategies at constant configuration and fixed seed
without modifying ``pipeline/*``, ``api/*``, or production defaults:

1. ``disabled_baseline`` — Stage 3t disabled (keeps every baseline type with
   zero LLM calls and zero token cost).
2. ``single_pass_3t`` — models the current Stage 3t single-pass verifier
   (``ENTITY_TYPE_VERIFY_BATCH_SIZE=40``), asking about every non-locked,
   non-exempt candidate in large batches and holding silent, ``"aucun"``,
   unparseable, or unverified-quote outputs for review as in ADR-0121.
3. ``targeted_local_excerpt`` — targets only ambiguous candidates (conflicting
   source types such as ``tool`` vs ``malware`` from #1365, or single-source
   candidates contradicted by mention text), gathers deduplicated cross-citation
   local excerpts with counter-examples preserved and #952-aligned mention roles,
   and verifies them in small batches.
4. ``targeted_bounded_retry`` — extends ``targeted_local_excerpt`` with one
   bounded retry pass strictly for candidates omitted from a partial batch
   response (``no_response``), never re-triggering already-resolved, confirmed,
   contradicted, fabricated, or human-locked entities.

Design invariants:

- **Strict quote verification.** Quotes must appear word-for-word in the
  original report text (linear token match, never substring matching) and must
  name the entity as a whole word.
- **Repeated excerpt invariance.** Identical excerpts (after whitespace and
  trailing-punctuation normalization) collapse into one unique evidence cluster
  with ``repeat_count``; repeating an excerpt never inflates evidence counts or
  alters verdicts.
- **Counter-example retention.** Selection within ``max_excerpts_per_candidate``
  reserves capacity for excerpts that support a competing type or contradict the
  baseline type.
- **Human decision & resolution protection.** Entities locked by a human
  (``human_locked=True`` or ``decision_origin`` in ``{"human", "baseline_stix"}``)
  or marked ``already_resolved=True`` are never targeted, altered, or retried.
- **ADR-0121 adoption gate.** Evaluates each active strategy against the three
  pre-fixed ADR-0121 clauses and keeps Stage 3t off by default whenever any
  criterion fails (or when evidence is synthetic only).

Pure standard library; no real LLM calls are executed by this module.
"""
from __future__ import annotations

import json
import math
import random
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-entity-type-cross-citation-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 1383
MAX_INPUT_BYTES = 20 * 1024 * 1024

ENTITY_TYPES: tuple[str, ...] = (
    "malware",
    "tool",
    "threat_actor",
    "campaign",
    "infrastructure",
)
_ENTITY_TYPE_SET: frozenset[str] = frozenset(ENTITY_TYPES)

STRATEGY_DISABLED = "disabled_baseline"
STRATEGY_SINGLE_PHASE_3T = "single_pass_3t"  # noqa: S105 - strategy label, not a password
STRATEGY_TARGETED_EXCERPT = "targeted_local_excerpt"
STRATEGY_TARGETED_RETRY = "targeted_bounded_retry"
STRATEGIES: tuple[str, ...] = (
    STRATEGY_DISABLED,
    STRATEGY_SINGLE_PHASE_3T,
    STRATEGY_TARGETED_EXCERPT,
    STRATEGY_TARGETED_RETRY,
)

VERDICT_CONFIRMED = "confirmed"
VERDICT_CONTRADICTION = "contradiction"
VERDICT_NO_RESPONSE = "no_response"
VERDICT_NO_EVIDENCE = "no_evidence"
VERDICT_FABRICATED_QUOTE = "fabricated_quote"
VERDICT_UNRESOLVED_REVIEW = "unresolved_review"
VERDICTS: tuple[str, ...] = (
    VERDICT_CONFIRMED,
    VERDICT_CONTRADICTION,
    VERDICT_NO_RESPONSE,
    VERDICT_NO_EVIDENCE,
    VERDICT_FABRICATED_QUOTE,
    VERDICT_UNRESOLVED_REVIEW,
)

STATUS_VERIFIED_KEPT = "verified_kept"
STATUS_RETYPED = "retyped"
STATUS_HELD_REVIEW = "held_review"
STATUS_HUMAN_LOCKED = "human_locked"
STATUS_ALREADY_RESOLVED = "already_resolved"
STATUS_GAZETTEER_EXEMPT = "gazetteer_exempt"
STATUS_UNCONTESTED_KEPT = "uncontested_kept"
STATUS_DISABLED_KEPT = "disabled_kept"

ROLE_ACTIVE_SUBJECT = "active_subject"
ROLE_HISTORICAL = "historical"
ROLE_CITED = "cited"
ROLE_UNKNOWN = "unknown"
MENTION_ROLES: tuple[str, ...] = (
    ROLE_ACTIVE_SUBJECT,
    ROLE_HISTORICAL,
    ROLE_CITED,
    ROLE_UNKNOWN,
)
_MENTION_ROLE_SET: frozenset[str] = frozenset(MENTION_ROLES)

HUMAN_DECISION_ORIGINS: frozenset[str] = frozenset({"human", "baseline_stix"})

ADR_0121_FALSE_KEPT_RATIO_MAX = 0.50
ADR_0121_TRUE_LOST_RATIO_MAX = 0.05
ADR_0121_CALLS_PER_CANDIDATE_MAX = 0.10
ADR_0121_REFERENCE_BATCH_SIZE = 40

# Mirrors pipeline/base.py TYPE_PRECEDENCE without importing pipeline modules.
SOURCE_PRECEDENCE: dict[str, int] = {
    "analyst": -1,
    "manual": -1,
    "baseline_stix": -1,
    "ioc": 0,
    "gazetteer": 0,
    "semantic": 1,
    "llm": 1,
    "cyner": 2,
    "gliner": 2,
    "spacy": 3,
    "alias_list": 3,
}

_WORD_RE = re.compile(r"[^\W_]+")
_TRAILING_PUNCT = ".,;:!?…"
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")

_TYPE_CUES: dict[str, tuple[str, ...]] = {
    "tool": (
        "legitimate",
        "dual-use",
        "administration tool",
        "admin tool",
        "built-in",
        "system utility",
        "native utility",
        "remote administration utility",
        "penetration testing framework",
        "commercial utility",
        "open-source utility",
        "signed utility",
        "diagnostic utility",
        "network utility",
    ),
    "malware": (
        "ransomware",
        "wiper",
        "backdoor",
        "trojan",
        "implant",
        "custom malware",
        "infostealer",
        "keylogger",
        "rootkit",
        "dropper",
        "stealer",
        "malicious payload",
        "botnet",
        "c2 implant",
    ),
    "threat_actor": (
        "threat actor",
        "intrusion set",
        "apt group",
        "ransomware group",
        "cybercriminal group",
        "state-sponsored group",
        "adversary group",
    ),
    "campaign": (
        "intrusion campaign",
        "phishing campaign",
        "wave of attacks",
        "operation ",
    ),
    "infrastructure": (
        "c2 server",
        "command-and-control server",
        "staging server",
        "relay server",
        "hosting infrastructure",
    ),
}

_HISTORICAL_CUES: tuple[str, ...] = (
    "previously",
    "historically",
    "prior campaign",
    "past incident",
    "legacy report",
    "years ago",
    "earlier advisory",
    "in 2020",
    "in 2021",
    "in 2022",
    "in 2023",
    "in 2024",
)
_CITED_CUES: tuple[str, ...] = (
    "cited in",
    "according to",
    "referenced by",
    "as documented by",
    "similar to",
    "compared with",
    "unlike",
    "see also",
    "literature describes",
)
_ACTIVE_CUES: tuple[str, ...] = (
    "deployed",
    "executed",
    "used by",
    "observed",
    "targeted",
    "exfiltrated",
    "dropped",
    "compromised",
    "delivered",
    "infected",
    "operated",
    "encrypts",
    "wipes",
)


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
    """Validate and return a stripped non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    """Compute precision, recall, and F1 with None on zero denominators."""
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    elif precision == 0.0 or recall == 0.0:
        f1 = 0.0
    else:
        f1 = None
    return precision, recall, f1


def collapse_whitespace(text: str) -> str:
    """Collapse internal whitespace runs to single spaces and strip ends."""
    return " ".join(text.split())


def quote_key(sentence: str) -> str:
    """Return the normalized deduplication key for an excerpt sentence."""
    return collapse_whitespace(sentence).rstrip(_TRAILING_PUNCT).lower()


def sentence_bounds(text: str) -> list[tuple[int, int]]:
    """Split text into non-empty sentence spans preserving original offsets."""
    if not text:
        return []
    spans: list[tuple[int, int]] = []
    pos = 0
    for match in _SENTENCE_SPLIT_RE.finditer(text):
        seg_start = pos
        seg_end = match.start()
        while seg_start < seg_end and text[seg_start].isspace():
            seg_start += 1
        while seg_end > seg_start and text[seg_end - 1].isspace():
            seg_end -= 1
        if seg_end > seg_start:
            spans.append((seg_start, seg_end))
        pos = match.end()
    seg_start = pos
    seg_end = len(text)
    while seg_start < seg_end and text[seg_start].isspace():
        seg_start += 1
    while seg_end > seg_start and text[seg_end - 1].isspace():
        seg_end -= 1
    if seg_end > seg_start:
        spans.append((seg_start, seg_end))
    return spans


def name_whole_word_in(name: str, quote: str) -> bool:
    """Return True when name appears inside quote as a whole word."""
    needle = (name or "").strip().lower()
    if not needle or not quote:
        return False
    pattern = r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])"
    return re.search(pattern, quote.lower()) is not None


def locate_quote_in_text(quote: str, text: str) -> tuple[int, int] | None:
    """Locate quote word-for-word in text and return original ``(start, end)``.

    Matches contiguous normalized word tokens linearly so substring matches
    and fabricated paraphrases are rejected.
    """
    if not quote or not text:
        return None
    q_words = [m.group(0).lower() for m in _WORD_RE.finditer(quote)]
    if not q_words:
        return None
    t_matches = [(m.group(0).lower(), m.start(), m.end()) for m in _WORD_RE.finditer(text)]
    q_len = len(q_words)
    t_len = len(t_matches)
    if q_len > t_len:
        return None
    first = q_words[0]
    for idx in range(t_len - q_len + 1):
        if t_matches[idx][0] != first:
            continue
        if all(t_matches[idx + off][0] == q_words[off] for off in range(1, q_len)):
            return (t_matches[idx][1], t_matches[idx + q_len - 1][2])
    return None


def deduplicate_overlapping_spans(
    spans: Sequence[tuple[int, int]],
) -> tuple[list[tuple[int, int]], int]:
    """Deduplicate overlapping ``(start, end)`` spans keeping earlier wider ones."""
    if not spans:
        return [], 0
    ordered = sorted(spans, key=lambda pair: (pair[0], -(pair[1] - pair[0])))
    kept: list[tuple[int, int]] = []
    dropped = 0
    for start, end in ordered:
        if end <= start:
            dropped += 1
            continue
        if kept and start < kept[-1][1]:
            dropped += 1
            continue
        kept.append((start, end))
    return kept, dropped


def detect_sentence_type_cues(sentence: str) -> frozenset[str]:
    """Return entity types explicitly cued by deterministic lexical patterns."""
    lowered = collapse_whitespace(sentence).lower()
    matched: set[str] = set()
    for etype, cues in _TYPE_CUES.items():
        if any(cue in lowered for cue in cues):
            matched.add(etype)
    return frozenset(matched)


@dataclass(frozen=True)
class EvalBudget:
    """Batching, cost, duration, and egress limits for the evaluation harness."""

    single_phase_batch_size: int = ADR_0121_REFERENCE_BATCH_SIZE
    targeted_batch_size: int = 6
    max_excerpts_per_candidate: int = 5
    max_retries_per_candidate: int = 1
    max_calls: int = 20
    max_tokens: int = 25000
    max_duration_s: float = 30.0
    max_egress_calls: int = 20
    prompt_tokens_overhead: int = 180
    prompt_tokens_per_excerpt: int = 55
    prompt_tokens_per_candidate: int = 65
    completion_tokens_per_candidate: int = 45
    latency_base_s: float = 0.35
    latency_per_candidate_s: float = 0.08
    latency_per_excerpt_s: float = 0.02

    def __post_init__(self) -> None:
        """Validate all numeric budget and limit fields."""
        for name, val in (
            ("single_phase_batch_size", self.single_phase_batch_size),
            ("targeted_batch_size", self.targeted_batch_size),
            ("max_excerpts_per_candidate", self.max_excerpts_per_candidate),
        ):
            if not _is_real_int(val) or val < 1:
                raise ValueError(f"{name} must be an integer >= 1.")
        for name, val in (
            ("max_retries_per_candidate", self.max_retries_per_candidate),
            ("max_calls", self.max_calls),
            ("max_tokens", self.max_tokens),
            ("max_egress_calls", self.max_egress_calls),
            ("prompt_tokens_overhead", self.prompt_tokens_overhead),
            ("prompt_tokens_per_excerpt", self.prompt_tokens_per_excerpt),
            ("prompt_tokens_per_candidate", self.prompt_tokens_per_candidate),
            ("completion_tokens_per_candidate", self.completion_tokens_per_candidate),
        ):
            if not _is_real_int(val) or val < 0:
                raise ValueError(f"{name} must be an integer >= 0.")
        for name, fval in (
            ("max_duration_s", self.max_duration_s),
            ("latency_base_s", self.latency_base_s),
            ("latency_per_candidate_s", self.latency_per_candidate_s),
            ("latency_per_excerpt_s", self.latency_per_excerpt_s),
        ):
            if not _is_real_number(fval) or float(fval) < 0.0:
                raise ValueError(f"{name} must be a non-negative finite number.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize budget parameters to a JSON-safe dictionary."""
        return {
            "single_phase_batch_size": self.single_phase_batch_size,
            "targeted_batch_size": self.targeted_batch_size,
            "max_excerpts_per_candidate": self.max_excerpts_per_candidate,
            "max_retries_per_candidate": self.max_retries_per_candidate,
            "max_calls": self.max_calls,
            "max_tokens": self.max_tokens,
            "max_duration_s": self.max_duration_s,
            "max_egress_calls": self.max_egress_calls,
            "prompt_tokens_overhead": self.prompt_tokens_overhead,
            "prompt_tokens_per_excerpt": self.prompt_tokens_per_excerpt,
            "prompt_tokens_per_candidate": self.prompt_tokens_per_candidate,
            "completion_tokens_per_candidate": self.completion_tokens_per_candidate,
            "latency_base_s": self.latency_base_s,
            "latency_per_candidate_s": self.latency_per_candidate_s,
            "latency_per_excerpt_s": self.latency_per_excerpt_s,
        }


@dataclass(frozen=True)
class SourceProposal:
    """One extractor or analyst proposal tying a source to an entity type."""

    source: str
    entity_type: str
    mitre_id: str | None = None

    def __post_init__(self) -> None:
        """Validate proposal source and entity type."""
        _require_nonempty_str(self.source, "source")
        if self.entity_type not in _ENTITY_TYPE_SET:
            raise ValueError(
                f"Unknown entity_type {self.entity_type!r}; allowed: {', '.join(ENTITY_TYPES)}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this source proposal to a JSON-safe dictionary."""
        return {
            "source": self.source,
            "entity_type": self.entity_type,
            "mitre_id": self.mitre_id,
        }


@dataclass(frozen=True)
class MentionRoleAnnotation:
    """Optional explicit mention-role tag aligned with #952."""

    substring: str
    role: str

    def __post_init__(self) -> None:
        """Validate substring and mention-role taxonomy."""
        _require_nonempty_str(self.substring, "substring")
        if self.role not in _MENTION_ROLE_SET:
            raise ValueError(
                f"Unknown mention role {self.role!r}; allowed: {', '.join(MENTION_ROLES)}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this mention-role annotation to a JSON-safe dictionary."""
        return {"substring": self.substring, "role": self.role}


@dataclass(frozen=True)
class MockEntityBehavior:
    """Deterministic mock model behavior for one candidate across strategies."""

    single_phase_behavior: str = "silent"
    single_phase_type: str | None = None
    single_phase_quote: str | None = None
    targeted_behavior: str = "answer"
    targeted_type: str | None = None
    targeted_quote: str | None = None
    targeted_justification: str = ""
    retry_type: str | None = None
    retry_quote: str | None = None
    retry_justification: str = ""

    def __post_init__(self) -> None:
        """Validate declared mock types when present."""
        for field_name, val in (
            ("single_phase_type", self.single_phase_type),
            ("targeted_type", self.targeted_type),
            ("retry_type", self.retry_type),
        ):
            if val is not None and val not in _ENTITY_TYPE_SET and val != "aucun":
                raise ValueError(f"Invalid {field_name}: {val!r}.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize mock behavior metadata to a JSON-safe dictionary."""
        return {
            "single_phase_behavior": self.single_phase_behavior,
            "single_phase_type": self.single_phase_type,
            "single_phase_quote": self.single_phase_quote,
            "targeted_behavior": self.targeted_behavior,
            "targeted_type": self.targeted_type,
            "targeted_quote": self.targeted_quote,
            "targeted_justification": self.targeted_justification,
            "retry_type": self.retry_type,
            "retry_quote": self.retry_quote,
            "retry_justification": self.retry_justification,
        }


@dataclass(frozen=True)
class EntityCandidate:
    """One named-entity candidate with competing proposals and mock responses."""

    entity_id: str
    name: str
    baseline_type: str
    gold_type: str | None
    proposals: tuple[SourceProposal, ...]
    human_locked: bool = False
    decision_origin: str | None = None
    already_resolved: bool = False
    resolved_type: str | None = None
    gazetteer_exempt: bool = False
    expected_review: bool = False
    mention_role_hints: tuple[MentionRoleAnnotation, ...] = ()
    mock_behavior: MockEntityBehavior = MockEntityBehavior()

    def __post_init__(self) -> None:
        """Validate entity identifiers, types, and non-empty proposals."""
        _require_nonempty_str(self.entity_id, "entity_id")
        _require_nonempty_str(self.name, "name")
        if self.baseline_type not in _ENTITY_TYPE_SET:
            raise ValueError(f"Invalid baseline_type {self.baseline_type!r}.")
        if self.gold_type is not None and self.gold_type not in _ENTITY_TYPE_SET:
            raise ValueError(f"Invalid gold_type {self.gold_type!r}.")
        if self.resolved_type is not None and self.resolved_type not in _ENTITY_TYPE_SET:
            raise ValueError(f"Invalid resolved_type {self.resolved_type!r}.")
        if not self.proposals:
            raise ValueError("proposals must contain at least one SourceProposal.")
        if not isinstance(self.human_locked, bool):
            raise ValueError("human_locked must be a boolean.")
        if not isinstance(self.already_resolved, bool):
            raise ValueError("already_resolved must be a boolean.")
        if not isinstance(self.gazetteer_exempt, bool):
            raise ValueError("gazetteer_exempt must be a boolean.")
        if not isinstance(self.expected_review, bool):
            raise ValueError("expected_review must be a boolean.")

    @property
    def is_human_protected(self) -> bool:
        """Return True when human lock or analyst decision origin protects it."""
        return self.human_locked or (self.decision_origin in HUMAN_DECISION_ORIGINS)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this entity candidate to a JSON-safe dictionary."""
        return {
            "entity_id": self.entity_id,
            "name": self.name,
            "baseline_type": self.baseline_type,
            "gold_type": self.gold_type,
            "proposals": [p.to_dict() for p in self.proposals],
            "human_locked": self.human_locked,
            "decision_origin": self.decision_origin,
            "already_resolved": self.already_resolved,
            "resolved_type": self.resolved_type,
            "gazetteer_exempt": self.gazetteer_exempt,
            "expected_review": self.expected_review,
            "mention_role_hints": [h.to_dict() for h in self.mention_role_hints],
            "mock_behavior": self.mock_behavior.to_dict(),
        }


@dataclass(frozen=True)
class CrossCitationReport:
    """One synthetic or replayed report with entity candidates."""

    report_id: str
    scenario: str
    description: str
    text: str
    candidates: tuple[EntityCandidate, ...]

    def __post_init__(self) -> None:
        """Validate report metadata, text, and candidate sequence."""
        _require_nonempty_str(self.report_id, "report_id")
        _require_nonempty_str(self.scenario, "scenario")
        _require_nonempty_str(self.description, "description")
        _require_nonempty_str(self.text, "text")
        if not self.candidates:
            raise ValueError("candidates must contain at least one EntityCandidate.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this report fixture to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "scenario": self.scenario,
            "description": self.description,
            "text": self.text,
            "candidates": [c.to_dict() for c in self.candidates],
        }


@dataclass(frozen=True)
class EvidenceExcerpt:
    """One deduplicated report excerpt naming a candidate entity."""

    sentence: str
    start: int
    end: int
    quote_key: str
    sources: tuple[str, ...]
    competing_types: tuple[str, ...]
    supported_types: tuple[str, ...]
    mention_role: str
    is_counter_example: bool
    repeat_count: int = 1
    duplicate_spans: tuple[tuple[int, int], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this evidence excerpt to a JSON-safe dictionary."""
        return {
            "sentence": self.sentence,
            "start": self.start,
            "end": self.end,
            "quote_key": self.quote_key,
            "sources": list(self.sources),
            "competing_types": list(self.competing_types),
            "supported_types": list(self.supported_types),
            "mention_role": self.mention_role,
            "is_counter_example": self.is_counter_example,
            "repeat_count": self.repeat_count,
            "duplicate_spans": [list(s) for s in self.duplicate_spans],
        }


@dataclass(frozen=True)
class GatheredCitations:
    """Aggregated cross-citations for one candidate inside a report."""

    entity_id: str
    name: str
    baseline_type: str
    competing_types: tuple[str, ...]
    excerpts: tuple[EvidenceExcerpt, ...]
    raw_mention_count: int
    overlap_dedup_count: int
    repeated_excerpt_count: int
    unique_evidence_count: int
    counter_example_count: int
    has_contradiction_cue: bool
    mention_roles: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize gathered cross-citations to a JSON-safe dictionary."""
        return {
            "entity_id": self.entity_id,
            "name": self.name,
            "baseline_type": self.baseline_type,
            "competing_types": list(self.competing_types),
            "excerpts": [e.to_dict() for e in self.excerpts],
            "raw_mention_count": self.raw_mention_count,
            "overlap_dedup_count": self.overlap_dedup_count,
            "repeated_excerpt_count": self.repeated_excerpt_count,
            "unique_evidence_count": self.unique_evidence_count,
            "counter_example_count": self.counter_example_count,
            "has_contradiction_cue": self.has_contradiction_cue,
            "mention_roles": list(self.mention_roles),
        }


@dataclass(frozen=True)
class CandidateDecision:
    """Logged outcome for one candidate under one verification strategy."""

    report_id: str
    scenario: str
    entity_id: str
    name: str
    strategy: str
    initial_type: str
    final_type: str | None
    gold_type: str | None
    verdict: str
    status: str
    justification: str
    quote: str | None
    quote_span: tuple[int, int] | None
    is_targeted: bool
    targeting_reason: str | None
    is_human_locked: bool
    already_resolved: bool
    retried: bool
    retry_count: int
    batch_id: str | None
    unique_evidence_count: int
    repeated_excerpt_count: int
    counter_example_count: int
    overlap_dedup_count: int
    mention_roles: tuple[str, ...]
    expected_review: bool
    excerpts: tuple[EvidenceExcerpt, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this candidate decision record to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "scenario": self.scenario,
            "entity_id": self.entity_id,
            "name": self.name,
            "strategy": self.strategy,
            "initial_type": self.initial_type,
            "final_type": self.final_type,
            "gold_type": self.gold_type,
            "verdict": self.verdict,
            "status": self.status,
            "justification": self.justification,
            "quote": self.quote,
            "quote_span": list(self.quote_span) if self.quote_span is not None else None,
            "is_targeted": self.is_targeted,
            "targeting_reason": self.targeting_reason,
            "is_human_locked": self.is_human_locked,
            "already_resolved": self.already_resolved,
            "retried": self.retried,
            "retry_count": self.retry_count,
            "batch_id": self.batch_id,
            "unique_evidence_count": self.unique_evidence_count,
            "repeated_excerpt_count": self.repeated_excerpt_count,
            "counter_example_count": self.counter_example_count,
            "overlap_dedup_count": self.overlap_dedup_count,
            "mention_roles": list(self.mention_roles),
            "expected_review": self.expected_review,
            "excerpts": [e.to_dict() for e in self.excerpts],
        }


@dataclass(frozen=True)
class BatchCallTrace:
    """Cost and limit trace for one simulated verification batch call."""

    batch_id: str
    report_id: str
    strategy: str
    is_retry: bool
    candidate_ids: tuple[str, ...]
    status: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    duration_s: float
    egress_calls: int
    limit_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this batch call trace to a JSON-safe dictionary."""
        return {
            "batch_id": self.batch_id,
            "report_id": self.report_id,
            "strategy": self.strategy,
            "is_retry": self.is_retry,
            "candidate_ids": list(self.candidate_ids),
            "status": self.status,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "duration_s": self.duration_s,
            "egress_calls": self.egress_calls,
            "limit_reason": self.limit_reason,
        }


@dataclass(frozen=True)
class TypeMetrics:
    """Per-entity-type verification metrics across evaluated reports."""

    entity_type: str
    candidates: int
    true_baseline: int
    false_baseline: int
    targeted: int
    correct_kept: int
    true_lost_review: int
    right_corrections: int
    wrong_corrections: int
    false_kept: int
    false_held: int
    review_count: int
    review_rate: float | None
    precision: float | None
    recall: float | None
    f1: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize per-type metrics to a JSON-safe dictionary."""
        return {
            "entity_type": self.entity_type,
            "candidates": self.candidates,
            "true_baseline": self.true_baseline,
            "false_baseline": self.false_baseline,
            "targeted": self.targeted,
            "correct_kept": self.correct_kept,
            "true_lost_review": self.true_lost_review,
            "right_corrections": self.right_corrections,
            "wrong_corrections": self.wrong_corrections,
            "false_kept": self.false_kept,
            "false_held": self.false_held,
            "review_count": self.review_count,
            "review_rate": self.review_rate,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class Adr0121GateResult:
    """ADR-0121 three-clause adoption gate evaluation for one strategy."""

    strategy: str
    baseline_false_kept: int
    strategy_false_kept: int
    false_kept_threshold: float
    clause_a_false_kept_met: bool
    baseline_true_count: int
    strategy_true_lost: int
    true_lost_threshold: float
    clause_b_true_lost_met: bool
    calls_per_candidate: float
    clause_c_calls_met: bool
    all_clauses_met: bool
    recommendation: str
    note: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the ADR-0121 gate verdict to a JSON-safe dictionary."""
        return {
            "strategy": self.strategy,
            "baseline_false_kept": self.baseline_false_kept,
            "strategy_false_kept": self.strategy_false_kept,
            "false_kept_threshold": self.false_kept_threshold,
            "clause_a_false_kept_met": self.clause_a_false_kept_met,
            "baseline_true_count": self.baseline_true_count,
            "strategy_true_lost": self.strategy_true_lost,
            "true_lost_threshold": self.true_lost_threshold,
            "clause_b_true_lost_met": self.clause_b_true_lost_met,
            "calls_per_candidate": self.calls_per_candidate,
            "clause_c_calls_met": self.clause_c_calls_met,
            "all_clauses_met": self.all_clauses_met,
            "recommendation": self.recommendation,
            "note": self.note,
        }


@dataclass(frozen=True)
class StrategyResult:
    """Aggregate evaluation metrics and decision log for one strategy."""

    strategy: str
    decisions: tuple[CandidateDecision, ...]
    batch_traces: tuple[BatchCallTrace, ...]
    by_type: tuple[TypeMetrics, ...]
    verdict_counts: dict[str, int]
    status_counts: dict[str, int]
    total_candidates: int
    total_targeted: int
    total_true_baseline: int
    total_false_baseline: int
    correct_kept: int
    true_lost_review: int
    right_corrections: int
    wrong_corrections: int
    false_kept: int
    false_held: int
    review_count: int
    review_rate: float | None
    precision: float | None
    recall: float | None
    f1: float | None
    llm_calls: int
    failed_calls: int
    egress_calls: int
    retried_candidates: int
    already_resolved_retriggered: int
    human_locked_modified: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    duration_s: float
    calls_per_candidate: float
    within_call_limit: bool
    within_token_limit: bool
    within_duration_limit: bool
    within_egress_limit: bool
    all_limits_respected: bool
    adr_0121_gate: Adr0121GateResult | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this strategy result to a JSON-safe dictionary."""
        return {
            "strategy": self.strategy,
            "total_candidates": self.total_candidates,
            "total_targeted": self.total_targeted,
            "total_true_baseline": self.total_true_baseline,
            "total_false_baseline": self.total_false_baseline,
            "correct_kept": self.correct_kept,
            "true_lost_review": self.true_lost_review,
            "right_corrections": self.right_corrections,
            "wrong_corrections": self.wrong_corrections,
            "false_kept": self.false_kept,
            "false_held": self.false_held,
            "review_count": self.review_count,
            "review_rate": self.review_rate,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "llm_calls": self.llm_calls,
            "failed_calls": self.failed_calls,
            "egress_calls": self.egress_calls,
            "retried_candidates": self.retried_candidates,
            "already_resolved_retriggered": self.already_resolved_retriggered,
            "human_locked_modified": self.human_locked_modified,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "duration_s": self.duration_s,
            "calls_per_candidate": self.calls_per_candidate,
            "within_call_limit": self.within_call_limit,
            "within_token_limit": self.within_token_limit,
            "within_duration_limit": self.within_duration_limit,
            "within_egress_limit": self.within_egress_limit,
            "all_limits_respected": self.all_limits_respected,
            "verdict_counts": dict(self.verdict_counts),
            "status_counts": dict(self.status_counts),
            "adr_0121_gate": (
                self.adr_0121_gate.to_dict() if self.adr_0121_gate is not None else None
            ),
            "by_type": [tm.to_dict() for tm in self.by_type],
            "batch_traces": [bt.to_dict() for bt in self.batch_traces],
            "decisions": [d.to_dict() for d in self.decisions],
        }


@dataclass(frozen=True)
class CrossCitationEvalResult:
    """Top-level result comparing all entity-type verification strategies."""

    schema_version: str
    source: str
    real_llm_executed: bool
    seed: int
    budget: EvalBudget
    report_count: int
    scenario_names: tuple[str, ...]
    strategies: tuple[StrategyResult, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "seed": self.seed,
            "budget": self.budget.to_dict(),
            "report_count": self.report_count,
            "scenario_names": list(self.scenario_names),
            "strategies": [s.to_dict() for s in self.strategies],
            "limitations": list(self.limitations),
        }


def classify_mention_role(
    sentence: str,
    hints: Sequence[MentionRoleAnnotation] = (),
) -> str:
    """Classify a mention sentence into a #952-aligned mention role."""
    lowered = collapse_whitespace(sentence).lower()
    for hint in hints:
        if hint.substring.lower() in lowered:
            return hint.role
    if any(cue in lowered for cue in _HISTORICAL_CUES):
        return ROLE_HISTORICAL
    if any(cue in lowered for cue in _CITED_CUES):
        return ROLE_CITED
    if any(cue in lowered for cue in _ACTIVE_CUES):
        return ROLE_ACTIVE_SUBJECT
    return ROLE_UNKNOWN


def gather_cross_citations(
    text: str,
    candidate: EntityCandidate,
    *,
    max_excerpts: int = 5,
    extra_spans: Sequence[tuple[int, int]] = (),
) -> GatheredCitations:
    """Gather deduplicated cross-citation excerpts for one candidate entity.

    Overlapping spans are collapsed, identical excerpts (modulo whitespace and
    trailing punctuation) are grouped with ``repeat_count`` so duplicates do
    not inflate independent evidence, and counter-examples supporting a
    competing type are always prioritized inside ``max_excerpts``.
    """
    proposed_types = tuple(sorted({p.entity_type for p in candidate.proposals}))
    sources = tuple(sorted({p.source for p in candidate.proposals}))

    raw_spans = list(sentence_bounds(text))
    if extra_spans:
        raw_spans.extend(extra_spans)
    dedup_spans, overlap_dedup_count = deduplicate_overlapping_spans(raw_spans)

    matching_sentences: list[tuple[str, int, int]] = []
    for start, end in dedup_spans:
        sent = text[start:end]
        if name_whole_word_in(candidate.name, sent):
            matching_sentences.append((collapse_whitespace(sent), start, end))

    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    repeated_count = 0
    for sent, start, end in matching_sentences:
        qkey = quote_key(sent)
        if qkey in grouped:
            grouped[qkey]["repeat_count"] += 1
            grouped[qkey]["duplicate_spans"].append((start, end))
            repeated_count += 1
            continue
        cued_types = detect_sentence_type_cues(sent)
        supported = tuple(sorted(cued_types))
        is_counter = any(t != candidate.baseline_type for t in supported)
        role = classify_mention_role(sent, candidate.mention_role_hints)
        grouped[qkey] = {
            "sentence": sent,
            "start": start,
            "end": end,
            "quote_key": qkey,
            "sources": sources,
            "competing_types": proposed_types,
            "supported_types": supported,
            "mention_role": role,
            "is_counter_example": is_counter,
            "repeat_count": 1,
            "duplicate_spans": [],
        }
        order.append(qkey)

    all_unique = [
        EvidenceExcerpt(
            sentence=grouped[k]["sentence"],
            start=grouped[k]["start"],
            end=grouped[k]["end"],
            quote_key=grouped[k]["quote_key"],
            sources=grouped[k]["sources"],
            competing_types=grouped[k]["competing_types"],
            supported_types=grouped[k]["supported_types"],
            mention_role=grouped[k]["mention_role"],
            is_counter_example=grouped[k]["is_counter_example"],
            repeat_count=grouped[k]["repeat_count"],
            duplicate_spans=tuple(grouped[k]["duplicate_spans"]),
        )
        for k in order
    ]

    if len(all_unique) > max_excerpts:
        counters = [e for e in all_unique if e.is_counter_example]
        active = [
            e
            for e in all_unique
            if not e.is_counter_example and e.mention_role == ROLE_ACTIVE_SUBJECT
        ]
        rest = [
            e
            for e in all_unique
            if not e.is_counter_example and e.mention_role != ROLE_ACTIVE_SUBJECT
        ]
        selected = (counters + active + rest)[:max_excerpts]
        selected.sort(key=lambda e: e.start)
    else:
        selected = all_unique

    has_contradiction = any(e.is_counter_example for e in all_unique)
    counter_count = sum(1 for e in selected if e.is_counter_example)
    roles = tuple(sorted({e.mention_role for e in selected}))

    return GatheredCitations(
        entity_id=candidate.entity_id,
        name=candidate.name,
        baseline_type=candidate.baseline_type,
        competing_types=proposed_types,
        excerpts=tuple(selected),
        raw_mention_count=len(matching_sentences),
        overlap_dedup_count=overlap_dedup_count,
        repeated_excerpt_count=repeated_count,
        unique_evidence_count=len(all_unique),
        counter_example_count=counter_count,
        has_contradiction_cue=has_contradiction,
        mention_roles=roles,
    )


def evaluate_targeting(
    candidate: EntityCandidate,
    citations: GatheredCitations,
) -> tuple[bool, str | None]:
    """Decide whether targeted strategies should verify this candidate.

    Human-locked and already-resolved candidates are never targeted. Uncontested
    single-source entities without contradiction cues skip verification.
    """
    if candidate.is_human_protected:
        return False, "human_locked"
    if candidate.already_resolved:
        return False, "already_resolved"

    proposed_types = sorted({p.entity_type for p in candidate.proposals})
    if len(proposed_types) >= 2:
        if "malware" in proposed_types and "tool" in proposed_types:
            return True, "conflicting_source_types:malware_vs_tool"
        return True, "conflicting_source_types:" + "_vs_".join(proposed_types)

    if citations.has_contradiction_cue:
        return True, "single_source_contradiction"

    if candidate.gazetteer_exempt:
        return False, "gazetteer_exempt"

    return False, None


def verify_quote_strict(
    entity_name: str,
    quote: str | None,
    text: str,
) -> tuple[str | None, tuple[int, int] | None]:
    """Verify that quote occurs word-for-word in text and names the entity.

    Returns ``(failure_verdict, span)``. When ``failure_verdict`` is ``None``,
    the quote passed both word-for-word grounding and whole-word naming checks.
    """
    if quote is None or not quote.strip():
        return VERDICT_NO_EVIDENCE, None
    span = locate_quote_in_text(quote, text)
    if span is None:
        return VERDICT_FABRICATED_QUOTE, None
    if not name_whole_word_in(entity_name, quote):
        return VERDICT_FABRICATED_QUOTE, span
    return None, span


def _estimate_batch_cost(
    batch_size: int,
    excerpt_count: int,
    budget: EvalBudget,
) -> tuple[int, int, float]:
    """Estimate ``(prompt_tokens, completion_tokens, duration_s)`` for a batch."""
    prompt = (
        budget.prompt_tokens_overhead
        + batch_size * budget.prompt_tokens_per_candidate
        + excerpt_count * budget.prompt_tokens_per_excerpt
    )
    completion = batch_size * budget.completion_tokens_per_candidate
    duration = round(
        budget.latency_base_s
        + batch_size * budget.latency_per_candidate_s
        + excerpt_count * budget.latency_per_excerpt_s,
        4,
    )
    return prompt, completion, duration


def _make_protected_decision(
    report: CrossCitationReport,
    candidate: EntityCandidate,
    citations: GatheredCitations,
    strategy: str,
    status: str,
    reason: str,
) -> CandidateDecision:
    """Create a pass-through decision for protected, exempt, or clean entities."""
    final_type = candidate.resolved_type if (
        status == STATUS_ALREADY_RESOLVED and candidate.resolved_type is not None
    ) else candidate.baseline_type
    return CandidateDecision(
        report_id=report.report_id,
        scenario=report.scenario,
        entity_id=candidate.entity_id,
        name=candidate.name,
        strategy=strategy,
        initial_type=candidate.baseline_type,
        final_type=final_type,
        gold_type=candidate.gold_type,
        verdict=VERDICT_CONFIRMED,
        status=status,
        justification=reason,
        quote=None,
        quote_span=None,
        is_targeted=False,
        targeting_reason=reason,
        is_human_locked=candidate.is_human_protected,
        already_resolved=candidate.already_resolved,
        retried=False,
        retry_count=0,
        batch_id=None,
        unique_evidence_count=citations.unique_evidence_count,
        repeated_excerpt_count=citations.repeated_excerpt_count,
        counter_example_count=citations.counter_example_count,
        overlap_dedup_count=citations.overlap_dedup_count,
        mention_roles=citations.mention_roles,
        expected_review=candidate.expected_review,
        excerpts=citations.excerpts,
    )


def _apply_verified_response(
    report: CrossCitationReport,
    candidate: EntityCandidate,
    citations: GatheredCitations,
    strategy: str,
    behavior_kind: str,
    proposed_type: str | None,
    quote: str | None,
    justification: str,
    *,
    is_targeted: bool,
    targeting_reason: str | None,
    batch_id: str | None,
    retried: bool = False,
    retry_count: int = 0,
) -> CandidateDecision:
    """Turn one mock verifier response into a strictly checked CandidateDecision."""
    if behavior_kind in {"silent", "silent_once", "silent_always"}:
        return CandidateDecision(
            report_id=report.report_id,
            scenario=report.scenario,
            entity_id=candidate.entity_id,
            name=candidate.name,
            strategy=strategy,
            initial_type=candidate.baseline_type,
            final_type=None,
            gold_type=candidate.gold_type,
            verdict=VERDICT_NO_RESPONSE,
            status=STATUS_HELD_REVIEW,
            justification=justification or "Model omitted this entity from the batch response.",
            quote=None,
            quote_span=None,
            is_targeted=is_targeted,
            targeting_reason=targeting_reason,
            is_human_locked=False,
            already_resolved=False,
            retried=retried,
            retry_count=retry_count,
            batch_id=batch_id,
            unique_evidence_count=citations.unique_evidence_count,
            repeated_excerpt_count=citations.repeated_excerpt_count,
            counter_example_count=citations.counter_example_count,
            overlap_dedup_count=citations.overlap_dedup_count,
            mention_roles=citations.mention_roles,
            expected_review=candidate.expected_review,
            excerpts=citations.excerpts,
        )

    if behavior_kind == "unparseable":
        return CandidateDecision(
            report_id=report.report_id,
            scenario=report.scenario,
            entity_id=candidate.entity_id,
            name=candidate.name,
            strategy=strategy,
            initial_type=candidate.baseline_type,
            final_type=None,
            gold_type=candidate.gold_type,
            verdict=VERDICT_UNRESOLVED_REVIEW,
            status=STATUS_HELD_REVIEW,
            justification=justification or "Unparseable model output held for analyst review.",
            quote=None,
            quote_span=None,
            is_targeted=is_targeted,
            targeting_reason=targeting_reason,
            is_human_locked=False,
            already_resolved=False,
            retried=retried,
            retry_count=retry_count,
            batch_id=batch_id,
            unique_evidence_count=citations.unique_evidence_count,
            repeated_excerpt_count=citations.repeated_excerpt_count,
            counter_example_count=citations.counter_example_count,
            overlap_dedup_count=citations.overlap_dedup_count,
            mention_roles=citations.mention_roles,
            expected_review=candidate.expected_review,
            excerpts=citations.excerpts,
        )

    if behavior_kind == "aucun" or proposed_type == "aucun":
        return CandidateDecision(
            report_id=report.report_id,
            scenario=report.scenario,
            entity_id=candidate.entity_id,
            name=candidate.name,
            strategy=strategy,
            initial_type=candidate.baseline_type,
            final_type=None,
            gold_type=candidate.gold_type,
            verdict=VERDICT_NO_EVIDENCE,
            status=STATUS_HELD_REVIEW,
            justification=justification or "Report establishes no closed-list type ('aucun').",
            quote=quote,
            quote_span=locate_quote_in_text(quote, report.text) if quote else None,
            is_targeted=is_targeted,
            targeting_reason=targeting_reason,
            is_human_locked=False,
            already_resolved=False,
            retried=retried,
            retry_count=retry_count,
            batch_id=batch_id,
            unique_evidence_count=citations.unique_evidence_count,
            repeated_excerpt_count=citations.repeated_excerpt_count,
            counter_example_count=citations.counter_example_count,
            overlap_dedup_count=citations.overlap_dedup_count,
            mention_roles=citations.mention_roles,
            expected_review=candidate.expected_review,
            excerpts=citations.excerpts,
        )

    if behavior_kind in {"homonym_conflict", "contradictory_verified"}:
        # Both competing contexts are grounded; keep counter-example and route to review.
        span = locate_quote_in_text(quote, report.text) if quote else None
        return CandidateDecision(
            report_id=report.report_id,
            scenario=report.scenario,
            entity_id=candidate.entity_id,
            name=candidate.name,
            strategy=strategy,
            initial_type=candidate.baseline_type,
            final_type=None,
            gold_type=candidate.gold_type,
            verdict=VERDICT_UNRESOLVED_REVIEW,
            status=STATUS_HELD_REVIEW,
            justification=(
                justification
                or "Independent grounded excerpts support conflicting entity types; held for review."
            ),
            quote=quote,
            quote_span=span,
            is_targeted=is_targeted,
            targeting_reason=targeting_reason,
            is_human_locked=False,
            already_resolved=False,
            retried=retried,
            retry_count=retry_count,
            batch_id=batch_id,
            unique_evidence_count=citations.unique_evidence_count,
            repeated_excerpt_count=citations.repeated_excerpt_count,
            counter_example_count=citations.counter_example_count,
            overlap_dedup_count=citations.overlap_dedup_count,
            mention_roles=citations.mention_roles,
            expected_review=candidate.expected_review,
            excerpts=citations.excerpts,
        )

    failure_verdict, span = verify_quote_strict(candidate.name, quote, report.text)
    if failure_verdict is not None:
        if failure_verdict == VERDICT_NO_EVIDENCE:
            reason = "Type proposed without any supporting quote."
        elif span is None:
            reason = "Quoted sentence could not be located word-for-word in the report text."
        else:
            reason = "Quoted sentence exists in text but does not name the entity as a whole word."
        return CandidateDecision(
            report_id=report.report_id,
            scenario=report.scenario,
            entity_id=candidate.entity_id,
            name=candidate.name,
            strategy=strategy,
            initial_type=candidate.baseline_type,
            final_type=None,
            gold_type=candidate.gold_type,
            verdict=failure_verdict,
            status=STATUS_HELD_REVIEW,
            justification=justification or reason,
            quote=quote,
            quote_span=span,
            is_targeted=is_targeted,
            targeting_reason=targeting_reason,
            is_human_locked=False,
            already_resolved=False,
            retried=retried,
            retry_count=retry_count,
            batch_id=batch_id,
            unique_evidence_count=citations.unique_evidence_count,
            repeated_excerpt_count=citations.repeated_excerpt_count,
            counter_example_count=citations.counter_example_count,
            overlap_dedup_count=citations.overlap_dedup_count,
            mention_roles=citations.mention_roles,
            expected_review=candidate.expected_review,
            excerpts=citations.excerpts,
        )

    verified_type = proposed_type or candidate.baseline_type
    if verified_type != candidate.baseline_type:
        return CandidateDecision(
            report_id=report.report_id,
            scenario=report.scenario,
            entity_id=candidate.entity_id,
            name=candidate.name,
            strategy=strategy,
            initial_type=candidate.baseline_type,
            final_type=verified_type,
            gold_type=candidate.gold_type,
            verdict=VERDICT_CONTRADICTION,
            status=STATUS_RETYPED,
            justification=(
                justification
                or f"Verified quote contradicts baseline '{candidate.baseline_type}'; retyped to '{verified_type}'."
            ),
            quote=quote,
            quote_span=span,
            is_targeted=is_targeted,
            targeting_reason=targeting_reason,
            is_human_locked=False,
            already_resolved=False,
            retried=retried,
            retry_count=retry_count,
            batch_id=batch_id,
            unique_evidence_count=citations.unique_evidence_count,
            repeated_excerpt_count=citations.repeated_excerpt_count,
            counter_example_count=citations.counter_example_count,
            overlap_dedup_count=citations.overlap_dedup_count,
            mention_roles=citations.mention_roles,
            expected_review=candidate.expected_review,
            excerpts=citations.excerpts,
        )

    return CandidateDecision(
        report_id=report.report_id,
        scenario=report.scenario,
        entity_id=candidate.entity_id,
        name=candidate.name,
        strategy=strategy,
        initial_type=candidate.baseline_type,
        final_type=verified_type,
        gold_type=candidate.gold_type,
        verdict=VERDICT_CONFIRMED,
        status=STATUS_VERIFIED_KEPT,
        justification=(
            justification
            or f"Verified quote confirms baseline type '{candidate.baseline_type}'."
        ),
        quote=quote,
        quote_span=span,
        is_targeted=is_targeted,
        targeting_reason=targeting_reason,
        is_human_locked=False,
        already_resolved=False,
        retried=retried,
        retry_count=retry_count,
        batch_id=batch_id,
        unique_evidence_count=citations.unique_evidence_count,
        repeated_excerpt_count=citations.repeated_excerpt_count,
        counter_example_count=citations.counter_example_count,
        overlap_dedup_count=citations.overlap_dedup_count,
        mention_roles=citations.mention_roles,
        expected_review=candidate.expected_review,
        excerpts=citations.excerpts,
    )


def _check_budget_available(
    calls_used: int,
    tokens_used: int,
    duration_used: float,
    egress_used: int,
    est_prompt: int,
    est_completion: int,
    est_duration: float,
    budget: EvalBudget,
) -> str | None:
    """Return a refusal reason if launching a batch would exceed any limit."""
    if calls_used + 1 > budget.max_calls:
        return "max_calls_exceeded"
    if egress_used + 1 > budget.max_egress_calls:
        return "max_egress_calls_exceeded"
    if tokens_used + est_prompt + est_completion > budget.max_tokens:
        return "max_tokens_exceeded"
    if duration_used + est_duration > budget.max_duration_s:
        return "max_duration_exceeded"
    return None


def _score_decisions(
    decisions: Sequence[CandidateDecision],
) -> tuple[
    tuple[TypeMetrics, ...],
    int,
    int,
    int,
    int,
    int,
    int,
    int,
    int,
    int,
    float | None,
    float | None,
    float | None,
    float | None,
]:
    """Compute per-type and global classification/review metrics."""
    by_type_buckets: dict[str, list[CandidateDecision]] = {}
    for dec in decisions:
        by_type_buckets.setdefault(dec.initial_type, []).append(dec)

    def _tally(items: Sequence[CandidateDecision]) -> dict[str, Any]:
        true_base = 0
        false_base = 0
        targeted = 0
        correct_kept = 0
        true_lost = 0
        right_corr = 0
        wrong_corr = 0
        false_kept = 0
        false_held = 0
        review_count = 0
        tp = 0
        fp = 0
        fn = 0

        for d in items:
            if d.is_targeted:
                targeted += 1
            is_true_base = (d.gold_type is not None) and (d.initial_type == d.gold_type) and (not d.expected_review)
            if is_true_base:
                true_base += 1
            else:
                false_base += 1

            if d.status == STATUS_HELD_REVIEW:
                review_count += 1
                if is_true_base:
                    true_lost += 1
                    fn += 1
                elif not d.expected_review:
                    false_held += 1
                else:
                    false_held += 1
                continue

            # Finalized with a shipped type (final_type is not None).
            if is_true_base:
                if d.final_type == d.gold_type:
                    correct_kept += 1
                    tp += 1
                else:
                    wrong_corr += 1
                    fp += 1
                    fn += 1
            else:
                if d.gold_type is not None and not d.expected_review and d.final_type == d.gold_type:
                    right_corr += 1
                    tp += 1
                elif d.final_type != d.initial_type:
                    wrong_corr += 1
                    fp += 1
                else:
                    false_kept += 1
                    fp += 1

        precision, recall, f1 = _compute_prf(tp, fp, fn)
        review_rate = round(review_count / len(items), 4) if items else None
        return {
            "true_baseline": true_base,
            "false_baseline": false_base,
            "targeted": targeted,
            "correct_kept": correct_kept,
            "true_lost_review": true_lost,
            "right_corrections": right_corr,
            "wrong_corrections": wrong_corr,
            "false_kept": false_kept,
            "false_held": false_held,
            "review_count": review_count,
            "review_rate": review_rate,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }

    per_type: list[TypeMetrics] = []
    for etype in sorted(by_type_buckets):
        items = by_type_buckets[etype]
        t = _tally(items)
        per_type.append(
            TypeMetrics(
                entity_type=etype,
                candidates=len(items),
                true_baseline=t["true_baseline"],
                false_baseline=t["false_baseline"],
                targeted=t["targeted"],
                correct_kept=t["correct_kept"],
                true_lost_review=t["true_lost_review"],
                right_corrections=t["right_corrections"],
                wrong_corrections=t["wrong_corrections"],
                false_kept=t["false_kept"],
                false_held=t["false_held"],
                review_count=t["review_count"],
                review_rate=t["review_rate"],
                precision=t["precision"],
                recall=t["recall"],
                f1=t["f1"],
            )
        )

    g = _tally(decisions)
    return (
        tuple(per_type),
        g["targeted"],
        g["true_baseline"],
        g["false_baseline"],
        g["correct_kept"],
        g["true_lost_review"],
        g["right_corrections"],
        g["wrong_corrections"],
        g["false_kept"],
        g["false_held"],
        g["review_rate"],
        g["precision"],
        g["recall"],
        g["f1"],
    )


def evaluate_adr_0121_gate(
    strategy_result: StrategyResult,
    baseline_result: StrategyResult,
) -> Adr0121GateResult:
    """Evaluate the three pre-fixed ADR-0121 adoption clauses."""
    false_kept_threshold = round(baseline_result.false_kept * ADR_0121_FALSE_KEPT_RATIO_MAX, 4)
    true_lost_threshold = round(baseline_result.total_true_baseline * ADR_0121_TRUE_LOST_RATIO_MAX, 4)
    clause_a = strategy_result.false_kept <= false_kept_threshold
    clause_b = strategy_result.true_lost_review <= true_lost_threshold
    clause_c = strategy_result.calls_per_candidate <= ADR_0121_CALLS_PER_CANDIDATE_MAX
    all_met = clause_a and clause_b and clause_c

    if not all_met:
        recommendation = "keep_off_by_default"
        failed: list[str] = []
        if not clause_a:
            failed.append("clause_a_false_kept")
        if not clause_b:
            failed.append("clause_b_true_lost")
        if not clause_c:
            failed.append("clause_c_calls_per_candidate")
        note = (
            "Stage 3t must remain opt-in (off by default); failed ADR-0121 clauses: "
            + ", ".join(failed)
            + "."
        )
    else:
        recommendation = "keep_off_pending_real_gold_eval"
        note = (
            "All three clauses met on synthetic fixtures only; ADR-0121 requires a "
            "published measurement on real gold reports before enabling by default."
        )

    return Adr0121GateResult(
        strategy=strategy_result.strategy,
        baseline_false_kept=baseline_result.false_kept,
        strategy_false_kept=strategy_result.false_kept,
        false_kept_threshold=false_kept_threshold,
        clause_a_false_kept_met=clause_a,
        baseline_true_count=baseline_result.total_true_baseline,
        strategy_true_lost=strategy_result.true_lost_review,
        true_lost_threshold=true_lost_threshold,
        clause_b_true_lost_met=clause_b,
        calls_per_candidate=strategy_result.calls_per_candidate,
        clause_c_calls_met=clause_c,
        all_clauses_met=all_met,
        recommendation=recommendation,
        note=note,
    )


def evaluate_strategy(
    fixtures: Sequence[CrossCitationReport],
    strategy: str,
    *,
    budget: EvalBudget | None = None,
    seed: int = DEFAULT_SEED,
    baseline_result: StrategyResult | None = None,
) -> StrategyResult:
    """Run one verification strategy deterministically across all reports."""
    if strategy not in STRATEGIES:
        raise ValueError(f"Unknown strategy {strategy!r}; allowed: {', '.join(STRATEGIES)}.")
    cfg = budget or EvalBudget()
    _ = random.Random(seed)  # noqa: S311 - reserved deterministic seed hook

    decisions: list[CandidateDecision] = []
    batch_traces: list[BatchCallTrace] = []
    calls_used = 0
    failed_calls = 0
    egress_used = 0
    retried_candidates = 0
    already_resolved_retriggered = 0
    human_locked_modified = 0
    prompt_tokens_total = 0
    completion_tokens_total = 0
    duration_total = 0.0

    for report in fixtures:
        citations_by_id = {
            c.entity_id: gather_cross_citations(
                report.text,
                c,
                max_excerpts=cfg.max_excerpts_per_candidate,
            )
            for c in report.candidates
        }

        if strategy == STRATEGY_DISABLED:
            for c in report.candidates:
                cit = citations_by_id[c.entity_id]
                decisions.append(
                    CandidateDecision(
                        report_id=report.report_id,
                        scenario=report.scenario,
                        entity_id=c.entity_id,
                        name=c.name,
                        strategy=strategy,
                        initial_type=c.baseline_type,
                        final_type=c.baseline_type,
                        gold_type=c.gold_type,
                        verdict=VERDICT_CONFIRMED,
                        status=STATUS_DISABLED_KEPT,
                        justification="Stage 3t disabled; baseline type retained unchanged.",
                        quote=None,
                        quote_span=None,
                        is_targeted=False,
                        targeting_reason=None,
                        is_human_locked=c.is_human_protected,
                        already_resolved=c.already_resolved,
                        retried=False,
                        retry_count=0,
                        batch_id=None,
                        unique_evidence_count=cit.unique_evidence_count,
                        repeated_excerpt_count=cit.repeated_excerpt_count,
                        counter_example_count=cit.counter_example_count,
                        overlap_dedup_count=cit.overlap_dedup_count,
                        mention_roles=cit.mention_roles,
                        expected_review=c.expected_review,
                        excerpts=cit.excerpts,
                    )
                )
            continue

        if strategy == STRATEGY_SINGLE_PHASE_3T:
            todo: list[EntityCandidate] = []
            for c in report.candidates:
                cit = citations_by_id[c.entity_id]
                if c.is_human_protected:
                    decisions.append(
                        _make_protected_decision(
                            report, c, cit, strategy, STATUS_HUMAN_LOCKED, "human_locked"
                        )
                    )
                elif c.already_resolved:
                    decisions.append(
                        _make_protected_decision(
                            report, c, cit, strategy, STATUS_ALREADY_RESOLVED, "already_resolved"
                        )
                    )
                elif c.gazetteer_exempt:
                    decisions.append(
                        _make_protected_decision(
                            report, c, cit, strategy, STATUS_GAZETTEER_EXEMPT, "gazetteer_exempt"
                        )
                    )
                else:
                    todo.append(c)

            batch_sz = cfg.single_phase_batch_size
            for b_idx, start in enumerate(range(0, len(todo), batch_sz), start=1):
                batch = todo[start : start + batch_sz]
                batch_id = f"{report.report_id}:3t_b{b_idx:02d}"
                # Single-pass 3t sends full report context approximations (higher token cost).
                excerpt_units = max(
                    len(batch) * 2,
                    sum(
                        max(1, citations_by_id[c.entity_id].unique_evidence_count)
                        for c in batch
                    ),
                )
                est_p, est_c, est_d = _estimate_batch_cost(len(batch), excerpt_units, cfg)
                limit_reason = _check_budget_available(
                    calls_used, prompt_tokens_total + completion_tokens_total,
                    duration_total, egress_used, est_p, est_c, est_d, cfg,
                )
                if limit_reason is not None:
                    batch_traces.append(
                        BatchCallTrace(
                            batch_id=batch_id,
                            report_id=report.report_id,
                            strategy=strategy,
                            is_retry=False,
                            candidate_ids=tuple(c.entity_id for c in batch),
                            status="skipped_budget",
                            prompt_tokens=0,
                            completion_tokens=0,
                            total_tokens=0,
                            duration_s=0.0,
                            egress_calls=0,
                            limit_reason=limit_reason,
                        )
                    )
                    for c in batch:
                        decisions.append(
                            _apply_verified_response(
                                report, c, citations_by_id[c.entity_id], strategy,
                                "silent", None, None,
                                f"Batch skipped due to limit: {limit_reason}.",
                                is_targeted=True,
                                targeting_reason="single_phase_3t_all_candidates",
                                batch_id=batch_id,
                            )
                        )
                    continue

                calls_used += 1
                egress_used += 1
                prompt_tokens_total += est_p
                completion_tokens_total += est_c
                duration_total = round(duration_total + est_d, 4)

                batch_traces.append(
                    BatchCallTrace(
                        batch_id=batch_id,
                        report_id=report.report_id,
                        strategy=strategy,
                        is_retry=False,
                        candidate_ids=tuple(c.entity_id for c in batch),
                        status="ok",
                        prompt_tokens=est_p,
                        completion_tokens=est_c,
                        total_tokens=est_p + est_c,
                        duration_s=est_d,
                        egress_calls=1,
                    )
                )
                for c in batch:
                    mb = c.mock_behavior
                    decisions.append(
                        _apply_verified_response(
                            report, c, citations_by_id[c.entity_id], strategy,
                            mb.single_phase_behavior,
                            mb.single_phase_type,
                            mb.single_phase_quote,
                            "",
                            is_targeted=True,
                            targeting_reason="single_phase_3t_all_candidates",
                            batch_id=batch_id,
                        )
                    )
            continue

        # Targeted local-excerpt strategies (with optional bounded retry).
        targeted: list[tuple[EntityCandidate, str]] = []
        for c in report.candidates:
            cit = citations_by_id[c.entity_id]
            should_target, reason = evaluate_targeting(c, cit)
            if not should_target:
                if reason == "human_locked":
                    status = STATUS_HUMAN_LOCKED
                elif reason == "already_resolved":
                    status = STATUS_ALREADY_RESOLVED
                elif reason == "gazetteer_exempt":
                    status = STATUS_GAZETTEER_EXEMPT
                else:
                    status = STATUS_UNCONTESTED_KEPT
                decisions.append(
                    _make_protected_decision(
                        report,
                        c,
                        cit,
                        strategy,
                        status,
                        reason or "uncontested_single_source",
                    )
                )
            else:
                targeted.append((c, reason or "ambiguous"))

        retry_queue: list[tuple[EntityCandidate, str]] = []
        batch_sz = cfg.targeted_batch_size
        for b_idx, start in enumerate(range(0, len(targeted), batch_sz), start=1):
            tgt_batch = targeted[start : start + batch_sz]
            batch_id = f"{report.report_id}:tgt_b{b_idx:02d}"
            excerpt_units = sum(
                max(1, len(citations_by_id[c.entity_id].excerpts)) for c, _ in tgt_batch
            )
            est_p, est_c, est_d = _estimate_batch_cost(len(tgt_batch), excerpt_units, cfg)
            limit_reason = _check_budget_available(
                calls_used, prompt_tokens_total + completion_tokens_total,
                duration_total, egress_used, est_p, est_c, est_d, cfg,
            )
            if limit_reason is not None:
                batch_traces.append(
                    BatchCallTrace(
                        batch_id=batch_id,
                        report_id=report.report_id,
                        strategy=strategy,
                        is_retry=False,
                        candidate_ids=tuple(c.entity_id for c, _ in tgt_batch),
                        status="skipped_budget",
                        prompt_tokens=0,
                        completion_tokens=0,
                        total_tokens=0,
                        duration_s=0.0,
                        egress_calls=0,
                        limit_reason=limit_reason,
                    )
                )
                for c, reason in tgt_batch:
                    decisions.append(
                        _apply_verified_response(
                            report, c, citations_by_id[c.entity_id], strategy,
                            "silent", None, None,
                            f"Targeted batch skipped due to limit: {limit_reason}.",
                            is_targeted=True,
                            targeting_reason=reason,
                            batch_id=batch_id,
                        )
                    )
                continue

            calls_used += 1
            egress_used += 1
            prompt_tokens_total += est_p
            completion_tokens_total += est_c
            duration_total = round(duration_total + est_d, 4)

            partial_flag = False
            for c, reason in tgt_batch:
                mb = c.mock_behavior
                dec = _apply_verified_response(
                    report, c, citations_by_id[c.entity_id], strategy,
                    mb.targeted_behavior,
                    mb.targeted_type,
                    mb.targeted_quote,
                    mb.targeted_justification,
                    is_targeted=True,
                    targeting_reason=reason,
                    batch_id=batch_id,
                )
                if dec.verdict == VERDICT_NO_RESPONSE:
                    partial_flag = True
                    if strategy == STRATEGY_TARGETED_RETRY and cfg.max_retries_per_candidate > 0:
                        retry_queue.append((c, reason))
                        continue
                decisions.append(dec)

            batch_traces.append(
                BatchCallTrace(
                    batch_id=batch_id,
                    report_id=report.report_id,
                    strategy=strategy,
                    is_retry=False,
                    candidate_ids=tuple(c.entity_id for c, _ in tgt_batch),
                    status="partial" if partial_flag else "ok",
                    prompt_tokens=est_p,
                    completion_tokens=est_c,
                    total_tokens=est_p + est_c,
                    duration_s=est_d,
                    egress_calls=1,
                )
            )

        if strategy == STRATEGY_TARGETED_RETRY and retry_queue:
            for r_idx, start in enumerate(range(0, len(retry_queue), batch_sz), start=1):
                retry_batch = retry_queue[start : start + batch_sz]
                batch_id = f"{report.report_id}:retry_b{r_idx:02d}"
                excerpt_units = sum(
                    max(1, len(citations_by_id[c.entity_id].excerpts)) for c, _ in retry_batch
                )
                est_p, est_c, est_d = _estimate_batch_cost(len(retry_batch), excerpt_units, cfg)
                limit_reason = _check_budget_available(
                    calls_used, prompt_tokens_total + completion_tokens_total,
                    duration_total, egress_used, est_p, est_c, est_d, cfg,
                )
                if limit_reason is not None:
                    batch_traces.append(
                        BatchCallTrace(
                            batch_id=batch_id,
                            report_id=report.report_id,
                            strategy=strategy,
                            is_retry=True,
                            candidate_ids=tuple(c.entity_id for c, _ in retry_batch),
                            status="skipped_budget",
                            prompt_tokens=0,
                            completion_tokens=0,
                            total_tokens=0,
                            duration_s=0.0,
                            egress_calls=0,
                            limit_reason=limit_reason,
                        )
                    )
                    for c, reason in retry_batch:
                        decisions.append(
                            _apply_verified_response(
                                report, c, citations_by_id[c.entity_id], strategy,
                                "silent", None, None,
                                f"Retry skipped due to limit: {limit_reason}.",
                                is_targeted=True,
                                targeting_reason=reason,
                                batch_id=batch_id,
                                retried=False,
                                retry_count=0,
                            )
                        )
                    continue

                calls_used += 1
                egress_used += 1
                prompt_tokens_total += est_p
                completion_tokens_total += est_c
                duration_total = round(duration_total + est_d, 4)
                batch_traces.append(
                    BatchCallTrace(
                        batch_id=batch_id,
                        report_id=report.report_id,
                        strategy=strategy,
                        is_retry=True,
                        candidate_ids=tuple(c.entity_id for c, _ in retry_batch),
                        status="ok",
                        prompt_tokens=est_p,
                        completion_tokens=est_c,
                        total_tokens=est_p + est_c,
                        duration_s=est_d,
                        egress_calls=1,
                    )
                )
                for c, reason in retry_batch:
                    retried_candidates += 1
                    if c.already_resolved:
                        already_resolved_retriggered += 1
                    mb = c.mock_behavior
                    if mb.targeted_behavior == "silent_always":
                        decisions.append(
                            _apply_verified_response(
                                report, c, citations_by_id[c.entity_id], strategy,
                                "silent_always", None, None,
                                "Still omitted after bounded retry; held for analyst review.",
                                is_targeted=True,
                                targeting_reason=reason,
                                batch_id=batch_id,
                                retried=True,
                                retry_count=1,
                            )
                        )
                    else:
                        decisions.append(
                            _apply_verified_response(
                                report, c, citations_by_id[c.entity_id], strategy,
                                "answer",
                                mb.retry_type or mb.targeted_type,
                                mb.retry_quote or mb.targeted_quote,
                                mb.retry_justification or mb.targeted_justification or "Resolved on bounded retry.",
                                is_targeted=True,
                                targeting_reason=reason,
                                batch_id=batch_id,
                                retried=True,
                                retry_count=1,
                            )
                        )

    for d in decisions:
        if d.is_human_locked and d.final_type != d.initial_type:
            human_locked_modified += 1
        if d.already_resolved and d.is_targeted:
            already_resolved_retriggered += 1

    (
        by_type,
        total_targeted,
        total_true_base,
        total_false_base,
        correct_kept,
        true_lost,
        right_corr,
        wrong_corr,
        false_kept,
        false_held,
        review_rate,
        precision,
        recall,
        f1,
    ) = _score_decisions(decisions)

    verdict_counts = dict(sorted(Counter(d.verdict for d in decisions).items()))
    status_counts = dict(sorted(Counter(d.status for d in decisions).items()))
    total_tokens = prompt_tokens_total + completion_tokens_total
    calls_per_candidate = round(calls_used / len(decisions), 4) if decisions else 0.0
    review_count = sum(1 for d in decisions if d.status == STATUS_HELD_REVIEW)

    within_calls = calls_used <= cfg.max_calls
    within_tokens = total_tokens <= cfg.max_tokens
    within_duration = duration_total <= cfg.max_duration_s
    within_egress = egress_used <= cfg.max_egress_calls

    partial = StrategyResult(
        strategy=strategy,
        decisions=tuple(decisions),
        batch_traces=tuple(batch_traces),
        by_type=by_type,
        verdict_counts=verdict_counts,
        status_counts=status_counts,
        total_candidates=len(decisions),
        total_targeted=total_targeted,
        total_true_baseline=total_true_base,
        total_false_baseline=total_false_base,
        correct_kept=correct_kept,
        true_lost_review=true_lost,
        right_corrections=right_corr,
        wrong_corrections=wrong_corr,
        false_kept=false_kept,
        false_held=false_held,
        review_count=review_count,
        review_rate=review_rate,
        precision=precision,
        recall=recall,
        f1=f1,
        llm_calls=calls_used,
        failed_calls=failed_calls,
        egress_calls=egress_used,
        retried_candidates=retried_candidates,
        already_resolved_retriggered=already_resolved_retriggered,
        human_locked_modified=human_locked_modified,
        prompt_tokens=prompt_tokens_total,
        completion_tokens=completion_tokens_total,
        total_tokens=total_tokens,
        duration_s=duration_total,
        calls_per_candidate=calls_per_candidate,
        within_call_limit=within_calls,
        within_token_limit=within_tokens,
        within_duration_limit=within_duration,
        within_egress_limit=within_egress,
        all_limits_respected=(within_calls and within_tokens and within_duration and within_egress),
        adr_0121_gate=None,
    )

    if baseline_result is not None and strategy != STRATEGY_DISABLED:
        gate = evaluate_adr_0121_gate(partial, baseline_result)
        return StrategyResult(**{**partial.__dict__, "adr_0121_gate": gate})
    return partial


def evaluate_cross_citations(
    fixtures: Sequence[CrossCitationReport] | None = None,
    *,
    budget: EvalBudget | None = None,
    seed: int = DEFAULT_SEED,
    source: str = EVALUATION_SOURCE,
) -> CrossCitationEvalResult:
    """Compare all four strategies on the provided or bundled synthetic fixtures."""
    reports = tuple(fixtures) if fixtures is not None else build_synthetic_fixtures()
    cfg = budget or EvalBudget()
    baseline = evaluate_strategy(reports, STRATEGY_DISABLED, budget=cfg, seed=seed)
    results: list[StrategyResult] = [baseline]
    for strat in STRATEGIES:
        if strat == STRATEGY_DISABLED:
            continue
        results.append(
            evaluate_strategy(
                reports, strat, budget=cfg, seed=seed, baseline_result=baseline
            )
        )

    return CrossCitationEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=False,
        seed=seed,
        budget=cfg,
        report_count=len(reports),
        scenario_names=tuple(r.scenario for r in reports),
        strategies=tuple(results),
        limitations=(
            "Synthetic offline fixtures only (real_llm_executed=False); no live LLM was called.",
            "Token counts and durations are deterministic budget estimates, not provider telemetry.",
            "Live pipeline code and ADR-0121 defaults (ENABLE_ENTITY_TYPE_VERIFICATION=false) are unchanged.",
            "A published measurement on real gold reports is required before changing ADR-0121.",
        ),
    )


def check_repeated_excerpt_invariance(
    report: CrossCitationReport,
    entity_id: str,
    *,
    repeat_count: int = 4,
    strategy: str = STRATEGY_TARGETED_RETRY,
    budget: EvalBudget | None = None,
) -> dict[str, Any]:
    """Verify that repeating an excerpt never alters the verdict or unique evidence count."""
    target = next((c for c in report.candidates if c.entity_id == entity_id), None)
    if target is None:
        raise ValueError(f"Unknown entity_id {entity_id!r} in report {report.report_id!r}.")
    base_cit = gather_cross_citations(report.text, target)
    if not base_cit.excerpts:
        raise ValueError(f"Entity {entity_id!r} has no matching excerpts in report text.")

    sample = base_cit.excerpts[0].sentence
    # Repeat with minor whitespace and trailing punctuation drift.
    repeated_block = " ".join(
        [sample.rstrip(".") + ("." if i % 2 == 0 else "!") for i in range(repeat_count)]
    )
    augmented = CrossCitationReport(
        report_id=f"{report.report_id}_repeated",
        scenario=report.scenario,
        description=f"{report.description} (repeated {repeat_count}x)",
        text=f"{report.text}\n{repeated_block}",
        candidates=report.candidates,
    )

    base_res = evaluate_strategy([report], strategy, budget=budget)
    aug_res = evaluate_strategy([augmented], strategy, budget=budget)
    base_dec = next(d for d in base_res.decisions if d.entity_id == entity_id)
    aug_dec = next(d for d in aug_res.decisions if d.entity_id == entity_id)

    is_invariant = (
        base_dec.verdict == aug_dec.verdict
        and base_dec.status == aug_dec.status
        and base_dec.final_type == aug_dec.final_type
        and base_dec.unique_evidence_count == aug_dec.unique_evidence_count
        and base_dec.counter_example_count == aug_dec.counter_example_count
    )
    return {
        "entity_id": entity_id,
        "repeat_count": repeat_count,
        "base_verdict": base_dec.verdict,
        "augmented_verdict": aug_dec.verdict,
        "base_unique_evidence": base_dec.unique_evidence_count,
        "augmented_unique_evidence": aug_dec.unique_evidence_count,
        "base_repeated_excerpts": base_dec.repeated_excerpt_count,
        "augmented_repeated_excerpts": aug_dec.repeated_excerpt_count,
        "is_invariant": is_invariant,
    }


def build_synthetic_fixtures() -> tuple[CrossCitationReport, ...]:
    """Build deterministic synthetic fixtures covering all #1383 validation scenarios."""
    return (
        CrossCitationReport(
            report_id="scen_01_tool_vs_malware_1365",
            scenario="tool_vs_malware_conflict_1365",
            description="Dual-use tool vs custom malware conflicting proposals (#1365).",
            text=(
                "During initial access, the operator used NetExecProbe, a legitimate "
                "dual-use remote administration utility signed by its vendor. "
                "Later on the same host, the adversary deployed IronLoom, a custom "
                "backdoor and wiper implant built exclusively for data destruction."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_netexecprobe",
                    name="NetExecProbe",
                    baseline_type="malware",
                    gold_type="tool",
                    proposals=(
                        SourceProposal("cyner", "malware"),
                        SourceProposal("gazetteer", "tool", mitre_id="S9001"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="silent",
                        targeted_behavior="answer",
                        targeted_type="tool",
                        targeted_quote=(
                            "During initial access, the operator used NetExecProbe, a legitimate "
                            "dual-use remote administration utility signed by its vendor."
                        ),
                        targeted_justification="Quote describes a legitimate dual-use administration utility.",
                    ),
                ),
                EntityCandidate(
                    entity_id="e_ironloom",
                    name="IronLoom",
                    baseline_type="tool",
                    gold_type="malware",
                    proposals=(
                        SourceProposal("gliner", "tool"),
                        SourceProposal("llm", "malware"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="answer",
                        single_phase_type="malware",
                        single_phase_quote=(
                            "Later on the same host, the adversary deployed IronLoom, a custom "
                            "backdoor and wiper implant built exclusively for data destruction."
                        ),
                        targeted_behavior="answer",
                        targeted_type="malware",
                        targeted_quote=(
                            "Later on the same host, the adversary deployed IronLoom, a custom "
                            "backdoor and wiper implant built exclusively for data destruction."
                        ),
                        targeted_justification="Quote establishes IronLoom as a custom backdoor and wiper implant.",
                    ),
                ),
            ),
        ),
        CrossCitationReport(
            report_id="scen_02_history_vs_incident",
            scenario="software_history_vs_incident",
            description="Software cited in historical background versus active incident (#952).",
            text=(
                "Previously in 2022, ShadowCopyUtil was cited in an earlier advisory as a "
                "built-in system utility misused by multiple actors. "
                "In the current incident, responders observed ShadowCopyUtil executed by "
                "the intrusion set for credential staging and lateral movement."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_shadowcopyutil",
                    name="ShadowCopyUtil",
                    baseline_type="malware",
                    gold_type="tool",
                    proposals=(
                        SourceProposal("cyner", "malware"),
                        SourceProposal("gazetteer", "tool", mitre_id="S9002"),
                    ),
                    mention_role_hints=(
                        MentionRoleAnnotation("earlier advisory", ROLE_HISTORICAL),
                        MentionRoleAnnotation("current incident", ROLE_ACTIVE_SUBJECT),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="aucun",
                        targeted_behavior="answer",
                        targeted_type="tool",
                        targeted_quote=(
                            "Previously in 2022, ShadowCopyUtil was cited in an earlier advisory "
                            "as a built-in system utility misused by multiple actors."
                        ),
                        targeted_justification=(
                            "Historical context identifies ShadowCopyUtil as a built-in system utility "
                            "rather than custom malware; active mention shows misuse."
                        ),
                    ),
                ),
            ),
        ),
        CrossCitationReport(
            report_id="scen_03_two_homonyms",
            scenario="two_homonyms",
            description="Two distinct entities sharing the same name with conflicting types.",
            text=(
                "HarborDesk is a commercial utility used by IT staff for remote diagnostics. "
                "Unrelatedly, analysts also tracked HarborDesk, a custom malware trojan "
                "distributed via phishing emails against maritime contractors."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_harbordesk",
                    name="HarborDesk",
                    baseline_type="tool",
                    gold_type=None,
                    expected_review=True,
                    proposals=(
                        SourceProposal("gazetteer", "tool", mitre_id="S9003"),
                        SourceProposal("cyner", "malware"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="unparseable",
                        targeted_behavior="homonym_conflict",
                        targeted_type="tool",
                        targeted_quote=(
                            "HarborDesk is a commercial utility used by IT staff for remote diagnostics."
                        ),
                        targeted_justification=(
                            "Two distinct homonyms share the name HarborDesk (utility vs trojan); "
                            "cannot assign a single type safely without analyst review."
                        ),
                    ),
                ),
            ),
        ),
        CrossCitationReport(
            report_id="scen_04_contradictory_passages",
            scenario="two_contradictory_passages",
            description="Two independent passages directly contradict each other on entity type.",
            text=(
                "Section one characterizes DriftRelay as an open-source utility for network debugging. "
                "Section four instead describes DriftRelay as custom ransomware and a malicious payload "
                "compiled with victim-specific encryption keys."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_driftrelay",
                    name="DriftRelay",
                    baseline_type="tool",
                    gold_type=None,
                    expected_review=True,
                    proposals=(
                        SourceProposal("gazetteer", "tool"),
                        SourceProposal("llm", "malware"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="aucun",
                        targeted_behavior="contradictory_verified",
                        targeted_type="malware",
                        targeted_quote=(
                            "Section four instead describes DriftRelay as custom ransomware and a "
                            "malicious payload compiled with victim-specific encryption keys."
                        ),
                        targeted_justification=(
                            "Counter-example retained: one passage calls DriftRelay an open-source "
                            "utility while another describes custom ransomware."
                        ),
                    ),
                ),
            ),
        ),
        CrossCitationReport(
            report_id="scen_05_fabricated_quote",
            scenario="fabricated_quote",
            description="Fabricated quote and real sentence missing the whole-word entity name.",
            text=(
                "Responders observed CobaltLark communicating over HTTPS during overnight hours. "
                "Separately, the advisory noted that an unnamed loader executed shellcode in memory. "
                "Inspectors also recovered BeaconX200 samples from an unrelated archive."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_cobaltlark",
                    name="CobaltLark",
                    baseline_type="tool",
                    gold_type="malware",
                    proposals=(
                        SourceProposal("gliner", "tool"),
                        SourceProposal("llm", "malware"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="fabricated_quote",
                        single_phase_type="malware",
                        single_phase_quote="CobaltLark is a well-known wiper written in Rust.",
                        targeted_behavior="fabricated_quote",
                        targeted_type="malware",
                        targeted_quote="CobaltLark is a well-known wiper written in Rust.",
                        targeted_justification="",
                    ),
                ),
                EntityCandidate(
                    entity_id="e_beaconx",
                    name="BeaconX",
                    baseline_type="tool",
                    gold_type="malware",
                    proposals=(
                        SourceProposal("gliner", "tool"),
                        SourceProposal("cyner", "malware"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="wrong_entity_quote",
                        single_phase_type="malware",
                        single_phase_quote=(
                            "Inspectors also recovered BeaconX200 samples from an unrelated archive."
                        ),
                        targeted_behavior="wrong_entity_quote",
                        targeted_type="malware",
                        targeted_quote=(
                            "Inspectors also recovered BeaconX200 samples from an unrelated archive."
                        ),
                        targeted_justification="",
                    ),
                ),
            ),
        ),
        CrossCitationReport(
            report_id="scen_06_partial_batch_retry",
            scenario="partial_batch_retry",
            description="Partial batch response triggers bounded retry solely for omitted items.",
            text=(
                "During exfiltration, the actor deployed AmberVault, a custom infostealer targeting "
                "browser credentials. "
                "The actor also invoked QueryKit, a legitimate diagnostic utility included with the OS. "
                "A third item, QuartzDrop, was referenced briefly with no clear type indicators."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_ambervault",
                    name="AmberVault",
                    baseline_type="tool",
                    gold_type="malware",
                    proposals=(
                        SourceProposal("gliner", "tool"),
                        SourceProposal("cyner", "malware"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="silent",
                        targeted_behavior="silent_once",
                        targeted_type="malware",
                        targeted_quote=(
                            "During exfiltration, the actor deployed AmberVault, a custom infostealer "
                            "targeting browser credentials."
                        ),
                        retry_type="malware",
                        retry_quote=(
                            "During exfiltration, the actor deployed AmberVault, a custom infostealer "
                            "targeting browser credentials."
                        ),
                        retry_justification="Resolved on bounded retry after initial partial-batch omission.",
                    ),
                ),
                EntityCandidate(
                    entity_id="e_querykit",
                    name="QueryKit",
                    baseline_type="malware",
                    gold_type="tool",
                    proposals=(
                        SourceProposal("cyner", "malware"),
                        SourceProposal("gazetteer", "tool"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="silent",
                        targeted_behavior="answer",
                        targeted_type="tool",
                        targeted_quote=(
                            "The actor also invoked QueryKit, a legitimate diagnostic utility included with the OS."
                        ),
                        targeted_justification="Resolved in initial batch; must not be retried.",
                    ),
                ),
                EntityCandidate(
                    entity_id="e_quartzdrop",
                    name="QuartzDrop",
                    baseline_type="malware",
                    gold_type=None,
                    expected_review=True,
                    proposals=(
                        SourceProposal("cyner", "malware"),
                        SourceProposal("gliner", "tool"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="silent",
                        targeted_behavior="silent_always",
                        targeted_justification="Omitted across initial call and bounded retry.",
                    ),
                ),
            ),
        ),
        CrossCitationReport(
            report_id="scen_07_repeated_excerpt",
            scenario="repeated_excerpt_invariance",
            description="Repeated identical excerpts collapse to one unique evidence cluster.",
            text=(
                "The report confirmed that CopperWrench is a legitimate network utility used for troubleshooting. "
                "The report confirmed that CopperWrench is a legitimate network utility used for troubleshooting! "
                "The report confirmed that CopperWrench is a legitimate network utility used for troubleshooting."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_copperwrench",
                    name="CopperWrench",
                    baseline_type="malware",
                    gold_type="tool",
                    proposals=(
                        SourceProposal("cyner", "malware"),
                        SourceProposal("gazetteer", "tool"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="aucun",
                        targeted_behavior="answer",
                        targeted_type="tool",
                        targeted_quote=(
                            "The report confirmed that CopperWrench is a legitimate network utility "
                            "used for troubleshooting."
                        ),
                        targeted_justification="Single unique grounded excerpt confirms tool classification.",
                    ),
                ),
            ),
        ),
        CrossCitationReport(
            report_id="scen_08_human_locked_and_resolved",
            scenario="human_locked_protection",
            description="Human-locked and already-resolved entities are never modified or re-triggered.",
            text=(
                "Analysts reviewed SilverPin and confirmed it as a legitimate admin tool. "
                "An automated extractor later claimed SilverPin was ransomware in an appendix note. "
                "NorthKite was already verified as a threat actor in a completed stage."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_silverpin",
                    name="SilverPin",
                    baseline_type="tool",
                    gold_type="tool",
                    human_locked=True,
                    decision_origin="human",
                    proposals=(
                        SourceProposal("analyst", "tool"),
                        SourceProposal("cyner", "malware"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="silent",
                        targeted_behavior="answer",
                        targeted_type="malware",
                        targeted_quote=(
                            "An automated extractor later claimed SilverPin was ransomware in an appendix note."
                        ),
                    ),
                ),
                EntityCandidate(
                    entity_id="e_northkite",
                    name="NorthKite",
                    baseline_type="threat_actor",
                    gold_type="threat_actor",
                    already_resolved=True,
                    resolved_type="threat_actor",
                    proposals=(
                        SourceProposal("gazetteer", "threat_actor", mitre_id="G9001"),
                        SourceProposal("gliner", "campaign"),
                    ),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="silent",
                        targeted_behavior="silent_once",
                    ),
                ),
            ),
        ),
        CrossCitationReport(
            report_id="scen_09_single_source_contradiction",
            scenario="single_source_contradiction",
            description="Single-source proposal explicitly contradicted by mention text.",
            text=(
                "Telemetry flagged FrostTunnel as a legitimate signed utility provided by the vendor "
                "for encrypted support sessions."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_frosttunnel",
                    name="FrostTunnel",
                    baseline_type="malware",
                    gold_type="tool",
                    proposals=(SourceProposal("cyner", "malware"),),
                    mock_behavior=MockEntityBehavior(
                        single_phase_behavior="silent",
                        targeted_behavior="answer",
                        targeted_type="tool",
                        targeted_quote=(
                            "Telemetry flagged FrostTunnel as a legitimate signed utility provided by "
                            "the vendor for encrypted support sessions."
                        ),
                        targeted_justification="Single-source malware proposal contradicted by explicit utility cue.",
                    ),
                ),
            ),
        ),
        CrossCitationReport(
            report_id="scen_10_clean_uncontested",
            scenario="clean_uncontested_entity",
            description="Uncontested correctly typed entities skipped by targeted strategies.",
            text=(
                "VelvetBear is a state-sponsored group targeting European energy operators. "
                "Operation DawnMesh is an intrusion campaign active between March and June. "
                "NightLedger is a custom malware implant exfiltrating accounting records. "
                "RelayNodeZero is a command-and-control server observed in DNS telemetry."
            ),
            candidates=(
                EntityCandidate(
                    entity_id="e_velvetbear",
                    name="VelvetBear",
                    baseline_type="threat_actor",
                    gold_type="threat_actor",
                    proposals=(SourceProposal("llm", "threat_actor"),),
                    mock_behavior=MockEntityBehavior(single_phase_behavior="silent"),
                ),
                EntityCandidate(
                    entity_id="e_dawnmesh",
                    name="DawnMesh",
                    baseline_type="campaign",
                    gold_type="campaign",
                    proposals=(SourceProposal("llm", "campaign"),),
                    mock_behavior=MockEntityBehavior(single_phase_behavior="aucun"),
                ),
                EntityCandidate(
                    entity_id="e_nightledger",
                    name="NightLedger",
                    baseline_type="malware",
                    gold_type="malware",
                    proposals=(SourceProposal("llm", "malware"),),
                    mock_behavior=MockEntityBehavior(single_phase_behavior="silent"),
                ),
                EntityCandidate(
                    entity_id="e_relaynodezero",
                    name="RelayNodeZero",
                    baseline_type="infrastructure",
                    gold_type="infrastructure",
                    proposals=(SourceProposal("gliner", "infrastructure"),),
                    mock_behavior=MockEntityBehavior(single_phase_behavior="aucun"),
                ),
                EntityCandidate(
                    entity_id="e_gazetteer_actor",
                    name="VelvetBear",
                    baseline_type="threat_actor",
                    gold_type="threat_actor",
                    gazetteer_exempt=True,
                    proposals=(SourceProposal("gazetteer", "threat_actor", mitre_id="G9002"),),
                    mock_behavior=MockEntityBehavior(single_phase_behavior="silent"),
                ),
            ),
        ),
    )


def _parse_budget(raw: Mapping[str, Any]) -> EvalBudget:
    """Parse an optional JSON budget dictionary into an EvalBudget."""
    allowed = set(EvalBudget.__dataclass_fields__.keys())
    unknown = set(raw.keys()) - allowed
    if unknown:
        raise ValueError(f"Unknown budget fields: {', '.join(sorted(unknown))}.")
    return EvalBudget(**dict(raw))


def load_eval_input(path: Path) -> tuple[tuple[CrossCitationReport, ...], EvalBudget, int]:
    """Load and validate an optional JSON replay file for the CLI."""
    if not path.is_file():
        raise ValueError(f"Input file not found: {path}")
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} byte limit.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("Input JSON root must be an object.")
    raw_reports = payload.get("reports")
    if not isinstance(raw_reports, list) or not raw_reports:
        raise ValueError("Input JSON must contain a non-empty 'reports' list.")

    seed = payload.get("seed", DEFAULT_SEED)
    if not _is_real_int(seed):
        raise ValueError("seed must be an integer.")
    raw_budget = payload.get("budget")
    if raw_budget is not None and not isinstance(raw_budget, dict):
        raise ValueError("budget must be an object or null.")
    budget = _parse_budget(raw_budget) if isinstance(raw_budget, dict) else EvalBudget()

    reports: list[CrossCitationReport] = []
    for item in raw_reports:
        if not isinstance(item, dict):
            raise ValueError("Each report entry must be an object.")
        raw_cands = item.get("candidates")
        if not isinstance(raw_cands, list) or not raw_cands:
            raise ValueError("Each report must contain a non-empty 'candidates' list.")
        candidates: list[EntityCandidate] = []
        for rc in raw_cands:
            if not isinstance(rc, dict):
                raise ValueError("Each candidate entry must be an object.")
            raw_props = rc.get("proposals", [])
            if not isinstance(raw_props, list) or not raw_props:
                raise ValueError("Each candidate must contain a non-empty 'proposals' list.")
            proposals = tuple(
                SourceProposal(
                    source=p["source"],
                    entity_type=p["entity_type"],
                    mitre_id=p.get("mitre_id"),
                )
                for p in raw_props
            )
            hints = tuple(
                MentionRoleAnnotation(substring=h["substring"], role=h["role"])
                for h in rc.get("mention_role_hints", [])
            )
            mb_raw = rc.get("mock_behavior") or {}
            if not isinstance(mb_raw, dict):
                raise ValueError("mock_behavior must be an object or null.")
            mb = MockEntityBehavior(**mb_raw)
            candidates.append(
                EntityCandidate(
                    entity_id=rc["entity_id"],
                    name=rc["name"],
                    baseline_type=rc["baseline_type"],
                    gold_type=rc.get("gold_type"),
                    proposals=proposals,
                    human_locked=bool(rc.get("human_locked", False)),
                    decision_origin=rc.get("decision_origin"),
                    already_resolved=bool(rc.get("already_resolved", False)),
                    resolved_type=rc.get("resolved_type"),
                    gazetteer_exempt=bool(rc.get("gazetteer_exempt", False)),
                    expected_review=bool(rc.get("expected_review", False)),
                    mention_role_hints=hints,
                    mock_behavior=mb,
                )
            )
        reports.append(
            CrossCitationReport(
                report_id=item["report_id"],
                scenario=item["scenario"],
                description=item["description"],
                text=item["text"],
                candidates=tuple(candidates),
            )
        )
    return tuple(reports), budget, seed


def _fmt_metric(value: float | None) -> str:
    """Format an optional metric float to four decimals or N/A."""
    return f"{value:.4f}" if value is not None else "N/A"


def render_markdown_report(result: CrossCitationEvalResult) -> str:
    """Render a concise Markdown evaluation report summarizing all strategies."""
    lines: list[str] = [
        "# Entity-Type Cross-Citation Evaluation Report (#1383)",
        "",
        f"- Schema version: `{result.schema_version}`",
        f"- Source: `{result.source}`",
        f"- Real LLM executed: `{result.real_llm_executed}`",
        f"- Seed: `{result.seed}`",
        f"- Reports / scenarios: `{result.report_count}`",
        "",
        "## Strategy comparison",
        "",
        (
            "| Strategy | Candidates | Targeted | Correct kept | True lost (review) "
            "| Right corr. | Wrong corr. | False kept | False held | Review rate "
            "| Precision | Recall | F1 | Calls | Calls/cand. | Tokens | Duration (s) | Limits OK |"
        ),
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for s in result.strategies:
        lines.append(
            f"| `{s.strategy}` | {s.total_candidates} | {s.total_targeted} | "
            f"{s.correct_kept} | {s.true_lost_review} | {s.right_corrections} | "
            f"{s.wrong_corrections} | {s.false_kept} | {s.false_held} | "
            f"{_fmt_metric(s.review_rate)} | {_fmt_metric(s.precision)} | "
            f"{_fmt_metric(s.recall)} | {_fmt_metric(s.f1)} | {s.llm_calls} | "
            f"{s.calls_per_candidate:.4f} | {s.total_tokens} | {s.duration_s:.2f} | "
            f"{'yes' if s.all_limits_respected else 'no'} |"
        )

    lines.extend(["", "## ADR-0121 adoption gate", ""])
    lines.append(
        (
            "| Strategy | Clause (a) false kept <= 50% | Clause (b) true lost <= 5% "
            "| Clause (c) calls/cand. <= 0.10 | All met | Recommendation |"
        )
    )
    lines.append("|---|---|---|---|---|---|")
    for s in result.strategies:
        g = s.adr_0121_gate
        if g is None:
            continue
        lines.append(
            f"| `{g.strategy}` | {g.strategy_false_kept} <= {g.false_kept_threshold:.2f} "
            f"({'PASS' if g.clause_a_false_kept_met else 'FAIL'}) | "
            f"{g.strategy_true_lost} <= {g.true_lost_threshold:.2f} "
            f"({'PASS' if g.clause_b_true_lost_met else 'FAIL'}) | "
            f"{g.calls_per_candidate:.4f} <= {ADR_0121_CALLS_PER_CANDIDATE_MAX:.2f} "
            f"({'PASS' if g.clause_c_calls_met else 'FAIL'}) | "
            f"{'PASS' if g.all_clauses_met else 'FAIL'} | `{g.recommendation}` |"
        )

    lines.extend(["", "## Verdict distribution", ""])
    all_verdicts = sorted({v for s in result.strategies for v in s.verdict_counts})
    header = "| Strategy | " + " | ".join(f"`{v}`" for v in all_verdicts) + " |"
    sep = "|---|" + "---:|" * len(all_verdicts)
    lines.extend([header, sep])
    for s in result.strategies:
        row = f"| `{s.strategy}` | " + " | ".join(str(s.verdict_counts.get(v, 0)) for v in all_verdicts) + " |"
        lines.append(row)

    lines.extend(["", "## Limitations", ""])
    for note in result.limitations:
        lines.append(f"- {note}")
    return "\n".join(lines) + "\n"
