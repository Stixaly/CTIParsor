# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone evaluation harness for ``chunk_has_signals`` selection variants (#971).

Compares five deterministic chunk-selection policies side by side on the same
input chunks without modifying ``pipeline/orchestrator.py`` or
``pipeline/stage3_llm.py``:

1. ``baseline_length_first`` — mirrors the current
   ``pipeline.orchestrator.chunk_has_signals`` order: chunks shorter than
   ``min_length`` (default 200 stripped characters) are rejected even when
   observables or known document entity names appear.
2. ``signals_before_length`` — checks observables (``chunk_ents``) and known
   names (``known_values``) before applying ``min_length``.
3. ``domain_triggers`` — extends ``signals_before_length`` with CTI domain
   nouns and threat-action verbs so narrative passages introducing new actors
   or malware without regex observables or known names are retained.
4. ``section_aware_965`` — applies #965 section-type awareness: always skips
   ``references``, ``bibliography``, and ``cover`` sections; always keeps
   ``narrative`` and ``technical_analysis`` sections; falls back to
   ``domain_triggers`` for other/unknown sections.
5. ``threat_activity_scorer`` — lightweight deterministic rule-based scorer
   estimating whether a passage describes threat activity, returning an
   explainable score and matched feature list against a configurable threshold.

For every variant, the harness reports dropped-chunk share, extra LLM calls
relative to ``baseline_length_first``, exclusive-loss counts/shares for gold
entities, relations, and techniques (items present *only* in skipped chunks of
their document), and a full visible ``discarded_ledger`` for #1148 and #1381.

Pure standard library; no real LLM calls are executed by this module.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-chunk-signal-filter/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_MIN_LENGTH = 200
DEFAULT_SCORER_THRESHOLD = 2.0
PREVIEW_MAX_CHARS = 160
MAX_INPUT_BYTES = 50 * 1024 * 1024

VARIANT_NAMES: tuple[str, ...] = (
    "baseline_length_first",
    "signals_before_length",
    "domain_triggers",
    "section_aware_965",
    "threat_activity_scorer",
)

ALWAYS_SKIP_SECTIONS: frozenset[str] = frozenset({"references", "bibliography", "cover"})
ALWAYS_KEEP_SECTIONS: frozenset[str] = frozenset({"narrative", "technical_analysis"})

DOMAIN_NOUNS: tuple[str, ...] = (
    "actor",
    "adversary",
    "apt",
    "attributed",
    "attribution",
    "backdoor",
    "botnet",
    "c2",
    "campaign",
    "cluster",
    "command-and-control",
    "dropper",
    "espionage",
    "exploit",
    "group",
    "implant",
    "intrusion",
    "loader",
    "malware",
    "operator",
    "payload",
    "phishing",
    "ransomware",
    "trojan",
    "vulnerability",
    "wiper",
)

DOMAIN_ACTION_VERBS: tuple[str, ...] = (
    "abused",
    "communicated",
    "communicates",
    "compromised",
    "conducted",
    "conducts",
    "deployed",
    "distributed",
    "dropped",
    "encrypted",
    "established",
    "establishes",
    "executed",
    "exfiltrated",
    "exploited",
    "harvested",
    "leveraged",
    "leverages",
    "maintained",
    "maintains",
    "operated",
    "stole",
    "stolen",
    "targeted",
)

_NOUN_RE = re.compile(
    r"\b(" + "|".join(re.escape(term) for term in DOMAIN_NOUNS) + r")\b",
    re.IGNORECASE,
)
_VERB_RE = re.compile(
    r"\b(" + "|".join(re.escape(term) for term in DOMAIN_ACTION_VERBS) + r")\b",
    re.IGNORECASE,
)
_WHITESPACE_RE = re.compile(r"\s+")

DEFAULT_CAVEATS: tuple[str, ...] = (
    "No real LLM calls were executed (real_llm_executed=False); extra LLM call "
    "counts measure delta in kept chunks relative to baseline_length_first.",
    "Default bundled results use curated offline synthetic fixtures "
    "(synthetic_offline_fixture); AnnoCTR dev and internal archived-chunk replays "
    "remain pending before changing pipeline/orchestrator.py.",
    "Exclusive loss is scoped per (doc_id, gold_item): a gold entity, relation, "
    "or technique duplicated in at least one kept chunk of the same document "
    "contributes zero exclusive loss.",
    "This harness does not modify pipeline/orchestrator.py, pipeline/stage3_llm.py, "
    "or frontend UI code; discarded_ledger defines the standalone record schema "
    "for downstream #1148 and #1381 work.",
)


@dataclass(frozen=True)
class ChunkRecord:
    """One candidate document chunk with its pre-LLM signals and optional gold items."""

    doc_id: str
    chunk_id: str
    text: str
    section_type: str = "unknown"
    chunk_ents: tuple[str, ...] = ()
    known_values: tuple[str, ...] = ()
    gold_entities: tuple[str, ...] = ()
    gold_relations: tuple[str, ...] = ()
    gold_techniques: tuple[str, ...] = ()
    note: str = ""

    @property
    def char_len(self) -> int:
        """Return stripped character length matching ``chunk_has_signals``."""
        return len(self.text.strip())

    def to_dict(self) -> dict[str, Any]:
        """Serialize this chunk record to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "chunk_id": self.chunk_id,
            "section_type": self.section_type,
            "char_len": self.char_len,
            "chunk_ents": list(self.chunk_ents),
            "known_values": list(self.known_values),
            "gold_entities": list(self.gold_entities),
            "gold_relations": list(self.gold_relations),
            "gold_techniques": list(self.gold_techniques),
            "note": self.note,
        }


@dataclass(frozen=True)
class FilterDecision:
    """Explainable decision produced by one selection variant for a single chunk."""

    keep: bool
    reason: str
    score: float | None = None
    matched_features: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this decision to a JSON-compatible dictionary."""
        return {
            "keep": self.keep,
            "reason": self.reason,
            "score": self.score,
            "matched_features": list(self.matched_features),
        }


@dataclass(frozen=True)
class DiscardedChunkEntry:
    """One skipped chunk entry in the visible discarded-passage ledger (#1148, #1381)."""

    doc_id: str
    chunk_id: str
    section_type: str
    char_len: int
    reason: str
    preview: str
    exclusive_gold_entities: tuple[str, ...]
    exclusive_gold_relations: tuple[str, ...]
    exclusive_gold_techniques: tuple[str, ...]
    score: float | None = None
    matched_features: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this discarded-chunk entry to a JSON-compatible dictionary."""
        return {
            "doc_id": self.doc_id,
            "chunk_id": self.chunk_id,
            "section_type": self.section_type,
            "char_len": self.char_len,
            "reason": self.reason,
            "preview": self.preview,
            "exclusive_gold_entities": list(self.exclusive_gold_entities),
            "exclusive_gold_relations": list(self.exclusive_gold_relations),
            "exclusive_gold_techniques": list(self.exclusive_gold_techniques),
            "score": self.score,
            "matched_features": list(self.matched_features),
        }


@dataclass(frozen=True)
class ExclusiveLossSummary:
    """Exclusive-loss count and share for one gold annotation category."""

    total_gold: int
    exclusive_lost: int
    exclusive_loss_share: float
    exclusive_lost_items: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this exclusive-loss summary to a JSON-compatible dictionary."""
        return {
            "total_gold": self.total_gold,
            "exclusive_lost": self.exclusive_lost,
            "exclusive_loss_share": self.exclusive_loss_share,
            "exclusive_lost_items": list(self.exclusive_lost_items),
        }


@dataclass(frozen=True)
class VariantReport:
    """Evaluation metrics and full discarded-chunk ledger for one filter variant."""

    variant: str
    total_chunks: int
    kept_chunks: int
    skipped_chunks: int
    dropped_chunk_share: float
    extra_llm_calls_vs_baseline: int
    entities_loss: ExclusiveLossSummary
    relations_loss: ExclusiveLossSummary
    techniques_loss: ExclusiveLossSummary
    discarded_ledger: tuple[DiscardedChunkEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this variant report to a JSON-compatible dictionary."""
        return {
            "variant": self.variant,
            "total_chunks": self.total_chunks,
            "kept_chunks": self.kept_chunks,
            "skipped_chunks": self.skipped_chunks,
            "dropped_chunk_share": self.dropped_chunk_share,
            "extra_llm_calls_vs_baseline": self.extra_llm_calls_vs_baseline,
            "entities_loss": self.entities_loss.to_dict(),
            "relations_loss": self.relations_loss.to_dict(),
            "techniques_loss": self.techniques_loss.to_dict(),
            "discarded_ledger": [entry.to_dict() for entry in self.discarded_ledger],
        }


@dataclass(frozen=True)
class EvaluationResult:
    """Complete comparison across all configured chunk-selection variants."""

    schema_version: str
    source: str
    real_llm_executed: bool
    min_length: int
    scorer_threshold: float
    total_docs: int
    total_chunks: int
    total_gold_entities: int
    total_gold_relations: int
    total_gold_techniques: int
    variants: tuple[VariantReport, ...]
    caveats: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation result to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "min_length": self.min_length,
            "scorer_threshold": self.scorer_threshold,
            "total_docs": self.total_docs,
            "total_chunks": self.total_chunks,
            "total_gold_entities": self.total_gold_entities,
            "total_gold_relations": self.total_gold_relations,
            "total_gold_techniques": self.total_gold_techniques,
            "variants": [variant.to_dict() for variant in self.variants],
            "caveats": list(self.caveats),
        }


def _normalize_section(section_type: str) -> str:
    """Normalize a section type label for deterministic lookup."""
    return section_type.strip().lower().replace(" ", "_") or "unknown"


def _matched_known_values(chunk: ChunkRecord) -> tuple[str, ...]:
    """Return sorted known entity names appearing as substrings of ``chunk.text``."""
    lower = chunk.text.lower()
    seen: set[str] = set()
    for value in chunk.known_values:
        candidate = value.strip().lower()
        if candidate and candidate in lower:
            seen.add(candidate)
    return tuple(sorted(seen))


def _matched_domain_terms(text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return distinct lowercase ``(domain_nouns, action_verbs)`` matched in ``text``."""
    nouns = tuple(sorted({m.group(1).lower() for m in _NOUN_RE.finditer(text)}))
    verbs = tuple(sorted({m.group(1).lower() for m in _VERB_RE.finditer(text)}))
    return nouns, verbs


def _make_preview(text: str, max_chars: int = PREVIEW_MAX_CHARS) -> str:
    """Collapse whitespace and truncate chunk text for ledger display."""
    collapsed = _WHITESPACE_RE.sub(" ", text).strip()
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max_chars - 3].rstrip() + "..."


def _validate_parameters(min_length: int, scorer_threshold: float) -> None:
    """Validate numeric harness parameters."""
    if isinstance(min_length, bool) or not isinstance(min_length, int) or min_length < 0:
        raise ValueError(f"min_length must be a non-negative integer, got {min_length!r}")
    if (
        isinstance(scorer_threshold, bool)
        or not isinstance(scorer_threshold, (int, float))
        or not math.isfinite(float(scorer_threshold))
    ):
        raise ValueError(
            f"scorer_threshold must be a finite number, got {scorer_threshold!r}"
        )


def score_threat_activity(
    chunk: ChunkRecord,
    *,
    min_length: int = DEFAULT_MIN_LENGTH,
) -> tuple[float, tuple[str, ...]]:
    """Compute a deterministic threat-activity score and matched feature names.

    Higher scores indicate stronger evidence that the passage describes threat
    activity worth sending to Stage 3 LLM extraction.
    """
    _validate_parameters(min_length, 0.0)
    score = 0.0
    features: list[str] = []

    has_obs = bool(chunk.chunk_ents)
    known = _matched_known_values(chunk)
    nouns, verbs = _matched_domain_terms(chunk.text)
    section = _normalize_section(chunk.section_type)

    if has_obs:
        score += 3.0
        features.append("has_observable(+3.0)")
    if known:
        score += 2.5
        features.append(f"has_known_name(+2.5:{','.join(known)})")
    if nouns:
        bonus = 0.5 if len(nouns) >= 2 else 0.0
        score += 1.5 + bonus
        features.append(f"domain_noun(+{1.5 + bonus:.1f}:{','.join(nouns)})")
    if verbs:
        bonus = 0.5 if len(verbs) >= 2 else 0.0
        score += 1.5 + bonus
        features.append(f"action_verb(+{1.5 + bonus:.1f}:{','.join(verbs)})")
    if section in ALWAYS_KEEP_SECTIONS:
        score += 1.0
        features.append(f"priority_section:{section}(+1.0)")
    elif section in ALWAYS_SKIP_SECTIONS:
        score -= 4.0
        features.append(f"excluded_section:{section}(-4.0)")
    if chunk.char_len >= min_length:
        score += 0.5
        features.append(f"substantial_length(+0.5:>={min_length})")
    elif not (has_obs or known or nouns or verbs):
        score -= 1.5
        features.append(f"very_short_no_signal(-1.5:<{min_length})")

    return round(score, 4), tuple(features)


def decide_chunk(
    variant: str,
    chunk: ChunkRecord,
    *,
    min_length: int = DEFAULT_MIN_LENGTH,
    scorer_threshold: float = DEFAULT_SCORER_THRESHOLD,
) -> FilterDecision:
    """Apply one named chunk-selection variant to a single ``ChunkRecord``."""
    _validate_parameters(min_length, scorer_threshold)
    if variant not in VARIANT_NAMES:
        raise ValueError(
            f"Unknown variant {variant!r}; expected one of {', '.join(VARIANT_NAMES)}"
        )

    known = _matched_known_values(chunk)
    has_obs = bool(chunk.chunk_ents)
    nouns, verbs = _matched_domain_terms(chunk.text)
    section = _normalize_section(chunk.section_type)

    if variant == "baseline_length_first":
        if chunk.char_len < min_length:
            return FilterDecision(False, f"too_short:<{min_length}")
        if has_obs:
            return FilterDecision(True, "observable")
        if known:
            return FilterDecision(True, "known_name")
        return FilterDecision(False, "no_signal")

    if variant == "signals_before_length":
        if has_obs:
            return FilterDecision(True, "observable")
        if known:
            return FilterDecision(True, "known_name")
        if chunk.char_len < min_length:
            return FilterDecision(False, f"too_short:<{min_length}")
        return FilterDecision(False, "no_signal")

    if variant == "domain_triggers":
        if has_obs:
            return FilterDecision(True, "observable")
        if known:
            return FilterDecision(True, "known_name")
        if nouns or verbs:
            matched = tuple(f"noun:{n}" for n in nouns) + tuple(f"verb:{v}" for v in verbs)
            return FilterDecision(True, "domain_trigger", matched_features=matched)
        if chunk.char_len < min_length:
            return FilterDecision(False, f"too_short:<{min_length}")
        return FilterDecision(False, "no_signal")

    if variant == "section_aware_965":
        if section in ALWAYS_SKIP_SECTIONS:
            return FilterDecision(False, f"excluded_section:{section}")
        if section in ALWAYS_KEEP_SECTIONS:
            return FilterDecision(True, f"priority_section:{section}")
        if has_obs:
            return FilterDecision(True, "observable")
        if known:
            return FilterDecision(True, "known_name")
        if nouns or verbs:
            matched = tuple(f"noun:{n}" for n in nouns) + tuple(f"verb:{v}" for v in verbs)
            return FilterDecision(True, "domain_trigger", matched_features=matched)
        if chunk.char_len < min_length:
            return FilterDecision(False, f"too_short:<{min_length}")
        return FilterDecision(False, "no_signal")

    score, features = score_threat_activity(chunk, min_length=min_length)
    keep = score >= scorer_threshold
    reason = (
        f"threat_score:{score:.2f}>={scorer_threshold:.2f}"
        if keep
        else f"threat_score:{score:.2f}<{scorer_threshold:.2f}"
    )
    return FilterDecision(keep, reason, score=score, matched_features=features)


def _compute_exclusive_loss(
    chunks: Sequence[ChunkRecord],
    decisions: Sequence[FilterDecision],
    attr: str,
) -> tuple[ExclusiveLossSummary, list[tuple[str, ...]]]:
    """Compute document-scoped exclusive loss for one gold attribute.

    Returns ``(summary, per_chunk_exclusive_items)`` aligned to ``chunks``.
    """
    all_gold: set[tuple[str, str]] = set()
    kept_gold: set[tuple[str, str]] = set()

    for chunk, decision in zip(chunks, decisions, strict=True):
        items: Sequence[str] = getattr(chunk, attr)
        for item in items:
            key = (chunk.doc_id, item)
            all_gold.add(key)
            if decision.keep:
                kept_gold.add(key)

    lost_keys = sorted(all_gold - kept_gold)
    lost_set = set(lost_keys)
    total_gold = len(all_gold)
    exclusive_lost = len(lost_keys)
    share = round(exclusive_lost / total_gold, 4) if total_gold else 0.0
    summary = ExclusiveLossSummary(
        total_gold=total_gold,
        exclusive_lost=exclusive_lost,
        exclusive_loss_share=share,
        exclusive_lost_items=tuple(f"{doc}:{item}" for doc, item in lost_keys),
    )

    per_chunk_exclusive: list[tuple[str, ...]] = []
    for chunk, decision in zip(chunks, decisions, strict=True):
        if decision.keep:
            per_chunk_exclusive.append(())
            continue
        items = getattr(chunk, attr)
        exclusive_here = sorted({item for item in items if (chunk.doc_id, item) in lost_set})
        per_chunk_exclusive.append(tuple(exclusive_here))
    return summary, per_chunk_exclusive


def evaluate_variant(
    variant: str,
    chunks: Sequence[ChunkRecord],
    *,
    baseline_kept_chunks: int | None = None,
    min_length: int = DEFAULT_MIN_LENGTH,
    scorer_threshold: float = DEFAULT_SCORER_THRESHOLD,
) -> VariantReport:
    """Evaluate one named selection variant over ``chunks``."""
    decisions = [
        decide_chunk(
            variant,
            chunk,
            min_length=min_length,
            scorer_threshold=scorer_threshold,
        )
        for chunk in chunks
    ]
    total_chunks = len(chunks)
    kept_chunks = sum(1 for d in decisions if d.keep)
    skipped_chunks = total_chunks - kept_chunks
    dropped_share = round(skipped_chunks / total_chunks, 4) if total_chunks else 0.0
    baseline_kept = kept_chunks if baseline_kept_chunks is None else baseline_kept_chunks

    ent_loss, ent_per_chunk = _compute_exclusive_loss(chunks, decisions, "gold_entities")
    rel_loss, rel_per_chunk = _compute_exclusive_loss(chunks, decisions, "gold_relations")
    ttp_loss, ttp_per_chunk = _compute_exclusive_loss(chunks, decisions, "gold_techniques")

    ledger: list[DiscardedChunkEntry] = []
    for chunk, decision, ex_ent, ex_rel, ex_ttp in zip(
        chunks, decisions, ent_per_chunk, rel_per_chunk, ttp_per_chunk, strict=True
    ):
        if decision.keep:
            continue
        ledger.append(
            DiscardedChunkEntry(
                doc_id=chunk.doc_id,
                chunk_id=chunk.chunk_id,
                section_type=_normalize_section(chunk.section_type),
                char_len=chunk.char_len,
                reason=decision.reason,
                preview=_make_preview(chunk.text),
                exclusive_gold_entities=ex_ent,
                exclusive_gold_relations=ex_rel,
                exclusive_gold_techniques=ex_ttp,
                score=decision.score,
                matched_features=decision.matched_features,
            )
        )

    return VariantReport(
        variant=variant,
        total_chunks=total_chunks,
        kept_chunks=kept_chunks,
        skipped_chunks=skipped_chunks,
        dropped_chunk_share=dropped_share,
        extra_llm_calls_vs_baseline=kept_chunks - baseline_kept,
        entities_loss=ent_loss,
        relations_loss=rel_loss,
        techniques_loss=ttp_loss,
        discarded_ledger=tuple(ledger),
    )


def evaluate_chunk_signal_filters(
    chunks: Sequence[ChunkRecord],
    *,
    source: str = EVALUATION_SOURCE,
    min_length: int = DEFAULT_MIN_LENGTH,
    scorer_threshold: float = DEFAULT_SCORER_THRESHOLD,
    real_llm_executed: bool = False,
) -> EvaluationResult:
    """Compare all five selection variants on ``chunks``."""
    _validate_parameters(min_length, scorer_threshold)
    baseline = evaluate_variant(
        "baseline_length_first",
        chunks,
        min_length=min_length,
        scorer_threshold=scorer_threshold,
    )
    reports = [baseline]
    for variant in VARIANT_NAMES[1:]:
        reports.append(
            evaluate_variant(
                variant,
                chunks,
                baseline_kept_chunks=baseline.kept_chunks,
                min_length=min_length,
                scorer_threshold=scorer_threshold,
            )
        )

    total_docs = len({chunk.doc_id for chunk in chunks})
    return EvaluationResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=real_llm_executed,
        min_length=min_length,
        scorer_threshold=scorer_threshold,
        total_docs=total_docs,
        total_chunks=len(chunks),
        total_gold_entities=baseline.entities_loss.total_gold,
        total_gold_relations=baseline.relations_loss.total_gold,
        total_gold_techniques=baseline.techniques_loss.total_gold,
        variants=tuple(reports),
        caveats=DEFAULT_CAVEATS,
    )


def build_synthetic_chunk_fixtures() -> tuple[ChunkRecord, ...]:
    """Return curated offline synthetic chunks illustrating all five filter behaviors.

    Covers short chunks with observables or known names, a narrative introducing
    a new actor without observables or known names, ``references`` /
    ``bibliography`` / ``cover`` sections containing CTI keywords, a subtle
    narrative without trigger words, a redundant chunk with zero exclusive loss,
    and pure noise.
    """
    doc_alpha_known = ("cobalt strike", "198.51.100.10")
    doc_beta_known = ("examplebank",)

    return (
        ChunkRecord(
            doc_id="doc-alpha",
            chunk_id="c1-cover",
            section_type="cover",
            text=(
                "Annual Threat Intelligence Overview — Cover Summary. This report covers "
                "nation-state threat actor activity, malware families, intrusion campaign "
                "timelines, and compromised infrastructure observed across global sectors "
                "over the past twelve months. Prepared for defensive review and archival."
            ),
            known_values=(),
            note="Cover page containing CTI keywords that section_aware_965 drops.",
        ),
        ChunkRecord(
            doc_id="doc-alpha",
            chunk_id="c2-short-ioc",
            section_type="technical_analysis",
            text="Beacon callback observed at 198.51.100.10 over HTTPS port 443.",
            chunk_ents=("198.51.100.10",),
            known_values=doc_alpha_known,
            gold_entities=("198.51.100.10",),
            gold_relations=("198.51.100.10->beacons-to->c2",),
            gold_techniques=("T1071.001",),
            note="Short chunk (<200 chars) with observable; rejected by baseline_length_first.",
        ),
        ChunkRecord(
            doc_id="doc-alpha",
            chunk_id="c3-short-known",
            section_type="unknown",
            text="Follow-on operators loaded Cobalt Strike directly into explorer memory.",
            known_values=doc_alpha_known,
            gold_entities=("Cobalt Strike",),
            gold_relations=("Cobalt Strike->uses->T1055",),
            gold_techniques=("T1055",),
            note="Short chunk (<200 chars) with known entity name; rejected by baseline_length_first.",
        ),
        ChunkRecord(
            doc_id="doc-alpha",
            chunk_id="c4-new-actor-narrative",
            section_type="narrative",
            text=(
                "Investigators uncovered a previously unreported group tracked as Velvet Wren. "
                "During the spring intrusion, the adversary deployed a custom backdoor named "
                "PineDoor to establish persistence, compromised internal ticketing hosts, and "
                "exfiltrated configuration archives prior to detection by incident responders."
            ),
            known_values=doc_alpha_known,
            gold_entities=("Velvet Wren", "PineDoor"),
            gold_relations=("Velvet Wren->uses->PineDoor",),
            gold_techniques=("T1041",),
            note="New actor and malware with zero regex observables and zero known names.",
        ),
        ChunkRecord(
            doc_id="doc-alpha",
            chunk_id="c5-main-kept",
            section_type="technical_analysis",
            text=(
                "Primary technical analysis confirms that SharedMalware communicated with "
                "command server 203.0.113.42 every thirty seconds using encoded JSON blobs "
                "and launched PowerShell child processes to verify domain membership and "
                "enumerate privileged local accounts inside the targeted enterprise enclave."
            ),
            chunk_ents=("203.0.113.42",),
            known_values=doc_alpha_known,
            gold_entities=("203.0.113.42", "SharedMalware"),
            gold_relations=("SharedMalware->communicates-with->203.0.113.42",),
            gold_techniques=("T1059.001",),
            note="Anchor chunk kept by every variant.",
        ),
        ChunkRecord(
            doc_id="doc-alpha",
            chunk_id="c6-redundant-short",
            section_type="unknown",
            text="Summary note: SharedMalware reached out to its external controller.",
            known_values=doc_alpha_known,
            gold_entities=("SharedMalware",),
            gold_relations=("SharedMalware->communicates-with->203.0.113.42",),
            gold_techniques=("T1059.001",),
            note="Redundant gold items already covered in c5-main-kept (zero exclusive loss).",
        ),
        ChunkRecord(
            doc_id="doc-beta",
            chunk_id="c7-refs",
            section_type="references",
            text=(
                "References: [1] Smith, J. Tracking an espionage group and its malware campaign, "
                "2025. [2] Doe, A. Analysis of a novel backdoor deployed against financial firms, "
                "2025. [3] Security Advisory Bulletin on persistent intrusion cluster attribution "
                "and historical operator reporting across public threat feeds."
            ),
            known_values=doc_beta_known,
            note="References section containing CTI trigger words.",
        ),
        ChunkRecord(
            doc_id="doc-beta",
            chunk_id="c8-bib-only",
            section_type="bibliography",
            text=(
                "Bibliography: Vendor Research Team, Ransomware Operators Targeted Regional "
                "Utilities and Exfiltrated Billing Databases, Quarterly Review 2024. "
                "National Readiness Center, Hardening Guide Against Credential Harvesting "
                "and Lateral Movement Techniques, Technical Monograph 2025."
            ),
            known_values=doc_beta_known,
            note="Bibliography section containing CTI trigger words.",
        ),
        ChunkRecord(
            doc_id="doc-beta",
            chunk_id="c9-narrative-no-triggers",
            section_type="narrative",
            text=(
                "Field notes from the second week describe how Silent Heron gradually moved "
                "between regional energy offices using routine remote desktop sessions that "
                "blended cleanly into normal administrative schedules. Analysts flagged the "
                "sequence only after comparing sign-in timestamps across branch locations."
            ),
            known_values=doc_beta_known,
            gold_entities=("Silent Heron",),
            gold_relations=("Silent Heron->targets->regional energy offices",),
            gold_techniques=("T1021",),
            note="Subtle narrative with zero observables, zero known names, and zero trigger words.",
        ),
        ChunkRecord(
            doc_id="doc-beta",
            chunk_id="c10-footer-noise",
            section_type="unknown",
            text="Page 14 of 22 — Internal Quarterly Brief",
            known_values=doc_beta_known,
            note="Short footer noise skipped by every variant.",
        ),
        ChunkRecord(
            doc_id="doc-beta",
            chunk_id="c11-high-signal-anchor",
            section_type="technical_analysis",
            text=(
                "Telemetry linked host 192.0.2.77 directly to staged activity affecting "
                "ExampleBank during the maintenance window. Operators deployed a lightweight "
                "utility after compromised credentials granted access to the staging jump box, "
                "confirming end-to-end reachability back to the external staging endpoint."
            ),
            chunk_ents=("192.0.2.77",),
            known_values=doc_beta_known,
            gold_entities=("192.0.2.77", "ExampleBank"),
            gold_relations=("192.0.2.77->targets->ExampleBank",),
            gold_techniques=("T1566",),
            note="High-signal anchor chunk kept by every variant.",
        ),
    )


def _as_str_tuple(raw: Any, field_name: str, index: int) -> tuple[str, ...]:
    """Validate and coerce an optional JSON array field to a tuple of strings."""
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"chunks[{index}].{field_name} must be a list of strings")
    return tuple(raw)


def _as_required_str(obj: dict[str, Any], field_name: str, index: int) -> str:
    """Validate and return a required string field from a JSON chunk object."""
    value = obj.get(field_name)
    if not isinstance(value, str):
        raise ValueError(f"chunks[{index}].{field_name} must be a string")
    return value


def load_chunks_from_json(path: Path) -> tuple[tuple[ChunkRecord, ...], str, bool]:
    """Load chunk records from a JSON export file.

    Accepts either a top-level list of chunk objects or a JSON object with a
    ``chunks`` list and optional ``source``, ``real_llm_executed``, and
    ``known_values_by_doc`` fields.

    Returns ``(chunks, source, real_llm_executed)``.
    """
    if not path.is_file():
        raise ValueError(f"input file does not exist: {path.name}")
    size = path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"input file exceeds {MAX_INPUT_BYTES} bytes: {path.name}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON input in {path.name}: {exc}") from exc

    source = path.stem
    real_llm_executed = False
    known_by_doc: dict[str, tuple[str, ...]] = {}

    if isinstance(payload, list):
        raw_chunks = payload
    elif isinstance(payload, dict):
        if "chunks" not in payload or not isinstance(payload["chunks"], list):
            raise ValueError("JSON object input must contain a 'chunks' list")
        raw_chunks = payload["chunks"]
        raw_source = payload.get("source")
        if raw_source is not None:
            if not isinstance(raw_source, str) or not raw_source.strip():
                raise ValueError("'source' must be a non-empty string when provided")
            source = raw_source.strip()
        raw_real = payload.get("real_llm_executed", False)
        if not isinstance(raw_real, bool):
            raise ValueError("'real_llm_executed' must be a boolean when provided")
        real_llm_executed = raw_real
        raw_known_map = payload.get("known_values_by_doc")
        if raw_known_map is not None:
            if not isinstance(raw_known_map, dict):
                raise ValueError("'known_values_by_doc' must be an object mapping doc_id to list[str]")
            for doc_id, vals in raw_known_map.items():
                if not isinstance(doc_id, str) or not isinstance(vals, list) or not all(
                    isinstance(v, str) for v in vals
                ):
                    raise ValueError(
                        "'known_values_by_doc' must map string doc_id to list of strings"
                    )
                known_by_doc[doc_id] = tuple(vals)
    else:
        raise ValueError("JSON input must be a list of chunks or an object with 'chunks'")

    records: list[ChunkRecord] = []
    for idx, item in enumerate(raw_chunks):
        if not isinstance(item, dict):
            raise ValueError(f"chunks[{idx}] must be an object")
        doc_id = _as_required_str(item, "doc_id", idx)
        chunk_id = _as_required_str(item, "chunk_id", idx)
        text = _as_required_str(item, "text", idx)
        section_raw = item.get("section_type", "unknown")
        if not isinstance(section_raw, str):
            raise ValueError(f"chunks[{idx}].section_type must be a string")
        note_raw = item.get("note", "")
        if not isinstance(note_raw, str):
            raise ValueError(f"chunks[{idx}].note must be a string")
        chunk_known = _as_str_tuple(item.get("known_values"), "known_values", idx)
        merged_known = tuple(dict.fromkeys((*known_by_doc.get(doc_id, ()), *chunk_known)))
        records.append(
            ChunkRecord(
                doc_id=doc_id,
                chunk_id=chunk_id,
                text=text,
                section_type=section_raw,
                chunk_ents=_as_str_tuple(item.get("chunk_ents"), "chunk_ents", idx),
                known_values=merged_known,
                gold_entities=_as_str_tuple(item.get("gold_entities"), "gold_entities", idx),
                gold_relations=_as_str_tuple(item.get("gold_relations"), "gold_relations", idx),
                gold_techniques=_as_str_tuple(item.get("gold_techniques"), "gold_techniques", idx),
                note=note_raw,
            )
        )
    return tuple(records), source, real_llm_executed


def _fmt_loss(loss: ExclusiveLossSummary) -> str:
    """Format an exclusive-loss summary cell as ``lost/total (pct%)``."""
    return f"{loss.exclusive_lost}/{loss.total_gold} ({loss.exclusive_loss_share * 100:.1f}%)"


def _md_cell(value: str) -> str:
    """Escape pipe characters and collapse newlines for safe Markdown table cells."""
    return _WHITESPACE_RE.sub(" ", value).replace("|", "\\|").strip()


def render_markdown_report(result: EvaluationResult) -> str:
    """Render an ``EvaluationResult`` as a Markdown report with comparison table and ledger."""
    lines: list[str] = [
        "## Chunk Signal Filter Comparison (#971)",
        "",
        f"- **Source:** `{result.source}`",
        f"- **Real LLM executed:** `{str(result.real_llm_executed).lower()}`",
        f"- **Min length:** `{result.min_length}` stripped characters",
        f"- **Scorer threshold:** `{result.scorer_threshold}`",
        (
            f"- **Corpus:** `{result.total_docs}` docs, `{result.total_chunks}` chunks, "
            f"`{result.total_gold_entities}` gold entities, "
            f"`{result.total_gold_relations}` gold relations, "
            f"`{result.total_gold_techniques}` gold techniques"
        ),
        "",
        (
            "| Variant | Kept | Skipped | Dropped Share | Extra LLM Calls vs Baseline "
            "| Exclusive Entity Loss | Exclusive Relation Loss | Exclusive Technique Loss |"
        ),
        "|---|--:|--:|--:|--:|--:|--:|--:|",
    ]
    for v in result.variants:
        lines.append(
            f"| `{v.variant}` | {v.kept_chunks}/{v.total_chunks} | {v.skipped_chunks} "
            f"| {v.dropped_chunk_share * 100:.1f}% | {v.extra_llm_calls_vs_baseline:+d} "
            f"| {_fmt_loss(v.entities_loss)} | {_fmt_loss(v.relations_loss)} "
            f"| {_fmt_loss(v.techniques_loss)} |"
        )

    lines.extend(["", "## Discarded-Chunk Ledger", ""])
    for v in result.variants:
        lines.append(f"### `{v.variant}` ({len(v.discarded_ledger)} skipped)")
        lines.append("")
        if not v.discarded_ledger:
            lines.append("No chunks skipped.")
            lines.append("")
            continue
        lines.append(
            "| Doc | Chunk | Section | Chars | Reason | Excl. Entities | Excl. Relations | Excl. Techniques | Preview |"
        )
        lines.append("|---|---|---|--:|---|---|---|---|---|")
        for entry in v.discarded_ledger:
            ex_ent = ", ".join(entry.exclusive_gold_entities) or "—"
            ex_rel = ", ".join(entry.exclusive_gold_relations) or "—"
            ex_ttp = ", ".join(entry.exclusive_gold_techniques) or "—"
            lines.append(
                f"| `{_md_cell(entry.doc_id)}` | `{_md_cell(entry.chunk_id)}` "
                f"| `{_md_cell(entry.section_type)}` | {entry.char_len} "
                f"| `{_md_cell(entry.reason)}` | {_md_cell(ex_ent)} "
                f"| {_md_cell(ex_rel)} | {_md_cell(ex_ttp)} | {_md_cell(entry.preview)} |"
            )
        lines.append("")

    lines.append("## Caveats")
    lines.append("")
    for caveat in result.caveats:
        lines.append(f"- {caveat}")
    lines.append("")
    return "\n".join(lines)
