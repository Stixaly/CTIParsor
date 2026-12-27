# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone evaluation harness for pre-merge alias conflict detection (#1384).

Compares two deterministic arms at constant configuration without modifying
``pipeline/*``, ``api/*``, or production defaults:

1. ``baseline_blind_canonical`` -- merges every pair of names that resolve to
   the same canonical object (matching Stage 4's ``alias_canonical`` behavior
   in ``pipeline/stage4_stix_mapping.py``).
2. ``guarded_alias_conflict_check`` -- detects converging surface forms before
   merge, preserves original surface forms and sentence citations, checks
   equivalence vs distinction/lineage/negated-equivalence cues inside the same
   sentence linking BOTH names, cross-references ``#1389`` French comparison
   signals when available, respects ADR-0132 exportable-alias rules, and
   separates report-local splits from shared-dictionary review candidates.

Design invariants:

- **Sentence-level linkage.** A cue triggers conflict handling only when the
  exact sentence containing that cue also contains BOTH candidate surface
  forms as whole words. Isolated markers are recorded and never trigger a
  conflict decision.
- **Negated equivalence precedes positive equivalence.** Phrasing such as
  ``"is not an alias of"`` is classified as a distinction signal and suppresses
  its embedded positive substring (``"alias of"``).
- **No hardcoded entity-name exceptions.** Decisions depend solely on canonical
  convergence, ATT&CK type-family/ambiguity metadata from ``pipeline.aliases``,
  sentence-level cue evidence, and ADR-0132 rules.
- **Shared dictionary is never mutated.** Even when a scenario flags a
  suspect shared-dictionary entry, ``shared_dictionary_modified`` stays
  ``False`` and the decision recommends either ``local_split`` or
  ``shared_dictionary_review_candidate``.
- **Deterministic replay and STIX ID stability.** Every scenario is replayed
  twice (including reversed entity order) using ``pipeline.stix_ids`` to
  verify decision and STIX ID stability.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pipeline import aliases as pipeline_aliases
from pipeline import stix_ids
from pipeline.evidence_span import sentence_bounds
from pipeline.stage2g_alias_list import extract_alias_comparison_signals

SCHEMA_VERSION = "ctiparsor-alias-conflict-guard-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"

ARM_BASELINE_BLIND = "baseline_blind_canonical"
ARM_GUARDED = "guarded_alias_conflict_check"
ARMS: tuple[str, ...] = (ARM_BASELINE_BLIND, ARM_GUARDED)

DECISION_MERGE_ALLOW = "merge_allow"
DECISION_FLAG_SPLIT = "flag_split"
DECISION_HOLD_FOR_REVIEW = "hold_for_review"
VALID_DECISIONS: tuple[str, ...] = (
    DECISION_MERGE_ALLOW,
    DECISION_FLAG_SPLIT,
    DECISION_HOLD_FOR_REVIEW,
)

MUTATION_NONE = "none"
MUTATION_LOCAL_SPLIT = "local_split"
MUTATION_SHARED_DICT_CANDIDATE = "shared_dictionary_review_candidate"

CUE_KIND_EQUIVALENCE = "equivalence"
CUE_KIND_DISTINCTION = "distinction"
CUE_KIND_LINEAGE = "lineage"
CUE_KIND_NEGATED_EQUIVALENCE = "negated_equivalence"

REASON_SAME_VALUE = "same_value"
REASON_ALIAS_CANONICAL = "alias_canonical"
REASON_NO_CONFLICT = "no_conflict_cue"
REASON_EXPLICIT_EQUIVALENCE = "explicit_equivalence_cue"
REASON_DISTINCTION_CUE = "distinction_or_lineage_cue"
REASON_NEGATED_EQUIVALENCE = "negated_equivalence_cue"
REASON_CONTRADICTORY_CUES = "contradictory_cues"
REASON_AMBIGUOUS_ATTACK_HOMONYM = "ambiguous_attack_homonym"
REASON_CROSS_FAMILY_CONFLICT = "cross_family_type_conflict"
REASON_ADR0132_NOT_EXPORTABLE = "adr0132_non_attack_alias"

MAX_INPUT_BYTES = 10 * 1024 * 1024

# Ordered cue patterns. Negated equivalence is evaluated BEFORE positive
# equivalence so embedded phrases such as "alias of" inside "is not an alias
# of" are suppressed on overlapping character spans.
_NEGATED_EQUIVALENCE_CUES: tuple[tuple[str, str], ...] = (
    ("is not an alias of", CUE_KIND_NEGATED_EQUIVALENCE),
    ("are not aliases of", CUE_KIND_NEGATED_EQUIVALENCE),
    ("not an alias of", CUE_KIND_NEGATED_EQUIVALENCE),
    ("are not aliases", CUE_KIND_NEGATED_EQUIVALENCE),
    ("not the same as", CUE_KIND_NEGATED_EQUIVALENCE),
    ("is not the same as", CUE_KIND_NEGATED_EQUIVALENCE),
    ("is not known as", CUE_KIND_NEGATED_EQUIVALENCE),
    ("not also known as", CUE_KIND_NEGATED_EQUIVALENCE),
    ("should not be merged with", CUE_KIND_NEGATED_EQUIVALENCE),
    ("must not be confused with", CUE_KIND_NEGATED_EQUIVALENCE),
    ("not to be confused with", CUE_KIND_NEGATED_EQUIVALENCE),
    ("n'est pas un alias de", CUE_KIND_NEGATED_EQUIVALENCE),
    ("n'est pas un alias d'", CUE_KIND_NEGATED_EQUIVALENCE),
    ("ne sont pas des alias", CUE_KIND_NEGATED_EQUIVALENCE),
    ("ne pas confondre avec", CUE_KIND_NEGATED_EQUIVALENCE),
)

_DISTINCTION_LINEAGE_CUES: tuple[tuple[str, str], ...] = (
    ("distinct from", CUE_KIND_DISTINCTION),
    ("separate from", CUE_KIND_DISTINCTION),
    ("different from", CUE_KIND_DISTINCTION),
    ("unlike", CUE_KIND_DISTINCTION),
    ("distinct codebase", CUE_KIND_DISTINCTION),
    ("distinct de", CUE_KIND_DISTINCTION),
    ("distinct d'", CUE_KIND_DISTINCTION),
    ("distincte de", CUE_KIND_DISTINCTION),
    ("distincte d'", CUE_KIND_DISTINCTION),
    ("différent de", CUE_KIND_DISTINCTION),
    ("différente de", CUE_KIND_DISTINCTION),
    ("inspired by", CUE_KIND_LINEAGE),
    ("derived from", CUE_KIND_LINEAGE),
    ("based on", CUE_KIND_LINEAGE),
    ("similar to", CUE_KIND_LINEAGE),
    ("modeled after", CUE_KIND_LINEAGE),
    ("modelled after", CUE_KIND_LINEAGE),
    ("variant of", CUE_KIND_LINEAGE),
    ("fork of", CUE_KIND_LINEAGE),
    ("successor to", CUE_KIND_LINEAGE),
    ("predecessor to", CUE_KIND_LINEAGE),
    ("ported from", CUE_KIND_LINEAGE),
    ("reimplementation of", CUE_KIND_LINEAGE),
    ("complete rewrite of", CUE_KIND_LINEAGE),
    ("rewrite of", CUE_KIND_LINEAGE),
    ("inspiré de", CUE_KIND_LINEAGE),
    ("inspiré d'", CUE_KIND_LINEAGE),
    ("inspirée de", CUE_KIND_LINEAGE),
    ("inspirée d'", CUE_KIND_LINEAGE),
    ("dérivé de", CUE_KIND_LINEAGE),
    ("dérivé d'", CUE_KIND_LINEAGE),
    ("dérivée de", CUE_KIND_LINEAGE),
    ("basé sur", CUE_KIND_LINEAGE),
    ("basée sur", CUE_KIND_LINEAGE),
    ("similaire à", CUE_KIND_LINEAGE),
    ("variante de", CUE_KIND_LINEAGE),
    ("successeur de", CUE_KIND_LINEAGE),
)

_EQUIVALENCE_CUES: tuple[tuple[str, str], ...] = (
    ("also known as", CUE_KIND_EQUIVALENCE),
    ("formerly known as", CUE_KIND_EQUIVALENCE),
    ("previously known as", CUE_KIND_EQUIVALENCE),
    ("a.k.a.", CUE_KIND_EQUIVALENCE),
    ("aka", CUE_KIND_EQUIVALENCE),
    ("renamed to", CUE_KIND_EQUIVALENCE),
    ("renamed from", CUE_KIND_EQUIVALENCE),
    ("rebranded as", CUE_KIND_EQUIVALENCE),
    ("known as", CUE_KIND_EQUIVALENCE),
    ("referred to as", CUE_KIND_EQUIVALENCE),
    ("alias for", CUE_KIND_EQUIVALENCE),
    ("alias of", CUE_KIND_EQUIVALENCE),
    ("same as", CUE_KIND_EQUIVALENCE),
    ("également connu sous le nom de", CUE_KIND_EQUIVALENCE),
    ("également connu sous le nom d'", CUE_KIND_EQUIVALENCE),
    ("également connue sous le nom de", CUE_KIND_EQUIVALENCE),
    ("aussi connu sous le nom de", CUE_KIND_EQUIVALENCE),
    ("connu sous le nom de", CUE_KIND_EQUIVALENCE),
    ("également appelé", CUE_KIND_EQUIVALENCE),
    ("aussi appelé", CUE_KIND_EQUIVALENCE),
    ("anciennement connu sous le nom de", CUE_KIND_EQUIVALENCE),
    ("anciennement appelé", CUE_KIND_EQUIVALENCE),
    ("anciennement", CUE_KIND_EQUIVALENCE),
    ("alias de", CUE_KIND_EQUIVALENCE),
)


def _normalize_apostrophes(text: str) -> str:
    """Replace typographic single quotes with ASCII apostrophes preserving length."""
    return text.replace("\u2019", "'").replace("\u2018", "'")


def _build_phrase_pattern(phrase: str) -> re.Pattern[str]:
    """Compile a Unicode whole-word case-insensitive regex for *phrase*."""
    escaped = re.escape(phrase)
    # Use custom word-character lookarounds so trailing apostrophes like "d'"
    # still match cleanly without requiring a trailing word boundary.
    left = r"(?<![^\W_])"
    right = "" if phrase.endswith(("'", ".")) else r"(?![^\W_])"
    return re.compile(f"{left}{escaped}{right}", re.IGNORECASE | re.UNICODE)


_COMPILED_NEGATED: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (label, kind, _build_phrase_pattern(label))
    for label, kind in _NEGATED_EQUIVALENCE_CUES
)
_COMPILED_DISTINCTION: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (label, kind, _build_phrase_pattern(label))
    for label, kind in _DISTINCTION_LINEAGE_CUES
)
_COMPILED_EQUIVALENCE: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (label, kind, _build_phrase_pattern(label))
    for label, kind in _EQUIVALENCE_CUES
)


def _find_surface_spans(text: str, surface: str) -> tuple[tuple[int, int], ...]:
    """Return exact ``(start, end)`` spans where *surface* appears as whole words."""
    if not surface.strip():
        return ()
    pat = _build_phrase_pattern(_normalize_apostrophes(surface.strip()))
    norm_text = _normalize_apostrophes(text)
    return tuple(m.span() for m in pat.finditer(norm_text))


def _spans_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    """Return True when half-open character intervals *a* and *b* overlap."""
    return a[0] < b[1] and b[0] < a[1]


def _require_nonempty_str(value: Any, field_name: str) -> str:
    """Validate and return a non-empty stripped string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _safe_rate(numerator: int, denominator: int) -> float | None:
    """Return rounded ratio or None when *denominator* is zero."""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


@dataclass(frozen=True)
class EntityMentionInput:
    """One extracted entity surface form submitted to Stage 4 alias mapping."""

    surface: str
    stix_type: str
    local_canonical: str | None = None

    def __post_init__(self) -> None:
        """Validate entity surface form and STIX type."""
        _require_nonempty_str(self.surface, "surface")
        _require_nonempty_str(self.stix_type, "stix_type")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this entity mention input to a JSON-safe dictionary."""
        return {
            "surface": self.surface,
            "stix_type": self.stix_type,
            "local_canonical": self.local_canonical,
        }


@dataclass(frozen=True)
class RelationFixture:
    """One relation record used to test endpoint integrity across arms."""

    source_surface: str
    source_stix_type: str
    verb: str
    target_surface: str
    target_stix_type: str
    expected_source_owner: str
    expected_target_owner: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this relation fixture to a JSON-safe dictionary."""
        return {
            "source_surface": self.source_surface,
            "source_stix_type": self.source_stix_type,
            "verb": self.verb,
            "target_surface": self.target_surface,
            "target_stix_type": self.target_stix_type,
            "expected_source_owner": self.expected_source_owner,
            "expected_target_owner": self.expected_target_owner,
        }


@dataclass(frozen=True)
class ExpectedPairLabel:
    """Gold evaluation expectation for one pair of entity surface forms."""

    left_surface: str
    right_surface: str
    stix_type: str
    expected_decision: str
    expected_mutation_scope: str = MUTATION_NONE
    expected_exportable_adr0132: bool | None = None
    expected_isolated_marker_count: int | None = None

    def __post_init__(self) -> None:
        """Validate expected decision label."""
        if self.expected_decision not in VALID_DECISIONS:
            raise ValueError(
                f"Unknown expected_decision {self.expected_decision!r}; "
                f"allowed: {', '.join(VALID_DECISIONS)}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this gold pair label to a JSON-safe dictionary."""
        return {
            "left_surface": self.left_surface,
            "right_surface": self.right_surface,
            "stix_type": self.stix_type,
            "expected_decision": self.expected_decision,
            "expected_mutation_scope": self.expected_mutation_scope,
            "expected_exportable_adr0132": self.expected_exportable_adr0132,
            "expected_isolated_marker_count": self.expected_isolated_marker_count,
        }


@dataclass(frozen=True)
class AliasConflictScenario:
    """One synthetic evaluation scenario with report text, entities, and gold labels."""

    scenario_id: str
    category: str
    description: str
    report_text: str
    entities: tuple[EntityMentionInput, ...]
    expected_pairs: tuple[ExpectedPairLabel, ...] = ()
    relations: tuple[RelationFixture, ...] = ()
    local_alias_map: tuple[tuple[str, str], ...] = ()
    dictionary_entry_suspect: bool = False
    withheld_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Validate scenario metadata and non-empty entity list."""
        _require_nonempty_str(self.scenario_id, "scenario_id")
        _require_nonempty_str(self.category, "category")
        _require_nonempty_str(self.description, "description")
        _require_nonempty_str(self.report_text, "report_text")
        if not self.entities:
            raise ValueError("entities must contain at least one EntityMentionInput.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this evaluation scenario to a JSON-safe dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "description": self.description,
            "report_text": self.report_text,
            "entities": [e.to_dict() for e in self.entities],
            "expected_pairs": [p.to_dict() for p in self.expected_pairs],
            "relations": [r.to_dict() for r in self.relations],
            "local_alias_map": [list(item) for item in self.local_alias_map],
            "dictionary_entry_suspect": self.dictionary_entry_suspect,
            "withheld_names": list(self.withheld_names),
        }


@dataclass(frozen=True)
class CitationSpan:
    """Verbatim sentence citation with character offsets into the original text."""

    surface: str
    start: int
    end: int
    sentence: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this citation span to a JSON-safe dictionary."""
        return {
            "surface": self.surface,
            "start": self.start,
            "end": self.end,
            "sentence": self.sentence,
        }


@dataclass(frozen=True)
class CueEvidence:
    """One equivalence, distinction, lineage, or negated-equivalence cue hit."""

    marker: str
    cue_kind: str
    start: int
    end: int
    sentence_start: int
    sentence_end: int
    sentence: str
    linked_both_names: bool
    stage2g_signal_matched: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize this cue evidence record to a JSON-safe dictionary."""
        return {
            "marker": self.marker,
            "cue_kind": self.cue_kind,
            "start": self.start,
            "end": self.end,
            "sentence_start": self.sentence_start,
            "sentence_end": self.sentence_end,
            "sentence": self.sentence,
            "linked_both_names": self.linked_both_names,
            "stage2g_signal_matched": self.stage2g_signal_matched,
        }


@dataclass(frozen=True)
class ExportedObjectRecord:
    """Exported STIX object identity snapshot for stability and endpoint checks."""

    stix_id: str
    stix_type: str
    name: str
    surface_forms: tuple[str, ...]
    aliases_adr0132: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this exported object record to a JSON-safe dictionary."""
        return {
            "stix_id": self.stix_id,
            "stix_type": self.stix_type,
            "name": self.name,
            "surface_forms": list(self.surface_forms),
            "aliases_adr0132": list(self.aliases_adr0132),
        }


@dataclass(frozen=True)
class PairGuardDecision:
    """Pre-merge convergence record and guard decision for one pair of surfaces."""

    scenario_id: str
    stix_type: str
    left_surface: str
    right_surface: str
    canonical_name: str
    canonical_stix_id: str
    mitre_id: str | None
    merge_reason: str
    baseline_decision: str
    guard_decision: str
    guard_reason: str
    mutation_scope: str
    shared_dictionary_modified: bool
    is_exportable_alias_adr0132: bool
    adr0132_reason: str
    attack_ids_left: tuple[str, ...]
    attack_ids_right: tuple[str, ...]
    left_citations: tuple[CitationSpan, ...]
    right_citations: tuple[CitationSpan, ...]
    linked_cues: tuple[CueEvidence, ...]
    isolated_markers: tuple[CueEvidence, ...]
    resolution_source: str

    def pair_key(self) -> tuple[str, str, str]:
        """Return an order-independent canonical key for this surface pair."""
        a, b = sorted((self.left_surface.lower(), self.right_surface.lower()))
        return (self.stix_type, a, b)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this pair guard decision to a JSON-safe dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "stix_type": self.stix_type,
            "left_surface": self.left_surface,
            "right_surface": self.right_surface,
            "canonical_name": self.canonical_name,
            "canonical_stix_id": self.canonical_stix_id,
            "mitre_id": self.mitre_id,
            "merge_reason": self.merge_reason,
            "baseline_decision": self.baseline_decision,
            "guard_decision": self.guard_decision,
            "guard_reason": self.guard_reason,
            "mutation_scope": self.mutation_scope,
            "shared_dictionary_modified": self.shared_dictionary_modified,
            "is_exportable_alias_adr0132": self.is_exportable_alias_adr0132,
            "adr0132_reason": self.adr0132_reason,
            "attack_ids_left": list(self.attack_ids_left),
            "attack_ids_right": list(self.attack_ids_right),
            "left_citations": [c.to_dict() for c in self.left_citations],
            "right_citations": [c.to_dict() for c in self.right_citations],
            "linked_cues": [c.to_dict() for c in self.linked_cues],
            "isolated_markers": [c.to_dict() for c in self.isolated_markers],
            "resolution_source": self.resolution_source,
        }


@dataclass(frozen=True)
class RelationIntegrityOutcome:
    """Endpoint integrity outcome for one relation under one evaluation arm."""

    arm: str
    source_surface: str
    target_surface: str
    verb: str
    resolved_source_id: str | None
    resolved_target_id: str | None
    resolved_source_name: str | None
    resolved_target_name: str | None
    endpoints_present: bool
    owner_preserved: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this relation integrity outcome to a JSON-safe dictionary."""
        return {
            "arm": self.arm,
            "source_surface": self.source_surface,
            "target_surface": self.target_surface,
            "verb": self.verb,
            "resolved_source_id": self.resolved_source_id,
            "resolved_target_id": self.resolved_target_id,
            "resolved_source_name": self.resolved_source_name,
            "resolved_target_name": self.resolved_target_name,
            "endpoints_present": self.endpoints_present,
            "owner_preserved": self.owner_preserved,
        }


@dataclass(frozen=True)
class ScenarioEvalResult:
    """Evaluation outcome for one scenario across both arms and replay checks."""

    scenario_id: str
    category: str
    description: str
    duplicate_exact_merges: int
    unexpected_duplicate_stix_ids_baseline: int
    unexpected_duplicate_stix_ids_guard: int
    pair_decisions: tuple[PairGuardDecision, ...]
    exported_objects_baseline: tuple[ExportedObjectRecord, ...]
    exported_objects_guard: tuple[ExportedObjectRecord, ...]
    relation_outcomes_baseline: tuple[RelationIntegrityOutcome, ...]
    relation_outcomes_guard: tuple[RelationIntegrityOutcome, ...]
    replay_decisions_match: bool
    replay_stix_ids_match: bool
    reverse_order_decisions_match: bool
    reverse_order_stix_ids_match: bool
    stix_id_digest: str
    stage2g_signal_count: int
    gold_checks_passed: int
    gold_checks_total: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario evaluation result to a JSON-safe dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "description": self.description,
            "duplicate_exact_merges": self.duplicate_exact_merges,
            "unexpected_duplicate_stix_ids_baseline": self.unexpected_duplicate_stix_ids_baseline,
            "unexpected_duplicate_stix_ids_guard": self.unexpected_duplicate_stix_ids_guard,
            "pair_decisions": [p.to_dict() for p in self.pair_decisions],
            "exported_objects_baseline": [o.to_dict() for o in self.exported_objects_baseline],
            "exported_objects_guard": [o.to_dict() for o in self.exported_objects_guard],
            "relation_outcomes_baseline": [r.to_dict() for r in self.relation_outcomes_baseline],
            "relation_outcomes_guard": [r.to_dict() for r in self.relation_outcomes_guard],
            "replay_decisions_match": self.replay_decisions_match,
            "replay_stix_ids_match": self.replay_stix_ids_match,
            "reverse_order_decisions_match": self.reverse_order_decisions_match,
            "reverse_order_stix_ids_match": self.reverse_order_stix_ids_match,
            "stix_id_digest": self.stix_id_digest,
            "stage2g_signal_count": self.stage2g_signal_count,
            "gold_checks_passed": self.gold_checks_passed,
            "gold_checks_total": self.gold_checks_total,
        }


@dataclass(frozen=True)
class ConfusionBreakdown:
    """Binary confusion breakdown for conflict-guard decisions vs gold expectations."""

    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    exact_3class_matches: int
    total_labeled_pairs: int

    @property
    def precision(self) -> float | None:
        """Precision on non-merge (split/hold) conflict decisions."""
        return _safe_rate(self.true_positives, self.true_positives + self.false_positives)

    @property
    def recall(self) -> float | None:
        """Recall on gold non-merge (split/hold) conflict pairs."""
        return _safe_rate(self.true_positives, self.true_positives + self.false_negatives)

    @property
    def exact_3class_accuracy(self) -> float | None:
        """Fraction of labeled pairs matching exact 3-class decision labels."""
        return _safe_rate(self.exact_3class_matches, self.total_labeled_pairs)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this confusion breakdown to a JSON-safe dictionary."""
        return {
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
            "precision": self.precision,
            "recall": self.recall,
            "exact_3class_matches": self.exact_3class_matches,
            "total_labeled_pairs": self.total_labeled_pairs,
            "exact_3class_accuracy": self.exact_3class_accuracy,
        }


@dataclass(frozen=True)
class AggregateMetrics:
    """Aggregate metrics across all evaluated alias-conflict scenarios."""

    scenario_count: int
    total_converging_pairs: int
    baseline_auto_merges: int
    baseline_improper_merges: int
    guard_auto_merges: int
    guard_flag_splits: int
    guard_holds_for_review: int
    avoided_improper_merges: int
    unjustified_splits: int
    review_load_count: int
    review_load_rate: float | None
    duplicate_exact_merges: int
    unexpected_duplicate_stix_ids_baseline: int
    unexpected_duplicate_stix_ids_guard: int
    baseline_relation_integrity_rate: float | None
    guard_relation_integrity_rate: float | None
    replay_determinism_rate: float | None
    reverse_order_determinism_rate: float | None
    stix_id_stability_rate: float | None
    shared_dictionary_mutations: int
    gold_checks_passed: int
    gold_checks_total: int
    confusion: ConfusionBreakdown

    def to_dict(self) -> dict[str, Any]:
        """Serialize these aggregate evaluation metrics to a JSON-safe dictionary."""
        return {
            "scenario_count": self.scenario_count,
            "total_converging_pairs": self.total_converging_pairs,
            "baseline_auto_merges": self.baseline_auto_merges,
            "baseline_improper_merges": self.baseline_improper_merges,
            "guard_auto_merges": self.guard_auto_merges,
            "guard_flag_splits": self.guard_flag_splits,
            "guard_holds_for_review": self.guard_holds_for_review,
            "avoided_improper_merges": self.avoided_improper_merges,
            "unjustified_splits": self.unjustified_splits,
            "review_load_count": self.review_load_count,
            "review_load_rate": self.review_load_rate,
            "duplicate_exact_merges": self.duplicate_exact_merges,
            "unexpected_duplicate_stix_ids_baseline": self.unexpected_duplicate_stix_ids_baseline,
            "unexpected_duplicate_stix_ids_guard": self.unexpected_duplicate_stix_ids_guard,
            "baseline_relation_integrity_rate": self.baseline_relation_integrity_rate,
            "guard_relation_integrity_rate": self.guard_relation_integrity_rate,
            "replay_determinism_rate": self.replay_determinism_rate,
            "reverse_order_determinism_rate": self.reverse_order_determinism_rate,
            "stix_id_stability_rate": self.stix_id_stability_rate,
            "shared_dictionary_mutations": self.shared_dictionary_mutations,
            "gold_checks_passed": self.gold_checks_passed,
            "gold_checks_total": self.gold_checks_total,
            "confusion": self.confusion.to_dict(),
        }


@dataclass(frozen=True)
class AliasConflictEvalResult:
    """Top-level evaluation result returned by the alias conflict guard harness."""

    schema_version: str
    source: str
    real_llm_executed: bool
    live_pipeline_modified: bool
    aggregates: AggregateMetrics
    scenarios: tuple[ScenarioEvalResult, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation result to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "live_pipeline_modified": self.live_pipeline_modified,
            "aggregates": self.aggregates.to_dict(),
            "scenarios": [s.to_dict() for s in self.scenarios],
            "limitations": list(self.limitations),
        }


def _safe_named_stix_id(stix_type: str, name: str) -> str:
    """Compute a deterministic OpenCTI-compatible STIX ID via ``pipeline.stix_ids``."""
    return stix_ids.named_object_id(stix_type, name)


def _resolve_entity(
    mention: EntityMentionInput,
    local_alias_lookup: Mapping[str, str],
) -> tuple[str, str | None, str]:
    """Resolve ``(canonical_name, mitre_id, resolution_source)`` for one mention."""
    if mention.local_canonical is not None and mention.local_canonical.strip():
        return mention.local_canonical.strip(), None, "local_alias_map"

    local_hit = local_alias_lookup.get(mention.surface.lower().strip())
    if local_hit is not None:
        return local_hit, None, "local_alias_map"

    mid = pipeline_aliases.mitre_id_for(mention.surface, mention.stix_type)
    canon = pipeline_aliases.canonical_name(mention.surface, mention.stix_type)
    if mid is not None:
        return canon, mid, "attack_gazetteer"
    return canon, None, "identity"


def _collect_citations(text: str, surface: str, bounds: Sequence[tuple[int, int]]) -> tuple[CitationSpan, ...]:
    """Collect verbatim sentence citations containing *surface* as whole words."""
    citations: list[CitationSpan] = []
    for sent_start, sent_end in bounds:
        sentence = text[sent_start:sent_end].strip()
        if not sentence:
            continue
        raw_sent = text[sent_start:sent_end]
        for rel_start, rel_end in _find_surface_spans(raw_sent, surface):
            citations.append(
                CitationSpan(
                    surface=raw_sent[rel_start:rel_end],
                    start=sent_start + rel_start,
                    end=sent_start + rel_end,
                    sentence=sentence,
                )
            )
    return tuple(citations)


def _scan_sentence_cues(
    text: str,
    left_surface: str,
    right_surface: str,
    bounds: Sequence[tuple[int, int]],
    stage2g_spans: Sequence[tuple[int, int, str, str]],
) -> tuple[tuple[CueEvidence, ...], tuple[CueEvidence, ...]]:
    """Scan sentences for equivalence vs distinction/lineage/negated cues.

    Returns ``(linked_cues, isolated_markers)``. A cue belongs to
    ``linked_cues`` strictly when BOTH *left_surface* and *right_surface*
    appear as whole words in the same sentence.
    """
    linked: list[CueEvidence] = []
    isolated: list[CueEvidence] = []
    left_lower = left_surface.lower().strip()
    right_lower = right_surface.lower().strip()

    for sent_start, sent_end in bounds:
        raw_sent = text[sent_start:sent_end]
        norm_sent = _normalize_apostrophes(raw_sent)
        sent_stripped = raw_sent.strip()
        if not sent_stripped:
            continue

        left_hits = _find_surface_spans(raw_sent, left_surface)
        right_hits = _find_surface_spans(raw_sent, right_surface)
        links_both = bool(left_hits and right_hits)

        claimed_spans: list[tuple[int, int]] = []
        sent_cues: list[tuple[str, str, int, int]] = []

        # Negated equivalence first so it suppresses embedded positive phrases.
        for label, kind, pattern in _COMPILED_NEGATED:
            for match in pattern.finditer(norm_sent):
                span = match.span()
                if any(_spans_overlap(span, prev) for prev in claimed_spans):
                    continue
                claimed_spans.append(span)
                sent_cues.append((label, kind, span[0], span[1]))

        for label, kind, pattern in _COMPILED_DISTINCTION:
            for match in pattern.finditer(norm_sent):
                span = match.span()
                if any(_spans_overlap(span, prev) for prev in claimed_spans):
                    continue
                claimed_spans.append(span)
                sent_cues.append((label, kind, span[0], span[1]))

        for label, kind, pattern in _COMPILED_EQUIVALENCE:
            for match in pattern.finditer(norm_sent):
                span = match.span()
                if any(_spans_overlap(span, prev) for prev in claimed_spans):
                    continue
                claimed_spans.append(span)
                sent_cues.append((label, kind, span[0], span[1]))

        for label, kind, rel_start, rel_end in sorted(sent_cues, key=lambda item: (item[2], item[3])):
            abs_start = sent_start + rel_start
            abs_end = sent_start + rel_end
            matched_stage2g = False
            if kind in {CUE_KIND_DISTINCTION, CUE_KIND_LINEAGE}:
                for s_start, s_end, anchor, related in stage2g_spans:
                    if _spans_overlap((abs_start, abs_end), (s_start, s_end)) or (
                        _spans_overlap((sent_start, sent_end), (s_start, s_end))
                        and {anchor.lower(), related.lower()} == {left_lower, right_lower}
                    ):
                        matched_stage2g = True
                        break

            evidence = CueEvidence(
                marker=label,
                cue_kind=kind,
                start=abs_start,
                end=abs_end,
                sentence_start=sent_start,
                sentence_end=sent_end,
                sentence=sent_stripped,
                linked_both_names=links_both,
                stage2g_signal_matched=matched_stage2g,
            )
            if links_both:
                linked.append(evidence)
            else:
                isolated.append(evidence)

    return tuple(linked), tuple(isolated)


def _check_adr0132_exportable(
    left_surface: str,
    right_surface: str,
    stix_type: str,
    attack_ids_left: tuple[str, ...],
    attack_ids_right: tuple[str, ...],
    withheld_lower: frozenset[str],
    guard_decision: str,
) -> tuple[bool, str]:
    """Evaluate whether a pair's alias relationship is exportable under ADR-0132."""
    if left_surface.lower() in withheld_lower or right_surface.lower() in withheld_lower:
        return False, "withheld_or_denied"
    if guard_decision != DECISION_MERGE_ALLOW:
        return False, f"blocked_by_guard:{guard_decision}"
    if len(attack_ids_left) > 1 or len(attack_ids_right) > 1:
        return False, "ambiguous_attack_id"
    if not attack_ids_left or not attack_ids_right:
        return False, "not_in_attack"
    if attack_ids_left != attack_ids_right:
        return False, "different_attack_ids"
    if pipeline_aliases.type_conflict(left_surface, stix_type) or pipeline_aliases.type_conflict(
        right_surface, stix_type
    ):
        return False, "cross_family_type_conflict"
    return True, "single_shared_attack_id"


def _evaluate_pair_guard(
    scenario: AliasConflictScenario,
    stix_type: str,
    left_surface: str,
    right_surface: str,
    canon: str,
    mitre_id: str | None,
    resolution_source: str,
    bounds: Sequence[tuple[int, int]],
    stage2g_spans: Sequence[tuple[int, int, str, str]],
    withheld_lower: frozenset[str],
) -> PairGuardDecision:
    """Compute the conflict-guard decision for one converging pair of surfaces."""
    # Canonical ordering keeps decisions identical under reversed entity order.
    ordered_left, ordered_right = sorted((left_surface, right_surface), key=lambda s: (s.lower(), s))
    canon_id = _safe_named_stix_id(stix_type, canon)
    left_citations = _collect_citations(scenario.report_text, ordered_left, bounds)
    right_citations = _collect_citations(scenario.report_text, ordered_right, bounds)
    linked_cues, isolated_markers = _scan_sentence_cues(
        scenario.report_text,
        ordered_left,
        ordered_right,
        bounds,
        stage2g_spans,
    )

    ids_left = tuple(sorted(pipeline_aliases.attack_ids_for_surface(ordered_left)))
    ids_right = tuple(sorted(pipeline_aliases.attack_ids_for_surface(ordered_right)))
    type_conflicts = (
        pipeline_aliases.type_conflict(ordered_left, stix_type)
        or pipeline_aliases.type_conflict(ordered_right, stix_type)
    )

    has_equiv = any(c.cue_kind == CUE_KIND_EQUIVALENCE for c in linked_cues)
    has_negated = any(c.cue_kind == CUE_KIND_NEGATED_EQUIVALENCE for c in linked_cues)
    has_distinction = any(
        c.cue_kind in {CUE_KIND_DISTINCTION, CUE_KIND_LINEAGE} for c in linked_cues
    )

    has_ambiguous_homonym = len(ids_left) > 1 or len(ids_right) > 1
    mutation_scope = MUTATION_NONE

    if has_equiv and (has_negated or has_distinction):
        decision = DECISION_HOLD_FOR_REVIEW
        reason = REASON_CONTRADICTORY_CUES
        mutation_scope = (
            MUTATION_SHARED_DICT_CANDIDATE if scenario.dictionary_entry_suspect else MUTATION_LOCAL_SPLIT
        )
    elif has_ambiguous_homonym:
        decision = DECISION_HOLD_FOR_REVIEW
        reason = REASON_AMBIGUOUS_ATTACK_HOMONYM
        mutation_scope = (
            MUTATION_SHARED_DICT_CANDIDATE if scenario.dictionary_entry_suspect else MUTATION_LOCAL_SPLIT
        )
    elif type_conflicts:
        decision = DECISION_HOLD_FOR_REVIEW
        reason = REASON_CROSS_FAMILY_CONFLICT
        mutation_scope = MUTATION_LOCAL_SPLIT
    elif has_negated:
        decision = DECISION_FLAG_SPLIT
        reason = REASON_NEGATED_EQUIVALENCE
        mutation_scope = (
            MUTATION_SHARED_DICT_CANDIDATE if scenario.dictionary_entry_suspect else MUTATION_LOCAL_SPLIT
        )
    elif has_distinction:
        decision = DECISION_FLAG_SPLIT
        reason = REASON_DISTINCTION_CUE
        mutation_scope = (
            MUTATION_SHARED_DICT_CANDIDATE if scenario.dictionary_entry_suspect else MUTATION_LOCAL_SPLIT
        )
    elif has_equiv:
        decision = DECISION_MERGE_ALLOW
        reason = REASON_EXPLICIT_EQUIVALENCE
    else:
        decision = DECISION_MERGE_ALLOW
        reason = REASON_NO_CONFLICT

    exportable, adr_reason = _check_adr0132_exportable(
        ordered_left,
        ordered_right,
        stix_type,
        ids_left,
        ids_right,
        withheld_lower,
        decision,
    )

    merge_reason = (
        REASON_SAME_VALUE
        if canon.lower() == ordered_left.lower() and canon.lower() == ordered_right.lower()
        else REASON_ALIAS_CANONICAL
    )

    return PairGuardDecision(
        scenario_id=scenario.scenario_id,
        stix_type=stix_type,
        left_surface=ordered_left,
        right_surface=ordered_right,
        canonical_name=canon,
        canonical_stix_id=canon_id,
        mitre_id=mitre_id,
        merge_reason=merge_reason,
        baseline_decision=DECISION_MERGE_ALLOW,
        guard_decision=decision,
        guard_reason=reason,
        mutation_scope=mutation_scope,
        shared_dictionary_modified=False,
        is_exportable_alias_adr0132=exportable,
        adr0132_reason=adr_reason,
        attack_ids_left=ids_left,
        attack_ids_right=ids_right,
        left_citations=left_citations,
        right_citations=right_citations,
        linked_cues=linked_cues,
        isolated_markers=isolated_markers,
        resolution_source=resolution_source,
    )


def _export_objects(
    unique_surfaces: Sequence[tuple[str, str, str, str | None]],
    split_surfaces: Mapping[tuple[str, str], str],
    pair_decisions: Sequence[PairGuardDecision],
    allow_merges: bool,
) -> tuple[tuple[ExportedObjectRecord, ...], dict[tuple[str, str], ExportedObjectRecord], int]:
    """Build deterministic exported object records and surface-to-object index.

    Returns ``(objects, surface_map, unexpected_duplicate_stix_id_count)``.
    """
    grouped: dict[str, dict[str, Any]] = {}
    surface_map: dict[tuple[str, str], ExportedObjectRecord] = {}
    exportable_aliases: dict[str, set[str]] = {}

    if allow_merges:
        for pd in pair_decisions:
            if pd.is_exportable_alias_adr0132:
                exportable_aliases.setdefault(pd.canonical_stix_id, set()).update(
                    {pd.left_surface, pd.right_surface}
                )

    for surface, stix_type, canon, _mid in sorted(
        unique_surfaces, key=lambda item: (item[1], item[0].lower(), item[0])
    ):
        key = (stix_type, surface.lower())
        if not allow_merges:
            obj_name = canon
        else:
            obj_name = split_surfaces.get(key, canon)
        obj_id = _safe_named_stix_id(stix_type, obj_name)
        entry = grouped.setdefault(
            obj_id,
            {
                "stix_id": obj_id,
                "stix_type": stix_type,
                "name": obj_name,
                "surfaces": set(),
                "aliases": set(),
            },
        )
        entry["surfaces"].add(surface)
        for alias_name in exportable_aliases.get(obj_id, set()):
            if alias_name.lower() != obj_name.lower():
                entry["aliases"].add(alias_name)

    records: list[ExportedObjectRecord] = []
    seen_ids: set[str] = set()
    dup_ids = 0
    for obj_id in sorted(grouped):
        if obj_id in seen_ids:
            dup_ids += 1
        seen_ids.add(obj_id)
        entry = grouped[obj_id]
        rec = ExportedObjectRecord(
            stix_id=entry["stix_id"],
            stix_type=entry["stix_type"],
            name=entry["name"],
            surface_forms=tuple(sorted(entry["surfaces"], key=lambda s: (s.lower(), s))),
            aliases_adr0132=tuple(sorted(entry["aliases"], key=lambda s: (s.lower(), s))),
        )
        records.append(rec)
        for surf in rec.surface_forms:
            surface_map[(rec.stix_type, surf.lower())] = rec

    return tuple(records), surface_map, dup_ids


def _check_relations(
    arm: str,
    relations: Sequence[RelationFixture],
    surface_map: Mapping[tuple[str, str], ExportedObjectRecord],
    expected_ids: Mapping[tuple[str, str], str],
) -> tuple[RelationIntegrityOutcome, ...]:
    """Verify relation endpoint existence and owner integrity for one arm."""
    outcomes: list[RelationIntegrityOutcome] = []
    for rel in relations:
        src_obj = surface_map.get((rel.source_stix_type, rel.source_surface.lower()))
        tgt_obj = surface_map.get((rel.target_stix_type, rel.target_surface.lower()))
        exp_src_id = expected_ids.get((rel.source_stix_type, rel.expected_source_owner.lower()))
        exp_tgt_id = expected_ids.get((rel.target_stix_type, rel.expected_target_owner.lower()))
        present = src_obj is not None and tgt_obj is not None
        owner_ok = (
            present
            and src_obj is not None
            and tgt_obj is not None
            and src_obj.stix_id == exp_src_id
            and tgt_obj.stix_id == exp_tgt_id
        )
        outcomes.append(
            RelationIntegrityOutcome(
                arm=arm,
                source_surface=rel.source_surface,
                target_surface=rel.target_surface,
                verb=rel.verb,
                resolved_source_id=src_obj.stix_id if src_obj is not None else None,
                resolved_target_id=tgt_obj.stix_id if tgt_obj is not None else None,
                resolved_source_name=src_obj.name if src_obj is not None else None,
                resolved_target_name=tgt_obj.name if tgt_obj is not None else None,
                endpoints_present=present,
                owner_preserved=owner_ok,
            )
        )
    return tuple(outcomes)


def _run_scenario_once(
    scenario: AliasConflictScenario,
    entities: Sequence[EntityMentionInput],
) -> tuple[
    int,
    tuple[PairGuardDecision, ...],
    tuple[ExportedObjectRecord, ...],
    tuple[ExportedObjectRecord, ...],
    tuple[RelationIntegrityOutcome, ...],
    tuple[RelationIntegrityOutcome, ...],
    int,
    int,
    int,
]:
    """Run one deterministic pass of both arms on *scenario* with *entities* order."""
    local_alias_lookup = {k.lower().strip(): v.strip() for k, v in scenario.local_alias_map}
    withheld_lower = frozenset(name.lower().strip() for name in scenario.withheld_names if name.strip())
    bounds = sentence_bounds(scenario.report_text)

    stage2g_signals = extract_alias_comparison_signals(scenario.report_text)
    stage2g_spans = tuple(
        (sig.start, sig.end, sig.anchor, sig.related_name) for sig in stage2g_signals
    )

    # Deduplicate exact case-insensitive (stix_type, surface) duplicates first.
    # Sort inputs canonically so exact-duplicate representative casing never
    # depends on mention arrival order.
    seen_exact: set[tuple[str, str]] = set()
    unique_resolved: list[tuple[str, str, str, str | None, str]] = []
    exact_dups = 0
    for mention in sorted(
        entities, key=lambda m: (m.stix_type, m.surface.lower().strip(), m.surface.strip())
    ):
        ekey = (mention.stix_type, mention.surface.lower().strip())
        if ekey in seen_exact:
            exact_dups += 1
            continue
        seen_exact.add(ekey)
        canon, mid, source = _resolve_entity(mention, local_alias_lookup)
        unique_resolved.append((mention.surface.strip(), mention.stix_type, canon, mid, source))

    # Group distinct surface forms converging onto the same canonical object.
    by_canonical: dict[tuple[str, str], list[tuple[str, str, str, str | None, str]]] = {}
    for entry in unique_resolved:
        ckey = (entry[1], entry[2].lower())
        by_canonical.setdefault(ckey, []).append(entry)

    decisions: list[PairGuardDecision] = []
    split_surfaces: dict[tuple[str, str], str] = {}
    for (stix_type, _canon_lower), group in sorted(by_canonical.items()):
        if len(group) < 2:
            continue
        group_sorted = sorted(group, key=lambda item: (item[0].lower(), item[0]))
        for i in range(len(group_sorted)):
            for j in range(i + 1, len(group_sorted)):
                left = group_sorted[i]
                right = group_sorted[j]
                canon = left[2]
                mid = left[3] or right[3]
                res_source = (
                    "attack_gazetteer"
                    if "attack_gazetteer" in {left[4], right[4]}
                    else left[4]
                )
                pd = _evaluate_pair_guard(
                    scenario=scenario,
                    stix_type=stix_type,
                    left_surface=left[0],
                    right_surface=right[0],
                    canon=canon,
                    mitre_id=mid,
                    resolution_source=res_source,
                    bounds=bounds,
                    stage2g_spans=stage2g_spans,
                    withheld_lower=withheld_lower,
                )
                decisions.append(pd)
                if pd.guard_decision != DECISION_MERGE_ALLOW:
                    # Keep original surface forms separate instead of collapsing onto canon.
                    split_surfaces[(stix_type, pd.left_surface.lower())] = pd.left_surface
                    split_surfaces[(stix_type, pd.right_surface.lower())] = pd.right_surface

    decisions.sort(key=lambda d: d.pair_key())
    unique_4 = tuple((s, t, c, m) for s, t, c, m, _ in unique_resolved)

    objs_base, map_base, dup_base = _export_objects(
        unique_4, split_surfaces={}, pair_decisions=decisions, allow_merges=False
    )
    objs_guard, map_guard, dup_guard = _export_objects(
        unique_4, split_surfaces=split_surfaces, pair_decisions=decisions, allow_merges=True
    )

    expected_ids: dict[tuple[str, str], str] = {}
    for rel in scenario.relations:
        for stype, owner in (
            (rel.source_stix_type, rel.expected_source_owner),
            (rel.target_stix_type, rel.expected_target_owner),
        ):
            expected_ids[(stype, owner.lower())] = _safe_named_stix_id(stype, owner)

    rel_base = _check_relations(ARM_BASELINE_BLIND, scenario.relations, map_base, expected_ids)
    rel_guard = _check_relations(ARM_GUARDED, scenario.relations, map_guard, expected_ids)

    return (
        exact_dups,
        tuple(decisions),
        objs_base,
        objs_guard,
        rel_base,
        rel_guard,
        dup_base,
        dup_guard,
        len(stage2g_signals),
    )


def _decision_signature(decisions: Sequence[PairGuardDecision]) -> tuple[tuple[str, ...], ...]:
    """Build a canonical hashable decision signature for replay determinism checks."""
    return tuple(
        (
            d.stix_type,
            d.left_surface,
            d.right_surface,
            d.guard_decision,
            d.guard_reason,
            d.mutation_scope,
            str(d.is_exportable_alias_adr0132),
        )
        for d in decisions
    )


def _stix_id_signature(objects: Sequence[ExportedObjectRecord]) -> tuple[tuple[str, str, str], ...]:
    """Build a canonical STIX ID signature across exported objects."""
    return tuple((o.stix_id, o.stix_type, o.name) for o in objects)


def _digest_stix_ids(signature: tuple[tuple[str, str, str], ...]) -> str:
    """Return a short deterministic SHA-256 digest of exported STIX IDs."""
    payload = json.dumps(signature, sort_keys=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def evaluate_scenario(scenario: AliasConflictScenario) -> ScenarioEvalResult:
    """Evaluate one scenario with both arms, replay check, and reversed-order check."""
    (
        exact_dups,
        decisions,
        objs_base,
        objs_guard,
        rel_base,
        rel_guard,
        dup_base,
        dup_guard,
        stage2g_count,
    ) = _run_scenario_once(scenario, scenario.entities)

    _, replay_decisions, _, replay_objs_guard, *_ = _run_scenario_once(scenario, scenario.entities)
    _, rev_decisions, _, rev_objs_guard, *_ = _run_scenario_once(
        scenario, tuple(reversed(scenario.entities))
    )

    sig_dec = _decision_signature(decisions)
    sig_ids = _stix_id_signature(objs_guard)
    replay_dec_ok = sig_dec == _decision_signature(replay_decisions)
    replay_ids_ok = sig_ids == _stix_id_signature(replay_objs_guard)
    rev_dec_ok = sig_dec == _decision_signature(rev_decisions)
    rev_ids_ok = sig_ids == _stix_id_signature(rev_objs_guard)

    by_pair = {pd.pair_key(): pd for pd in decisions}
    checks_total = 0
    checks_passed = 0
    for exp in scenario.expected_pairs:
        a, b = sorted((exp.left_surface.lower(), exp.right_surface.lower()))
        pd = by_pair.get((exp.stix_type, a, b))
        checks_total += 1
        if pd is None:
            continue
        ok = pd.guard_decision == exp.expected_decision
        if ok and pd.mutation_scope != exp.expected_mutation_scope:
            ok = False
        if ok and exp.expected_exportable_adr0132 is not None:
            ok = pd.is_exportable_alias_adr0132 == exp.expected_exportable_adr0132
        if ok and exp.expected_isolated_marker_count is not None:
            ok = len(pd.isolated_markers) == exp.expected_isolated_marker_count
        if ok:
            checks_passed += 1

    return ScenarioEvalResult(
        scenario_id=scenario.scenario_id,
        category=scenario.category,
        description=scenario.description,
        duplicate_exact_merges=exact_dups,
        unexpected_duplicate_stix_ids_baseline=dup_base,
        unexpected_duplicate_stix_ids_guard=dup_guard,
        pair_decisions=decisions,
        exported_objects_baseline=objs_base,
        exported_objects_guard=objs_guard,
        relation_outcomes_baseline=rel_base,
        relation_outcomes_guard=rel_guard,
        replay_decisions_match=replay_dec_ok,
        replay_stix_ids_match=replay_ids_ok,
        reverse_order_decisions_match=rev_dec_ok,
        reverse_order_stix_ids_match=rev_ids_ok,
        stix_id_digest=_digest_stix_ids(sig_ids),
        stage2g_signal_count=stage2g_count,
        gold_checks_passed=checks_passed,
        gold_checks_total=checks_total,
    )


def evaluate_alias_conflict_guard(
    scenarios: Sequence[AliasConflictScenario],
    *,
    source: str = EVALUATION_SOURCE,
) -> AliasConflictEvalResult:
    """Evaluate all *scenarios* and compute aggregate metrics and confusion counts."""
    if not scenarios:
        raise ValueError("scenarios must contain at least one AliasConflictScenario.")

    results = tuple(evaluate_scenario(s) for s in scenarios)
    gold_by_key: dict[tuple[str, str, str, str], ExpectedPairLabel] = {}
    for scen in scenarios:
        for exp in scen.expected_pairs:
            a, b = sorted((exp.left_surface.lower(), exp.right_surface.lower()))
            gold_by_key[(scen.scenario_id, exp.stix_type, a, b)] = exp

    total_pairs = 0
    baseline_improper = 0
    guard_auto_merges = 0
    guard_flag_splits = 0
    guard_holds = 0
    avoided_improper = 0
    unjustified_splits = 0
    tp = fp = fn = tn = 0
    exact_3class = 0
    labeled_count = 0
    shared_dict_mutations = 0
    dup_exact = 0
    dup_ids_base = 0
    dup_ids_guard = 0
    rel_base_total = rel_base_ok = 0
    rel_guard_total = rel_guard_ok = 0
    checks_passed = checks_total = 0

    for res in results:
        dup_exact += res.duplicate_exact_merges
        dup_ids_base += res.unexpected_duplicate_stix_ids_baseline
        dup_ids_guard += res.unexpected_duplicate_stix_ids_guard
        checks_passed += res.gold_checks_passed
        checks_total += res.gold_checks_total

        for rb in res.relation_outcomes_baseline:
            rel_base_total += 1
            if rb.owner_preserved:
                rel_base_ok += 1
        for rg in res.relation_outcomes_guard:
            rel_guard_total += 1
            if rg.owner_preserved:
                rel_guard_ok += 1

        for pd in res.pair_decisions:
            total_pairs += 1
            if pd.shared_dictionary_modified:
                shared_dict_mutations += 1
            if pd.guard_decision == DECISION_MERGE_ALLOW:
                guard_auto_merges += 1
            elif pd.guard_decision == DECISION_FLAG_SPLIT:
                guard_flag_splits += 1
            elif pd.guard_decision == DECISION_HOLD_FOR_REVIEW:
                guard_holds += 1

            gkey = (res.scenario_id, *pd.pair_key())
            gold_label = gold_by_key.get(gkey)
            if gold_label is None:
                continue
            labeled_count += 1
            gold_non_merge = gold_label.expected_decision != DECISION_MERGE_ALLOW
            pred_non_merge = pd.guard_decision != DECISION_MERGE_ALLOW

            if pd.guard_decision == gold_label.expected_decision:
                exact_3class += 1

            if gold_non_merge:
                baseline_improper += 1
                if pred_non_merge:
                    tp += 1
                    avoided_improper += 1
                else:
                    fn += 1
            else:
                if pred_non_merge:
                    fp += 1
                    unjustified_splits += 1
                else:
                    tn += 1

    review_load = guard_flag_splits + guard_holds
    replay_ok = sum(1 for r in results if r.replay_decisions_match)
    rev_ok = sum(1 for r in results if r.reverse_order_decisions_match)
    id_ok = sum(1 for r in results if r.replay_stix_ids_match and r.reverse_order_stix_ids_match)

    aggregates = AggregateMetrics(
        scenario_count=len(results),
        total_converging_pairs=total_pairs,
        baseline_auto_merges=total_pairs,
        baseline_improper_merges=baseline_improper,
        guard_auto_merges=guard_auto_merges,
        guard_flag_splits=guard_flag_splits,
        guard_holds_for_review=guard_holds,
        avoided_improper_merges=avoided_improper,
        unjustified_splits=unjustified_splits,
        review_load_count=review_load,
        review_load_rate=_safe_rate(review_load, total_pairs),
        duplicate_exact_merges=dup_exact,
        unexpected_duplicate_stix_ids_baseline=dup_ids_base,
        unexpected_duplicate_stix_ids_guard=dup_ids_guard,
        baseline_relation_integrity_rate=_safe_rate(rel_base_ok, rel_base_total),
        guard_relation_integrity_rate=_safe_rate(rel_guard_ok, rel_guard_total),
        replay_determinism_rate=_safe_rate(replay_ok, len(results)),
        reverse_order_determinism_rate=_safe_rate(rev_ok, len(results)),
        stix_id_stability_rate=_safe_rate(id_ok, len(results)),
        shared_dictionary_mutations=shared_dict_mutations,
        gold_checks_passed=checks_passed,
        gold_checks_total=checks_total,
        confusion=ConfusionBreakdown(
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            true_negatives=tn,
            exact_3class_matches=exact_3class,
            total_labeled_pairs=labeled_count,
        ),
    )

    return AliasConflictEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=False,
        live_pipeline_modified=False,
        aggregates=aggregates,
        scenarios=results,
        limitations=(
            "Offline synthetic scenarios only; no live LLM calls or archived private reports were executed.",
            "No production Stage 4 code or shared ATT&CK gazetteer entries were modified.",
            "Rule-based cue checks measure sentence-level linkage and do not handle cross-sentence coreference.",
            "Shared-dictionary review candidates require explicit maintainer "
            "confirmation before editing gazetteer data.",
        ),
    )


def build_synthetic_scenarios() -> tuple[AliasConflictScenario, ...]:
    """Build deterministic offline scenarios covering #1384 requirements."""
    return (
        AliasConflictScenario(
            scenario_id="true_alias_attack_equiv",
            category="true_alias",
            description="Real ATT&CK group pair with explicit equivalence cue in the same sentence.",
            report_text=(
                "APT29, also known as Cozy Bear, deployed a credential-harvesting lure "
                "against government portals."
            ),
            entities=(
                EntityMentionInput("APT29", "intrusion-set"),
                EntityMentionInput("Cozy Bear", "intrusion-set"),
            ),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="APT29",
                    right_surface="Cozy Bear",
                    stix_type="intrusion-set",
                    expected_decision=DECISION_MERGE_ALLOW,
                    expected_mutation_scope=MUTATION_NONE,
                    expected_exportable_adr0132=True,
                    expected_isolated_marker_count=0,
                ),
            ),
            relations=(
                RelationFixture(
                    source_surface="Cozy Bear",
                    source_stix_type="intrusion-set",
                    verb="uses",
                    target_surface="APT29",
                    target_stix_type="intrusion-set",
                    expected_source_owner="APT29",
                    expected_target_owner="APT29",
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="true_alias_unmarked_default",
            category="true_alias",
            description="Real ATT&CK group pair mentioned across sentences with no conflict cues.",
            report_text=(
                "OilRig maintained access to the public portal. "
                "Later, APT34 exfiltrated archived documents from the same host."
            ),
            entities=(
                EntityMentionInput("OilRig", "intrusion-set"),
                EntityMentionInput("APT34", "intrusion-set"),
            ),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="OilRig",
                    right_surface="APT34",
                    stix_type="intrusion-set",
                    expected_decision=DECISION_MERGE_ALLOW,
                    expected_mutation_scope=MUTATION_NONE,
                    expected_exportable_adr0132=True,
                    expected_isolated_marker_count=0,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="generic_inspired_by_distinct",
            category="related_distinct",
            description="Generic synthetic inspired-by pair without any hardcoded entity-name exception.",
            report_text=(
                "Kestrelite is a Python framework inspired by Kestrel for remote administration. "
                "Defenders observed Kestrelite communicating with 198.51.100.10."
            ),
            entities=(
                EntityMentionInput("Kestrel", "tool"),
                EntityMentionInput("Kestrelite", "tool"),
            ),
            local_alias_map=(("Kestrelite", "Kestrel"),),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="Kestrel",
                    right_surface="Kestrelite",
                    stix_type="tool",
                    expected_decision=DECISION_FLAG_SPLIT,
                    expected_mutation_scope=MUTATION_LOCAL_SPLIT,
                    expected_exportable_adr0132=False,
                    expected_isolated_marker_count=0,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="empire_empyre_like_gazetteer",
            category="related_distinct",
            description=(
                "Synthetic paraphrase mirroring the #1365/#1384 Empire/EMPYRE ATT&CK collision "
                "resolved via pipeline.aliases with zero entity-name hardcoding."
            ),
            report_text=(
                "Operators deployed EMPYRE, a separate post-exploitation project inspired by "
                "Empire, against macOS hosts. Older playbooks still relied on Empire."
            ),
            entities=(
                EntityMentionInput("Empire", "tool"),
                EntityMentionInput("EMPYRE", "tool"),
            ),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="Empire",
                    right_surface="EMPYRE",
                    stix_type="tool",
                    expected_decision=DECISION_FLAG_SPLIT,
                    expected_mutation_scope=MUTATION_LOCAL_SPLIT,
                    expected_exportable_adr0132=False,
                    expected_isolated_marker_count=0,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="french_inspired_by_stage2g",
            category="related_distinct_fr",
            description="French inspired-by distinction cross-referenced with #1389 stage2g signals.",
            report_text=(
                "Le logiciel AubeX, inspiré de Aube, a été déployé sur les postes Linux. "
                "Aube cible exclusivement les serveurs Windows."
            ),
            entities=(
                EntityMentionInput("Aube", "malware"),
                EntityMentionInput("AubeX", "malware"),
            ),
            local_alias_map=(("AubeX", "Aube"),),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="Aube",
                    right_surface="AubeX",
                    stix_type="malware",
                    expected_decision=DECISION_FLAG_SPLIT,
                    expected_mutation_scope=MUTATION_LOCAL_SPLIT,
                    expected_exportable_adr0132=False,
                    expected_isolated_marker_count=0,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="homonym_ambiguous_attack_snake",
            category="homonym",
            description="Ambiguous ATT&CK surface form 'Snake' shared by G0010 (group) and S0022 (malware).",
            report_text=(
                "Analysts tracked Snake alongside Turla during the intrusion campaign."
            ),
            entities=(
                EntityMentionInput("Turla", "intrusion-set"),
                EntityMentionInput("Snake", "intrusion-set"),
            ),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="Turla",
                    right_surface="Snake",
                    stix_type="intrusion-set",
                    expected_decision=DECISION_HOLD_FOR_REVIEW,
                    expected_mutation_scope=MUTATION_LOCAL_SPLIT,
                    expected_exportable_adr0132=False,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="contradictory_separate_sentences",
            category="contradictory",
            description="Equivalence cue in one sentence contradicted by lineage/distinction in another.",
            report_text=(
                "Vesper is also known as Vespera in older incident notes. "
                "However, Vespera is a distinct codebase derived from Vesper rather than an alias."
            ),
            entities=(
                EntityMentionInput("Vesper", "malware"),
                EntityMentionInput("Vespera", "malware"),
            ),
            local_alias_map=(("Vespera", "Vesper"),),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="Vesper",
                    right_surface="Vespera",
                    stix_type="malware",
                    expected_decision=DECISION_HOLD_FOR_REVIEW,
                    expected_mutation_scope=MUTATION_LOCAL_SPLIT,
                    expected_exportable_adr0132=False,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="isolated_marker_false_positive",
            category="isolated_marker",
            description="Distinction marker in a separate sentence that does not link both entity names.",
            report_text=(
                "APT29 operated alongside Cozy Bear in earlier intrusions. "
                "An unrelated loader was inspired by older open-source scripts."
            ),
            entities=(
                EntityMentionInput("APT29", "intrusion-set"),
                EntityMentionInput("Cozy Bear", "intrusion-set"),
            ),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="APT29",
                    right_surface="Cozy Bear",
                    stix_type="intrusion-set",
                    expected_decision=DECISION_MERGE_ALLOW,
                    expected_mutation_scope=MUTATION_NONE,
                    expected_exportable_adr0132=True,
                    expected_isolated_marker_count=1,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="negated_equivalence",
            category="negated_equivalence",
            description="Negated alias phrasing must trigger split and suppress embedded positive cue.",
            report_text=(
                "Orionis is not an alias of Orion; analysts track both families separately."
            ),
            entities=(
                EntityMentionInput("Orion", "malware"),
                EntityMentionInput("Orionis", "malware"),
            ),
            local_alias_map=(("Orionis", "Orion"),),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="Orion",
                    right_surface="Orionis",
                    stix_type="malware",
                    expected_decision=DECISION_FLAG_SPLIT,
                    expected_mutation_scope=MUTATION_LOCAL_SPLIT,
                    expected_exportable_adr0132=False,
                    expected_isolated_marker_count=0,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="local_vs_shared_dictionary_review",
            category="mutation_scope",
            description="Suspect shared-dictionary mapping recommends review without mutating dictionary.",
            report_text=(
                "Zephyr2 is a complete rewrite of Zephyr and not to be confused with Zephyr."
            ),
            entities=(
                EntityMentionInput("Zephyr", "tool"),
                EntityMentionInput("Zephyr2", "tool"),
            ),
            local_alias_map=(("Zephyr2", "Zephyr"),),
            dictionary_entry_suspect=True,
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="Zephyr",
                    right_surface="Zephyr2",
                    stix_type="tool",
                    expected_decision=DECISION_FLAG_SPLIT,
                    expected_mutation_scope=MUTATION_SHARED_DICT_CANDIDATE,
                    expected_exportable_adr0132=False,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="relation_endpoint_integrity",
            category="relation_integrity",
            description="Split preserves distinct STIX IDs for relation endpoints instead of collapsing them.",
            report_text=(
                "Kestrelite is a separate fork inspired by Kestrel. "
                "Kestrel runs on relay host 203.0.113.10 while Kestrelite reaches docs.example."
            ),
            entities=(
                EntityMentionInput("Kestrel", "tool"),
                EntityMentionInput("Kestrelite", "tool"),
                EntityMentionInput("RelayAlpha", "intrusion-set"),
                EntityMentionInput("docs.example", "infrastructure"),
            ),
            local_alias_map=(("Kestrelite", "Kestrel"),),
            relations=(
                RelationFixture(
                    source_surface="RelayAlpha",
                    source_stix_type="intrusion-set",
                    verb="uses",
                    target_surface="Kestrel",
                    target_stix_type="tool",
                    expected_source_owner="RelayAlpha",
                    expected_target_owner="Kestrel",
                ),
                RelationFixture(
                    source_surface="Kestrelite",
                    source_stix_type="tool",
                    verb="communicates-with",
                    target_surface="docs.example",
                    target_stix_type="infrastructure",
                    expected_source_owner="Kestrelite",
                    expected_target_owner="docs.example",
                ),
            ),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="Kestrel",
                    right_surface="Kestrelite",
                    stix_type="tool",
                    expected_decision=DECISION_FLAG_SPLIT,
                    expected_mutation_scope=MUTATION_LOCAL_SPLIT,
                    expected_exportable_adr0132=False,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="duplicate_exact_dedup",
            category="deduplication",
            description="Case-insensitive exact duplicates collapse cleanly without inflating conflict pairs.",
            report_text=(
                "APT29, also known as Cozy Bear, reused the same loader. "
                "Later, apt29 rotated its infrastructure."
            ),
            entities=(
                EntityMentionInput("APT29", "intrusion-set"),
                EntityMentionInput("apt29", "intrusion-set"),
                EntityMentionInput("Cozy Bear", "intrusion-set"),
            ),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="APT29",
                    right_surface="Cozy Bear",
                    stix_type="intrusion-set",
                    expected_decision=DECISION_MERGE_ALLOW,
                    expected_mutation_scope=MUTATION_NONE,
                    expected_exportable_adr0132=True,
                ),
            ),
        ),
        AliasConflictScenario(
            scenario_id="adr0132_non_attack_alias",
            category="adr0132_policy",
            description="Report-claimed alias unknown to ATT&CK is never exported as a STIX alias.",
            report_text=(
                "APT29, also known as PhantomBear, targeted energy firms."
            ),
            entities=(
                EntityMentionInput("APT29", "intrusion-set"),
                EntityMentionInput("PhantomBear", "intrusion-set"),
            ),
            local_alias_map=(("PhantomBear", "APT29"),),
            expected_pairs=(
                ExpectedPairLabel(
                    left_surface="APT29",
                    right_surface="PhantomBear",
                    stix_type="intrusion-set",
                    expected_decision=DECISION_MERGE_ALLOW,
                    expected_mutation_scope=MUTATION_NONE,
                    expected_exportable_adr0132=False,
                ),
            ),
        ),
    )


def load_scenarios_input(path: Path) -> tuple[AliasConflictScenario, ...]:
    """Load and validate evaluation scenarios from a JSON replay file."""
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Could not read input file {path}: {exc}") from exc
    if len(raw_bytes) > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} bytes.")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("Input JSON root must be an object.")
    raw_scenarios = payload.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("Input JSON must contain a non-empty 'scenarios' list.")

    parsed: list[AliasConflictScenario] = []
    for idx, item in enumerate(raw_scenarios):
        if not isinstance(item, dict):
            raise ValueError(f"scenarios[{idx}] must be an object.")
        raw_entities = item.get("entities")
        if not isinstance(raw_entities, list) or not raw_entities:
            raise ValueError(f"scenarios[{idx}].entities must be a non-empty list.")
        entities = tuple(
            EntityMentionInput(
                surface=e["surface"],
                stix_type=e["stix_type"],
                local_canonical=e.get("local_canonical"),
            )
            for e in raw_entities
        )
        expected_pairs = tuple(
            ExpectedPairLabel(
                left_surface=p["left_surface"],
                right_surface=p["right_surface"],
                stix_type=p["stix_type"],
                expected_decision=p["expected_decision"],
                expected_mutation_scope=p.get("expected_mutation_scope", MUTATION_NONE),
                expected_exportable_adr0132=p.get("expected_exportable_adr0132"),
                expected_isolated_marker_count=p.get("expected_isolated_marker_count"),
            )
            for p in item.get("expected_pairs", ())
        )
        relations = tuple(
            RelationFixture(
                source_surface=r["source_surface"],
                source_stix_type=r["source_stix_type"],
                verb=r["verb"],
                target_surface=r["target_surface"],
                target_stix_type=r["target_stix_type"],
                expected_source_owner=r["expected_source_owner"],
                expected_target_owner=r["expected_target_owner"],
            )
            for r in item.get("relations", ())
        )
        local_map = tuple(
            (str(pair[0]), str(pair[1])) for pair in item.get("local_alias_map", ())
        )
        withheld = tuple(str(name) for name in item.get("withheld_names", ()))
        parsed.append(
            AliasConflictScenario(
                scenario_id=item["scenario_id"],
                category=item.get("category", "custom"),
                description=item.get("description", "Custom replay scenario"),
                report_text=item["report_text"],
                entities=entities,
                expected_pairs=expected_pairs,
                relations=relations,
                local_alias_map=local_map,
                dictionary_entry_suspect=bool(item.get("dictionary_entry_suspect", False)),
                withheld_names=withheld,
            )
        )
    return tuple(parsed)


def _fmt_rate(value: float | None) -> str:
    """Format an optional rate metric for Markdown tables."""
    return "n/a" if value is None else f"{value:.4f}"


def render_markdown_report(result: AliasConflictEvalResult) -> str:
    """Render a concise Markdown summary report for CLI output and docs."""
    agg = result.aggregates
    conf = agg.confusion
    lines = [
        "# Pre-Merge Alias Conflict Guard Evaluation Report (#1384)",
        "",
        f"- Schema version: `{result.schema_version}`",
        f"- Source: `{result.source}`",
        f"- Real LLM executed: `{result.real_llm_executed}`",
        f"- Live pipeline modified: `{result.live_pipeline_modified}`",
        "",
        "## Aggregate Metrics",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Scenarios evaluated | {agg.scenario_count} |",
        f"| Converging candidate pairs | {agg.total_converging_pairs} |",
        f"| Baseline improper merges | {agg.baseline_improper_merges} |",
        f"| Avoided improper merges (guard) | {agg.avoided_improper_merges} |",
        f"| Unjustified splits (guard) | {agg.unjustified_splits} |",
        f"| Review load count (`flag_split` + `hold_for_review`) | {agg.review_load_count} |",
        f"| Review load rate | {_fmt_rate(agg.review_load_rate)} |",
        f"| Binary conflict TP / FP / FN / TN | "
        f"{conf.true_positives} / {conf.false_positives} / "
        f"{conf.false_negatives} / {conf.true_negatives} |",
        f"| Conflict precision / recall | "
        f"{_fmt_rate(conf.precision)} / {_fmt_rate(conf.recall)} |",
        f"| Exact 3-class accuracy | {_fmt_rate(conf.exact_3class_accuracy)} "
        f"({conf.exact_3class_matches}/{conf.total_labeled_pairs}) |",
        f"| Exact duplicate merges | {agg.duplicate_exact_merges} |",
        f"| Unexpected duplicate STIX IDs (baseline / guard) | "
        f"{agg.unexpected_duplicate_stix_ids_baseline} / "
        f"{agg.unexpected_duplicate_stix_ids_guard} |",
        f"| Relation endpoint integrity (baseline / guard) | "
        f"{_fmt_rate(agg.baseline_relation_integrity_rate)} / "
        f"{_fmt_rate(agg.guard_relation_integrity_rate)} |",
        f"| Replay decision determinism | {_fmt_rate(agg.replay_determinism_rate)} |",
        f"| Reversed-order decision determinism | {_fmt_rate(agg.reverse_order_determinism_rate)} |",
        f"| STIX ID stability across replay | {_fmt_rate(agg.stix_id_stability_rate)} |",
        f"| Shared dictionary mutations | {agg.shared_dictionary_mutations} |",
        f"| Gold scenario checks passed | {agg.gold_checks_passed}/{agg.gold_checks_total} |",
        "",
        "## Per-Scenario Breakdown",
        "",
        "| Scenario | Category | Pair | Decision | Reason | Scope | "
        "ADR-0132 Exportable | Isolated Markers | STIX Digest |",
        "|---|---|---|---|---|---|---|---:|---|",
    ]
    for scen in result.scenarios:
        for pd in scen.pair_decisions:
            lines.append(
                f"| `{scen.scenario_id}` | `{scen.category}` | "
                f"`{pd.left_surface}` / `{pd.right_surface}` | "
                f"`{pd.guard_decision}` | `{pd.guard_reason}` | "
                f"`{pd.mutation_scope}` | `{pd.is_exportable_alias_adr0132}` | "
                f"{len(pd.isolated_markers)} | `{scen.stix_id_digest}` |"
            )

    lines.extend(["", "## Limitations", ""])
    for lim in result.limitations:
        lines.append(f"- {lim}")
    lines.append("")
    return "\n".join(lines)
