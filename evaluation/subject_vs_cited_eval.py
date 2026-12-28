# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for subject vs. cited mentions (#952).

Evaluates a deterministic, non-LLM rule-based baseline that distinguishes three
entity roles inside a CTI report without modifying ``pipeline/*``, ``api/*``,
or live defaults:

1. ``report_subject`` — primary actor, malware, campaign, or tool the report
   investigates (maps to ``gold_fields.ENTITY_ROLES`` value ``"subject"``).
2. ``secondary_actor`` — distinct entity participating actively in the
   reported intrusion alongside the primary subject (maps to ``"secondary"``).
3. ``cited_mention`` — real, correctly typed entity mentioned only for
   ``comparison``, ``reference``, or ``historical`` context (maps to
   ``"mention"``).

What the harness measures:

- **Deterministic rule-based signals.** Mention frequency and share, section
  dispersion, title/summary presence, participation in active asserted
  relations, bilingual (English and French) local-window comparison, reference,
  and historical cue phrases, and optional ``#965`` section-type tags.
- **Role classification agreement.** Exact accuracy, Cohen's kappa, macro F1,
  per-role precision/recall/F1, 3x3 confusion matrix, and cited-mention subtype
  accuracy against gold labels (plus optional inter-annotator agreement when a
  second annotator's labels are provided).
- **Annotation convention comparison.** Contrasts exporting all entities at a
  flat rank (``baseline_flat_rank``), retaining cited mentions with explicit
  role metadata (``keep_with_role_metadata``), and omitting cited mentions from
  ``object_refs`` / bundle scoring (``omit_cited_from_bundle``).
- **Downstream impact simulation.** Measures bundle precision/recall/F1 on the
  subject-focused incident set, full-entity coverage, spurious ``comention``
  and ``graph_completion`` relations eliminated, and false multi-actor guard
  triggers mirroring ``_single_actor`` / ``AMBIGUOUS_ACTOR`` in
  ``pipeline/stage4_stix_mapping.py``.
- **Explicit issue boundaries.**
  - ``#965``: section-type tags are optional metadata. The harness reports
    results both with and without them so the marginal gain is visible.
  - ``#971``: chunk signal filtering decides which chunks enter Stage 3
    extraction; this harness operates strictly downstream on extracted entity
    mentions and never imports or alters chunk filtering logic.

Pure standard library; no real LLM calls are executed by this module.
"""
from __future__ import annotations

import json
import math
import random
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-subject-vs-cited-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 952
MAX_INPUT_BYTES = 50 * 1024 * 1024

ROLE_REPORT_SUBJECT = "report_subject"
ROLE_SECONDARY_ACTOR = "secondary_actor"
ROLE_CITED_MENTION = "cited_mention"
ENTITY_ROLES: tuple[str, ...] = (
    ROLE_REPORT_SUBJECT,
    ROLE_SECONDARY_ACTOR,
    ROLE_CITED_MENTION,
)
_ENTITY_ROLE_SET: frozenset[str] = frozenset(ENTITY_ROLES)

#: Mapping to ``evaluation/gold_fields.py`` ``ENTITY_ROLES``.
GOLD_FIELD_ROLE_MAP: dict[str, str] = {
    ROLE_REPORT_SUBJECT: "subject",
    ROLE_SECONDARY_ACTOR: "secondary",
    ROLE_CITED_MENTION: "mention",
}

CITED_SUBTYPE_COMPARISON = "comparison"
CITED_SUBTYPE_REFERENCE = "reference"
CITED_SUBTYPE_HISTORICAL = "historical"
CITED_SUBTYPE_NONE = "none"
CITED_SUBTYPES: tuple[str, ...] = (
    CITED_SUBTYPE_COMPARISON,
    CITED_SUBTYPE_REFERENCE,
    CITED_SUBTYPE_HISTORICAL,
    CITED_SUBTYPE_NONE,
)
_CITED_SUBTYPE_SET: frozenset[str] = frozenset(CITED_SUBTYPES)

ENTITY_TYPES: tuple[str, ...] = (
    "threat_actor",
    "intrusion_set",
    "malware",
    "tool",
    "campaign",
    "vendor",
    "identity",
)
_ENTITY_TYPE_SET: frozenset[str] = frozenset(ENTITY_TYPES)

ACTOR_ENTITY_TYPES: frozenset[str] = frozenset({"threat_actor", "intrusion_set"})

#: Optional ``#965`` section-type labels. Passing ``None`` or ``"unknown"``
#: keeps the harness fully decoupled from section classification.
SECTION_TYPES: tuple[str, ...] = (
    "title",
    "summary",
    "narrative",
    "technical_analysis",
    "campaign_activity",
    "history",
    "background",
    "references",
    "bibliography",
    "appendix",
    "unknown",
)
_SECTION_TYPE_SET: frozenset[str] = frozenset(SECTION_TYPES)

TITLE_OR_SUMMARY_SECTIONS: frozenset[str] = frozenset({"title", "summary"})
ACTIVE_SECTIONS: frozenset[str] = frozenset(
    {"title", "summary", "narrative", "technical_analysis", "campaign_activity"}
)
HISTORY_SECTIONS: frozenset[str] = frozenset({"history", "background"})
REFERENCE_SECTIONS: frozenset[str] = frozenset({"references", "bibliography"})

REL_ORIGIN_ASSERTED = "asserted"
REL_ORIGIN_HISTORICAL = "historical"
REL_ORIGIN_COMENTION = "comention"
REL_ORIGIN_GRAPH_COMPLETION = "graph_completion"
RELATION_ORIGINS: tuple[str, ...] = (
    REL_ORIGIN_ASSERTED,
    REL_ORIGIN_HISTORICAL,
    REL_ORIGIN_COMENTION,
    REL_ORIGIN_GRAPH_COMPLETION,
)
_RELATION_ORIGIN_SET: frozenset[str] = frozenset(RELATION_ORIGINS)

CONVENTION_BASELINE_FLAT = "baseline_flat_rank"
CONVENTION_KEEP_WITH_ROLE = "keep_with_role_metadata"
CONVENTION_OMIT_FROM_BUNDLE = "omit_cited_from_bundle"
EXPORT_CONVENTIONS: tuple[str, ...] = (
    CONVENTION_BASELINE_FLAT,
    CONVENTION_KEEP_WITH_ROLE,
    CONVENTION_OMIT_FROM_BUNDLE,
)

# Clause separators used to prevent a cue on one clause from bleeding onto a
# contrasting subject in the next clause (e.g. "Unlike APT-X, APT-Y deployed...").
_CLAUSE_SPLIT_RE = re.compile(
    r"[,;:\u2014\u2013()]|\b(?:whereas|while|however|but|mais|alors que|tandis que)\b",
    re.IGNORECASE,
)

# Bilingual cue patterns (English + French). Flat literal alternations only.
COMPARISON_CUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:unlike", r"\bunlike\b"),
        ("en:similar_to", r"\bsimilar\s+to\b"),
        ("en:comparable_to", r"\bcomparable\s+to\b"),
        ("en:in_contrast_to", r"\bin\s+contrast\s+to\b"),
        ("en:resembles", r"\bresembles\b"),
        ("en:as_opposed_to", r"\bas\s+opposed\s+to\b"),
        ("en:differs_from", r"\bdiffers\s+from\b"),
        ("en:distinct_from", r"\bdistinct\s+from\b"),
        ("en:modeled_after", r"\bmodeled\s+after\b"),
        ("en:shares_similarities_with", r"\bshares\s+similarities\s+with\b"),
        ("fr:contrairement_a", r"\bcontrairement\s+(?:[aà]|au|aux)\b"),
        ("fr:similaire_a", r"\bsimilaires?\s+[aà]\b"),
        ("fr:comparable_a", r"\bcomparables?\s+[aà]\b"),
        ("fr:a_la_difference_de", r"\b[aà]\s+la\s+diff[eé]rence\s+(?:de|d')\b"),
        ("fr:a_l_instar_de", r"\b[aà]\s+l'instar\s+(?:de|d')\b"),
        ("fr:ressemble_a", r"\bressemblent?\s+[aà]\b"),
        ("fr:se_distingue_de", r"\bse\s+distinguent?\s+(?:de|d')\b"),
    )
)

REFERENCE_CUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:referenced_in", r"\breferenced\s+in\b"),
        ("en:cited_in", r"\bcited\s+in\b"),
        ("en:see_also", r"\bsee\s+also\b"),
        ("en:according_to", r"\baccording\s+to\b"),
        ("en:reported_by", r"\breported\s+by\b"),
        ("en:documented_by", r"\bdocumented\s+by\b"),
        ("en:published_by", r"\bpublished\s+by\b"),
        ("en:described_in", r"\bdescribed\s+in\b"),
        ("en:analysis_tool", r"\banalysis\s+tool\b"),
        ("en:security_vendor", r"\bsecurity\s+vendor\b"),
        ("en:vendor_report", r"\bvendor\s+report\b"),
        ("en:telemetry_from", r"\btelemetry\s+(?:provided\s+by|from)\b"),
        ("en:reverse_engineered_with", r"\breverse[- ]engineered\s+(?:with|using)\b"),
        ("fr:reference_dans", r"\br[eé]f[eé]renc[eé]es?\s+dans\b"),
        ("fr:cite_dans", r"\bcit[eé]es?\s+dans\b"),
        ("fr:voir_aussi", r"\bvoir\s+aussi\b"),
        ("fr:selon", r"\bselon\b"),
        ("fr:rapporte_par", r"\brapport[eé]s?\s+par\b"),
        ("fr:publie_par", r"\bpubli[eé]s?\s+par\b"),
        ("fr:decrit_dans", r"\bd[eé]crits?\s+dans\b"),
        ("fr:outil_analyse", r"\boutil\s+d'analyse\b"),
        ("fr:editeur_securite", r"\b[eé]diteur\s+de\s+s[eé]curit[eé]\b"),
    )
)

HISTORICAL_CUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:previously_observed", r"\bpreviously\s+observed\b"),
        ("en:historically", r"\bhistorically\b"),
        ("en:past_campaign", r"\bpast\s+campaigns?\b"),
        ("en:in_previous_years", r"\bin\s+previous\s+years\b"),
        ("en:formerly_attributed", r"\bformerly\s+attributed\b"),
        ("en:first_seen_in", r"\bfirst\s+seen\s+in\b"),
        ("en:legacy_campaign", r"\blegacy\s+campaigns?\b"),
        ("en:prior_incident", r"\bprior\s+incidents?\b"),
        ("en:earlier_wave", r"\bearlier\s+waves?\b"),
        ("en:years_ago", r"\byears\s+ago\b"),
        ("en:historical_context", r"\bhistorical\s+context\b"),
        ("fr:precedemment_observe", r"\bpr[eé]c[eé]demment\s+observ[eé]es?\b"),
        ("fr:historiquement", r"\bhistoriquement\b"),
        ("fr:campagne_passee", r"\bcampagnes?\s+pass[eé]es?\b"),
        ("fr:par_le_passe", r"\bpar\s+le\s+pass[eé]\b"),
        ("fr:anciennement_attribue", r"\banciennement\s+attribu[eé]es?\b"),
        ("fr:incident_anterieur", r"\bincidents?\s+ant[eé]rieurs?\b"),
        ("fr:vague_precedente", r"\bvagues?\s+pr[eé]c[eé]dentes?\b"),
    )
)

_ALL_CUE_GROUPS: tuple[tuple[str, tuple[tuple[str, re.Pattern[str]], ...]], ...] = (
    (CITED_SUBTYPE_COMPARISON, COMPARISON_CUE_PATTERNS),
    (CITED_SUBTYPE_REFERENCE, REFERENCE_CUE_PATTERNS),
    (CITED_SUBTYPE_HISTORICAL, HISTORICAL_CUE_PATTERNS),
)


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


def _optional_nonempty_str(value: Any, field_name: str) -> str | None:
    """Validate an optional string, returning None when omitted or blank."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string or None.")
    stripped = value.strip()
    return stripped or None


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    """Compute precision, recall, and F1 with explicit None on zero denominators."""
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2.0 * precision * recall / (precision + recall), 4)
    elif precision == 0.0 or recall == 0.0:
        f1 = 0.0
    else:
        f1 = None
    return precision, recall, f1


def _local_clause_for_entity(text: str, entity_name: str) -> str:
    """Extract the local clause surrounding ``entity_name`` in ``text``.

    Prevents a cue attached to one clause (for example ``"Unlike APT-X, ..."``)
    from spilling onto a different entity in the following clause (``"...APT-Y
    deployed..."``). Falls back to the full text if the entity name is absent.
    """
    low_text = text.lower()
    low_name = entity_name.lower()
    pos = low_text.find(low_name)
    if pos == -1:
        return text
    # Split on clause boundaries while keeping the clause containing the first match.
    match_end = pos + len(low_name)
    segments: list[str] = []
    start = 0
    for sep in _CLAUSE_SPLIT_RE.finditer(text):
        if sep.start() <= pos < sep.end():
            continue
        if sep.start() < match_end and sep.end() > pos:
            continue
        seg = text[start:sep.start()]
        if start <= pos < sep.start():
            segments.append(seg)
        start = sep.end()
    if start <= pos <= len(text):
        segments.append(text[start:])
    return " ".join(segments).strip() or text


# Target-oriented cues modify the entity that FOLLOWS them in the same clause
# (e.g. "ChargeX is similar to LegacyWorm" tags LegacyWorm, not ChargeX).
_TARGET_FOLLOWING_CUE_LABELS: frozenset[str] = frozenset(
    {
        "en:unlike",
        "en:similar_to",
        "en:comparable_to",
        "en:in_contrast_to",
        "en:resembles",
        "en:as_opposed_to",
        "en:differs_from",
        "en:distinct_from",
        "en:modeled_after",
        "en:shares_similarities_with",
        "fr:contrairement_a",
        "fr:similaire_a",
        "fr:comparable_a",
        "fr:a_la_difference_de",
        "fr:a_l_instar_de",
        "fr:ressemble_a",
        "fr:se_distingue_de",
        "en:according_to",
        "en:reported_by",
        "en:documented_by",
        "en:published_by",
        "en:analysis_tool",
        "en:security_vendor",
        "en:vendor_report",
        "en:telemetry_from",
        "en:reverse_engineered_with",
        "fr:selon",
        "fr:rapporte_par",
        "fr:publie_par",
        "fr:outil_analyse",
        "fr:editeur_securite",
    }
)


def detect_cues_in_mention(text: str, entity_name: str) -> dict[str, tuple[str, ...]]:
    """Detect comparison, reference, and historical cues scoped to ``entity_name``.

    Directional cues (for example ``"similar to"``, ``"reverse-engineered using"``,
    or ``"contrairement à"``) apply only when they precede ``entity_name`` within
    the local clause, avoiding false attribution to the clause subject.
    """
    clause = _local_clause_for_entity(text, entity_name)
    low_clause = clause.lower()
    low_name = entity_name.lower()
    entity_pos = low_clause.find(low_name)
    hits: dict[str, list[str]] = {
        CITED_SUBTYPE_COMPARISON: [],
        CITED_SUBTYPE_REFERENCE: [],
        CITED_SUBTYPE_HISTORICAL: [],
    }
    for subtype, patterns in _ALL_CUE_GROUPS:
        for label, pattern in patterns:
            for match in pattern.finditer(clause):
                if (
                    label in _TARGET_FOLLOWING_CUE_LABELS
                    and entity_pos != -1
                    and match.start() > entity_pos
                ):
                    continue
                hits[subtype].append(label)
                break
    return {subtype: tuple(sorted(set(labels))) for subtype, labels in hits.items()}


@dataclass(frozen=True)
class ClassifierConfig:
    """Transparent thresholds for the deterministic role-classification baseline."""

    subject_score_threshold: float = 3.0
    secondary_min_score: float = 1.0
    cue_demote_ratio: float = 0.65
    min_active_mentions_to_keep: int = 2
    title_summary_weight: float = 2.5
    asserted_relation_weight: float = 1.75
    mention_share_weight: float = 2.0
    section_dispersion_weight: float = 1.25
    cue_ratio_penalty: float = 2.5
    vendor_penalty: float = 2.0

    def __post_init__(self) -> None:
        """Validate all numeric threshold and weight fields."""
        if not _is_real_int(self.min_active_mentions_to_keep) or self.min_active_mentions_to_keep < 1:
            raise ValueError("min_active_mentions_to_keep must be an integer >= 1.")
        for name, val in (
            ("subject_score_threshold", self.subject_score_threshold),
            ("secondary_min_score", self.secondary_min_score),
            ("cue_demote_ratio", self.cue_demote_ratio),
            ("title_summary_weight", self.title_summary_weight),
            ("asserted_relation_weight", self.asserted_relation_weight),
            ("mention_share_weight", self.mention_share_weight),
            ("section_dispersion_weight", self.section_dispersion_weight),
            ("cue_ratio_penalty", self.cue_ratio_penalty),
            ("vendor_penalty", self.vendor_penalty),
        ):
            if not _is_real_number(val) or float(val) < 0.0:
                raise ValueError(f"{name} must be a non-negative finite number.")
        if float(self.cue_demote_ratio) > 1.0:
            raise ValueError("cue_demote_ratio must be <= 1.0.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this classifier configuration to a JSON-safe dictionary."""
        return {
            "subject_score_threshold": self.subject_score_threshold,
            "secondary_min_score": self.secondary_min_score,
            "cue_demote_ratio": self.cue_demote_ratio,
            "min_active_mentions_to_keep": self.min_active_mentions_to_keep,
            "title_summary_weight": self.title_summary_weight,
            "asserted_relation_weight": self.asserted_relation_weight,
            "mention_share_weight": self.mention_share_weight,
            "section_dispersion_weight": self.section_dispersion_weight,
            "cue_ratio_penalty": self.cue_ratio_penalty,
            "vendor_penalty": self.vendor_penalty,
        }


@dataclass(frozen=True)
class EntityMention:
    """One mention sentence of an entity inside a report section."""

    section_id: str
    text: str
    section_type: str | None = None
    in_title_or_summary: bool = False

    def __post_init__(self) -> None:
        """Validate mention fields and optional ``#965`` section-type label."""
        _require_nonempty_str(self.section_id, "section_id")
        _require_nonempty_str(self.text, "text")
        if self.section_type is not None and self.section_type not in _SECTION_TYPE_SET:
            raise ValueError(
                f"Unknown section_type {self.section_type!r}; allowed: {', '.join(SECTION_TYPES)}."
            )
        if not isinstance(self.in_title_or_summary, bool):
            raise ValueError("in_title_or_summary must be a boolean.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this mention record to a JSON-safe dictionary."""
        return {
            "section_id": self.section_id,
            "text": self.text,
            "section_type": self.section_type,
            "in_title_or_summary": self.in_title_or_summary,
        }


@dataclass(frozen=True)
class EntityRecord:
    """One extracted entity with mention contexts and gold role annotation."""

    entity_id: str
    name: str
    entity_type: str
    mentions: tuple[EntityMention, ...]
    gold_role: str
    gold_cited_subtype: str = CITED_SUBTYPE_NONE
    second_annotator_role: str | None = None

    def __post_init__(self) -> None:
        """Validate entity identifiers, type, mentions, and role labels."""
        _require_nonempty_str(self.entity_id, "entity_id")
        _require_nonempty_str(self.name, "name")
        if self.entity_type not in _ENTITY_TYPE_SET:
            raise ValueError(
                f"Unknown entity_type {self.entity_type!r}; allowed: {', '.join(ENTITY_TYPES)}."
            )
        if not self.mentions:
            raise ValueError(f"Entity {self.entity_id!r} must have at least one mention.")
        if self.gold_role not in _ENTITY_ROLE_SET:
            raise ValueError(
                f"Unknown gold_role {self.gold_role!r}; allowed: {', '.join(ENTITY_ROLES)}."
            )
        if self.gold_cited_subtype not in _CITED_SUBTYPE_SET:
            raise ValueError(
                f"Unknown gold_cited_subtype {self.gold_cited_subtype!r}; "
                f"allowed: {', '.join(CITED_SUBTYPES)}."
            )
        if self.gold_role != ROLE_CITED_MENTION and self.gold_cited_subtype != CITED_SUBTYPE_NONE:
            raise ValueError(
                f"Entity {self.entity_id!r} has gold_cited_subtype={self.gold_cited_subtype!r} "
                f"but gold_role={self.gold_role!r}."
            )
        if self.second_annotator_role is not None and self.second_annotator_role not in _ENTITY_ROLE_SET:
            raise ValueError(
                f"Unknown second_annotator_role {self.second_annotator_role!r}; "
                f"allowed: {', '.join(ENTITY_ROLES)}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this entity record to a JSON-safe dictionary."""
        return {
            "entity_id": self.entity_id,
            "name": self.name,
            "entity_type": self.entity_type,
            "mentions": [m.to_dict() for m in self.mentions],
            "gold_role": self.gold_role,
            "gold_cited_subtype": self.gold_cited_subtype,
            "second_annotator_role": self.second_annotator_role,
        }


@dataclass(frozen=True)
class RelationEdge:
    """One candidate or asserted relationship edge in a scenario report."""

    source_id: str
    rel_type: str
    target_id: str
    origin: str

    def __post_init__(self) -> None:
        """Validate relationship endpoints, verb, and origin label."""
        _require_nonempty_str(self.source_id, "source_id")
        _require_nonempty_str(self.rel_type, "rel_type")
        _require_nonempty_str(self.target_id, "target_id")
        if self.origin not in _RELATION_ORIGIN_SET:
            raise ValueError(
                f"Unknown relation origin {self.origin!r}; allowed: {', '.join(RELATION_ORIGINS)}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this relation edge to a JSON-safe dictionary."""
        return {
            "source_id": self.source_id,
            "rel_type": self.rel_type,
            "target_id": self.target_id,
            "origin": self.origin,
        }


@dataclass(frozen=True)
class ScenarioReport:
    """One synthetic or replayed CTI report scenario for role evaluation."""

    report_id: str
    scenario_kind: str
    language: str
    description: str
    entities: tuple[EntityRecord, ...]
    relations: tuple[RelationEdge, ...] = ()
    has_targeted_sectors_or_countries: bool = False

    def __post_init__(self) -> None:
        """Validate scenario metadata, unique entity IDs, and relation endpoints."""
        _require_nonempty_str(self.report_id, "report_id")
        _require_nonempty_str(self.scenario_kind, "scenario_kind")
        _require_nonempty_str(self.language, "language")
        _require_nonempty_str(self.description, "description")
        if not self.entities:
            raise ValueError("ScenarioReport must contain at least one entity.")
        if not isinstance(self.has_targeted_sectors_or_countries, bool):
            raise ValueError("has_targeted_sectors_or_countries must be a boolean.")
        entity_ids = [ent.entity_id for ent in self.entities]
        if len(entity_ids) != len(set(entity_ids)):
            raise ValueError(f"Duplicate entity_id in report {self.report_id!r}.")
        valid_ids = set(entity_ids)
        for rel in self.relations:
            if rel.source_id not in valid_ids or rel.target_id not in valid_ids:
                raise ValueError(
                    f"Relation {rel.source_id!r}->{rel.target_id!r} in report "
                    f"{self.report_id!r} references an unknown entity_id."
                )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario report to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "scenario_kind": self.scenario_kind,
            "language": self.language,
            "description": self.description,
            "has_targeted_sectors_or_countries": self.has_targeted_sectors_or_countries,
            "entities": [ent.to_dict() for ent in self.entities],
            "relations": [rel.to_dict() for rel in self.relations],
        }


@dataclass(frozen=True)
class SignalProfile:
    """Computed deterministic non-LLM signals for one entity in a report."""

    mention_count: int
    mention_share: float
    section_count: int
    section_dispersion: float
    in_title_or_summary: bool
    asserted_relation_count: int
    comparison_cue_hits: int
    reference_cue_hits: int
    historical_cue_hits: int
    cue_ratio: float
    active_section_mentions: int
    reference_section_mentions: int
    history_section_mentions: int
    only_in_reference_sections: bool
    only_in_history_sections: bool
    has_non_cue_active_mention: bool
    matched_cues: tuple[str, ...]
    dominant_cited_subtype: str
    raw_subject_score: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize these deterministic signals to a JSON-safe dictionary."""
        return {
            "mention_count": self.mention_count,
            "mention_share": self.mention_share,
            "section_count": self.section_count,
            "section_dispersion": self.section_dispersion,
            "in_title_or_summary": self.in_title_or_summary,
            "asserted_relation_count": self.asserted_relation_count,
            "comparison_cue_hits": self.comparison_cue_hits,
            "reference_cue_hits": self.reference_cue_hits,
            "historical_cue_hits": self.historical_cue_hits,
            "cue_ratio": self.cue_ratio,
            "active_section_mentions": self.active_section_mentions,
            "reference_section_mentions": self.reference_section_mentions,
            "history_section_mentions": self.history_section_mentions,
            "only_in_reference_sections": self.only_in_reference_sections,
            "only_in_history_sections": self.only_in_history_sections,
            "has_non_cue_active_mention": self.has_non_cue_active_mention,
            "matched_cues": list(self.matched_cues),
            "dominant_cited_subtype": self.dominant_cited_subtype,
            "raw_subject_score": self.raw_subject_score,
        }


@dataclass(frozen=True)
class EntityPrediction:
    """Role prediction and provenance for one entity in a scenario report."""

    report_id: str
    entity_id: str
    name: str
    entity_type: str
    gold_role: str
    gold_cited_subtype: str
    second_annotator_role: str | None
    predicted_role: str
    predicted_cited_subtype: str
    gold_field_role: str
    reason: str
    signals: SignalProfile

    def to_dict(self) -> dict[str, Any]:
        """Serialize this entity prediction to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "entity_id": self.entity_id,
            "name": self.name,
            "entity_type": self.entity_type,
            "gold_role": self.gold_role,
            "gold_cited_subtype": self.gold_cited_subtype,
            "second_annotator_role": self.second_annotator_role,
            "predicted_role": self.predicted_role,
            "predicted_cited_subtype": self.predicted_cited_subtype,
            "gold_field_role": self.gold_field_role,
            "reason": self.reason,
            "signals": self.signals.to_dict(),
        }


@dataclass(frozen=True)
class RoleMetrics:
    """Per-role precision, recall, F1, and support counts."""

    role: str
    support: int
    predicted: int
    true_positives: int
    precision: float | None
    recall: float | None
    f1: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize per-role metrics to a JSON-safe dictionary."""
        return {
            "role": self.role,
            "support": self.support,
            "predicted": self.predicted,
            "true_positives": self.true_positives,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class AgreementSummary:
    """Agreement statistics (exact accuracy and Cohen's kappa) between two labelings."""

    pair_name: str
    sample_size: int
    exact_matches: int
    exact_accuracy: float | None
    cohens_kappa: float | None
    confusion_matrix: dict[str, dict[str, int]]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this agreement summary to a JSON-safe dictionary."""
        return {
            "pair_name": self.pair_name,
            "sample_size": self.sample_size,
            "exact_matches": self.exact_matches,
            "exact_accuracy": self.exact_accuracy,
            "cohens_kappa": self.cohens_kappa,
            "confusion_matrix": self.confusion_matrix,
        }


@dataclass(frozen=True)
class ConventionMetrics:
    """Simulated bundle metrics for one entity export / annotation convention."""

    convention: str
    exported_object_count: int
    role_tagged_cited_count: int
    omitted_cited_count: int
    subject_gold_count: int
    all_entity_count: int
    true_positives: int
    false_positives: int
    false_negatives: int
    bundle_precision: float | None
    bundle_recall: float | None
    bundle_f1: float | None
    all_entity_coverage: float | None
    total_asserted_relations: int
    asserted_relations_preserved: int
    total_spurious_comention: int
    spurious_comention_kept: int
    spurious_comention_eliminated: int
    total_spurious_graph_completion: int
    spurious_graph_completion_kept: int
    spurious_graph_completion_eliminated: int
    multi_actor_guard_false_triggers: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize these convention comparison metrics to a JSON-safe dictionary."""
        return {
            "convention": self.convention,
            "exported_object_count": self.exported_object_count,
            "role_tagged_cited_count": self.role_tagged_cited_count,
            "omitted_cited_count": self.omitted_cited_count,
            "subject_gold_count": self.subject_gold_count,
            "all_entity_count": self.all_entity_count,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "bundle_precision": self.bundle_precision,
            "bundle_recall": self.bundle_recall,
            "bundle_f1": self.bundle_f1,
            "all_entity_coverage": self.all_entity_coverage,
            "total_asserted_relations": self.total_asserted_relations,
            "asserted_relations_preserved": self.asserted_relations_preserved,
            "total_spurious_comention": self.total_spurious_comention,
            "spurious_comention_kept": self.spurious_comention_kept,
            "spurious_comention_eliminated": self.spurious_comention_eliminated,
            "total_spurious_graph_completion": self.total_spurious_graph_completion,
            "spurious_graph_completion_kept": self.spurious_graph_completion_kept,
            "spurious_graph_completion_eliminated": self.spurious_graph_completion_eliminated,
            "multi_actor_guard_false_triggers": self.multi_actor_guard_false_triggers,
        }


@dataclass(frozen=True)
class SectionTagAblation:
    """Comparison of rule-based classification with vs. without ``#965`` section tags."""

    with_section_tags_accuracy: float | None
    with_section_tags_kappa: float | None
    without_section_tags_accuracy: float | None
    without_section_tags_kappa: float | None
    changed_entity_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ``#965`` section-tag ablation summary to a dictionary."""
        return {
            "with_section_tags_accuracy": self.with_section_tags_accuracy,
            "with_section_tags_kappa": self.with_section_tags_kappa,
            "without_section_tags_accuracy": self.without_section_tags_accuracy,
            "without_section_tags_kappa": self.without_section_tags_kappa,
            "changed_entity_ids": list(self.changed_entity_ids),
        }


@dataclass(frozen=True)
class SubjectVsCitedEvalResult:
    """Top-level evaluation report for subject vs. cited mention classification."""

    schema_version: str
    source: str
    real_llm_executed: bool
    seed: int
    config: ClassifierConfig
    report_count: int
    entity_count: int
    predictions: tuple[EntityPrediction, ...]
    rule_vs_gold: AgreementSummary
    inter_annotator: AgreementSummary | None
    per_role_metrics: tuple[RoleMetrics, ...]
    macro_f1: float | None
    cited_subtype_accuracy: float | None
    conventions: tuple[ConventionMetrics, ...]
    section_tag_ablation: SectionTagAblation
    boundaries: dict[str, str]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation result to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "seed": self.seed,
            "config": self.config.to_dict(),
            "report_count": self.report_count,
            "entity_count": self.entity_count,
            "rule_vs_gold": self.rule_vs_gold.to_dict(),
            "inter_annotator": (
                self.inter_annotator.to_dict() if self.inter_annotator is not None else None
            ),
            "per_role_metrics": [m.to_dict() for m in self.per_role_metrics],
            "macro_f1": self.macro_f1,
            "cited_subtype_accuracy": self.cited_subtype_accuracy,
            "conventions": [c.to_dict() for c in self.conventions],
            "section_tag_ablation": self.section_tag_ablation.to_dict(),
            "boundaries": dict(self.boundaries),
            "predictions": [p.to_dict() for p in self.predictions],
            "limitations": list(self.limitations),
        }


def compute_agreement(
    labels_a: Sequence[str],
    labels_b: Sequence[str],
    *,
    pair_name: str = "a_vs_b",
    categories: Sequence[str] = ENTITY_ROLES,
) -> AgreementSummary:
    """Compute exact accuracy, Cohen's kappa, and confusion matrix for two label lists."""
    if len(labels_a) != len(labels_b):
        raise ValueError("labels_a and labels_b must have the same length.")
    cat_list = list(categories)
    matrix: dict[str, dict[str, int]] = {
        row: {col: 0 for col in cat_list} for row in cat_list
    }
    n = len(labels_a)
    if n == 0:
        return AgreementSummary(
            pair_name=pair_name,
            sample_size=0,
            exact_matches=0,
            exact_accuracy=None,
            cohens_kappa=None,
            confusion_matrix=matrix,
        )

    matches = 0
    for a, b in zip(labels_a, labels_b, strict=True):
        if a not in matrix or b not in matrix[a]:
            raise ValueError(f"Unknown label pair ({a!r}, {b!r}) for categories {cat_list}.")
        matrix[a][b] += 1
        if a == b:
            matches += 1

    p_o = matches / n
    p_e = 0.0
    for cat in cat_list:
        row_total = sum(matrix[cat].values())
        col_total = sum(matrix[r][cat] for r in cat_list)
        p_e += (row_total / n) * (col_total / n)

    kappa: float | None
    if math.isclose(1.0 - p_e, 0.0):
        kappa = None
    else:
        kappa = round((p_o - p_e) / (1.0 - p_e), 4)

    return AgreementSummary(
        pair_name=pair_name,
        sample_size=n,
        exact_matches=matches,
        exact_accuracy=round(p_o, 4),
        cohens_kappa=kappa,
        confusion_matrix=matrix,
    )


def _compute_signals(
    entity: EntityRecord,
    report: ScenarioReport,
    config: ClassifierConfig,
    *,
    use_section_tags: bool,
) -> SignalProfile:
    """Compute deterministic non-LLM signals for one entity in a report."""
    total_mentions = sum(len(ent.mentions) for ent in report.entities)
    all_sections = {m.section_id for ent in report.entities for m in ent.mentions}
    ent_sections = {m.section_id for m in entity.mentions}
    mention_count = len(entity.mentions)
    mention_share = round(mention_count / max(1, total_mentions), 4)
    section_count = len(ent_sections)
    section_dispersion = round(section_count / max(1, len(all_sections)), 4)

    asserted_rel_count = sum(
        1
        for rel in report.relations
        if rel.origin == REL_ORIGIN_ASSERTED
        and (rel.source_id == entity.entity_id or rel.target_id == entity.entity_id)
    )

    in_title_or_summary = False
    comparison_hits = 0
    reference_hits = 0
    historical_hits = 0
    cue_bearing_mentions = 0
    active_section_mentions = 0
    reference_section_mentions = 0
    history_section_mentions = 0
    has_non_cue_active_mention = False
    matched_cues: set[str] = set()

    for mention in entity.mentions:
        sec_type = mention.section_type if use_section_tags else None
        is_title_sum = mention.in_title_or_summary or (sec_type in TITLE_OR_SUMMARY_SECTIONS)
        if is_title_sum:
            in_title_or_summary = True

        cue_map = detect_cues_in_mention(mention.text, entity.name)
        has_comp = bool(cue_map[CITED_SUBTYPE_COMPARISON])
        has_ref = bool(cue_map[CITED_SUBTYPE_REFERENCE])
        has_hist = bool(cue_map[CITED_SUBTYPE_HISTORICAL])
        any_cue = has_comp or has_ref or has_hist

        if has_comp:
            comparison_hits += 1
            matched_cues.update(cue_map[CITED_SUBTYPE_COMPARISON])
        if has_ref:
            reference_hits += 1
            matched_cues.update(cue_map[CITED_SUBTYPE_REFERENCE])
        if has_hist:
            historical_hits += 1
            matched_cues.update(cue_map[CITED_SUBTYPE_HISTORICAL])
        if any_cue:
            cue_bearing_mentions += 1

        if sec_type in REFERENCE_SECTIONS:
            reference_section_mentions += 1
        elif sec_type in HISTORY_SECTIONS:
            history_section_mentions += 1
        elif sec_type in ACTIVE_SECTIONS or sec_type is None or sec_type == "unknown":
            active_section_mentions += 1
            if not any_cue:
                has_non_cue_active_mention = True

    cue_ratio = round(cue_bearing_mentions / max(1, mention_count), 4)
    only_in_ref = use_section_tags and reference_section_mentions == mention_count
    only_in_hist = use_section_tags and history_section_mentions == mention_count

    subtype_counts = [
        (reference_hits + (2 if only_in_ref else 0), CITED_SUBTYPE_REFERENCE),
        (comparison_hits, CITED_SUBTYPE_COMPARISON),
        (historical_hits + (2 if only_in_hist else 0), CITED_SUBTYPE_HISTORICAL),
    ]
    subtype_counts.sort(key=lambda item: (-item[0], item[1]))
    dominant_subtype = subtype_counts[0][1] if subtype_counts[0][0] > 0 else CITED_SUBTYPE_NONE

    score = (
        (config.title_summary_weight if in_title_or_summary else 0.0)
        + min(asserted_rel_count, 2) * config.asserted_relation_weight
        + mention_share * config.mention_share_weight
        + section_dispersion * config.section_dispersion_weight
        - cue_ratio * config.cue_ratio_penalty
        - (config.vendor_penalty if entity.entity_type == "vendor" else 0.0)
    )
    return SignalProfile(
        mention_count=mention_count,
        mention_share=mention_share,
        section_count=section_count,
        section_dispersion=section_dispersion,
        in_title_or_summary=in_title_or_summary,
        asserted_relation_count=asserted_rel_count,
        comparison_cue_hits=comparison_hits,
        reference_cue_hits=reference_hits,
        historical_cue_hits=historical_hits,
        cue_ratio=cue_ratio,
        active_section_mentions=active_section_mentions,
        reference_section_mentions=reference_section_mentions,
        history_section_mentions=history_section_mentions,
        only_in_reference_sections=only_in_ref,
        only_in_history_sections=only_in_hist,
        has_non_cue_active_mention=has_non_cue_active_mention,
        matched_cues=tuple(sorted(matched_cues)),
        dominant_cited_subtype=dominant_subtype,
        raw_subject_score=round(score, 4),
    )


def classify_entity_role(
    entity: EntityRecord,
    report: ScenarioReport,
    config: ClassifierConfig | None = None,
    *,
    use_section_tags: bool = True,
) -> EntityPrediction:
    """Classify one entity as ``report_subject``, ``secondary_actor``, or ``cited_mention``."""
    cfg = config or ClassifierConfig()
    signals = _compute_signals(entity, report, cfg, use_section_tags=use_section_tags)

    predicted_role: str
    predicted_subtype = CITED_SUBTYPE_NONE
    reason: str

    has_active_anchor = (
        signals.in_title_or_summary
        or signals.asserted_relation_count > 0
        or (
            signals.active_section_mentions >= cfg.min_active_mentions_to_keep
            and signals.has_non_cue_active_mention
        )
    )

    if signals.only_in_reference_sections and signals.asserted_relation_count == 0:
        predicted_role = ROLE_CITED_MENTION
        predicted_subtype = CITED_SUBTYPE_REFERENCE
        reason = "section_scoped_reference_only"
    elif (
        signals.only_in_history_sections
        and signals.asserted_relation_count == 0
        and not signals.in_title_or_summary
    ):
        predicted_role = ROLE_CITED_MENTION
        predicted_subtype = CITED_SUBTYPE_HISTORICAL
        reason = "section_scoped_history_only"
    elif entity.entity_type == "vendor" and signals.asserted_relation_count == 0 and not signals.in_title_or_summary:
        predicted_role = ROLE_CITED_MENTION
        predicted_subtype = (
            signals.dominant_cited_subtype
            if signals.dominant_cited_subtype != CITED_SUBTYPE_NONE
            else CITED_SUBTYPE_REFERENCE
        )
        reason = "vendor_without_active_relation"
    elif (
        not has_active_anchor
        and signals.dominant_cited_subtype != CITED_SUBTYPE_NONE
        and signals.cue_ratio >= cfg.cue_demote_ratio
    ):
        predicted_role = ROLE_CITED_MENTION
        predicted_subtype = signals.dominant_cited_subtype
        reason = f"local_cue_{predicted_subtype}"
    elif (
        signals.asserted_relation_count == 0
        and not signals.in_title_or_summary
        and signals.dominant_cited_subtype != CITED_SUBTYPE_NONE
        and signals.active_section_mentions <= 1
    ):
        predicted_role = ROLE_CITED_MENTION
        predicted_subtype = signals.dominant_cited_subtype
        reason = f"single_context_cue_{predicted_subtype}"
    elif signals.raw_subject_score >= cfg.subject_score_threshold:
        predicted_role = ROLE_REPORT_SUBJECT
        reason = "strong_active_subject_signals"
    elif signals.raw_subject_score >= cfg.secondary_min_score or has_active_anchor:
        predicted_role = ROLE_SECONDARY_ACTOR
        reason = "active_secondary_participation"
    elif signals.dominant_cited_subtype != CITED_SUBTYPE_NONE:
        predicted_role = ROLE_CITED_MENTION
        predicted_subtype = signals.dominant_cited_subtype
        reason = f"low_score_with_cue_{predicted_subtype}"
    else:
        predicted_role = ROLE_CITED_MENTION
        predicted_subtype = CITED_SUBTYPE_REFERENCE
        reason = "low_salience_unanchored"

    return EntityPrediction(
        report_id=report.report_id,
        entity_id=entity.entity_id,
        name=entity.name,
        entity_type=entity.entity_type,
        gold_role=entity.gold_role,
        gold_cited_subtype=entity.gold_cited_subtype,
        second_annotator_role=entity.second_annotator_role,
        predicted_role=predicted_role,
        predicted_cited_subtype=predicted_subtype,
        gold_field_role=GOLD_FIELD_ROLE_MAP[predicted_role],
        reason=reason,
        signals=signals,
    )


def _simulate_convention(
    reports: Sequence[ScenarioReport],
    predictions_by_key: Mapping[tuple[str, str], EntityPrediction],
    convention: str,
) -> ConventionMetrics:
    """Simulate bundle precision/recall/coverage and spurious edge suppression."""
    exported_objects = 0
    role_tagged_cited = 0
    omitted_cited = 0
    subject_gold_count = 0
    all_entity_count = 0
    tp = 0
    fp = 0
    fn = 0
    total_asserted = 0
    asserted_preserved = 0
    total_comention = 0
    comention_kept = 0
    total_graph_comp = 0
    graph_comp_kept = 0
    multi_actor_false_triggers = 0

    for report in reports:
        all_entity_count += len(report.entities)
        gold_subject_ids = {
            e.entity_id for e in report.entities if e.gold_role != ROLE_CITED_MENTION
        }
        subject_gold_count += len(gold_subject_ids)

        active_exported_ids: set[str] = set()
        actor_ids_at_subject_rank: set[str] = set()
        gold_active_actors = {
            e.entity_id
            for e in report.entities
            if e.entity_type in ACTOR_ENTITY_TYPES and e.gold_role != ROLE_CITED_MENTION
        }

        for ent in report.entities:
            pred = predictions_by_key[(report.report_id, ent.entity_id)]
            is_pred_cited = pred.predicted_role == ROLE_CITED_MENTION
            if convention == CONVENTION_BASELINE_FLAT:
                exported_objects += 1
                active_exported_ids.add(ent.entity_id)
                if ent.entity_type in ACTOR_ENTITY_TYPES:
                    actor_ids_at_subject_rank.add(ent.entity_id)
            elif convention == CONVENTION_KEEP_WITH_ROLE:
                exported_objects += 1
                if is_pred_cited:
                    role_tagged_cited += 1
                else:
                    active_exported_ids.add(ent.entity_id)
                    if ent.entity_type in ACTOR_ENTITY_TYPES:
                        actor_ids_at_subject_rank.add(ent.entity_id)
            elif convention == CONVENTION_OMIT_FROM_BUNDLE:
                if is_pred_cited:
                    omitted_cited += 1
                else:
                    exported_objects += 1
                    active_exported_ids.add(ent.entity_id)
                    if ent.entity_type in ACTOR_ENTITY_TYPES:
                        actor_ids_at_subject_rank.add(ent.entity_id)

        # Subject-focused bundle scoring (active_exported_ids vs gold_subject_ids).
        tp += len(active_exported_ids & gold_subject_ids)
        fp += len(active_exported_ids - gold_subject_ids)
        fn += len(gold_subject_ids - active_exported_ids)

        # Mirror stage4_stix_mapping.py `_single_actor` / AMBIGUOUS_ACTOR guard:
        # a single-actor report falsely triggers AMBIGUOUS_ACTOR when cited
        # comparison groups are ranked alongside the true actor.
        if (
            report.has_targeted_sectors_or_countries
            and len(gold_active_actors) == 1
            and len(actor_ids_at_subject_rank) > 1
        ):
            multi_actor_false_triggers += 1

        for rel in report.relations:
            both_active = (
                rel.source_id in active_exported_ids
                and rel.target_id in active_exported_ids
            )
            if rel.origin == REL_ORIGIN_ASSERTED:
                total_asserted += 1
                if both_active:
                    asserted_preserved += 1
            elif rel.origin == REL_ORIGIN_COMENTION:
                total_comention += 1
                if both_active:
                    comention_kept += 1
            elif rel.origin == REL_ORIGIN_GRAPH_COMPLETION:
                total_graph_comp += 1
                if both_active:
                    graph_comp_kept += 1

    precision, recall, f1 = _compute_prf(tp, fp, fn)
    coverage = round(exported_objects / all_entity_count, 4) if all_entity_count > 0 else None

    return ConventionMetrics(
        convention=convention,
        exported_object_count=exported_objects,
        role_tagged_cited_count=role_tagged_cited,
        omitted_cited_count=omitted_cited,
        subject_gold_count=subject_gold_count,
        all_entity_count=all_entity_count,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        bundle_precision=precision,
        bundle_recall=recall,
        bundle_f1=f1,
        all_entity_coverage=coverage,
        total_asserted_relations=total_asserted,
        asserted_relations_preserved=asserted_preserved,
        total_spurious_comention=total_comention,
        spurious_comention_kept=comention_kept,
        spurious_comention_eliminated=total_comention - comention_kept,
        total_spurious_graph_completion=total_graph_comp,
        spurious_graph_completion_kept=graph_comp_kept,
        spurious_graph_completion_eliminated=total_graph_comp - graph_comp_kept,
        multi_actor_guard_false_triggers=multi_actor_false_triggers,
    )


def evaluate_subject_vs_cited(
    reports: Sequence[ScenarioReport],
    *,
    config: ClassifierConfig | None = None,
    seed: int = DEFAULT_SEED,
    source: str = EVALUATION_SOURCE,
) -> SubjectVsCitedEvalResult:
    """Run the full offline subject-vs-cited evaluation across scenario reports."""
    if not reports:
        raise ValueError("reports must contain at least one ScenarioReport.")
    if not _is_real_int(seed):
        raise ValueError("seed must be an integer.")
    cfg = config or ClassifierConfig()

    # Deterministic order shuffling check is avoided on output ordering so reports
    # remain stable; seed governs reproducible tie-breaking/sampling hooks.
    _ = random.Random(seed)  # noqa: S311

    predictions: list[EntityPrediction] = []
    predictions_no_sec: list[EntityPrediction] = []
    for report in reports:
        for ent in report.entities:
            predictions.append(classify_entity_role(ent, report, cfg, use_section_tags=True))
            predictions_no_sec.append(
                classify_entity_role(ent, report, cfg, use_section_tags=False)
            )

    gold_labels = [p.gold_role for p in predictions]
    pred_labels = [p.predicted_role for p in predictions]
    rule_vs_gold = compute_agreement(
        gold_labels,
        pred_labels,
        pair_name="rule_baseline_vs_gold",
        categories=ENTITY_ROLES,
    )

    no_sec_labels = [p.predicted_role for p in predictions_no_sec]
    no_sec_agreement = compute_agreement(
        gold_labels,
        no_sec_labels,
        pair_name="rule_no_section_tags_vs_gold",
        categories=ENTITY_ROLES,
    )
    changed_ids = tuple(
        f"{p.report_id}:{p.entity_id}"
        for p, p_ns in zip(predictions, predictions_no_sec, strict=True)
        if p.predicted_role != p_ns.predicted_role
    )
    ablation = SectionTagAblation(
        with_section_tags_accuracy=rule_vs_gold.exact_accuracy,
        with_section_tags_kappa=rule_vs_gold.cohens_kappa,
        without_section_tags_accuracy=no_sec_agreement.exact_accuracy,
        without_section_tags_kappa=no_sec_agreement.cohens_kappa,
        changed_entity_ids=changed_ids,
    )

    # Optional inter-annotator agreement when second_annotator_role is populated.
    iaa_pairs = [
        (p.gold_role, p.second_annotator_role)
        for p in predictions
        if p.second_annotator_role is not None
    ]
    inter_annotator = (
        compute_agreement(
            [a for a, _ in iaa_pairs],
            [b for _, b in iaa_pairs],
            pair_name="annotator_a_vs_annotator_b",
            categories=ENTITY_ROLES,
        )
        if iaa_pairs
        else None
    )

    # Per-role metrics and macro F1.
    per_role: list[RoleMetrics] = []
    f1_values: list[float] = []
    for role in ENTITY_ROLES:
        tp = sum(1 for g, p in zip(gold_labels, pred_labels, strict=True) if g == role and p == role)
        fp = sum(1 for g, p in zip(gold_labels, pred_labels, strict=True) if g != role and p == role)
        fn = sum(1 for g, p in zip(gold_labels, pred_labels, strict=True) if g == role and p != role)
        support = tp + fn
        predicted_cnt = tp + fp
        prec, rec, f1 = _compute_prf(tp, fp, fn)
        if f1 is not None:
            f1_values.append(f1)
        per_role.append(
            RoleMetrics(
                role=role,
                support=support,
                predicted=predicted_cnt,
                true_positives=tp,
                precision=prec,
                recall=rec,
                f1=f1,
            )
        )
    macro_f1 = round(sum(f1_values) / len(f1_values), 4) if f1_values else None

    cited_gold = [p for p in predictions if p.gold_role == ROLE_CITED_MENTION]
    if cited_gold:
        subtype_hits = sum(
            1 for p in cited_gold if p.predicted_cited_subtype == p.gold_cited_subtype
        )
        cited_subtype_accuracy: float | None = round(subtype_hits / len(cited_gold), 4)
    else:
        cited_subtype_accuracy = None

    pred_by_key = {(p.report_id, p.entity_id): p for p in predictions}
    conventions = tuple(
        _simulate_convention(reports, pred_by_key, conv) for conv in EXPORT_CONVENTIONS
    )

    boundaries = {
        "issue_965_section_tags": (
            "Optional metadata only (EntityMention.section_type). The harness runs cleanly "
            "without section tags and reports a with-vs-without ablation."
        ),
        "issue_971_chunk_filter": (
            "Strictly isolated: #971 (evaluation/chunk_signal_filter.py) decides which chunks "
            "enter Stage 3 extraction; #952 operates downstream on extracted entity mentions."
        ),
        "stage4_multi_actor_guard": (
            "Mirrors _single_actor / AMBIGUOUS_ACTOR in pipeline/stage4_stix_mapping.py "
            "read-only to quantify false triggers eliminated when cited comparison groups "
            "are separated from active actors."
        ),
        "gold_fields_mapping": (
            "Maps report_subject->subject, secondary_actor->secondary, cited_mention->mention "
            "matching evaluation/gold_fields.py ENTITY_ROLES."
        ),
    }

    limitations = (
        "Synthetic offline scenarios only (real_llm_executed=False); no live LLM was invoked.",
        "Cue patterns cover curated English and French phrases; unseen phrasings require replay on real reports.",
        (
            "Bundle precision/recall simulation evaluates entity-level object_refs and mock "
            "co-mention/graph-completion edges, not full Stage 4 STIX serialization."
        ),
        "Live pipeline code (pipeline/*, api/*, frontend/*) and production defaults are unchanged by #952.",
    )

    return SubjectVsCitedEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=False,
        seed=seed,
        config=cfg,
        report_count=len(reports),
        entity_count=len(predictions),
        predictions=tuple(predictions),
        rule_vs_gold=rule_vs_gold,
        inter_annotator=inter_annotator,
        per_role_metrics=tuple(per_role),
        macro_f1=macro_f1,
        cited_subtype_accuracy=cited_subtype_accuracy,
        conventions=conventions,
        section_tag_ablation=ablation,
        boundaries=boundaries,
        limitations=limitations,
    )


def build_synthetic_scenarios() -> tuple[ScenarioReport, ...]:
    """Build eight deterministic offline scenarios exercising #952 edge cases."""
    return (
        ScenarioReport(
            report_id="scen_01_single_subject_comparison",
            scenario_kind="single_subject_comparison",
            language="en",
            description="Single active actor and loader with a comparison group mentioned once.",
            has_targeted_sectors_or_countries=True,
            entities=(
                EntityRecord(
                    entity_id="e_prime",
                    name="APT-Prime",
                    entity_type="threat_actor",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention(
                            "s_title",
                            "APT-Prime deploys IronGate against telecom networks.",
                            "title",
                            True,
                        ),
                        EntityMention(
                            "s_exec",
                            "APT-Prime operated across three regional subsidiaries.",
                            "summary",
                            True,
                        ),
                        EntityMention(
                            "s_tech",
                            "Unlike APT-Compare, APT-Prime deployed IronGate via stolen credentials.",
                            "technical_analysis",
                        ),
                        EntityMention(
                            "s_tech2",
                            "APT-Prime exfiltrated archives over custom TLS channels.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_irongate",
                    name="IronGate",
                    entity_type="malware",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention(
                            "s_title",
                            "APT-Prime deploys IronGate against telecom networks.",
                            "title",
                            True,
                        ),
                        EntityMention(
                            "s_tech",
                            "IronGate establishes persistence via scheduled tasks.",
                            "technical_analysis",
                        ),
                        EntityMention(
                            "s_tech2",
                            "Samples of IronGate Beacon decode payloads in memory.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_compare",
                    name="APT-Compare",
                    entity_type="intrusion_set",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_COMPARISON,
                    second_annotator_role=ROLE_CITED_MENTION,
                    mentions=(
                        EntityMention(
                            "s_tech",
                            "Unlike APT-Compare, APT-Prime deployed IronGate via stolen credentials.",
                            "technical_analysis",
                        ),
                    ),
                ),
            ),
            relations=(
                RelationEdge("e_prime", "uses", "e_irongate", REL_ORIGIN_ASSERTED),
                RelationEdge("e_compare", "uses", "e_irongate", REL_ORIGIN_COMENTION),
                RelationEdge("e_compare", "related-to", "e_prime", REL_ORIGIN_GRAPH_COMPLETION),
            ),
        ),
        ScenarioReport(
            report_id="scen_02_multi_actor_campaign",
            scenario_kind="multi_actor_campaign",
            language="en",
            description="Active joint campaign with primary actor, secondary affiliate, and comparison malware.",
            has_targeted_sectors_or_countries=True,
            entities=(
                EntityRecord(
                    entity_id="e_alpha",
                    name="SilverFox",
                    entity_type="threat_actor",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention("s_title", "SilverFox leads Operation Northwind intrusion.", "title", True),
                        EntityMention(
                            "s_sum",
                            "SilverFox coordinated initial access and lateral movement.",
                            "summary",
                            True,
                        ),
                        EntityMention(
                            "s_body",
                            "SilverFox handed active beacons to affiliate GlassRook.",
                            "campaign_activity",
                        ),
                        EntityMention(
                            "s_tech",
                            "SilverFox deployed FrostLoader on domain controllers.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_beta",
                    name="GlassRook",
                    entity_type="threat_actor",
                    gold_role=ROLE_SECONDARY_ACTOR,
                    second_annotator_role=ROLE_SECONDARY_ACTOR,
                    mentions=(
                        EntityMention(
                            "s_body",
                            "SilverFox handed active beacons to affiliate GlassRook.",
                            "campaign_activity",
                        ),
                        EntityMention(
                            "s_body2",
                            "GlassRook staged encrypted dumps before exfiltration.",
                            "campaign_activity",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_frost",
                    name="FrostLoader",
                    entity_type="malware",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention("s_sum", "Operation Northwind relied on FrostLoader.", "summary", True),
                        EntityMention(
                            "s_tech",
                            "FrostLoader is structurally similar to LegacyWorm.",
                            "technical_analysis",
                        ),
                        EntityMention(
                            "s_tech2",
                            "FrostLoader communicates over HTTPS port 443.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_legacyworm",
                    name="LegacyWorm",
                    entity_type="malware",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_COMPARISON,
                    second_annotator_role=ROLE_CITED_MENTION,
                    mentions=(
                        EntityMention(
                            "s_tech",
                            "FrostLoader is structurally similar to LegacyWorm.",
                            "technical_analysis",
                        ),
                    ),
                ),
            ),
            relations=(
                RelationEdge("e_alpha", "uses", "e_frost", REL_ORIGIN_ASSERTED),
                RelationEdge("e_alpha", "collaborates-with", "e_beta", REL_ORIGIN_ASSERTED),
                RelationEdge("e_frost", "variant-of", "e_legacyworm", REL_ORIGIN_COMENTION),
            ),
        ),
        ScenarioReport(
            report_id="scen_03_vendor_tool_mention",
            scenario_kind="vendor_tool_mention",
            language="en",
            description="Security vendor and legitimate analysis tool cited alongside subject actor and malware.",
            has_targeted_sectors_or_countries=True,
            entities=(
                EntityRecord(
                    entity_id="e_cobalt_actor",
                    name="AmberSpider",
                    entity_type="threat_actor",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention("s_title", "AmberSpider abuses legitimate cloud APIs for C2.", "title", True),
                        EntityMention("s_sum", "AmberSpider targeted energy operators across Europe.", "summary", True),
                        EntityMention(
                            "s_tech",
                            "AmberSpider deployed DriftShell to maintain access.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_driftshell",
                    name="DriftShell",
                    entity_type="malware",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention(
                            "s_tech",
                            "AmberSpider deployed DriftShell to maintain access.",
                            "technical_analysis",
                        ),
                        EntityMention(
                            "s_tech2",
                            "DriftShell was reverse-engineered using GhidraLens.",
                            "technical_analysis",
                        ),
                        EntityMention(
                            "s_tech3",
                            "DriftShell strips debug symbols prior to packaging.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_vendor",
                    name="SentinelLab",
                    entity_type="vendor",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_REFERENCE,
                    second_annotator_role=ROLE_CITED_MENTION,
                    mentions=(
                        EntityMention(
                            "s_ref",
                            "Telemetry provided by security vendor SentinelLab confirmed the timing.",
                            "narrative",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_analysis_tool",
                    name="GhidraLens",
                    entity_type="tool",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_REFERENCE,
                    second_annotator_role=ROLE_CITED_MENTION,
                    mentions=(
                        EntityMention(
                            "s_tech2",
                            "DriftShell was reverse-engineered using GhidraLens.",
                            "technical_analysis",
                        ),
                    ),
                ),
            ),
            relations=(
                RelationEdge("e_cobalt_actor", "uses", "e_driftshell", REL_ORIGIN_ASSERTED),
                RelationEdge("e_driftshell", "uses", "e_analysis_tool", REL_ORIGIN_COMENTION),
                RelationEdge("e_cobalt_actor", "related-to", "e_vendor", REL_ORIGIN_GRAPH_COMPLETION),
            ),
        ),
        ScenarioReport(
            report_id="scen_04_historical_reference",
            scenario_kind="historical_reference",
            language="en",
            description="Active intrusion contrasted with a previously observed historical campaign.",
            has_targeted_sectors_or_countries=False,
            entities=(
                EntityRecord(
                    entity_id="e_active",
                    name="KestrelGroup",
                    entity_type="threat_actor",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention("s_title", "KestrelGroup targets logistics firms with QuayDrop.", "title", True),
                        EntityMention(
                            "s_body",
                            "KestrelGroup sent spear-phishing lures to freight brokers.",
                            "narrative",
                        ),
                        EntityMention(
                            "s_tech",
                            "KestrelGroup executed QuayDrop via signed MSI installers.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_quaydrop",
                    name="QuayDrop",
                    entity_type="malware",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention("s_title", "KestrelGroup targets logistics firms with QuayDrop.", "title", True),
                        EntityMention("s_tech", "QuayDrop beacons every twelve minutes.", "technical_analysis"),
                    ),
                ),
                EntityRecord(
                    entity_id="e_past_camp",
                    name="Operation OldAnchor",
                    entity_type="campaign",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_HISTORICAL,
                    second_annotator_role=ROLE_SECONDARY_ACTOR,  # Intentional annotator disagreement for IAA demo
                    mentions=(
                        EntityMention(
                            "s_hist",
                            "A similar lure format appeared in past campaign Operation OldAnchor.",
                            "history",
                        ),
                    ),
                ),
            ),
            relations=(
                RelationEdge("e_active", "uses", "e_quaydrop", REL_ORIGIN_ASSERTED),
                RelationEdge("e_active", "attributed-to", "e_past_camp", REL_ORIGIN_GRAPH_COMPLETION),
            ),
        ),
        ScenarioReport(
            report_id="scen_05_section_scoped_references",
            scenario_kind="section_scoped_references",
            language="en",
            description="Reference-list entities with NO lexical cue phrase, isolated via #965 section tags.",
            has_targeted_sectors_or_countries=True,
            entities=(
                EntityRecord(
                    entity_id="e_main_actor",
                    name="VelvetCrane",
                    entity_type="threat_actor",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention("s_title", "VelvetCrane intrusion report.", "title", True),
                        EntityMention("s_body", "VelvetCrane compromised three build servers.", "narrative"),
                        EntityMention(
                            "s_body2",
                            "VelvetCrane installed MirrorBack on CI runners.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_mirrorback",
                    name="MirrorBack",
                    entity_type="malware",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention(
                            "s_body2",
                            "VelvetCrane installed MirrorBack on CI runners.",
                            "technical_analysis",
                        ),
                        EntityMention("s_sum", "MirrorBack hijacks artifact signing pipelines.", "summary", True),
                    ),
                ),
                EntityRecord(
                    entity_id="e_bib_group",
                    name="APT-Archive",
                    entity_type="intrusion_set",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_REFERENCE,
                    second_annotator_role=ROLE_CITED_MENTION,
                    mentions=(
                        EntityMention("s_refs", "APT-Archive threat brief 2021, example.org.", "references"),
                        EntityMention("s_bib", "APT-Archive annual taxonomy appendix, 2022.", "bibliography"),
                    ),
                ),
                EntityRecord(
                    entity_id="e_bib_malware",
                    name="GhostRef",
                    entity_type="malware",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_REFERENCE,
                    second_annotator_role=ROLE_CITED_MENTION,
                    mentions=(
                        EntityMention("s_bib", "GhostRef indicators catalog, issue 4.", "bibliography"),
                    ),
                ),
            ),
            relations=(
                RelationEdge("e_main_actor", "uses", "e_mirrorback", REL_ORIGIN_ASSERTED),
                RelationEdge("e_main_actor", "related-to", "e_bib_group", REL_ORIGIN_COMENTION),
                RelationEdge("e_mirrorback", "variant-of", "e_bib_malware", REL_ORIGIN_GRAPH_COMPLETION),
            ),
        ),
        ScenarioReport(
            report_id="scen_06_french_comparison_phrase",
            scenario_kind="french_comparison_phrase",
            language="fr",
            description="French report with comparison and historical cues alongside active incident text.",
            has_targeted_sectors_or_countries=True,
            entities=(
                EntityRecord(
                    entity_id="e_fr_actor",
                    name="Groupe-Actif",
                    entity_type="threat_actor",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention("s_titre", "Groupe-Actif cible les opérateurs industriels.", "title", True),
                        EntityMention(
                            "s_corps",
                            "Contrairement à Groupe-Ancien, Groupe-Actif a déployé ChargeX via VPN.",
                            "narrative",
                        ),
                        EntityMention(
                            "s_tech",
                            "Groupe-Actif maintient un accès persistant par tâche planifiée.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_fr_malware",
                    name="ChargeX",
                    entity_type="malware",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention(
                            "s_corps",
                            "Contrairement à Groupe-Ancien, Groupe-Actif a déployé ChargeX via VPN.",
                            "narrative",
                        ),
                        EntityMention(
                            "s_tech",
                            "ChargeX reste similaire à Outil-Histo sur sa boucle réseau.",
                            "technical_analysis",
                        ),
                        EntityMention(
                            "s_tech2",
                            "ChargeX chiffre les journaux locaux avant envoi.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_fr_comp",
                    name="Groupe-Ancien",
                    entity_type="intrusion_set",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_COMPARISON,
                    second_annotator_role=ROLE_CITED_MENTION,
                    mentions=(
                        EntityMention(
                            "s_corps",
                            "Contrairement à Groupe-Ancien, Groupe-Actif a déployé ChargeX via VPN.",
                            "narrative",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_fr_histo",
                    name="Outil-Histo",
                    entity_type="malware",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_COMPARISON,
                    second_annotator_role=ROLE_CITED_MENTION,
                    mentions=(
                        EntityMention(
                            "s_tech",
                            "ChargeX reste similaire à Outil-Histo sur sa boucle réseau.",
                            "technical_analysis",
                        ),
                    ),
                ),
            ),
            relations=(
                RelationEdge("e_fr_actor", "uses", "e_fr_malware", REL_ORIGIN_ASSERTED),
                RelationEdge("e_fr_comp", "uses", "e_fr_malware", REL_ORIGIN_COMENTION),
            ),
        ),
        ScenarioReport(
            report_id="scen_07_isolated_cue_false_positive",
            scenario_kind="isolated_cue_false_positive",
            language="en",
            description="Active subject carries one isolated historical cue sentence; must stay report_subject.",
            has_targeted_sectors_or_countries=False,
            entities=(
                EntityRecord(
                    entity_id="e_fp_actor",
                    name="CopperLynx",
                    entity_type="threat_actor",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention("s_title", "CopperLynx expands ransomware operations.", "title", True),
                        EntityMention("s_hist", "Historically CopperLynx targeted regional banks.", "history"),
                        EntityMention(
                            "s_body",
                            "CopperLynx breached five healthcare networks this quarter.",
                            "narrative",
                        ),
                        EntityMention(
                            "s_tech",
                            "CopperLynx deployed VaultLock on ESXi hosts.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_fp_malware",
                    name="VaultLock",
                    entity_type="malware",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention(
                            "s_tech",
                            "CopperLynx deployed VaultLock on ESXi hosts.",
                            "technical_analysis",
                        ),
                        EntityMention(
                            "s_tech2",
                            "VaultLock was previously observed without VM snapshot wiping.",
                            "technical_analysis",
                        ),
                        EntityMention(
                            "s_tech3",
                            "VaultLock now encrypts datastore volumes directly.",
                            "technical_analysis",
                        ),
                    ),
                ),
            ),
            relations=(
                RelationEdge("e_fp_actor", "uses", "e_fp_malware", REL_ORIGIN_ASSERTED),
            ),
        ),
        ScenarioReport(
            report_id="scen_08_history_and_active_incident",
            scenario_kind="history_and_active_incident",
            language="en",
            description=(
                "Dual-context actor and tool active today AND discussed in history; "
                "pure historical entity stays cited."
            ),
            has_targeted_sectors_or_countries=False,
            entities=(
                EntityRecord(
                    entity_id="e_dual_actor",
                    name="GraniteBear",
                    entity_type="threat_actor",
                    gold_role=ROLE_REPORT_SUBJECT,
                    second_annotator_role=ROLE_REPORT_SUBJECT,
                    mentions=(
                        EntityMention("s_title", "GraniteBear returns with updated credential theft.", "title", True),
                        EntityMention(
                            "s_hist",
                            "GraniteBear was previously observed during a 2020 intrusion.",
                            "history",
                        ),
                        EntityMention("s_body", "GraniteBear compromised two ministry mailboxes.", "narrative"),
                        EntityMention(
                            "s_tech",
                            "GraniteBear invoked KeyHarvester on mail servers.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_dual_tool",
                    name="KeyHarvester",
                    entity_type="tool",
                    gold_role=ROLE_SECONDARY_ACTOR,
                    second_annotator_role=ROLE_SECONDARY_ACTOR,
                    mentions=(
                        EntityMention("s_hist", "KeyHarvester was formerly attributed to legacy scripts.", "history"),
                        EntityMention(
                            "s_tech",
                            "GraniteBear invoked KeyHarvester on mail servers.",
                            "technical_analysis",
                        ),
                    ),
                ),
                EntityRecord(
                    entity_id="e_hist_only",
                    name="DormantWasp",
                    entity_type="malware",
                    gold_role=ROLE_CITED_MENTION,
                    gold_cited_subtype=CITED_SUBTYPE_HISTORICAL,
                    second_annotator_role=ROLE_CITED_MENTION,
                    mentions=(
                        EntityMention(
                            "s_hist",
                            "DormantWasp appeared in a prior incident five years ago.",
                            "history",
                        ),
                    ),
                ),
            ),
            relations=(
                RelationEdge("e_dual_actor", "uses", "e_dual_tool", REL_ORIGIN_ASSERTED),
                RelationEdge("e_dual_actor", "uses", "e_hist_only", REL_ORIGIN_GRAPH_COMPLETION),
            ),
        ),
    )


def _parse_config(raw: Mapping[str, Any]) -> ClassifierConfig:
    """Parse and validate a ClassifierConfig mapping from JSON input."""
    allowed = {
        "subject_score_threshold",
        "secondary_min_score",
        "cue_demote_ratio",
        "min_active_mentions_to_keep",
        "title_summary_weight",
        "asserted_relation_weight",
        "mention_share_weight",
        "section_dispersion_weight",
        "cue_ratio_penalty",
        "vendor_penalty",
    }
    unknown = sorted(set(raw.keys()) - allowed)
    if unknown:
        raise ValueError(f"Unknown config keys: {', '.join(unknown)}.")
    defaults = ClassifierConfig()
    return ClassifierConfig(
        subject_score_threshold=raw.get("subject_score_threshold", defaults.subject_score_threshold),
        secondary_min_score=raw.get("secondary_min_score", defaults.secondary_min_score),
        cue_demote_ratio=raw.get("cue_demote_ratio", defaults.cue_demote_ratio),
        min_active_mentions_to_keep=raw.get(
            "min_active_mentions_to_keep", defaults.min_active_mentions_to_keep
        ),
        title_summary_weight=raw.get("title_summary_weight", defaults.title_summary_weight),
        asserted_relation_weight=raw.get(
            "asserted_relation_weight", defaults.asserted_relation_weight
        ),
        mention_share_weight=raw.get("mention_share_weight", defaults.mention_share_weight),
        section_dispersion_weight=raw.get(
            "section_dispersion_weight", defaults.section_dispersion_weight
        ),
        cue_ratio_penalty=raw.get("cue_ratio_penalty", defaults.cue_ratio_penalty),
        vendor_penalty=raw.get("vendor_penalty", defaults.vendor_penalty),
    )


def load_subject_vs_cited_input(
    path: Path,
) -> tuple[tuple[ScenarioReport, ...], ClassifierConfig, int]:
    """Load and validate a JSON scenario replay payload from disk."""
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
    raw_scenarios = payload.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("Input JSON must contain a non-empty 'scenarios' list.")

    raw_config = payload.get("config")
    if raw_config is not None and not isinstance(raw_config, dict):
        raise ValueError("'config' must be an object when provided.")
    config = _parse_config(raw_config) if raw_config is not None else ClassifierConfig()

    seed = payload.get("seed", DEFAULT_SEED)
    if not _is_real_int(seed):
        raise ValueError("'seed' must be an integer.")

    reports: list[ScenarioReport] = []
    for idx, s_raw in enumerate(raw_scenarios):
        if not isinstance(s_raw, dict):
            raise ValueError(f"scenarios[{idx}] must be an object.")
        raw_entities = s_raw.get("entities")
        if not isinstance(raw_entities, list) or not raw_entities:
            raise ValueError(f"scenarios[{idx}].entities must be a non-empty list.")
        entities: list[EntityRecord] = []
        for e_idx, e_raw in enumerate(raw_entities):
            if not isinstance(e_raw, dict):
                raise ValueError(f"scenarios[{idx}].entities[{e_idx}] must be an object.")
            raw_mentions = e_raw.get("mentions")
            if not isinstance(raw_mentions, list) or not raw_mentions:
                raise ValueError(
                    f"scenarios[{idx}].entities[{e_idx}].mentions must be a non-empty list."
                )
            mentions: list[EntityMention] = []
            for m_idx, m_raw in enumerate(raw_mentions):
                if not isinstance(m_raw, dict):
                    raise ValueError(
                        f"scenarios[{idx}].entities[{e_idx}].mentions[{m_idx}] must be an object."
                    )
                mentions.append(
                    EntityMention(
                        section_id=m_raw.get("section_id"),  # type: ignore[arg-type]
                        text=m_raw.get("text"),  # type: ignore[arg-type]
                        section_type=m_raw.get("section_type"),
                        in_title_or_summary=m_raw.get("in_title_or_summary", False),
                    )
                )
            entities.append(
                EntityRecord(
                    entity_id=e_raw.get("entity_id"),  # type: ignore[arg-type]
                    name=e_raw.get("name"),  # type: ignore[arg-type]
                    entity_type=e_raw.get("entity_type"),  # type: ignore[arg-type]
                    mentions=tuple(mentions),
                    gold_role=e_raw.get("gold_role"),  # type: ignore[arg-type]
                    gold_cited_subtype=e_raw.get("gold_cited_subtype", CITED_SUBTYPE_NONE),
                    second_annotator_role=e_raw.get("second_annotator_role"),
                )
            )
        raw_relations = s_raw.get("relations", [])
        if not isinstance(raw_relations, list):
            raise ValueError(f"scenarios[{idx}].relations must be a list.")
        relations: list[RelationEdge] = []
        for r_idx, r_raw in enumerate(raw_relations):
            if not isinstance(r_raw, dict):
                raise ValueError(f"scenarios[{idx}].relations[{r_idx}] must be an object.")
            relations.append(
                RelationEdge(
                    source_id=r_raw.get("source_id"),  # type: ignore[arg-type]
                    rel_type=r_raw.get("rel_type"),  # type: ignore[arg-type]
                    target_id=r_raw.get("target_id"),  # type: ignore[arg-type]
                    origin=r_raw.get("origin"),  # type: ignore[arg-type]
                )
            )
        reports.append(
            ScenarioReport(
                report_id=s_raw.get("report_id"),  # type: ignore[arg-type]
                scenario_kind=s_raw.get("scenario_kind", "replay"),
                language=s_raw.get("language", "en"),
                description=s_raw.get("description", f"Replayed scenario {idx + 1}"),
                entities=tuple(entities),
                relations=tuple(relations),
                has_targeted_sectors_or_countries=s_raw.get(
                    "has_targeted_sectors_or_countries", False
                ),
            )
        )

    return tuple(reports), config, seed


def _fmt_metric(value: float | None) -> str:
    """Format an optional floating-point metric cleanly for Markdown output."""
    return "n/a" if value is None else f"{value:.4f}"


def render_markdown_report(result: SubjectVsCitedEvalResult) -> str:
    """Render a SubjectVsCitedEvalResult as a structured Markdown report."""
    lines: list[str] = [
        "# Subject vs. Cited Mention Evaluation Report (#952)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Source:** `{result.source}`",
        f"- **Real LLM executed:** `{result.real_llm_executed}`",
        f"- **Seed:** `{result.seed}`",
        f"- **Scenarios:** `{result.report_count}`",
        f"- **Entities:** `{result.entity_count}`",
        "",
        "## Rule-based agreement vs. gold",
        "",
        f"- **Exact accuracy:** `{_fmt_metric(result.rule_vs_gold.exact_accuracy)}` "
        f"({result.rule_vs_gold.exact_matches}/{result.rule_vs_gold.sample_size})",
        f"- **Cohen's kappa:** `{_fmt_metric(result.rule_vs_gold.cohens_kappa)}`",
        f"- **Macro F1:** `{_fmt_metric(result.macro_f1)}`",
        f"- **Cited subtype accuracy:** `{_fmt_metric(result.cited_subtype_accuracy)}`",
    ]
    if result.inter_annotator is not None:
        lines.append(
            f"- **Inter-annotator agreement:** accuracy=`{_fmt_metric(result.inter_annotator.exact_accuracy)}`, "
            f"kappa=`{_fmt_metric(result.inter_annotator.cohens_kappa)}` "
            f"(n={result.inter_annotator.sample_size})"
        )

    lines.extend(
        [
            "",
            "| Role | Support | Predicted | TP | Precision | Recall | F1 |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for m in result.per_role_metrics:
        lines.append(
            f"| `{m.role}` | {m.support} | {m.predicted} | {m.true_positives} | "
            f"{_fmt_metric(m.precision)} | {_fmt_metric(m.recall)} | {_fmt_metric(m.f1)} |"
        )

    lines.extend(
        [
            "",
            "## Annotation & export convention comparison",
            "",
            (
                "| Convention | Exported | Role-tagged cited | Omitted cited | "
                "Bundle P | Bundle R | Bundle F1 | All-entity coverage | "
                "Co-mention elim. | Graph-comp. elim. | Multi-actor false triggers |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for c in result.conventions:
        lines.append(
            f"| `{c.convention}` | {c.exported_object_count} | {c.role_tagged_cited_count} | "
            f"{c.omitted_cited_count} | {_fmt_metric(c.bundle_precision)} | "
            f"{_fmt_metric(c.bundle_recall)} | {_fmt_metric(c.bundle_f1)} | "
            f"{_fmt_metric(c.all_entity_coverage)} | "
            f"{c.spurious_comention_eliminated}/{c.total_spurious_comention} | "
            f"{c.spurious_graph_completion_eliminated}/{c.total_spurious_graph_completion} | "
            f"{c.multi_actor_guard_false_triggers} |"
        )

    ab = result.section_tag_ablation
    lines.extend(
        [
            "",
            "## Optional #965 section-tag ablation",
            "",
            f"- **With section tags:** accuracy=`{_fmt_metric(ab.with_section_tags_accuracy)}`, "
            f"kappa=`{_fmt_metric(ab.with_section_tags_kappa)}`",
            f"- **Without section tags:** accuracy=`{_fmt_metric(ab.without_section_tags_accuracy)}`, "
            f"kappa=`{_fmt_metric(ab.without_section_tags_kappa)}`",
            f"- **Changed entities ({len(ab.changed_entity_ids)}):** "
            + (", ".join(f"`{eid}`" for eid in ab.changed_entity_ids) or "none"),
            "",
            "## Entity predictions",
            "",
            "| Scenario | Entity | Type | Gold | Predicted | Subtype | Reason |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for p in result.predictions:
        lines.append(
            f"| `{p.report_id}` | `{p.name}` | `{p.entity_type}` | `{p.gold_role}` | "
            f"`{p.predicted_role}` | `{p.predicted_cited_subtype}` | `{p.reason}` |"
        )

    lines.extend(["", "## Boundaries", ""])
    for key, desc in result.boundaries.items():
        lines.append(f"- **`{key}`:** {desc}")

    lines.extend(["", "## Limitations", ""])
    for item in result.limitations:
        lines.append(f"- {item}")

    return "\n".join(lines) + "\n"
