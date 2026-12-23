"""Contracts shared by the Stage 2 extractors.

ExtractionStage is the protocol each extractor satisfies: a name, an available()
check and extract(text).  BaseExtractionStage is an optional mixin with a default
available() and the merge_into() helper.  resolve_type_conflicts() settles two
sources that type the same value differently, ranked by TYPE_PRECEDENCE.
"""

from __future__ import annotations

from abc import abstractmethod
from typing import Protocol, runtime_checkable

from models.schemas import EntityType, RawEntity


@runtime_checkable
class ExtractionStage(Protocol):
    """
    Common protocol for all Stage-2 extractors.

    Stages whose model cannot be loaded must return available()=False and
    return [] from extract() without raising — the registry skips them silently.
    """

    @property
    def name(self) -> str:
        """Short name of the stage, as the registry and the logs show it."""

    def available(self) -> bool:
        """True when the stage can run. False makes the registry skip it without an error."""

    def extract(self, text: str) -> list[RawEntity]:
        """Return the entities found in text. Return an empty list when the stage cannot run."""


class BaseExtractionStage:
    """
    Mixin that concrete Stage-2 extractors can inherit from.

    Provides the shared merge helper so each stage does not need to
    reimplement the (value.lower(), entity_type) deduplication logic.
    """

    name: str = "base"

    def available(self) -> bool:
        """Return True. A subclass whose model may fail to load overrides this."""
        return True

    @abstractmethod
    def extract(self, text: str) -> list[RawEntity]:
        """Return the entities found in text. Each subclass implements this."""

    @staticmethod
    def merge_into(
        existing: list[RawEntity],
        new_entities: list[RawEntity],
    ) -> list[RawEntity]:
        """
        Merge new_entities into existing, deduplicating by (value.lower(), entity_type).
        First-writer policy: the existing entry wins on conflict.

        Deduplication also applies *within* new_entities — `seen` is updated as
        each entry is accepted, so two equal entries in new_entities don't both
        land in the result (the previous version seeded `seen` only from
        `existing`, letting intra-batch duplicates through).
        """
        seen = {(e.value.strip().lower(), e.entity_type) for e in existing}
        result = list(existing)
        for e in new_entities:
            key = (e.value.strip().lower(), e.entity_type)
            if key not in seen:
                seen.add(key)
                result.append(e)
        return result


# ---------------------------------------------------------------------------
# Cross-source type-conflict resolution
# ---------------------------------------------------------------------------

# How much to trust a source's entity_type label, when two sources agree a
# string names *something* but disagree on *what*. Lower rank wins.
#
# Motivation (found on a real report, 2026-09-20): the MITRE gazetteer
# correctly matches "PsExec" and "Rubeus" as `tool` (S0029 / S1071 — whole-word
# dictionary hits against MITRE's own Software list). CyNER 2.0 has no
# dedicated Tool label at all — it can only emit Malware or Threat_group — so
# whenever it *also* recognises one of these names it tags it `malware`.
# merge_into()'s dedup key is (value, entity_type), so the two rows do not
# collide there and both used to reach the review queue, contradicting each
# other on the same string. This is a second, deliberately separate pass: it
# only resolves a genuine type disagreement on the same value, never touches
# a value only one source reported, and never drops a value outright.
#
# The analyst's labels and `llm` never occur at Stage 2 (Stage 3 and the review
# come later), so this pass's output does not change; ADR-0092 applies the same
# table again where the named lists are built (pipeline/named_entities.py).
TYPE_PRECEDENCE: dict[str, int] = {
    "analyst": -1, "manual": -1, "baseline_stix": -1,   # the analyst's own rows
    "ioc": 0, "gazetteer": 0,   # deterministic, whole-word/regex matched
    "semantic": 1, "llm": 1,
    "cyner": 2, "gliner": 2,
    "spacy": 3, "alias_list": 3,
}
DEFAULT_PRECEDENCE = 99

# GLiNER is the one source of `infrastructure`, and it gives that label to malware,
# tools and groups the report says run on a server.  Such a name is the malware, the
# tool, the group or the campaign, whatever the source of that type (#977, ADR-0092).
_NAMED_TYPES = frozenset({EntityType.MALWARE, EntityType.THREAT_ACTOR, EntityType.TOOL, EntityType.CAMPAIGN})


def resolve_type_conflicts(entities: list[RawEntity]) -> list[RawEntity]:
    """
    When the same value (case-insensitive) was typed differently by different
    sources, keep only the type(s) from the highest-precision source and drop
    the rest. A value every source agreed on (or that only one source found)
    passes through untouched. `infrastructure` loses to a malware, a threat actor,
    a tool or a campaign of any source.
    """
    by_value: dict[str, list[RawEntity]] = {}
    order: list[str] = []
    for e in entities:
        key = e.value.strip().lower()
        if key not in by_value:
            by_value[key] = []
            order.append(key)
        by_value[key].append(e)

    result: list[RawEntity] = []
    for key in order:
        group = by_value[key]
        if any(e.entity_type in _NAMED_TYPES for e in group):
            group = [e for e in group if e.entity_type != EntityType.INFRASTRUCTURE
                     or TYPE_PRECEDENCE.get(e.source, DEFAULT_PRECEDENCE) < 0]
        if len({e.entity_type for e in group}) <= 1:
            result.extend(group)
            continue
        best_rank = min(TYPE_PRECEDENCE.get(e.source, DEFAULT_PRECEDENCE) for e in group)
        winning_types = {
            e.entity_type for e in group
            if TYPE_PRECEDENCE.get(e.source, DEFAULT_PRECEDENCE) == best_rank
        }
        result.extend(e for e in group if e.entity_type in winning_types)
    return result
