"""A generic `related-to` the model alone wrote waits for an analyst (ADR-0146, #1153).

`related-to` says that two objects are linked and not how.  STIX allows it between any
two objects, so it is what Stage 4 falls back to.  Such a relationship is held for review
(ADR-0082) with a reason of its own, unless someone decided it: an analyst, the analyst's
own STIX bundle (ADR-0090) or a rule of the relationship policy.

Only Stage 4 knows the verb a row ends with, since the verb depends on the types its two
ends resolve to.  So Stage 4 decides, and reports here what it held; the caller stores it.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from pipeline import decisions

GENERIC_VERB = "related-to"

# The three ways a row ends as `related-to`, by the reason the mapping ledger gives.
ASKED = "asked"
UNKNOWN_VERB = "unknown_verb"
NOT_SUGGESTED = "not_suggested"

HELD_REASONS: dict[str, str] = {
    ASKED: "generic link: the model named no precise relationship",
    UNKNOWN_VERB: "generic link: the model's verb is not a STIX relationship",
    NOT_SUGGESTED: "generic link: STIX does not list this verb for these two types",
}

# Who can have decided a stored row without reading it.  Any other origin stands.
_NOBODY = (None, decisions.DEFAULT, decisions.AUTO_POLICY)


def is_generic_hold(reason: str | None) -> bool:
    """Is this `held_reason` one of this rule's?"""
    return reason in HELD_REASONS.values()


def is_decided(row: Mapping[str, Any]) -> bool:
    """Did someone decide that this `relationships` row ships?"""
    return row["accepted"] is not None and row["decision_origin"] not in _NOBODY


@dataclass
class GenericReview:
    """What Stage 4 is told, and what it answers, about the rows of `llm_result.relationships`.

    `decided` holds the positions of the rows someone decided: they ship whatever their verb.
    Stage 4 fills `held` (position -> reason) and `shipped` (the positions in the bundle)."""

    decided: frozenset[int] = frozenset()
    held: dict[int, str] = field(default_factory=dict)
    shipped: set[int] = field(default_factory=set)


def origin_of(changes: Iterable[Mapping[str, Any]]) -> str:
    """Why a row ended as `related-to`, from the rewrites Stage 4 made to it."""
    reasons = [str(c.get("reason")) for c in changes
               if c.get("kind") == "verb" and c.get("to") == GENERIC_VERB]
    return reasons[-1] if reasons and reasons[-1] in HELD_REASONS else ASKED
