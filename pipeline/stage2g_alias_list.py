"""
Stage 2g — Alias-list extraction (regex, deterministic).

Motivation (found on a real report, 2026-09-20): a sentence like

    "Static Tundra (aka Berserk Bear, Ghost Blizzard, Sandworm Team,
    Seashell Blizzard)"

names five distinct threat-actor aliases in one breath. Neither the MITRE
gazetteer (Stage 2b), CyNER (Stage 2d), nor GLiNER (Stage 2e) split this kind
of construct — each treats it as prose around whichever single name it
already knows, so only the LLM at Stage 3 (which sees the whole sentence,
not just a fixed-vocabulary lookup) was recovering the other aliases, and
only on the chunks it happened to process thoroughly.

This stage complements the dictionary/model-based stages with a fifth,
purely syntactic one: it looks for the explicit "X (aka Y, Z, W)" / "X, also
known as Y, Z and W" construct itself, regardless of whether any of the
named aliases are in any gazetteer. It runs deterministically, with no
model and no network call, so it costs nothing extra and never blocks on
GPU/model availability the way Stage 2d/2e do.

Scope (deliberate): every entity this stage emits — the anchor and every
alias — is typed THREAT_ACTOR. This is the overwhelmingly dominant use of
the "aka" construct in CTI reporting (rebrand/vendor-naming convergence:
Microsoft "Weather" names, CrowdStrike "Animal" names, Secureworks names,
etc. for the same intrusion set); malware aliasing is comparatively rare and
already partly handled by CyNER's own comma-splitting (ADR-0050 step 1) when
it appears inside one recognised span. A future extension could infer
MALWARE from context cues, but that was not observed often enough in this
corpus to justify the added false-positive risk yet.

Confidence is deliberately below the other stages' typical values (0.55) —
this is a syntactic heuristic with no learned model backing it, so it is
meant to land in the analyst's review queue rather than auto-promote. The
cutoff is registered with the same ADR-0051 calibration mechanism as every
other stage, so real accept/reject decisions can raise or lower it over
time exactly like GLiNER's or CyNER's thresholds.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from heapq import merge
from typing import NamedTuple

from models.schemas import EntityType, RawEntity
from pipeline.overrides import drop_denied
from pipeline.regex_safety import PY_NON_ASCII_WORD, PY_WHITESPACE, compile_pattern
from pipeline.thresholds import get_threshold

# ── Patterns ──────────────────────────────────────────────────────────────────

# A Title-Case phrase of 1-4 words -- the shape of a group/actor name.
# Allows apostrophes, hyphens, ampersands and periods so "U.S." / "Kimsuky-
# affiliated" style tokens don't break the match.
_WORD = r"[A-Z][\w'&.-]*"

# The gap between two words of one name: a run of blanks, no-break spaces
# included (#393). A line break is not one: "Sandworm\nBerserk Bear (aka
# Dragonfly)" would otherwise anchor "Sandworm Berserk Bear", so a name wrapped
# across two lines keeps its last line only, as before.
_BLANK = PY_WHITESPACE.replace("\n", "").replace("\r", "")
_GAP = rf"[{_BLANK}]+"
_ANCHOR = rf"(?:{_WORD}(?:{_GAP}{_WORD}){{0,3}})"

# A blank around the marker: Python's whitespace, not `\s`, which RE2 keeps to
# ASCII -- "aka" followed by a no-break space from an HTML page is a marker.
_S = f"[{PY_WHITESPACE}]"

# Marker phrase, matched case-insensitively via a scoped inline flag so it
# does not loosen the Title-Case requirement on _WORD above.
_MARKER = (rf"(?i:also{_S}+known{_S}+as|a\.k\.a\.|aka|tracked{_S}+as"
           rf"|formerly{_S}+known{_S}+as|formerly)")

# "Static Tundra (aka Berserk Bear, Ghost Blizzard, ...)"
# One level of nested parentheses is read inside the list (#770): "Cozy Bear
# (NOBELIUM)" no longer ends the list at its first ")".
_PAREN_PATTERN = compile_pattern(
    rf"(?P<anchor>{_ANCHOR}){_S}*\({_S}*{_MARKER}{_S}*[:,]?{_S}*"
    rf"(?P<aliases>(?:[^()]|\([^()]*\)){{3,200}})\)"
)

# "Static Tundra, also known as Berserk Bear, Ghost Blizzard and Sandworm."
# The alias run is capped at 8 repeats -- a generous bound for a real alias
# list that also keeps the match width fixed rather than unbounded.
_INLINE_PATTERN = compile_pattern(
    rf"(?P<anchor>{_ANCHOR}),?{_S}+{_MARKER}{_S}+"
    rf"(?P<aliases>{_ANCHOR}(?:{_S}*(?:,|/|,?{_S}*\band\b|,?{_S}*\bor\b){_S}*{_ANCHOR}){{0,8}})"
)

_ALIAS_SPLIT_RE = compile_pattern(r",|/|\band\b|\bor\b")

# `\w` and `\b` above are ASCII to RE2 and Unicode to `re` (ADR-0049,
# 2026-10-18): under RE2 "Müller Group (aka Berserk Bear)" had the anchor
# "Group", and "Ghøst Blizzard" was no alias.  Python's class written out
# (PY_NON_ASCII_WORD) is too large for RE2 to repeat 40 times, as _ANCHOR does
# in _INLINE_PATTERN.  So the patterns read the text with every non-ASCII word
# character turned into a letter: "Z" for a capital, which starts a name ("Élite
# Bear", #769), and "z" for any other, a word character to both engines and in
# none of the patterns' words ("áka" must not read "aka", nor "Ánd" "and").
# The names are cut from the text itself at the same offsets: one character
# stands for one.
_NON_ASCII_WORDS = compile_pattern(f"[{PY_NON_ASCII_WORD}]+")


def _masked(text: str) -> str:
    """`text` with every non-ASCII word character replaced by "Z" if it is a capital, else "z"."""
    return _NON_ASCII_WORDS.sub(
        lambda m: "".join("Z" if c.isupper() else "z" for c in m.group()), text)


# Leftover marker fragments that can survive splitting on a malformed match
# (e.g. the marker phrase itself captured as part of the alias run).
_STOPWORDS = frozenset({
    "aka", "a.k.a", "a.k.a.", "also", "known", "as", "tracked", "formerly",
    "the", "and", "or",
})

_DEFAULT_CONFIDENCE = 0.55

# Every str.isspace() character (none is past U+3000), then the punctuation:
# "Berserk Bear\xa0and\xa0Dragonfly" splits into parts that keep their blanks.
_STRIP = "".join(c for c in map(chr, range(0x3001)) if c.isspace()) + ".,;:'\"()"


def _clean_alias(raw: str) -> str | None:
    # Every run of blanks and line breaks becomes one space: the name is emitted as
    # "Berserk Bear" whatever the text put between its words.  A "(" starts an
    # annotation, not the name: "Cozy Bear (NOBELIUM)" is "Cozy Bear" (#770).
    value = " ".join(raw.split()).split("(")[0].strip(_STRIP)
    if len(value) < 3:
        return None
    if value.lower() in _STOPWORDS:
        return None
    if not value[0].isupper():
        return None
    return value


def split_alias_parts(raw: str, masked: str) -> Iterator[str]:
    """Yield the original alias fragments, including ones Stage 2g filters out."""
    start = 0
    for match in _ALIAS_SPLIT_RE.finditer(masked):
        yield raw[start:match.start()]
        start = match.end()
    yield raw[start:]


def _split_aliases(raw: str, masked: str) -> list[str]:
    """`raw` split where _ALIAS_SPLIT_RE splits `masked`, its _masked() form."""
    return [cleaned for part in split_alias_parts(raw, masked)
            if (cleaned := _clean_alias(part)) is not None]


class AliasListMatch(NamedTuple):
    start: int
    anchor_end: int
    aliases_start: int
    aliases_end: int
    end: int
    masked_aliases: str


def _matches(pattern, masked: str) -> Iterator[AliasListMatch]:
    # google-re2's span() takes a group's number, not its name.
    anchor_group, aliases_group = pattern.groupindex["anchor"], pattern.groupindex["aliases"]
    for match in pattern.finditer(masked):
        a, b = match.span(aliases_group)
        yield AliasListMatch(match.start(), match.span(anchor_group)[1], a, b, match.end(), masked[a:b])


def iter_alias_lists(text: str, *, linear_only: bool = False) -> Iterator[AliasListMatch]:
    """Read the Stage 2g grammar; optionally require RE2 and document order."""
    patterns = (_PAREN_PATTERN, _INLINE_PATTERN)
    if linear_only and any(isinstance(pattern, re.Pattern) for pattern in patterns):
        return
    masked = _masked(text)
    matches = tuple(_matches(pattern, masked) for pattern in patterns)
    if linear_only:
        yield from merge(*matches, key=lambda match: match.start)
    else:
        for stream in matches:
            yield from stream


def policy_cut_reason() -> str | None:
    """Why the policy cuts this stage off, or None.  The threshold is read on each call
    (get_threshold), not stored at import time."""
    cutoff = get_threshold("alias_list", EntityType.THREAT_ACTOR.value, _DEFAULT_CONFIDENCE)
    if _DEFAULT_CONFIDENCE < cutoff:
        return (f"the policy threshold for alias_list/threat_actor ({cutoff}) is above this "
                f"stage's confidence ({_DEFAULT_CONFIDENCE}): nothing it finds could pass")
    return None


def extract_alias_list_entities(text: str) -> list[RawEntity]:
    """
    Scan *text* for explicit "X (aka Y, Z)" / "X, also known as Y and Z"
    constructs and emit one THREAT_ACTOR RawEntity per name mentioned
    (anchor included), deduplicated by value.

    Returns [] if the text contains no such construct, or if the policy cuts
    this stage off (policy_cut_reason).  This stage never raises and never
    needs a model, so it is always `available()`.
    """
    if policy_cut_reason() is not None:
        return []

    seen: set[str] = set()
    results: list[RawEntity] = []
    for match in iter_alias_lists(text):
        anchor = _clean_alias(text[match.start:match.anchor_end])
        a, b = match.aliases_start, match.aliases_end
        aliases = _split_aliases(text[a:b], match.masked_aliases)
        if anchor is None or not aliases:
            continue

        ctx_start = max(0, match.start - 30)
        ctx_end = min(len(text), match.end + 30)
        context = text[ctx_start:ctx_end].strip()

        for name in [anchor] + aliases:
            key = name.lower()
            if key in seen:
                continue
            seen.add(key)
            results.append(RawEntity(
                value=name,
                entity_type=EntityType.THREAT_ACTOR,
                context=context[:200],
                confidence=_DEFAULT_CONFIDENCE,
                source="alias_list",
            ))

    return drop_denied(results)


def available() -> bool:
    """Always available — pure regex, no model, no network."""
    return True


# ---------------------------------------------------------------------------
# ExtractionStage class wrapper (pipeline.base)
# ---------------------------------------------------------------------------

from pipeline.base import BaseExtractionStage  # noqa: E402


class AliasListStage(BaseExtractionStage):
    """Stage-2g alias-list extractor as an ExtractionStage implementation."""

    name = "alias_list"

    def __init__(self, config=None) -> None:
        pass

    def available(self) -> bool:
        """Always True: the alias lists are matched without a model."""
        return True

    def extract(self, text: str) -> list[RawEntity]:
        """Return the names found in alias constructions of the text, such as X (aka Y, Z)."""
        return extract_alias_list_entities(text)
