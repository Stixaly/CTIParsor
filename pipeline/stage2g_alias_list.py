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

Scope: English alias constructs remain typed ``THREAT_ACTOR`` by default; when
an immediate clause prefix explicitly names software/malware (e.g. "le logiciel",
"the malware") or a tool (e.g. "l'outil", "the tool"), both anchor and aliases
adopt ``MALWARE`` or ``TOOL``.  French alias markers ("également connu sous le
nom de", "aussi appelé", "anciennement", etc.) are matched through a same-length
ASCII-folded view so every offset indexes directly into the unmodified source
text.  French comparison/distinction phrasing ("inspiré de", "basé sur",
"dérivé de", "similaire à", "distinct de", "différent de") is NOT emitted as
aliases; it is surfaced via ``extract_alias_comparison_signals`` so downstream
conflict checks (#1384, ADR-0132) can flag it before any merge.

Confidence is deliberately below the other stages' typical values (0.55) —
this is a syntactic heuristic with no learned model backing it, so it is
meant to land in the analyst's review queue rather than auto-promote. The
cutoff is registered with the same ADR-0051 calibration mechanism as every
other stage, so real accept/reject decisions can raise or lower it over
time exactly like GLiNER's or CyNER's thresholds.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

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

_FR_STOPWORDS = _STOPWORDS | frozenset({
    "egalement", "aussi", "connu", "connue", "sous", "nom", "appele", "appelee",
    "anciennement", "et", "ou", "de", "du", "des", "le", "la", "les", "un", "une",
    "d", "l", "inspire", "inspiree", "base", "basee", "derive", "derivee",
    "similaire", "distinct", "distincte", "different", "differente", "sur",
    "logiciel", "maliciel", "malware", "rancongiciel", "ransomware", "outil",
    "utilitaire", "groupe", "acteur",
})

# French 1-to-1 ASCII fold: preserves string length so every regex span indexes
# straight into the unmodified original text.  Non-French non-ASCII word chars
# (e.g. "á" in "áka") fall through to _masked(), which turns them into "z"/"Z".
_FR_FOLD_TABLE = str.maketrans({
    "à": "a", "â": "a", "ä": "a",
    "À": "A", "Â": "A", "Ä": "A",
    "é": "e", "è": "e", "ê": "e", "ë": "e",
    "É": "E", "È": "E", "Ê": "E", "Ë": "E",
    "î": "i", "ï": "i",
    "Î": "I", "Ï": "I",
    "ô": "o", "ö": "o",
    "Ô": "O", "Ö": "O",
    "ù": "u", "û": "u", "ü": "u",
    "Ù": "U", "Û": "U", "Ü": "U",
    "ç": "c", "Ç": "C",
    "ÿ": "y", "Ÿ": "Y",
    "\u2019": "'",
    "\u2018": "'",
})


def _fold_fr_for_match(text: str) -> str:
    """Return a same-length ASCII-folded view of *text* for French patterns."""
    return _masked(text.translate(_FR_FOLD_TABLE))


# French alias and comparison patterns (no `\w`, `\d`, or `\s`; RE2-safe with re.ASCII).
_FR_WORD = r"[A-Z][A-Za-z0-9_'&.-]*"
_FR_ANCHOR = rf"(?:{_FR_WORD}(?:{_GAP}{_FR_WORD}){{0,3}})"
_FR_OF = rf"(?:de{_S}+|d'{_S}*)"

_FR_MARKER_PAREN = (
    rf"(?i:(?:egalement|aussi|anciennement){_S}+connu(?:e)?{_S}+sous{_S}+le{_S}+nom{_S}+(?:de|d')"
    rf"|connu(?:e)?{_S}+sous{_S}+le{_S}+nom{_S}+(?:de|d')"
    rf"|(?:egalement|aussi|anciennement){_S}+appele(?:e)?"
    rf"|appele(?:e)?{_S}+aussi"
    rf"|anciennement)"
)
_FR_MARKER_INLINE = (
    rf"(?i:(?:egalement|aussi|anciennement){_S}+connu(?:e)?{_S}+sous{_S}+le{_S}+nom{_S}+{_FR_OF}"
    rf"|connu(?:e)?{_S}+sous{_S}+le{_S}+nom{_S}+{_FR_OF}"
    rf"|(?:egalement|aussi|anciennement){_S}+appele(?:e)?{_S}+"
    rf"|appele(?:e)?{_S}+aussi{_S}+"
    rf"|anciennement{_S}+)"
)

_FR_PAREN_PATTERN = compile_pattern(
    rf"(?P<anchor>{_FR_ANCHOR}){_S}*\({_S}*{_FR_MARKER_PAREN}{_S}*[:,]?{_S}*"
    rf"(?P<aliases>(?:[^()]|\([^()]*\)){{3,200}})\)",
    re.ASCII,
)
_FR_INLINE_PATTERN = compile_pattern(
    rf"(?P<anchor>{_FR_ANCHOR}),?{_S}+{_FR_MARKER_INLINE}"
    rf"(?P<aliases>{_FR_ANCHOR}(?:{_S}*(?:,|/|,?{_S}*\bet\b|,?{_S}*\bou\b){_S}*{_FR_ANCHOR}){{0,8}})",
    re.ASCII,
)
_FR_ALIAS_SPLIT_RE = compile_pattern(r",|/|\bet\b|\bou\b", re.ASCII)

_FR_COMPARE_MARKER_INLINE = (
    rf"(?P<marker>(?i:inspire(?:e)?{_S}+{_FR_OF}|base(?:e)?{_S}+sur{_S}+"
    rf"|derive(?:e)?{_S}+{_FR_OF}|similaire{_S}+a{_S}+"
    rf"|distinct(?:e)?{_S}+{_FR_OF}|different(?:e)?{_S}+{_FR_OF}))"
)
_FR_COMPARE_MARKER_PAREN = (
    rf"(?P<marker>(?i:inspire(?:e)?{_S}+(?:de|d')|base(?:e)?{_S}+sur"
    rf"|derive(?:e)?{_S}+(?:de|d')|similaire{_S}+a"
    rf"|distinct(?:e)?{_S}+(?:de|d')|different(?:e)?{_S}+(?:de|d')))"
)
_FR_COMPARE_INLINE_PATTERN = compile_pattern(
    rf"(?P<anchor>{_FR_ANCHOR}),?{_S}+(?:(?:est|sont){_S}+)?{_FR_COMPARE_MARKER_INLINE}"
    rf"(?P<related>{_FR_ANCHOR}(?:{_S}*(?:,|/|,?{_S}*\bet\b|,?{_S}*\bou\b){_S}*{_FR_ANCHOR}){{0,4}})",
    re.ASCII,
)
_FR_COMPARE_PAREN_PATTERN = compile_pattern(
    rf"(?P<anchor>{_FR_ANCHOR}){_S}*\({_S}*{_FR_COMPARE_MARKER_PAREN}{_S}*[:,]?{_S}*"
    rf"(?P<related>(?:[^()]|\([^()]*\)){{3,200}})\)",
    re.ASCII,
)

# Leading descriptor phrases that a Title-Case sentence start can pull into an anchor
# (e.g. "L'outil Brume, aussi appelé Vent" -> anchor "Brume", context cue "L'outil").
_LEADING_DESCRIPTOR_RE = compile_pattern(
    rf"^(?i:(?:l'{_S}*|de{_S}+l'{_S}*)(?:outil|utilitaire){_S}+"
    rf"|(?:le|la|les|ce|cet|cette|un|une|du|des|the){_S}+"
    rf"(?:(?:logiciel|maliciel|malware|rancongiciel|ransomware|porte{_S}+derobee"
    rf"|cheval{_S}+de{_S}+troie|chargeur|programme|souche|famille{_S}+de{_S}+malwares"
    rf"|outil|utilitaire|groupe|acteur|software|tool|group|actor){_S}+)?)",
    re.ASCII,
)

_MALWARE_CUE_RE = compile_pattern(
    rf"(?i:(?:(?:le|ce|un|du|la|cette|une|the){_S}+(?:logiciel|maliciel|malware"
    rf"|rancongiciel|ransomware|porte{_S}+derobee|cheval{_S}+de{_S}+troie"
    rf"|chargeur|programme|souche|famille{_S}+de{_S}+malwares|software))){_S}*$",
    re.ASCII,
)
_TOOL_CUE_RE = compile_pattern(
    rf"(?i:(?:(?:l'|de{_S}+l'){_S}*(?:outil|utilitaire)|(?:cet|un){_S}+(?:outil|utilitaire)"
    rf"|the{_S}+tool)){_S}*$",
    re.ASCII,
)
_CLAUSE_BREAK_RE = compile_pattern(r"[.!?;:\n\r]", re.ASCII)
_CHEVAL_DE_PREFIX_RE = compile_pattern(rf"(?i:cheval{_S}+de{_S}+)$", re.ASCII)
_TROIE_HEAD_RE = compile_pattern(rf"^(?i:troie{_S}+)", re.ASCII)

_DEFAULT_CONFIDENCE = 0.55

# Every str.isspace() character (none is past U+3000), then the punctuation:
# "Berserk Bear\xa0and\xa0Dragonfly" splits into parts that keep their blanks.
_STRIP = "".join(c for c in map(chr, range(0x3001)) if c.isspace()) + ".,;:'\"()"


@dataclass(frozen=True)
class AliasConflictSignal:
    """A comparison or distinction mention that must not be emitted as an alias.

    Downstream conflict handling (#1384, ADR-0132) can inspect these signals
    with their exact unmodified offsets into the source text before any merge.
    """

    anchor: str
    related_name: str
    relation_kind: str
    entity_type: EntityType
    context: str
    start: int
    end: int
    reason: str

    def to_dict(self) -> dict[str, object]:
        """Serialize this conflict signal as a JSON-compatible dictionary."""
        return {
            "anchor": self.anchor,
            "related_name": self.related_name,
            "relation_kind": self.relation_kind,
            "entity_type": self.entity_type.value,
            "context": self.context,
            "start": self.start,
            "end": self.end,
            "reason": self.reason,
        }


def _clean_alias(raw: str, *, stopwords: frozenset[str] = _STOPWORDS,
                 fold_for_check: bool = False) -> str | None:
    # Every run of blanks and line breaks becomes one space: the name is emitted as
    # "Berserk Bear" whatever the text put between its words.  A "(" starts an
    # annotation, not the name: "Cozy Bear (NOBELIUM)" is "Cozy Bear" (#770).
    value = " ".join(raw.split()).split("(")[0].strip(_STRIP)
    if len(value) < 3:
        return None
    check = value.translate(_FR_FOLD_TABLE).lower() if fold_for_check else value.lower()
    if check in stopwords:
        return None
    if not value[0].isupper():
        return None
    return value


def _strip_leading_descriptor(
    raw: str,
    folded: str,
    before_folded: str = "",
) -> tuple[str, str, int]:
    """Strip a leading descriptor such as ``"L'outil "`` or ``"Troie "`` (after
    ``"cheval de "``) from *raw*, returning ``(cleaned_raw, stripped_folded_prefix, char_offset)``."""
    m = _LEADING_DESCRIPTOR_RE.match(folded)
    if m is not None:
        offset = m.end()
        return raw[offset:], folded[:offset], offset
    if before_folded and _CHEVAL_DE_PREFIX_RE.search(before_folded):
        tm = _TROIE_HEAD_RE.match(folded)
        if tm is not None:
            offset = tm.end()
            return raw[offset:], folded[:offset], offset
    return raw, "", 0


def _prefix_for_type(folded: str, anchor_start: int) -> str:
    """Return the immediate same-line/same-clause prefix ending at *anchor_start*."""
    window_start = max(0, anchor_start - 80)
    prefix = folded[window_start:anchor_start]
    last_break = -1
    for m in _CLAUSE_BREAK_RE.finditer(prefix):
        last_break = m.end()
    if last_break >= 0:
        prefix = prefix[last_break:]
    return prefix


def _infer_entity_type(prefix_folded: str) -> EntityType:
    """Infer ``MALWARE`` or ``TOOL`` from an immediate clause prefix, else ``THREAT_ACTOR``."""
    if _TOOL_CUE_RE.search(prefix_folded):
        return EntityType.TOOL
    if _MALWARE_CUE_RE.search(prefix_folded):
        return EntityType.MALWARE
    return EntityType.THREAT_ACTOR


def _split_aliases(raw: str, masked: str, *, split_re=_ALIAS_SPLIT_RE,
                   stopwords: frozenset[str] = _STOPWORDS,
                   fold_for_check: bool = False) -> list[str]:
    """`raw` split where *split_re* splits `masked`, its masked/folded form."""
    out: list[str] = []
    start = 0
    for end, after in [*((m.start(), m.end()) for m in split_re.finditer(masked)),
                       (len(raw), len(raw))]:
        cleaned = _clean_alias(raw[start:end], stopwords=stopwords, fold_for_check=fold_for_check)
        if cleaned is not None:
            out.append(cleaned)
        start = after
    return out


def policy_cut_reason() -> str | None:
    """Why the policy cuts this stage off, or None.  The threshold is read on each call
    (get_threshold), not stored at import time."""
    cutoff = get_threshold("alias_list", EntityType.THREAT_ACTOR.value, _DEFAULT_CONFIDENCE)
    if _DEFAULT_CONFIDENCE < cutoff:
        return (f"the policy threshold for alias_list/threat_actor ({cutoff}) is above this "
                f"stage's confidence ({_DEFAULT_CONFIDENCE}): nothing it finds could pass")
    return None


def _relation_kind_and_reason(marker_orig: str, marker_folded: str) -> tuple[str, str]:
    """Classify a French comparison/distinction marker for ADR-0132 conflict signaling."""
    label = " ".join(marker_orig.split())
    norm = marker_folded.strip().lower()
    if norm.startswith(("distinct", "different")):
        return (
            "distinct_not_alias",
            f"distinction phrasing ({label!r}) indicates separate entities, not an alias (ADR-0132)",
        )
    return (
        "comparison_not_alias",
        f"comparison phrasing ({label!r}) indicates similarity or derivation, not an alias (ADR-0132)",
    )


def extract_alias_comparison_signals(text: str) -> list[AliasConflictSignal]:
    """Extract French comparison and distinction mentions that are not aliases.

    Detects phrasing such as ``"inspiré de"``, ``"basé sur"``, ``"dérivé de"``,
    ``"similaire à"`` (``comparison_not_alias``) and ``"distinct de"``,
    ``"différent de"`` (``distinct_not_alias``) with exact character offsets
    into the unmodified *text*.  Never raises and requires no model.
    """
    if not text:
        return []

    folded = _fold_fr_for_match(text)
    seen: set[tuple[str, str, str, int, int]] = set()
    signals: list[AliasConflictSignal] = []

    for pattern in (_FR_COMPARE_PAREN_PATTERN, _FR_COMPARE_INLINE_PATTERN):
        anchor_g = pattern.groupindex["anchor"]
        marker_g = pattern.groupindex["marker"]
        related_g = pattern.groupindex["related"]
        for m in pattern.finditer(folded):
            a_start, a_end = m.span(anchor_g)
            before_folded = _prefix_for_type(folded, a_start)
            raw_anchor, stripped_prefix, prefix_shift = _strip_leading_descriptor(
                text[a_start:a_end], folded[a_start:a_end], before_folded,
            )
            anchor = _clean_alias(raw_anchor, stopwords=_FR_STOPWORDS, fold_for_check=True)
            if anchor is None:
                continue

            r_start, r_end = m.span(related_g)
            related_items = _split_aliases(
                text[r_start:r_end], folded[r_start:r_end],
                split_re=_FR_ALIAS_SPLIT_RE, stopwords=_FR_STOPWORDS, fold_for_check=True,
            )
            if not related_items:
                continue

            m_start, m_end = m.span(marker_g)
            relation_kind, reason = _relation_kind_and_reason(text[m_start:m_end], folded[m_start:m_end])
            type_prefix = before_folded + stripped_prefix
            entity_type = _infer_entity_type(type_prefix)

            span_start = a_start + prefix_shift
            span_end = m.end()
            ctx_start = max(0, span_start - 30)
            ctx_end = min(len(text), span_end + 30)
            context = text[ctx_start:ctx_end].strip()[:200]

            for related_name in related_items:
                key = (anchor.lower(), related_name.lower(), relation_kind, span_start, span_end)
                if key in seen:
                    continue
                seen.add(key)
                signals.append(AliasConflictSignal(
                    anchor=anchor,
                    related_name=related_name,
                    relation_kind=relation_kind,
                    entity_type=entity_type,
                    context=context,
                    start=span_start,
                    end=span_end,
                    reason=reason,
                ))

    return signals


def extract_alias_list_entities(text: str) -> list[RawEntity]:
    """
    Scan *text* for explicit English and French alias-list constructs such as
    ``"X (aka Y, Z)"``, ``"X, also known as Y and Z"``, and
    ``"Le logiciel X, également connu sous le nom de Y et Z"``, and emit one
    RawEntity per name mentioned (anchor included), deduplicated by value.

    Entity type defaults to ``THREAT_ACTOR`` unless an immediate software/malware
    or tool cue precedes the anchor.  Returns [] if the text contains no such
    construct, or if the policy cuts this stage off (policy_cut_reason).  This
    stage never raises and never needs a model, so it is always `available()`.
    """
    if policy_cut_reason() is not None:
        return []

    seen: set[str] = set()
    results: list[RawEntity] = []
    masked = _masked(text)
    folded = _fold_fr_for_match(text)          # once: it reads the whole text

    for pattern in (_PAREN_PATTERN, _INLINE_PATTERN):
        # google-re2's span() takes a group's number, not its name
        anchor_group, aliases_group = pattern.groupindex["anchor"], pattern.groupindex["aliases"]
        for m in pattern.finditer(masked):
            a, b = m.span(anchor_group)
            anchor = _clean_alias(text[a:b])
            r_start, r_end = m.span(aliases_group)
            aliases = _split_aliases(text[r_start:r_end], masked[r_start:r_end])
            if anchor is None or not aliases:
                continue

            entity_type = _infer_entity_type(_prefix_for_type(folded, a))
            ctx_start = max(0, m.start() - 30)
            ctx_end = min(len(text), m.end() + 30)
            context = text[ctx_start:ctx_end].strip()

            for name in [anchor] + aliases:
                key = name.lower()
                if key in seen:
                    continue
                seen.add(key)
                results.append(RawEntity(
                    value=name,
                    entity_type=entity_type,
                    context=context[:200],
                    confidence=_DEFAULT_CONFIDENCE,
                    source="alias_list",
                ))

    # Dedicated French matching pass using 1-to-1 accent folding so English
    # _masked() semantics (e.g. "áka" must not read "aka") remain untouched.
    for pattern in (_FR_PAREN_PATTERN, _FR_INLINE_PATTERN):
        anchor_group, aliases_group = pattern.groupindex["anchor"], pattern.groupindex["aliases"]
        for m in pattern.finditer(folded):
            a, b = m.span(anchor_group)
            before_folded = _prefix_for_type(folded, a)
            raw_anchor, stripped_prefix, _prefix_shift = _strip_leading_descriptor(
                text[a:b], folded[a:b], before_folded,
            )
            anchor = _clean_alias(raw_anchor, stopwords=_FR_STOPWORDS, fold_for_check=True)
            r_start, r_end = m.span(aliases_group)
            aliases = _split_aliases(
                text[r_start:r_end], folded[r_start:r_end],
                split_re=_FR_ALIAS_SPLIT_RE, stopwords=_FR_STOPWORDS, fold_for_check=True,
            )
            if anchor is None or not aliases:
                continue

            type_prefix = before_folded + stripped_prefix
            entity_type = _infer_entity_type(type_prefix)
            ctx_start = max(0, m.start() - 30)
            ctx_end = min(len(text), m.end() + 30)
            context = text[ctx_start:ctx_end].strip()

            for name in [anchor] + aliases:
                key = name.lower()
                if key in seen:
                    continue
                seen.add(key)
                results.append(RawEntity(
                    value=name,
                    entity_type=entity_type,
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
