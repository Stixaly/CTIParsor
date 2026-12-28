"""Document-level coreference resolution — issue #951.

A report names a group once, then writes "the group", "the actor", "this
loader", "it".  A relationship extracted from a sentence that only carries the
anaphor is lost, or attached to the wrong subject, because nothing in the
pipeline says who the anaphor is.  This module resolves the anaphors of ONE
document, before Stage 3 extracts and verifies relationships from it.

Two engines, one at a time (never both on the same text):

- `local` — deterministic rules, no model call.  A definite description
  ("the group", "the malware", "this tool") takes the type its noun carries;
  the antecedent is the named entity of that type in the same paragraph.
  A bare pronoun ("it", "they", "this") takes the nearest preceding mention.
- `llm` — one extra LLM call over the whole document.  The model returns, for
  each known entity, its anaphoric mentions WITH character offsets; the code
  then verifies every offset against the text (a mention whose span does not
  read as its surface is dropped, not trusted) — positions are checked by the
  code, never by the model.

Both engines obey the same hard rule: when two antecedents of the same type are
possible, the anaphor is NEVER resolved — it is recorded as `ambiguous` and
surfaced for review (rule 4 of the issue).  Resolved mentions are recorded with
their span, so the chain can be kept in a relationship's proof (the
`coref_chain` field of RelationshipExtracted).  Stage 4 emits that chain as
`x_coref_chain` on the relationship SRO, rendered by
pipeline/edge_justification.py; the worker persists it as
`relationships.coref_chain_json` so a bundle rebuilt from the DB keeps it too
(column added by migration v0033 — until it lands, a rebuilt bundle's SROs
simply carry no `x_coref_chain`; the code paths are written to work with or
without the column).

Setting: COREF_RESOLUTION=off|local|llm (default off — the default changes only
on a published measurement, as ADR-0121 does for Stage 3t).  The chunk pass of
Stage 3 always uses `local` when coreference is on (no extra call per chunk);
the document-level pass uses the configured engine, so `llm` costs exactly one
call per document.
"""
from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from api.logging_config import get_logger
from pipeline.llm_parse import (
    JsonScan,
    ScanExhausted,
    fit_report_kept,
    model_response_schema,
    response_schema_ctx,
)
from pipeline.object_mentions import MentionIndex

logger = get_logger(__name__)

# ── Setting ──────────────────────────────────────────────────────────────────

COREF_OFF = "off"
COREF_LOCAL = "local"
COREF_LLM = "llm"
_ENGINES = (COREF_OFF, COREF_LOCAL, COREF_LLM)


def coref_setting() -> str:
    """COREF_RESOLUTION as one of off/local/llm; anything else is off, so a
    typo never turns an unmeasured path on.  Read at call time, never cached at
    import, so an env change is seen by the next call."""
    raw = (os.getenv("COREF_RESOLUTION") or COREF_OFF).strip().lower()
    return raw if raw in _ENGINES else COREF_OFF


def coref_enabled() -> bool:
    """True when document-level coreference resolution runs at all."""
    return coref_setting() != COREF_OFF


def chunk_notes_enabled() -> bool:
    """COREF_CHUNK_NOTES (default true): whether the per-chunk extraction
    prompts also carry coreference notes (resolved with the local rules on the
    chunk alone).  Off isolates the document-level pass's chains — the ablation
    the #951 measurement runs."""
    raw = (os.getenv("COREF_CHUNK_NOTES") or "1").strip().lower()
    return raw in ("1", "true", "yes", "on")


# ── Vocabulary of anaphoric expressions ──────────────────────────────────────

# A definite description carries the TYPE of its noun: "the group" can only be
# a threat actor, "the loader" only a malware.  Matched case-insensitively on
# whole words; the captured surface is the match itself.
_TYPED: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:the|this|that)\s+(?:threat\s+)?(?:group|actor|attackers?|adversar(?:y|ies)|"
                r"intruder|intrusion|operators?)\b", re.I), "threat_actor"),
    (re.compile(r"\b(?:the|this|that)\s+campaign\b", re.I), "campaign"),
    (re.compile(r"\b(?:the|this|that)\s+(?:malware|loader|payload|backdoor|implant|dropper|rat|"
                r"trojan|virus|worm|spyware|stealer|ransomware)\b", re.I), "malware"),
    (re.compile(r"\b(?:the|this|that)\s+tool\b", re.I), "tool"),
    # The same nouns in French (#951).
    (re.compile(r"\b(?:(?:les?|ces?|cet)\s+|l['\u2019])(?:groupe|acteur|attaquants?|assaillants?|"
                r"mode\s+op\u00e9ratoire)\b", re.I), "threat_actor"),
    (re.compile(r"\b(?:la|cette)\s+campagne\b", re.I), "campaign"),
    (re.compile(r"\b(?:(?:la|le|ce|cet|cette)\s+|l['\u2019])(?:maliciel|(?:logiciel|programme|code)\s+malveillant|"
                r"chargeur|charge\s+utile|porte\s+d\u00e9rob\u00e9e|implant|cheval\s+de\s+troie|virus|ver|"
                r"ran\u00e7ongiciel)\b", re.I), "malware"),
    (re.compile(r"\b(?:cet\s+|l['\u2019])outil\b", re.I), "tool"),
)

# A bare pronoun / demonstrative carries no type: it attaches to the nearest
# preceding mention, whatever its type.
# None is read when it stands for nothing ("it is reported that", "il est possible"); the French "il" is not read in
# capitals ("IL" is a place) nor inside a domain name ("bank.co.il") either.
_IT_NOTHING = (r"(?!(?:['\u2019]s|\s+(?:is|was|has\s+been|remains))\s+(?:(?:not|also|now|still|\w+ly)\s+)*"
               r"(?:reported|believed|thought|known|assessed|estimated|suspected|understood|noted|assumed|said|alleged|"
               r"possible|probable|likely|unlikely|plausible|clear|unclear|unknown|worth\s+noting|important\s+to\s+note)"
               r"\s+(?:that|whether|if|how|who|why)\b|\s+(?:seems|appears)\s+that\b)")
_IL_NOTHING = (r"(?!\s+(?:ne\s+|n['\u2019])?(?:s['\u2019]agi|y\s+a|faut|faudra|semble|convient|se\s+peut|"
               r"est\s+(?:(?:pas|peu|tr\u00e8s|aussi|\u00e9galement)\s+)*(?:(?:im)?(?:possible|probable)|important|"
               r"n\u00e9cessaire|\u00e0\s+(?:noter|souligner|signaler|craindre|pr\u00e9voir))|"
               r"(?:est|a\s+\u00e9t\u00e9)\s+(?:\w+ment\s+)?\w+\s+que\b))")
_PRONOUN = re.compile(r"\b(?:(?i:it" + _IT_NOTHING + r"|they|this|that|its|their)|[Ii]ls|[Ee]lles?|[Cc]el(?:ui|le)-ci|"
                      r"(?<![.\-/@])[Ii]l" + _IL_NOTHING + r")\b")

# "Le groupe Birch Fox", "the malware Oldrat": the name follows, so the noun refers to nothing before it.
_BEFORE_NAME = re.compile(r"(?:[ \t\u00a0\u202f]*\n)?[ \t\u00a0\u202f]*(?:[\u00ab\u201c\u2018\"'][ \u00a0\u202f]?)?")


def _name_follows(text: str, m: re.Match[str], names: dict[int, set[str]], etype: str) -> bool:
    """Is the noun of `m` followed by its own name?  A known name says it by its type, on the next line too.  An
    unknown one is a capitalised word on the same line, unless the noun itself is in capitals, as in a title."""
    gap = _BEFORE_NAME.match(text, m.end())
    pos = gap.end() if gap else m.end()
    if pos == m.end():
        return False
    if pos in names:
        return etype in names[pos]
    noun = m.group(0).split()[-1]
    same_line = "\n" not in text[m.end():pos]
    return same_line and noun == noun.lower() and re.match(r"[A-Z0-9]", text[pos:pos + 1]) is not None


#: Every anaphoric expression this module looks for — shared with the
#: evaluation harness (evaluation/coref_951.py) so the counting and the
#: resolution use the same vocabulary.
ANAPHOR_PATTERNS: tuple[re.Pattern[str], ...] = tuple(p for p, _ in _TYPED) + (_PRONOUN,)


def is_anaphor(surface: str) -> bool:
    """True when `surface` (a single expression) is one of the anaphors above."""
    s = surface.strip().lower()
    return any(p.fullmatch(s) for p in ANAPHOR_PATTERNS)


def _is_typed(surface: str) -> bool:
    """True for "the group", which names a type; False for "it" and "that"."""
    return any(p.fullmatch(surface) for p, _ in _TYPED)


# ── Data ─────────────────────────────────────────────────────────────────────


class CorefNote(BaseModel):
    """One anaphoric mention, as resolved (or refused) — the unit kept in a
    relationship's proof."""
    surface: str                 # the anaphor as written in the text
    start: int                   # char offset in the document text
    end: int
    resolves_to: str             # the entity value the anaphor refers to ("" when ambiguous)
    entity_type: str = ""        # the type of that entity
    via: str = "local"           # "local" | "llm" | "ambiguous"
    candidates: list[str] = Field(default_factory=list)   # ambiguous: the possible antecedents


@dataclass
class CorefResolution:
    """What one resolution pass found in one document."""
    notes: list[CorefNote] = field(default_factory=list)        # resolved, positions verified
    ambiguous: list[CorefNote] = field(default_factory=list)    # never resolved — review
    dropped: int = 0                                            # LLM mentions whose position failed

    def resolved_block(self) -> str:
        """The prompt block listing the resolved chains, or a one-line none."""
        if not self.notes:
            return "None."
        lines = []
        for n in self.notes:
            lines.append(f'- "{n.surface}" (chars {n.start}-{n.end}) = {n.resolves_to}'
                         + (f" [{n.entity_type}]" if n.entity_type else ""))
        return "\n".join(lines)

    def ambiguous_block(self) -> str:
        """The prompt block listing the anaphors left unresolved on purpose."""
        if not self.ambiguous:
            return "None."
        lines = []
        for n in self.ambiguous:
            cands = ", ".join(n.candidates) if n.candidates else "?"
            lines.append(f'- "{n.surface}" (chars {n.start}-{n.end}) is ambiguous: {cands}')
        return "\n".join(lines)

    def render(self) -> str:
        """Both blocks, as one prompt section."""
        return (f"Resolved anaphors:\n{self.resolved_block()}\n"
                f"Ambiguous anaphors (do NOT guess; attribute only what the sentence itself names):\n"
                f"{self.ambiguous_block()}")

    def attach(self, evidence_text: str, span: tuple[int, int] | None = None) -> list[CorefNote]:
        """The notes (resolved AND ambiguous) the quote `evidence_text` relies
        on — the chain a relationship's proof keeps.

        Issue #1268: when `span` is given — the (start, end) char offsets of
        `evidence_text` located in the document text — only the notes whose
        DOCUMENT offsets fall inside the span are returned
        (`span[0] <= n.start and n.end <= span[1]`).  Without that filter, an
        identical anaphor in a completely different paragraph ("It" twice in
        one report) leaked into the quote and attached the wrong antecedent.
        Without a span (no document at hand, e.g. a direct call on a bare
        quote) the surface-only match below is used, as before."""
        if not evidence_text:
            return []
        if span is not None:
            start, end = span
            return [n for n in (*self.notes, *self.ambiguous)
                    if start <= n.start and n.end <= end]
        low = f" {evidence_text.lower()} "
        out = []
        for n in [*self.notes, *self.ambiguous]:
            needle = f" {n.surface.lower()} "
            if needle in low or _word_contains(low, n.surface.lower()):
                out.append(n)
        return out


def rests_on_ambiguous(rel: Any) -> bool:
    """Does the relationship rest on an anaphor left unresolved?  One of its ends is a possible antecedent
    of an ambiguous anaphor of its quote, and the quote neither names that end nor holds an anaphor
    resolved to it.  "this" and "that" count for nothing here: most of them are no reference to an entity ("this
    year", "reported that")."""
    quote = (rel.evidence_text or "").lower()
    resolved = {n.resolves_to.strip().lower() for n in rel.coref_chain if n.via != "ambiguous"}
    possible = {c.strip().lower() for n in rel.coref_chain
                if n.via == "ambiguous" and n.surface.strip().lower() not in ("this", "that") for c in n.candidates}
    return any(end in possible and end not in resolved and not _word_contains(quote, end)
               for end in (rel.source_value.strip().lower(), rel.target_value.strip().lower()))


#: Anaphors listed by position in one Stage 3d prompt, at most.
_MAX_POSITIONED = 40


def references_to(coref: CorefResolution | None, names: Iterable[str], text: str, passage: str = "") -> list[str]:
    """The prompt lines for the anaphors of `text` that mean one of `names`.

    One line per expression when each time `text` uses it, it means the same entity; otherwise (it is ambiguous or
    unresolved somewhere, or means two entities) one line per resolved use, with its position.  `passage` is the part
    of `text` the prompt shows, when it does not show all of it: a position would be wrong there, so only the first
    kind is listed."""
    if coref is None:
        return []
    wanted = {n.strip().lower() for n in names}
    shown = (passage or text).lower()
    by_surface: dict[str, list[CorefNote]] = {}
    for note in coref.notes:
        by_surface.setdefault(note.surface.lower(), []).append(note)
    always: list[str] = []
    positioned: list[CorefNote] = []
    for surface, notes in by_surface.items():
        entities = {n.resolves_to.strip().lower() for n in notes}
        if not wanted & entities:
            continue
        uses = len(re.findall(r"(?<!\w)" + re.escape(surface) + r"(?!\w)", text, re.I))
        if len(entities) == 1 and len({n.start for n in notes}) >= uses:
            if _word_contains(shown, surface):
                always.append(f'- "{surface}" = "{notes[0].resolves_to}"')
        elif not passage or passage == text:
            positioned += [n for n in notes if n.resolves_to.strip().lower() in wanted]
    positioned.sort(key=lambda n: n.start)
    return always + [f'- "{n.surface}" (chars {n.start}-{n.end}) = "{n.resolves_to}"'
                     for n in positioned[:_MAX_POSITIONED]]


def coref_chain_to_json(chain: Iterable[CorefNote] | None) -> str | None:
    """#1268 — serialize a resolved chain for the `relationships.coref_chain_json`
    column (migration v0033): None when the chain is empty, so the column stays
    NULL for the overwhelming majority of rows."""
    notes = list(chain or [])
    if not notes:
        return None
    return json.dumps([n.model_dump(mode="json") for n in notes], ensure_ascii=False)


def coref_chain_from_json(raw: object) -> list[CorefNote]:
    """Inverse of `coref_chain_to_json`, tolerant by contract: NULL, unreadable
    JSON, a non-list, or invalid notes give [] (an unreadable chain is no chain),
    so a finalize rebuild never fails on a row.  Dropped items are logged."""
    if not raw or not isinstance(raw, str):
        return []
    try:
        data = json.loads(raw)
    except (ValueError, TypeError) as exc:
        logger.warning("stored coref chain is not valid JSON (%s); the chain is lost", exc)
        return []
    if not isinstance(data, list):
        return []
    out: list[CorefNote] = []
    unreadable = 0
    for item in data:
        try:
            out.append(CorefNote.model_validate(item))
        except ValueError:
            unreadable += 1
    if unreadable:
        logger.warning("%d stored coref note(s) no longer validate and are dropped", unreadable)
    return out


def _word_contains(haystack: str, needle: str) -> bool:
    # "the group" inside "the grouping" is not an anaphor; keep whole words.
    return re.search(r"(?<![\w])" + re.escape(needle) + r"(?![\w])", haystack) is not None


# ── Local engine (rules, no model call) ──────────────────────────────────────

#: Paragraph = the anaphor's scope.  A report paragraph is a block of text
#: separated by a blank line; an anaphor does not cross a blank line in the
#: local engine.
def _paragraphs(text: str) -> list[tuple[int, int, int, int]]:
    """(start, end, para_start, para_end) of every non-empty block."""
    out = []
    pos = 0
    for m in re.finditer(r"\n\s*\n", text):
        block = text[pos:m.start()]
        if block.strip():
            out.append((pos, m.start(), pos, m.start()))
        pos = m.end()
    if text[pos:].strip():
        out.append((pos, len(text), pos, len(text)))
    return out


def _para_of(paragraphs: Sequence[tuple[int, int, int, int]], pos: int) -> tuple[int, int] | None:
    for start, end, pstart, pend in paragraphs:
        if start <= pos < end:
            return (pstart, pend)
    # pos on a blank line: the paragraph that follows
    for _start, _end, pstart, pend in paragraphs:
        if pstart >= pos:
            return (pstart, pend)
    return None


def resolve_local(text: str, entities: Iterable[Any]) -> CorefResolution:
    """Rule-based resolution over `text`.

    `entities` are RawEntity-like objects (`.value`, `.entity_type.value`).
    A named entity anchors only where its value occurs in the text.  For a
    typed description, the antecedent is the unique preceding entity of that
    type in the same paragraph — one candidate resolves, two or more are
    ambiguous (never guessed, rule 4).  For a bare pronoun, the antecedent is
    the nearest preceding mention in the paragraph, unless two mentions of that
    same type are possible, which is ambiguous too; with no mention in the
    paragraph, the document's only already-named entity wins, else nothing.
    """
    res = CorefResolution()
    if not text:
        return res
    index = MentionIndex(text)
    names: list[tuple[int, int, str, str]] = []   # start, end, value, type
    seen: set[tuple[str, str]] = set()
    for e in entities:
        value = getattr(e, "value", "")
        etype = getattr(getattr(e, "entity_type", None), "value", "")
        if not value or (value.lower(), etype) in seen:
            continue
        seen.add((value.lower(), etype))
        for start, end in index.spans(value, entity_type=etype):
            names.append((start, end, value, etype))
    if not names:
        return res
    names.sort()
    types_at: dict[int, set[str]] = {}
    for start, _end, _value, etype in names:
        types_at.setdefault(start, set()).add(etype)
    paragraphs = _paragraphs(text)

    def name_mentions_before(pos: int, para: tuple[int, int] | None) -> list[tuple[int, int, str, str]]:
        if para is None:
            return [n for n in names if n[0] < pos]
        return [n for n in names if n[0] < pos and para[0] <= n[0] < para[1]]

    # Pass 1: typed descriptions (they carry a type, so they cannot be pronouns).
    resolved_spans: list[tuple[int, int, str, str]] = []   # treat as mentions for pass 2
    for pattern, etype in _TYPED:
        for m in pattern.finditer(text):
            if _name_follows(text, m, types_at, etype):
                continue
            para = _para_of(paragraphs, m.start())
            cands = {n[2]: n for n in name_mentions_before(m.start(), para) if n[3] == etype}
            surface = m.group(0)
            if len(cands) == 1:
                value = next(iter(cands))
                res.notes.append(CorefNote(surface=surface, start=m.start(), end=m.end(),
                                           resolves_to=value, entity_type=etype, via="local"))
                resolved_spans.append((m.start(), m.end(), value, etype))
            elif len(cands) >= 2:
                # two DIFFERENT entities of the same type are possible: never guess (rule 4)
                res.ambiguous.append(CorefNote(surface=surface, start=m.start(), end=m.end(),
                                               resolves_to="", entity_type=etype, via="ambiguous",
                                               candidates=sorted(cands)))
            # 0 candidates in the paragraph: unresolved, no note (not ambiguous — nothing to choose)

    # Pass 2: bare pronouns, on name mentions plus the typed anaphors resolved above.
    mentions = sorted([*names, *resolved_spans])
    typed_spans = [m.span() for pattern, _etype in _TYPED for m in pattern.finditer(text)]
    for m in _PRONOUN.finditer(text):
        # "its"/"their" are possessive determiners, not standalone pronouns: skip them
        # (they never head a clause, so they carry no subject to resolve).
        if m.group(0).lower() in ("its", "their"):
            continue
        # "this"/"that" heading a typed description ("this loader") is a
        # determiner, not a pronoun: pass 1 already resolved the whole phrase —
        # a second, overlapping note would contradict it in the proof.
        if any(not (m.end() <= ts or te <= m.start()) for ts, te in typed_spans):
            continue
        para = _para_of(paragraphs, m.start())
        prior = [n for n in mentions if n[0] < m.start()
                 and (para is None or para[0] <= n[0] < para[1])]
        surface = m.group(0)
        if prior:
            nearest = prior[-1]
            same_type_values = {n[2] for n in prior if n[3] == nearest[3]}
            if len(same_type_values) == 1:
                res.notes.append(CorefNote(surface=surface, start=m.start(), end=m.end(),
                                           resolves_to=nearest[2], entity_type=nearest[3],
                                           via="local"))
            else:
                # two different entities of the nearest's type are possible: never guess
                res.ambiguous.append(CorefNote(surface=surface, start=m.start(), end=m.end(),
                                               resolves_to="", entity_type=nearest[3],
                                               via="ambiguous",
                                               candidates=sorted(same_type_values)))
        else:
            # No mention in the paragraph: the document's single named entity so far.
            doc_prior = [n for n in mentions if n[0] < m.start()]
            if len({n[2] for n in doc_prior}) == 1:
                only = doc_prior[0]
                res.notes.append(CorefNote(surface=surface, start=m.start(), end=m.end(),
                                           resolves_to=only[2], entity_type=only[3], via="local"))
    return res


# ── LLM engine (one document pass, positions verified by the code) ──────────

class _CorefMention(BaseModel):
    surface: str
    start: int
    end: int


class _CorefChain(BaseModel):
    entity: str
    mentions: list[_CorefMention] = Field(default_factory=list)


class _CorefAnswer(BaseModel):
    chains: list[_CorefChain] = Field(default_factory=list)


_COREF_SYSTEM = """\
You are a strict CTI reading assistant.  You resolve coreference in ONE report:
for each named entity of the list, you list the anaphoric expressions of the
text (pronouns like "it"/"they", definite descriptions like "the group",
"the actor", "the malware", "this loader") that refer to that entity.

Rules:
- Answer ONLY with the JSON schema given.
- "start"/"end" are CHARACTER OFFSETS in the report text below: text[start:end]
  must be exactly the "surface" you write.  Count carefully; a wrong offset is
  dropped by the caller.
- Only anaphors, never the entity's own name: do not list "APT29" as a mention
  of APT29.
- When an anaphor could refer to two entities of the same type, assign it to
  NEITHER: omit it (the caller treats an omitted anaphor as ambiguous).
- The report may be in French: "il", "ce groupe", "le maliciel" are anaphors too.
- Omit entities with no anaphor.
"""

_COREF_USER_TEMPLATE = """\
Report text:
---
{text}
---

Named entities of this report (value — type):
{entity_list}

Return the chains: for each entity, its anaphoric mentions with character offsets."""


def coref_response_schema() -> dict:
    """The JSON schema of one coref-pass answer."""
    return model_response_schema(_CorefAnswer, name="coref")


#: Mentions per entity the pass may return — a runaway answer is cut by the
#: caller, not trusted.
_MAX_MENTIONS_PER_ENTITY = 60
#: Chains (entities) per answer.
_MAX_CHAINS = 200


def _word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _whole_word(text: str, start: int, end: int) -> bool:
    """True when text[start:end] is not glued to a word on either side — a
    span reading "it" inside "with" is not the pronoun."""
    return ((start == 0 or not _word_char(text[start - 1]))
            and (end >= len(text) or not _word_char(text[end])))


def _verify_position(text: str, surface: str, start: int, end: int) -> tuple[int, int, str] | None:
    """(start, end, surface) when the LLM's offsets really read as `surface`
    AS A WHOLE WORD, else None.  Exact first, then case-insensitive at the same
    span, then the surface searched as a whole word in a small window around
    the given span — the offset is corrected, never trusted.  A mention whose
    span is out of text, or glued into a larger word ("it" inside "with",
    "the group" inside "the grouping"), is dropped: a wrong offset must never
    produce a resolution."""
    if not (0 <= start < end <= len(text)):
        return None
    span = text[start:end]
    if span == surface or span.strip().lower() == surface.strip().lower():
        cand = (start, end, span)
    else:
        window_start = max(0, start - 40)
        m = re.search(r"(?<![\w])" + re.escape(surface.strip()) + r"(?![\w])",
                      text[window_start:min(len(text), end + 40)], re.IGNORECASE)
        if m is None:
            return None
        s = window_start + m.start()
        cand = (s, s + len(m.group(0)), m.group(0))
    s, e, surf = cand
    if not _whole_word(text, s, e):
        return None
    return (s, e, surf)


def resolve_llm(text: str, entities: Iterable[Any], llm_fn: Callable[[str, str], str],
                *, max_prompt_chars: int | None = None) -> CorefResolution:
    """One LLM pass over `text` returning mention chains; every position is
    verified against the text by `_verify_position` — a mention whose span does
    not read as its surface is dropped and counted, never kept."""
    res = CorefResolution()
    if not text:
        return res
    entities = list(entities)
    ents = []
    seen = set()
    for e in entities:
        value = getattr(e, "value", "")
        etype = getattr(getattr(e, "entity_type", None), "value", "")
        if value and (value.lower(), etype) not in seen:
            seen.add((value.lower(), etype))
            ents.append((value, etype))
    if not ents:
        return res
    entity_list = "\n".join(f"- {v} — {t}" for v, t in ents)
    prompt, spotlight, _kept = fit_report_kept(_COREF_USER_TEMPLATE, text, max_prompt_chars,
                                               entity_list=entity_list)
    token = response_schema_ctx.set(coref_response_schema())
    try:
        raw = llm_fn(f"{_COREF_SYSTEM}\n\n{spotlight}", prompt)
    finally:
        response_schema_ctx.reset(token)
    if not raw:
        logger.warning("[coref] LLM call failed or empty — no chain resolved")
        return res
    answer = None
    try:
        scan = JsonScan(raw)
        for i, ch in enumerate(raw):
            if ch == "{":
                try:
                    value, _ = scan.decode(i)
                except (ScanExhausted, ValueError, RecursionError):
                    continue
                if isinstance(value, dict):
                    answer = value
                    break
    except ScanExhausted:
        answer = None
    if not isinstance(answer, dict):
        logger.warning("[coref] answer unparseable — no chain resolved")
        return res
    try:
        parsed = _CorefAnswer.model_validate(answer)
    except Exception:
        logger.warning("[coref] answer does not fit the schema — no chain resolved")
        return res

    index = MentionIndex(text)
    # name spans per entity, to refuse an "anaphor" that is actually a name
    name_spans: dict[str, list[tuple[int, int]]] = {}
    types = {v.lower(): t for v, t in ents}
    for v, t in ents:
        name_spans[v.lower()] = index.spans(v, entity_type=t)
    taken: dict[tuple[int, int], str] = {}   # span -> entity, to detect double assignment
    contested: dict[tuple[int, int], set[str]] = {}   # #1268: span -> every entity claiming it

    for chain in parsed.chains[:_MAX_CHAINS]:
        entity = chain.entity.strip()
        if entity.lower() not in types:
            continue
        etype = types[entity.lower()]
        for m in chain.mentions[:_MAX_MENTIONS_PER_ENTITY]:
            surface = m.surface.strip()
            if not surface or not is_anaphor(surface):
                res.dropped += 1
                continue
            verified = _verify_position(text, surface, m.start, m.end)
            if verified is None:
                res.dropped += 1
                continue
            s, e, surf = verified
            # An "anaphor" spanning the name of ANOTHER entity is a mistake:
            # the model pointed at the wrong place — drop it.
            other_name = any(not (e <= a or b <= s)
                             for v2, spans in name_spans.items() if v2 != entity.lower()
                             for a, b in spans)
            if other_name:
                res.dropped += 1
                continue
            key = (s, e)
            if key in contested:
                # #1268: the span is already contested — merge this claim into
                # the ONE ambiguous note (all candidates kept), never resolve,
                # never append a second note.
                contested[key].add(entity)
                for note in res.ambiguous:
                    if (note.start, note.end) == key:
                        note.candidates = sorted(contested[key])
                        break
                continue
            if key in taken:
                if taken[key].lower() == entity.lower():
                    # #1268: the same entity claiming the same span twice is
                    # ONE note, not a duplicate.
                    continue
                # two entities claim the same span: NEITHER is resolved — the
                # first assignment is withdrawn, the span goes to review with
                # every candidate so far.
                res.notes = [n for n in res.notes if (n.start, n.end) != key]
                contested[key] = {taken[key], entity}
                res.ambiguous.append(CorefNote(surface=surf, start=s, end=e, resolves_to="",
                                               entity_type=etype, via="ambiguous",
                                               candidates=sorted(contested[key])))
                continue
            taken[key] = entity
            res.notes.append(CorefNote(surface=surf, start=s, end=e, resolves_to=entity,
                                       entity_type=etype, via="llm"))
    # Rule 4: the model is told to omit an anaphor that can mean two entities.  The rules say which ones can,
    # for "the group" only: they cannot tell a pronoun from the "that" or the "it is reported" that means no one.
    read = [(n.start, n.end) for n in (*res.notes, *res.ambiguous)]
    res.ambiguous += [n for n in resolve_local(text, entities).ambiguous
                      if _is_typed(n.surface) and not any(n.start < e and s < n.end for s, e in read)]
    return res


# ── Dispatcher ───────────────────────────────────────────────────────────────

def resolve(text: str, entities: Iterable[Any], *, engine: str,
            llm_fn: Callable[[str, str], str] | None = None,
            max_prompt_chars: int | None = None) -> CorefResolution:
    """Resolve the anaphors of `text` with one engine.  `engine` is
    coref_setting()'s value; "off" resolves nothing."""
    if engine == COREF_LLM:
        if llm_fn is None:
            logger.warning("[coref] engine=llm without an llm_fn — nothing resolved")
            return CorefResolution()
        return resolve_llm(text, entities, llm_fn, max_prompt_chars=max_prompt_chars)
    if engine == COREF_LOCAL:
        return resolve_local(text, entities)
    return CorefResolution()
